package app.ashleaf.tor

import android.content.Context
import android.os.ParcelFileDescriptor
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import app.ashleaf.crypto.SecretBuffer
import app.ashleaf.identity.OnionKeys
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * A27/C1–C3: the real libtor.so with our own tor_api layer, network off (`DisableNetwork 1`).
 * Tor opens no connection at all; in addition the emulator is behind a firewall.
 * Tor can run only once per process, so everything is in one test.
 */
@RunWith(AndroidJUnit4::class)
class TorRuntimeTest {

    @Test
    fun torRunsOfflineWithoutTcpAndAgreesOnOnionAddress() {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        val base = File(ctx.noBackupFilesDir, "rt").apply { mkdirs() }.absolutePath
        val exited = CountDownLatch(1)
        var exitCode = Int.MIN_VALUE
        // Test only: Tor's messages to the test app's own file for debugging
        // (the app writes them to /dev/null, rule 3).
        val log = File(base, "log").apply { delete() }
        val args = TorArgs.build(base).toMutableList().also { it[it.indexOf("--Log") + 1] = "notice file ${log.path}" }
        val pfd = TorRuntime.start(args) { exitCode = it; exited.countDown() }
        val c = ControlClient(
            ParcelFileDescriptor.AutoCloseInputStream(pfd.dup()),
            ParcelFileDescriptor.AutoCloseOutputStream(pfd),
        )
        try {
            val version = try {
                c.getInfo(ControlClient.Info.VERSION)
            } catch (e: ControlException) {
                exited.await(10, TimeUnit.SECONDS)
                throw AssertionError("Tor stopped ($exitCode): " + (if (log.exists()) log.readText() else "no log"), e)
            }
            assertTrue(version.startsWith("0.4.9"))
            // Network off: bootstrap does not progress.
            assertTrue(c.getInfo(ControlClient.Info.BOOTSTRAP).contains("PROGRESS=0"))
            // C2: network off = no listeners at all (Tor opens the SOCKS socket only with DisableNetwork 0).
            assertEquals("", c.getInfo(ControlClient.Info.SOCKS_LISTENERS))
            assertTrue(!File("$base/s").exists())
            // The network cannot be opened without bridges.
            assertThrows(IllegalStateException::class.java) { c.setNetworkEnabled(true) }

            // C4: PT listeners only on loopback; Tor accepts the bridges, the network stays closed.
            val ptDir = File(base, "p").apply { mkdirs() }
            val pt = IptTransports(ptDir.absolutePath)
            val ports = pt.start()
            assertEquals(setOf("obfs4", "snowflake"), ports.keys)
            ports.values.forEach { p -> java.net.Socket("127.0.0.1", p).close() }
            c.setBridges(Bridges.ALL, ports.map { (n, p) -> Bridges.plugin(n, p) })
            assertTrue(c.getInfo(ControlClient.Info.BOOTSTRAP).contains("PROGRESS=0"))
            assertEquals("", c.getInfo(ControlClient.Info.SOCKS_LISTENERS))
            pt.stop()
            ports.values.forEach { p ->
                assertThrows(java.io.IOException::class.java) { java.net.Socket("127.0.0.1", p).close() }
            }
            // Rule 3: no log file (ipt.log).
            assertEquals(emptyList<String>(), ptDir.walk().filter { it.isFile }.map { it.name }.toList())
            // A restart works (network off/on cycle).
            pt.start().values.forEach { p -> java.net.Socket("127.0.0.1", p).close() }
            pt.stop()

            // A second start in the same process is rejected.
            assertEquals(
                NativeTor.ERR_ALREADY,
                assertThrows(TorStartException::class.java) { TorRuntime.start(TorArgs.build(base)) {} }.code,
            )

            // A26: the address computed by OnionKeys = the ServiceID Tor computes from the same expanded key.
            val prk = OnionKeys.connPrk(
                SecretBuffer.takeOwnership(ByteArray(32) { 0x11 }),
                SecretBuffer.takeOwnership(ByteArray(32) { 0x22 }),
            )
            val e = OnionKeys.epoch(System.currentTimeMillis(), OnionKeys.offsetSeconds(prk))
            val host = OnionKeys.host(prk, 'A', e)
            val client = OnionKeys.client(prk, 'A', e)
            assertEquals(host.address, client.address)
            c.addOnion(host.serviceKey, host.clientAuthPublic, TorArgs.serviceSocket(base, 0), host.address)
            c.clientAuthAdd(client.address, client.authPrivate)
            c.clientAuthRemove(client.address)
            c.delOnion(host.address)

            // A wrong key for the expected address: Tor computes a different ServiceID, the service is removed.
            val other = OnionKeys.host(prk, 'B', e)
            assertEquals(
                ControlClient.WRONG_SERVICE,
                assertThrows(ControlException::class.java) {
                    c.addOnion(other.serviceKey, other.clientAuthPublic, TorArgs.serviceSocket(base, 0), host.address)
                }.code,
            )
            listOf(host, other).forEach { it.wipe() }
            client.wipe()
            prk.wipe()
            c.shutdown()
        } finally {
            c.close()
        }
        // Owning control connection: Tor shuts down.
        assertTrue("Tor did not shut down", exited.await(30, TimeUnit.SECONDS))
    }
}
