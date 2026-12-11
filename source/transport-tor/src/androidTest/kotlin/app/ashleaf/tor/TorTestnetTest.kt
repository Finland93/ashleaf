package app.ashleaf.tor

import android.content.Context
import android.net.LocalSocket
import android.net.LocalSocketAddress
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.util.Base64
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import app.ashleaf.crypto.SecretBuffer
import app.ashleaf.identity.OnionKeys
import app.ashleaf.parser.IsolatedParser
import app.ashleaf.parser.PairingParser
import app.ashleaf.parser.RecordParser
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.io.IOException
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue

/**
 * A28: end to end between two emulators in a private Tor network
 * (`scripts/testnet/private-tor-net.ps1`). Runs only with the arguments the script gives:
 * `-e role A|B -e testnet <base64(device.txt)> -e t0 <ms>`; otherwise skipped.
 *
 * SECURITY-REVIEW (A28/D1): the test network settings (TestingTorNetwork, DirAuthority, bridge) are
 * only in this test; the app code has none of them. The device's only connection is
 * the `adb reverse` tunnel to the bridge's obfs4 port (D2); the emulator is in airplane mode.
 */
@RunWith(AndroidJUnit4::class)
class TorTestnetTest {

    private val ctx = ApplicationProvider.getApplicationContext<Context>()
    private val args = InstrumentationRegistry.getArguments()

    private fun utf8(s: String) = s.toByteArray(Charsets.UTF_8)

    @Test
    fun endToEndOverPrivateTorNetwork() {
        val role = args.getString("role")
        val cfg = args.getString("testnet")
        val t0Arg = args.getString("t0")?.toLongOrNull()
        assumeTrue(role != null && cfg != null && t0Arg != null)
        val t0: Long = t0Arg!!
        val me = role!!.single()
        require(me == 'A' || me == 'B')
        val peer = if (me == 'A') 'B' else 'A'
        val lines = String(Base64.decode(cfg, Base64.DEFAULT), Charsets.US_ASCII).lines().map { it.trim() }.filter { it.isNotEmpty() }
        val dirAuths = lines.filter { it.startsWith("DirAuthority ") }.map { it.removePrefix("DirAuthority ") }
        val bridge = lines.single { it.startsWith("Bridge ") }.removePrefix("Bridge ")
        assertEquals(3, dirAuths.size)

        if (PairingParser.backend == null) PairingParser.backend = IsolatedParser(ctx)
        val base = File(ctx.noBackupFilesDir, "tn").apply { deleteRecursively(); mkdirs() }.absolutePath
        val log = File(base, "log")
        // Test network settings only here (D1). Log only to the test app's own file.
        val torArgs = TorArgs.build(base).toMutableList().also { it[it.indexOf("--Log") + 1] = "[rend]info notice file ${log.path}" } +
            listOf("--TestingTorNetwork", "1") + dirAuths.flatMap { listOf("--DirAuthority", it) }
        val pfd = TorRuntime.start(torArgs) {}
        val control = ControlClient(
            ParcelFileDescriptor.AutoCloseInputStream(pfd.dup()),
            ParcelFileDescriptor.AutoCloseOutputStream(pfd),
        )
        val pt = IptTransports(File(base, "p").apply { mkdirs() }.absolutePath)
        val pool = Executors.newFixedThreadPool(4)
        val listeners = mutableListOf<InboundListener>()
        try {
            fun diag() = if (log.exists()) log.readLines().takeLast(30).joinToString("\n") else "no log"

            // 1. Bootstrap only through the obfs4 bridge (UseBridges=1, setBridges).
            val ports = pt.start()
            control.setBridges(listOf(bridge), listOf(Bridges.plugin(Bridges.OBFS4_TRANSPORT, ports.getValue(Bridges.OBFS4_TRANSPORT))))
            control.setNetworkEnabled(true)
            waitUntil(300_000, { "bootstrap: " + diag() }) { control.getInfo(ControlClient.Info.BOOTSTRAP).contains("PROGRESS=100") }

            // Keys: the same PRK on both; each hosts its own side and connects to the peer's service.
            val prk = OnionKeys.connPrk(
                SecretBuffer.takeOwnership(ByteArray(32) { 0x71 }),
                SecretBuffer.takeOwnership(ByteArray(32) { 0x72 }),
            )
            val offset = OnionKeys.offsetSeconds(prk)
            val now = System.currentTimeMillis()
            val e = OnionKeys.epoch(now, offset)
            val oldUntil = t0 + 60_000
            fun hostKey(side: Char, epoch: Long, from: Long, until: Long) =
                OnionKeys.host(prk, side, epoch).let { HostKey(it.address, it.serviceKey, it.clientAuthPublic, from, until) }
            fun clientKey(side: Char, epoch: Long, from: Long, until: Long) =
                OnionKeys.client(prk, side, epoch).let { ClientKey(it.address, it.authPrivate, from, until) }
            val peerNow = OnionKeys.client(prk, peer, e).address
            val peerNext = OnionKeys.client(prk, peer, e + 1).address

            val core = TorHostCore(control, { TorArgs.serviceSocket(base, it) }, System::currentTimeMillis)
            val got = LinkedBlockingQueue<Pair<Int, ByteArray>>()
            listeners += InboundListener(TorArgs.serviceSocket(base, 1), 1) { h, ct -> got.put(h to ct) }
            listeners += InboundListener(TorArgs.serviceSocket(base, 2), 2) { h, ct -> got.put(h to ct) }
            // Test 8, epoch change on the production schedule but shortened: the host publishes epoch e+1
            // before the boundary (t0 − 120 s; 1 h in production), the client moves to it at t0, and the host
            // keeps epoch e open after the boundary (t0 + 60 s; 1 h in production).
            core.setKeys(
                1,
                listOf(hostKey(me, e, now - 60_000, oldUntil), hostKey(me, e + 1, t0 - 120_000, t0 + 3_600_000)),
                listOf(clientKey(peer, e, now - 60_000, oldUntil), clientKey(peer, e + 1, t0, t0 + 3_600_000)),
            )
            assertEquals(0, core.lastFailures)
            // Test 4: an extra service whose client auth key the peer does not have.
            val noAuth = OnionKeys.connPrk(
                SecretBuffer.takeOwnership(ByteArray(32) { 0x73 }),
                SecretBuffer.takeOwnership(ByteArray(32) { 0x74 }),
            )
            val n = OnionKeys.host(noAuth, me, e)
            core.setKeys(2, listOf(HostKey(n.address, n.serviceKey, n.clientAuthPublic, now - 60_000, t0 + 3_600_000)), emptyList())
            val peerNoAuth = OnionKeys.host(noAuth, peer, e).address
            noAuth.wipe()

            // A shared start time: both services have time to publish their descriptors before the first
            // lookup. A lookup too early marks the HSDirs as queried, and Tor does not ask them again
            // for about 15 minutes (estimate; observation H1).
            val start = t0 - 480_000
            assertTrue("start time passed before publishing", System.currentTimeMillis() < start)
            while (System.currentTimeMillis() < start) SystemClock.sleep(500)

            val socks = SocksConnector("$base/s")

            // Test 4: without the client auth key Tor does not decrypt the descriptor (0xF4), no connection is made.
            var code = 0
            waitUntil(300_000, { "client auth: last code $code" }) {
                code = try {
                    socks.connect(peerNoAuth).close()
                    0
                } catch (x: Socks5Exception) {
                    x.code
                }
                code == 0xF4
            }
            // Test 5: address of a wrong epoch (not published): no connection.
            val wrong = OnionKeys.client(prk, peer, e + 5).address
            val wrongCode = try {
                socks.connect(wrong).close()
                0
            } catch (x: Socks5Exception) {
                x.code
            }
            assertTrue("wrong epoch: $wrongCode", wrongCode in 0xF0..0xF7)

            // Tests 2, 3 and 6: LinkManager through the real Tor; cover traffic (DUMMY) travels along.
            val clock = SystemClock::elapsedRealtime
            val scheduler = CoverScheduler({ SlotTimer { 0.95 } }, clock)
            val links = LinkManager(scheduler, socks, pool, clock)
            links.add(1)
            links.setAddresses(1, core.activeClientAddresses(1))
            assertEquals(listOf(peerNow), core.activeClientAddresses(1))
            assertTrue(links.enqueue(1, RecordParser.signal(utf8("first from $me"))))
            fun pump(until: () -> Boolean, timeoutMs: Long, what: () -> String) = waitUntil(timeoutMs, what) {
                core.sync()
                links.setAddresses(1, core.activeClientAddresses(1))
                links.tick()
                until()
            }
            var first: Pair<Int, ByteArray>? = null
            pump({ first = first ?: got.poll(); first != null }, 300_000) { "first message: " + diag() }
            assertEquals(1, first!!.first)
            assertArrayEquals(utf8("first from $peer"), first.second)

            // Test 7: rate limit through the real Tor: 6 records at once → the peer cuts the stream.
            LocalSocket(LocalSocket.SOCKET_STREAM).use { s ->
                s.connect(LocalSocketAddress("$base/s", LocalSocketAddress.Namespace.FILESYSTEM))
                s.soTimeout = 120_000
                Socks5.handshake(s.inputStream, s.outputStream, peerNow, SocksConnector.PORT)
                repeat(6) { s.outputStream.write(RecordParser.dummy()) }
                s.outputStream.flush()
                val r = try {
                    s.inputStream.read()
                } catch (_: IOException) {
                    -1
                }
                assertEquals(-1, r)
            }

            // Test 8: epoch change at t0; the old address goes away at t0 + 60 s, the connection moves to the new one.
            pump({ System.currentTimeMillis() > oldUntil + 5_000 }, t0 + 600_000 - System.currentTimeMillis()) { "t0" }
            assertEquals(listOf(peerNext), core.activeClientAddresses(1))
            assertTrue(links.enqueue(1, RecordParser.signal(utf8("second from $me"))))
            var second: Pair<Int, ByteArray>? = null
            pump({
                second = second ?: got.poll()?.takeIf { it.second.contentEquals(utf8("second from $peer")) }
                second != null
            }, 300_000) { "second message: " + diag() }
            // The peer's old stream is cut, and cover traffic goes through the new address.
            pump({ links.isConnected(1) }, 60_000) { "new stream" }

            // Wait until the peer has received its own message before shutting down.
            pump({ System.currentTimeMillis() > oldUntil + 120_000 }, 300_000) { "end" }
            links.wipe()
            core.wipeAll()
            prk.wipe()
        } finally {
            listeners.forEach { it.close() }
            pool.shutdownNow()
            try {
                control.setNetworkEnabled(false)
                control.shutdown()
            } catch (_: ControlException) {
                // Tor has already stopped.
            }
            control.close()
            pt.stop()
        }
    }

    private fun waitUntil(timeoutMs: Long, what: () -> String, cond: () -> Boolean) {
        val deadline = SystemClock.elapsedRealtime() + timeoutMs
        while (SystemClock.elapsedRealtime() < deadline) {
            if (cond()) return
            SystemClock.sleep(500)
        }
        throw AssertionError("timeout: " + what())
    }
}
