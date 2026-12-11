package app.ashleaf.tor

import android.os.Process
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import app.ashleaf.crypto.SecretBuffer
import app.ashleaf.identity.OnionKeys
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * A27: TorHostService in its own `:tor` process, the real Tor network off.
 * Keys and windows are computed as the main process does (OnionKeys, C6).
 */
@RunWith(AndroidJUnit4::class)
class TorHostServiceTest {

    private lateinit var client: TorHostClient

    @Before
    fun setUp() {
        client = TorHostClient(ApplicationProvider.getApplicationContext())
    }

    @After
    fun tearDown() {
        client.wipeAll()
        client.close()
    }

    private fun keys(locked: Boolean): Pair<List<HostKey>, List<ClientKey>> {
        val prk = OnionKeys.connPrk(
            SecretBuffer.takeOwnership(ByteArray(32) { 0x33 }),
            SecretBuffer.takeOwnership(ByteArray(32) { 0x44 }),
        )
        val now = System.currentTimeMillis()
        val offset = OnionKeys.offsetSeconds(prk)
        val hosts = mutableListOf<HostKey>()
        val clients = mutableListOf<ClientKey>()
        for (e in OnionKeys.scheduledEpochs(now, offset, locked)) {
            val w = OnionKeys.window(e, offset)
            val h = OnionKeys.host(prk, 'A', e)
            hosts += HostKey(h.address, h.serviceKey, h.clientAuthPublic, w.from, w.until)
            val c = OnionKeys.client(prk, 'B', e)
            clients += ClientKey(c.address, c.authPrivate, w.from, w.until)
        }
        prk.wipe()
        return hosts to clients
    }

    @Test
    fun runsInSeparateProcessWithSameUid() {
        val info = checkNotNull(client.processInfo())
        assertFalse(info.isolated)
        assertNotEquals(Process.myPid(), info.pid)
        // A1: the same UID (residual risk, threat model U5.4).
        assertEquals(Process.myUid(), info.uid)
    }

    @Test
    fun a37ArmValidatesAndFireFinishesAndShredsTorDir() {
        val (hosts, clients) = keys(locked = true)
        assertEquals(TorHostProtocol.OK, client.setKeys(7, hosts, clients))
        // Arming: only a known handle, reason 0x02–0x05 and exactly 1 064 bytes; the ciphertexts are wiped.
        val good = ByteArray(app.ashleaf.parser.RecordParser.NOTIFY_LEN) { 1 }
        assertEquals(TorHostProtocol.OK, client.arm(7, listOf(TorHostClient.Armed(0x03, good))))
        assertTrue(good.all { it == 0.toByte() })
        assertEquals(TorHostProtocol.ERR_INPUT, client.arm(8, emptyList()))
        assertEquals(TorHostProtocol.ERR_INPUT, client.arm(7, listOf(TorHostClient.Armed(0x06, ByteArray(1064)))))
        assertEquals(TorHostProtocol.ERR_INPUT, client.arm(7, listOf(TorHostClient.Armed(0x02, ByteArray(1063)))))
        // Trigger with another reason: nothing queued → ends at once; the process ends and Tor's folder is destroyed (J4).
        val pid = checkNotNull(client.processInfo()).pid
        val dir = java.io.File(ApplicationProvider.getApplicationContext<android.content.Context>().noBackupFilesDir, "t")
        assertTrue(dir.exists())
        assertEquals(0, client.fire(0x02))
        // After the trigger other calls are rejected.
        assertEquals(TorHostProtocol.ERR_BUSY, client.enqueue(7, ByteArray(10)))
        val deadline = android.os.SystemClock.elapsedRealtime() + 90_000
        while (android.os.SystemClock.elapsedRealtime() < deadline && (dir.exists() || pidAlive(pid))) Thread.sleep(500)
        assertFalse(pidAlive(pid))
        assertFalse(dir.exists())
        client.close()
        client = TorHostClient(ApplicationProvider.getApplicationContext())
    }

    private fun pidAlive(pid: Int) = java.io.File("/proc/$pid").exists()

    /**
     * Failure test: when the service is destroyed the `:tor` process ends at once. Otherwise Tor would stay
     * in memory, and the next bind would create the service in the same process (TorRuntime: ERR_ALREADY → crash).
     */
    @Test
    fun destroyEndsProcessAndRebindGetsFreshTor() {
        val ctx = ApplicationProvider.getApplicationContext<android.content.Context>()
        val am = ctx.getSystemService(android.app.ActivityManager::class.java)
        fun torCrashes() = am.getHistoricalProcessExitReasons(ctx.packageName, 0, 0)
            .count { it.processName.endsWith(":tor") && it.reason == android.app.ApplicationExitInfo.REASON_CRASH }
        val crashesBefore = torCrashes()
        repeat(3) {
            val first = checkNotNull(client.processInfo()).pid
            // Like the tests' tearDown and the app's wipe: keys out, the binding freed and a new one at once.
            client.wipeAll()
            client.close()
            client = TorHostClient(ctx)
            val (hosts, clients) = keys(locked = true)
            assertEquals(TorHostProtocol.OK, client.setKeys(7, hosts, clients))
            val second = checkNotNull(client.processInfo()).pid
            assertNotEquals(first, second)
            assertFalse(":tor stayed alive", pidAlive(first))
        }
        Thread.sleep(2_000)
        assertEquals("`:tor` kaatui", crashesBefore, torCrashes())
    }

    @Test
    fun lockedThenUnlockedKeySetsAndWipe() {
        // C6: 9 epochs when locked; only 1–2 epochs of the current window are activated in Tor.
        val (hosts, clients) = keys(locked = true)
        assertEquals(9, hosts.size)
        assertEquals(TorHostProtocol.OK, client.setKeys(7, hosts, clients))
        assertTrue(hosts.all { it.serviceKey.isWiped } && clients.all { it.authPrivate.isWiped })
        val s = client.status()!!
        assertEquals(1, s.contacts)
        assertTrue(s.activeServices in 1..2)
        assertTrue(s.activeClientAuths in 1..2)
        assertEquals(0, s.lastFailures)

        // Unlock: a short set replaces; active ones stay without being added again.
        val (h2, c2) = keys(locked = false)
        assertEquals(TorHostProtocol.OK, client.setKeys(7, h2, c2))
        assertEquals(s.activeServices, client.status()!!.activeServices)

        // A second contact and deletion.
        val (h3, _) = keys(locked = false)
        // The same addresses with another contact: Tor rejects (address collision), does not crash.
        assertEquals(TorHostProtocol.ERR_TOR, client.setKeys(8, h3, emptyList()))
        client.removeContact(8)
        assertEquals(1, client.status()!!.contacts)

        assertEquals(TorHostProtocol.OK, client.wipeAll())
        val z = client.status()!!
        assertEquals(0, z.contacts)
        assertEquals(0, z.activeServices)
        assertEquals(0, z.activeClientAuths)
    }

    /**
     * A29/E9: `:tor` records the time of the last valid record (also DUMMY) in RAM. The test writes
     * directly to the service's local socket (same UID), as Tor would; no network is used.
     */
    @Test
    fun e9SilenceResetsOnAnyValidRecord() {
        val (hosts, clients) = keys(locked = false)
        client.setKeys(5, hosts, clients)
        assertTrue(5 in client.silence()!!)
        Thread.sleep(1_500)
        assertTrue(client.silence()!![5]!! >= 1_000)

        val ctx = ApplicationProvider.getApplicationContext<android.content.Context>()
        val path = TorArgs.serviceSocket(java.io.File(ctx.noBackupFilesDir, "t").absolutePath, 5)
        android.net.LocalSocket().use { s ->
            s.connect(android.net.LocalSocketAddress(path, android.net.LocalSocketAddress.Namespace.FILESYSTEM))
            s.outputStream.write(app.ashleaf.parser.RecordParser.dummy())
            s.outputStream.flush()
            val deadline = System.currentTimeMillis() + 10_000
            while (client.silence()!![5]!! >= 1_000) {
                assertTrue("DUMMY did not reset the silence", System.currentTimeMillis() < deadline)
                Thread.sleep(100)
            }
        }
        client.removeContact(5)
        assertFalse(5 in client.silence()!!)
    }

    /**
     * E7: a SIGNAL record shows "New message" without a sender or content; DUMMY shows nothing.
     * The test stands in for Tor (same UID, network off).
     */
    @Test
    fun e7NewMessageNotificationOnlyForSignalRecords() {
        val ctx = ApplicationProvider.getApplicationContext<android.content.Context>()
        androidx.test.platform.app.InstrumentationRegistry.getInstrumentation().uiAutomation
            .grantRuntimePermission(ctx.packageName, android.Manifest.permission.POST_NOTIFICATIONS)
        val nm = ctx.getSystemService(android.app.NotificationManager::class.java)
        nm.cancel(TorHostService.MESSAGE_NOTIFICATION_ID)
        fun shown() = nm.activeNotifications.firstOrNull { it.id == TorHostService.MESSAGE_NOTIFICATION_ID }

        val (hosts, clients) = keys(locked = false)
        client.setKeys(6, hosts, clients)
        val got = java.util.concurrent.LinkedBlockingQueue<Int>()
        client.register(onInbound = { h, _ -> got.put(h) })
        localConnect(TorArgs.serviceSocket(ctxBase, 6)).use { s ->
            s.outputStream.write(app.ashleaf.parser.RecordParser.dummy())
            s.outputStream.flush()
            Thread.sleep(1_000)
            assertEquals(null, shown())
            s.outputStream.write(app.ashleaf.parser.RecordParser.signal(ByteArray(200) { 7 }))
            s.outputStream.flush()
            assertEquals(6, got.poll(10, java.util.concurrent.TimeUnit.SECONDS))
        }
        val deadline = System.currentTimeMillis() + 5_000
        while (shown() == null) {
            assertTrue("notification was not shown", System.currentTimeMillis() < deadline)
            Thread.sleep(100)
        }
        val n = shown()!!.notification
        assertEquals("New message", n.extras.getCharSequence(android.app.Notification.EXTRA_TITLE).toString())
        assertEquals(null, n.extras.getCharSequence(android.app.Notification.EXTRA_TEXT))
        assertEquals(android.app.Notification.VISIBILITY_SECRET, n.visibility) // not on the lock screen
        nm.cancel(TorHostService.MESSAGE_NOTIFICATION_ID)
        client.removeContact(6)
    }

    private val ctxBase: String
        get() = java.io.File(ApplicationProvider.getApplicationContext<android.content.Context>().noBackupFilesDir, "t").absolutePath

    private fun pairEvents(): java.util.concurrent.LinkedBlockingQueue<PairEvent> {
        val q = java.util.concurrent.LinkedBlockingQueue<PairEvent>()
        client.register(onInbound = { _, _ -> }, onPair = { q.put(it) })
        return q
    }

    private fun localConnect(path: String) = android.net.LocalSocket().apply {
        connect(android.net.LocalSocketAddress(path, android.net.LocalSocketAddress.Namespace.FILESYSTEM))
    }

    /**
     * A30: A's temporary pairing address in `:tor` with the network off. The test stands in for Tor and
     * writes to the service socket (same UID): length framing in both directions, only one stream.
     */
    @Test
    fun pairingHostChannelCarriesFramesAndAcceptsOneStream() {
        val events = pairEvents()
        val seed = SecretBuffer.takeOwnership(ByteArray(32) { 0x55 })
        val address = OnionKeys.address(app.ashleaf.crypto.Sodium.ed25519Public(seed))
        val expanded = app.ashleaf.crypto.Sodium.ed25519Expand(seed)
        seed.wipe()
        val authPub = app.ashleaf.crypto.Sodium.x25519Public(SecretBuffer.takeOwnership(ByteArray(32) { 0x66 }))
        assertEquals(TorHostProtocol.OK, client.pairHost(address, expanded, authPub))
        assertTrue(expanded.isWiped)

        localConnect(TorArgs.pairSocket(ctxBase)).use { s ->
            PairFrame.write(s.outputStream, ByteArray(3000) { 4 })
            assertEquals(PairEvent.Connected, events.poll(10, java.util.concurrent.TimeUnit.SECONDS))
            val m = events.poll(10, java.util.concurrent.TimeUnit.SECONDS) as PairEvent.Message
            assertTrue(m.bytes.size == 3000 && m.bytes.all { it == 4.toByte() })

            assertEquals(TorHostProtocol.OK, client.pairSend(byteArrayOf(7, 7, 7)))
            assertTrue(PairFrame.read(s.inputStream)!!.contentEquals(byteArrayOf(7, 7, 7)))

            // A second stream cannot join the same pairing.
            val second = try {
                localConnect(TorArgs.pairSocket(ctxBase)).use { it.inputStream.read() }
            } catch (_: java.io.IOException) {
                -1
            }
            assertEquals(-1, second)

            assertEquals(TorHostProtocol.OK, client.pairClose())
            assertEquals(PairEvent.Closed(PairChannel.End.CLOSED), events.poll(10, java.util.concurrent.TimeUnit.SECONDS))
        }
        assertFalse(java.io.File(TorArgs.pairSocket(ctxBase)).exists())
        assertEquals(TorHostProtocol.ERR_INPUT, client.pairSend(byteArrayOf(1)))
    }

    /** B's side with the network off: the connection fails, and close stops the retries at once. */
    @Test
    fun pairingClientRetriesUntilClosed() {
        val events = pairEvents()
        val auth = SecretBuffer.takeOwnership(ByteArray(32) { 0x22 })
        val address = OnionKeys.address(app.ashleaf.crypto.Sodium.ed25519Public(SecretBuffer.takeOwnership(ByteArray(32) { 0x23 })))
        assertEquals(TorHostProtocol.OK, client.pairConnect(address, auth))
        assertTrue(auth.isWiped)
        // A second pairing at the same time is rejected.
        assertEquals(TorHostProtocol.ERR_BUSY, client.pairConnect(address, SecretBuffer.takeOwnership(ByteArray(32))))
        assertEquals(TorHostProtocol.OK, client.pairClose())
        assertEquals(PairEvent.Closed(PairChannel.End.CLOSED), events.poll(30, java.util.concurrent.TimeUnit.SECONDS))
    }

    @Test
    fun invalidInputRejected() {
        val bad = HostKey("A".repeat(56), SecretBuffer.takeOwnership(ByteArray(64)), ByteArray(32), 0, 1)
        assertEquals(TorHostProtocol.ERR_INPUT, client.setKeys(1, listOf(bad), emptyList()))
        assertTrue(bad.serviceKey.isWiped)
        assertEquals(0, client.status()!!.contacts)
    }
}
