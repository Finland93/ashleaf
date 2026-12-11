package app.ashleaf.net

import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import app.ashleaf.crypto.SecretBuffer
import app.ashleaf.identity.OnionKeys
import app.ashleaf.parser.IsolatedParser
import app.ashleaf.parser.PairingParser
import app.ashleaf.storage.ContactRecord
import app.ashleaf.storage.ContactState
import app.ashleaf.storage.MessageDatabase
import app.ashleaf.storage.PadBody
import app.ashleaf.storage.Retention
import app.ashleaf.storage.Role
import app.ashleaf.storage.Ttl
import app.ashleaf.tor.ClientKey
import app.ashleaf.tor.HostKey
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.SecureRandom

/**
 * Lock, unlock and controlling `:tor` from the main process (A27/C6, A29/E2, E8, E9).
 * `:tor` is faked ([FakeTor]); the network is not opened. Runs on the emulator offline.
 */
@RunWith(AndroidJUnit4::class)
class TorCoordinatorTest {

    private val ctx = ApplicationProvider.getApplicationContext<android.content.Context>()
    private val random = SecureRandom()
    private val hour = 3_600_000L
    private var now = 1_800_000_000_000L
    private lateinit var dir: File
    private val dbs = mutableListOf<MessageDatabase>()

    private fun seed(v: Int) = SecretBuffer.takeOwnership(ByteArray(32) { (v * 7 + it).toByte() })

    private fun db(name: String): MessageDatabase = MessageDatabase.open(
        File(dir, "$name.db"), SecretBuffer.takeOwnership(ByteArray(32) { (it + name.length).toByte() }), random,
    ).also { dbs += it }

    private fun contact(db: MessageDatabase, role: Role, own: Int, peer: Int, state: ContactState = ContactState.ACTIVE): Long =
        db.insertContact(ContactRecord(state, ByteArray(32), ByteArray(2592), ByteArray(91), ByteArray(10), seed(own), seed(peer), role))

    @Before
    fun setUp() {
        if (PairingParser.backend == null) PairingParser.backend = IsolatedParser(ctx)
        dir = File(ctx.noBackupFilesDir, "coordinator").apply { deleteRecursively(); mkdirs() }
    }

    @After
    fun tearDown() {
        dbs.forEach { it.close() }
        dir.deleteRecursively()
    }

    @Test
    fun openGivesMatchingUnlockedScheduleThenNetworkAndRegister() {
        // The same connection on two devices: A's seed 1, B's seed 2.
        val dbA = db("a")
        val dbB = db("b")
        contact(dbA, Role.A, own = 1, peer = 2)
        contact(dbB, Role.B, own = 2, peer = 1)
        val torA = FakeTor()
        val torB = FakeTor()
        TorCoordinator(torA, { now }).open(dbA)
        TorCoordinator(torB, { now }).open(dbB)

        assertEquals(listOf("start", "keys0", "networktrue", "register"), torA.calls)
        val ka = torA.keys.single()
        val kb = torB.keys.single()
        // Each one's host addresses are the other's client addresses (role and seed order correct).
        assertEquals(ka.hosts, kb.clients)
        assertEquals(kb.hosts, ka.clients)

        // The addresses are derived by OnionKeys.
        val prk = OnionKeys.connPrk(seed(1), seed(2))
        val offset = OnionKeys.offsetSeconds(prk)
        val slots = KeySchedule.slots(now, offset, locked = false)
        assertEquals(slots.map { OnionKeys.host(prk, 'A', it.epoch).also { k -> k.wipe() }.address }, ka.hosts)
        assertEquals(slots.map { it.host.from }, ka.hostFrom)
        assertEquals(slots.map { it.client.from }, ka.clientFrom)
        prk.wipe()
    }

    @Test
    fun pendingContactsAlsoGetKeysAndEachContactItsOwnHandle() {
        val db = db("a")
        contact(db, Role.A, 1, 2)
        contact(db, Role.B, 3, 4, ContactState.PENDING_CONFIRMATION)
        val tor = FakeTor()
        TorCoordinator(tor, { now }).open(db)
        assertEquals(setOf(0, 1), tor.keys.map { it.handle }.toSet())
    }

    @Test
    fun c6LockGivesSevenDaysAheadUnregistersAndKeepsNetwork() {
        val db = db("a")
        contact(db, Role.A, 1, 2)
        val tor = FakeTor()
        val c = TorCoordinator(tor, { now })
        c.open(db)
        val cb = checkNotNull(tor.callback)
        tor.calls.clear()
        c.lock()
        assertEquals(listOf("keys0", "unregister"), tor.calls)
        val locked = tor.keys.last()
        assertTrue(locked.hosts.size in OnionKeys.LOCKED_AHEAD + 1..OnionKeys.LOCKED_AHEAD + 2)
        assertEquals(locked.hosts.size, locked.clients.size)

        // A callback arriving late after locking does not touch the database; the ciphertext is wiped.
        val ct = ByteArray(100) { 5 }
        cb(0, ct)
        assertTrue(ct.all { it == 0.toByte() })
        assertTrue(c.silence().isEmpty())
        assertFalse(c.outbound.enqueue(1, byteArrayOf(1)))
    }

    @Test
    fun inboundIsRoutedByHandleAndUnknownHandleDropped() {
        val db = db("a")
        val x = contact(db, Role.A, 1, 2)
        val y = contact(db, Role.B, 3, 4)
        val tor = FakeTor()
        val got = mutableListOf<Pair<Long, Inbound>>()
        TorCoordinator(tor, { now }, onInbound = { id, r -> got += id to r }).open(db)
        val cb = checkNotNull(tor.callback)
        cb(1, ByteArray(200) { 0x44 })
        assertEquals(listOf(y to Inbound.Rejected(Inbound.Reason.MALFORMED)), got)
        val stray = ByteArray(200) { 0x44 }
        cb(77, stray)
        assertEquals(1, got.size)
        assertTrue(stray.all { it == 0.toByte() })
        assertTrue(x != y)
    }

    @Test
    fun outboundUsesTorHandleAndReportsFullQueue() {
        val db = db("a")
        contact(db, Role.A, 1, 2)
        val y = contact(db, Role.B, 3, 4)
        val tor = FakeTor()
        val c = TorCoordinator(tor, { now })
        c.open(db)
        assertTrue(c.outbound.enqueue(y, byteArrayOf(9, 9)))
        assertEquals(1, tor.queued.single().first)
        tor.enqueueResult = -3
        assertFalse(c.outbound.enqueue(y, byteArrayOf(9)))
        assertFalse(c.outbound.enqueue(123_456L, byteArrayOf(9)))
    }

    @Test
    fun e8PendingOutboxIsResentOnOpenAndAfterTorRestartOnly() {
        val db = db("a")
        val x = contact(db, Role.A, 1, 2)
        db.createSession(x, ByteArray(33) { 9 }, SecretBuffer.takeOwnership(ByteArray(100) { 1 }))
        db.setPad(x, app.ashleaf.storage.Direction.SENT, app.ashleaf.storage.Pad(1, 1, app.ashleaf.storage.Pad.MAX))
        val version = db.loadSession(x)!!.let { it.session.wipe(); it.version }
        val body = SecretBuffer.takeOwnership(ByteArray(PadBody.DIGITS) { (it % 10).toByte() })
        db.commitSentMessage(
            x, version, SecretBuffer.takeOwnership(ByteArray(100) { 2 }), db.nextSendCounter(x), byteArrayOf(1, 2, 3),
            body, Retention(Ttl.DAY_1.millis, false), now,
        )
        val tor = FakeTor()
        val c = TorCoordinator(tor, { now })
        c.open(db)
        assertArrayEquals(byteArrayOf(1, 2, 3), tor.queued.single().second)

        // An ordinary update: keys again, no new registration and no resend.
        tor.calls.clear()
        now += hour
        c.refresh()
        assertEquals(listOf("keys0"), tor.calls)
        assertEquals(1, tor.queued.size)

        // `:tor` restarted (a new process): everything is given again.
        tor.calls.clear()
        tor.pid = 200
        c.refresh()
        assertEquals(listOf("start", "keys0", "networktrue", "register"), tor.calls)
        assertEquals(2, tor.queued.size)
    }

    @Test
    fun e9SilenceMapsHandlesToContacts() {
        val db = db("a")
        val x = contact(db, Role.A, 1, 2)
        contact(db, Role.B, 3, 4)
        val tor = FakeTor()
        val c = TorCoordinator(tor, { now })
        c.open(db)
        tor.silenceMap = mapOf(0 to 13 * hour + 5, 1 to hour, 77 to 50 * hour)
        assertEquals(mapOf(x to 13), c.silence())
        assertEquals(mapOf(x to 13), c.silence(thresholdMs = 2 * hour))
        assertEquals(2, c.silence(thresholdMs = hour).size)
    }

    @Test
    fun wipeShutsTorDownAndForgetsDatabase() {
        val db = db("a")
        contact(db, Role.A, 1, 2)
        val tor = FakeTor()
        val c = TorCoordinator(tor, { now })
        c.open(db)
        tor.calls.clear()
        c.wipe()
        assertEquals(listOf("unregister", "shutdown"), tor.calls)
        assertNull(c.withMessenger { it })
        assertFalse(c.refresh())
    }

    @Test
    fun detachLocksFirstThenReleasesBinding() {
        val db = db("a")
        contact(db, Role.A, 1, 2)
        val tor = FakeTor()
        val c = TorCoordinator(tor, { now })
        c.open(db)
        tor.calls.clear()
        c.detach()
        assertEquals(listOf("keys0", "unregister", "release"), tor.calls)
        assertEquals(OnionKeys.LOCKED_AHEAD + 1, tor.keys.last().hosts.size.coerceAtMost(OnionKeys.LOCKED_AHEAD + 1))
    }
}
