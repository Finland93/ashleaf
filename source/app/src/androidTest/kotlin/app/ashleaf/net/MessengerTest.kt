package app.ashleaf.net

import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import app.ashleaf.crypto.SecretBuffer
import app.ashleaf.crypto.signal.Signal
import app.ashleaf.parser.FrameParser
import app.ashleaf.parser.IsolatedParser
import app.ashleaf.parser.PairingParser
import app.ashleaf.storage.ContactRecord
import app.ashleaf.storage.ContactState
import app.ashleaf.storage.Direction
import app.ashleaf.storage.MessageDatabase
import app.ashleaf.storage.PadBody
import app.ashleaf.storage.Pad
import app.ashleaf.storage.PageOutOfRangeException
import app.ashleaf.storage.PageReusedException
import app.ashleaf.storage.Role
import app.ashleaf.storage.Ttl
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.nio.ByteBuffer
import java.security.SecureRandom

/**
 * Message pipeline between two databases with the real libsignal and the isolated parser.
 * The transport is faked (a list); Tor was tested separately. Runs on the emulator offline.
 */
@RunWith(AndroidJUnit4::class)
class MessengerTest {

    private val ctx = ApplicationProvider.getApplicationContext<android.content.Context>()
    private val random = SecureRandom()
    private val day = 86_400_000L
    private lateinit var dir: File
    private var now = 1_000L

    private class Side(val db: MessageDatabase, val contact: Long, val out: MutableList<ByteArray>, val messenger: Messenger)

    private lateinit var a: Side
    private lateinit var b: Side

    private fun frame(type: Int, counter: Long): ByteArray =
        ByteBuffer.allocate(FrameParser.CLASS_1K).put(1).put(type.toByte()).putLong(counter).putShort(0).array()

    private fun open(name: String, seed: Int): MessageDatabase = MessageDatabase.open(
        File(dir, "$name.db"),
        SecretBuffer.takeOwnership(ByteArray(32) { (it + seed).toByte() }),
        random,
    )

    private fun contactRecord() = ContactRecord(
        ContactState.ACTIVE, ByteArray(32) { 1 }, ByteArray(2592) { 1 }, ByteArray(91) { 1 }, ByteArray(10) { 1 },
        SecretBuffer.takeOwnership(ByteArray(32) { 3 }), SecretBuffer.takeOwnership(ByteArray(32) { 4 }), Role.A,
    )

    /** The libsignal part of pairing as in M3–M5 (A22/P2): B starts, A confirms, B confirms. */
    @Before
    fun setUp() {
        if (PairingParser.backend == null) PairingParser.backend = IsolatedParser(ctx)
        dir = File(ctx.noBackupFilesDir, "messenger").apply { deleteRecursively(); mkdirs() }
        val idA = Signal.identityGenerate()
        val idB = Signal.identityGenerate()
        val pubA = Signal.identityPublic(idA)
        val pubB = Signal.identityPublic(idB)
        val sessionA: SecretBuffer
        val sessionB: SecretBuffer
        Signal.prekeysGenerate(idA, now).use { pre ->
            val m3 = Signal.initiate(idB, pubA, pre.bundle, now, frame(0x0A, 1))
            val m3open = Signal.accept(idA, pubB, pre, m3.ciphertext)
            m3open.plaintext.wipe()
            val m4 = Signal.encrypt(idA, pubB, m3open.session, frame(0x0B, 1), now)
            m3open.session.wipe()
            val m4open = Signal.decrypt(idB, pubA, m3.session, m4.ciphertext)
            m3.session.wipe(); m4open.plaintext.wipe()
            val m5 = Signal.encrypt(idB, pubA, m4open.session, frame(0x0B, 2), now)
            m4open.session.wipe()
            val m5open = Signal.decrypt(idA, pubB, m4.session, m5.ciphertext)
            m4.session.wipe(); m5open.plaintext.wipe()
            sessionA = m5open.session
            sessionB = m5.session
        }
        a = side("a", 1, idA, pubB, sessionA)
        b = side("b", 2, idB, pubA, sessionB)
    }

    private fun side(name: String, seed: Int, identity: SecretBuffer, peer: ByteArray, session: SecretBuffer): Side {
        val db = open(name, seed)
        db.saveSignalIdentity(identity)
        val contact = db.insertContact(contactRecord())
        db.createSession(contact, peer, session)
        db.setPad(contact, Direction.SENT, Pad(1, 1, Pad.MAX))
        db.setPad(contact, Direction.RECEIVED, Pad(2, 1, Pad.MAX))
        val out = mutableListOf<ByteArray>()
        return Side(db, contact, out, Messenger(db, { _, ct -> out.add(ct) }, { now }))
    }

    @After
    fun tearDown() {
        a.db.close()
        b.db.close()
        dir.deleteRecursively()
    }

    private fun body(page: Int, seed: Int = 0) = SecretBuffer.takeOwnership(
        ByteArray(PadBody.DIGITS) { i ->
            if (i < 5) page.toString().padStart(5, '0')[i].digitToInt().toByte() else ((i * 7 + seed) % 10).toByte()
        },
    )

    private fun digits(page: Int, seed: Int = 0) = body(page, seed).let { s -> s.withBytes { it.copyOf() }.also { s.wipe() } }

    private fun deliverAll(from: Side, to: Side): List<Inbound> = from.out.toList().also { from.out.clear() }.map { to.messenger.receive(to.contact, it) }

    @Test
    fun padMessageBothWaysWithDeliveryAck() {
        val sent = a.messenger.send(a.contact, body(1001), Ttl.DAY_7)
        assertEquals(1, a.out.size)
        a.db.read(sent, now)!!.also { assertFalse(it.delivered) }.body.wipe()

        val got = deliverAll(a, b).single() as Inbound.Message
        b.db.read(got.id, now)!!.also { m -> m.body.withBytes { assertArrayEquals(digits(1001), it) } }.body.wipe()
        // B acknowledged right after storing; A marks it delivered and stops retrying (E8).
        assertEquals(Inbound.Acked(true), deliverAll(b, a).single())
        a.db.read(sent, now)!!.also { assertTrue(it.delivered) }.body.wipe()
        assertTrue(a.db.pendingOutbox(a.contact).isEmpty())

        // The other direction.
        b.messenger.send(b.contact, body(2001), Ttl.HOUR_1)
        val back = deliverAll(b, a).single() as Inbound.Message
        a.db.read(back.id, now)!!.body.wipe()
        assertEquals(Inbound.Acked(true), deliverAll(a, b).single())
    }

    @Test
    fun e4SenderRetentionTravelsAndStartsAtRead() {
        a.messenger.send(a.contact, body(1), Ttl.DAY_1)
        val got = deliverAll(a, b).single() as Inbound.Message
        // An unread message does not expire by retention time.
        assertEquals(0, b.db.deleteExpired(now + 10 * day))
        b.db.read(got.id, now + 10 * day)!!.body.wipe()
        b.db.read(got.id, now + 11 * day - 1)!!.body.wipe()
        assertNull(b.db.read(got.id, now + 11 * day))
    }

    @Test
    fun e4OnReadFromSenderAppliesToReceiver() {
        a.messenger.send(a.contact, body(1), Ttl.ON_READ)
        val got = deliverAll(a, b).single() as Inbound.Message
        b.db.read(got.id, now)!!.also { assertTrue(it.deleteOnRead) }.body.wipe()
        b.db.read(got.id, now + Ttl.READ_GRACE_MILLIS - 1)!!.body.wipe()
        assertNull(b.db.read(got.id, now + Ttl.READ_GRACE_MILLIS))
    }

    @Test
    fun e8DuplicateIsAcknowledgedAgainWithoutSecondCopy() {
        a.messenger.send(a.contact, body(5), Ttl.DAY_1)
        val ct = a.out.single()
        assertTrue(b.messenger.receive(b.contact, ct) is Inbound.Message)
        b.out.clear() // the first ACK is lost on the way
        assertEquals(Inbound.Duplicate, b.messenger.receive(b.contact, ct))
        assertEquals(1, b.db.ids(b.contact, now).size)
        assertEquals(Inbound.Acked(true), deliverAll(b, a).single())
    }

    @Test
    fun e8PendingIsResentAfterRestartUntilAcked() {
        a.messenger.send(a.contact, body(5), Ttl.DAY_1)
        val first = a.out.single()
        a.out.clear()
        // A new Messenger on the same database (e.g. unlock after a restart).
        val again = Messenger(a.db, { _, ct -> a.out.add(ct) }, { now })
        again.resendPending(a.contact)
        assertArrayEquals(first, a.out.single())
        deliverAll(a, b)
        deliverAll(b, a)
        again.resendPending(a.contact)
        assertTrue(a.out.isEmpty())
    }

    @Test
    fun tamperedCiphertextIsRejectedAndSessionKeepsWorking() {
        a.messenger.send(a.contact, body(7), Ttl.DAY_1)
        val ct = a.out.single().copyOf()
        a.out.clear()
        val bad = ct.copyOf().also { it[it.size - 3] = (it[it.size - 3].toInt() xor 1).toByte() }
        assertTrue(b.messenger.receive(b.contact, bad) is Inbound.Rejected)
        assertTrue(b.out.isEmpty())
        assertTrue(b.db.ids(b.contact, now).isEmpty())
        // The genuine ciphertext still opens.
        assertTrue(b.messenger.receive(b.contact, ct) is Inbound.Message)
    }

    @Test
    fun prekeyEnvelopeIsRejectedAfterPairing() {
        val fresh = Signal.identityGenerate()
        val pre = Signal.prekeysGenerate(fresh, now)
        val stray = Signal.initiate(Signal.identityGenerate(), Signal.identityPublic(fresh), pre.bundle, now, frame(0x0A, 1))
        stray.session.wipe(); pre.wipe(); fresh.wipe()
        assertEquals(Inbound.Rejected(Inbound.Reason.MALFORMED), b.messenger.receive(b.contact, stray.ciphertext))
    }

    @Test
    fun pageReuseIsBlockedBeforeAnythingIsSent() {
        a.messenger.send(a.contact, body(42), Ttl.DAY_1)
        a.out.clear()
        assertThrows(PageReusedException::class.java) { a.messenger.send(a.contact, body(42, seed = 3), Ttl.DAY_1) }
        assertTrue(a.out.isEmpty())
        assertEquals(1, a.db.pendingOutbox(a.contact).size)
    }

    @Test
    fun f5SendNeedsOutgoingPadAndPageInRange() {
        a.db.setPad(a.contact, Direction.SENT, Pad(4711, 10, 20))
        val before = a.db.pendingOutbox(a.contact).size
        assertThrows(PageOutOfRangeException::class.java) { a.messenger.send(a.contact, body(9), Ttl.DAY_1) }
        assertThrows(PageOutOfRangeException::class.java) { a.messenger.send(a.contact, body(21), Ttl.DAY_1) }
        assertTrue(a.out.isEmpty())
        assertEquals(before, a.db.pendingOutbox(a.contact).size)
        a.messenger.send(a.contact, body(20), Ttl.DAY_1)
        assertEquals(1, a.out.size)
    }

    @Test
    fun f5SendBlockedWithoutOutgoingPad() {
        val fresh = a.db.insertContact(contactRecord())
        assertThrows(IllegalStateException::class.java) { a.messenger.send(fresh, body(1), Ttl.DAY_1) }
        assertTrue(a.out.isEmpty())
    }

    @Test
    fun f5ReceivedPageOutsideIncomingPadGetsPageWarning() {
        b.db.setPad(b.contact, Direction.RECEIVED, Pad(815, 100, 200))
        a.messenger.send(a.contact, body(150), Ttl.DAY_1)
        val inRange = b.messenger.receive(b.contact, a.out.removeAt(0)) as Inbound.Message
        a.messenger.send(a.contact, body(300), Ttl.DAY_1)
        val outside = b.messenger.receive(b.contact, a.out.removeAt(0)) as Inbound.Message
        b.db.read(inRange.id, now)!!.also { assertFalse(it.pageReused) }.body.wipe()
        b.db.read(outside.id, now)!!.also { assertTrue(it.pageReused) }.body.wipe()
    }
}
