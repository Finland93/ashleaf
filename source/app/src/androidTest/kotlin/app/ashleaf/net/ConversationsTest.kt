package app.ashleaf.net

import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import app.ashleaf.crypto.SecretBuffer
import app.ashleaf.storage.ContactRecord
import app.ashleaf.storage.ContactState
import app.ashleaf.storage.Direction
import app.ashleaf.storage.MessageDatabase
import app.ashleaf.storage.Pad
import app.ashleaf.storage.PadBody
import app.ashleaf.storage.Retention
import app.ashleaf.storage.Role
import app.ashleaf.storage.Ttl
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

/** Contact list and conversation (E4 timer on viewing, E6/F6 name, F5 pads, E9 silence). */
@RunWith(AndroidJUnit4::class)
class ConversationsTest {

    private val ctx = ApplicationProvider.getApplicationContext<android.content.Context>()
    private var now = 1_800_000_000_000L
    private lateinit var dir: File
    private lateinit var db: MessageDatabase
    private val tor = FakeTor()
    private lateinit var coordinator: TorCoordinator
    private lateinit var conv: Conversations

    @Before
    fun setUp() {
        dir = File(ctx.noBackupFilesDir, "conv").apply { deleteRecursively(); mkdirs() }
        db = MessageDatabase.open(File(dir, "c.db"), SecretBuffer.takeOwnership(ByteArray(32) { 5 }), SecureRandom())
        coordinator = TorCoordinator(tor, { now })
        coordinator.open(db)
        conv = Conversations(coordinator)
    }

    @After
    fun tearDown() {
        db.close()
        dir.deleteRecursively()
    }

    private fun contact(state: ContactState = ContactState.ACTIVE) = db.insertContact(
        ContactRecord(
            state, ByteArray(32) { 1 }, ByteArray(2592) { 1 }, ByteArray(91) { 1 }, ByteArray(10) { 1 },
            SecretBuffer.takeOwnership(ByteArray(32) { 3 }), SecretBuffer.takeOwnership(ByteArray(32) { 4 }), Role.A,
        ),
    )

    private fun body(seed: Int) = SecretBuffer.takeOwnership(ByteArray(PadBody.DIGITS) { ((it + seed) % 10).toByte() })

    @Test
    fun listShowsUnnamedAndMissingPadsThenNameAndPads() {
        val id = contact()
        contact(ContactState.PENDING_CONFIRMATION) // not in the list
        var rows = conv.contacts()!!
        assertEquals(1, rows.size)
        assertEquals(id, rows[0].contactId)
        assertNull(rows[0].name) // "Unnamed"
        assertFalse(rows[0].padsReady)
        rows.forEach { it.wipe() }

        db.setPseudonym(id, SecretBuffer.takeOwnership("RAVEN".toByteArray()))
        db.setPad(id, Direction.SENT, Pad(1, 1, 10))
        assertFalse(conv.contacts()!!.single().also { it.wipe() }.padsReady) // incoming missing
        db.setPad(id, Direction.RECEIVED, Pad(2, 1, 10))
        rows = conv.contacts()!!
        rows[0].name!!.withBytes { assertArrayEquals("RAVEN".toByteArray(), it) }
        assertTrue(rows[0].padsReady)
        rows[0].wipe()
        assertTrue(rows[0].name!!.isWiped)
    }

    @Test
    fun openListsHeadersOnlyAndViewStartsReceivedTimer() {
        val id = contact()
        val sent = db.insert(id, Direction.SENT, Retention(Ttl.DAY_1.millis, false), now, body(1))
        val got = db.insert(id, Direction.RECEIVED, Retention(Ttl.HOUR_1.millis, false), now, body(2))
        val other = contact()
        db.insert(other, Direction.RECEIVED, Retention(Ttl.DAY_1.millis, false), now, body(3))

        val shown = conv.open(id)!!
        assertEquals(listOf(sent, got), shown.map { it.id })
        assertTrue(shown[0].sent && !shown[1].sent)
        assertFalse(shown[0].delivered)
        // A40/V3: opening neither decrypted nor started the timer.
        now += Ttl.HOUR_1.millis + 1
        assertEquals(listOf(sent, got), conv.open(id)!!.map { it.id })

        val v = conv.view(id, got)!!
        v.body.withBytes { b -> assertEquals(2.toByte(), b[0]) }
        v.body.wipe()
        assertNull(conv.view(other, got)) // only this conversation's message
        // E4: the timer started on viewing (1 h).
        now += Ttl.HOUR_1.millis + 1
        assertEquals(listOf(sent), conv.open(id)!!.map { it.id })
    }


    @Test
    fun lockedGivesNothing() {
        val id = contact()
        coordinator.lock()
        assertNull(conv.contacts())
        assertNull(conv.open(id))
    }

    @Test
    fun onReadReceivedIsDeletedSixtySecondsAfterViewButSentCopyStays() {
        val id = contact()
        val got = db.insert(id, Direction.RECEIVED, Retention(Ttl.ON_READ.millis, true), now, body(1))
        val keep = db.insert(id, Direction.RECEIVED, Retention(Ttl.DAY_1.millis, false), now, body(2))
        val sent = db.insert(id, Direction.SENT, Retention(Ttl.ON_READ.millis, true), now, body(3))
        val shown = conv.open(id)!!
        assertEquals(3, shown.size)
        assertTrue(shown.single { it.id == got }.deleteOnRead)
        conv.view(id, got)!!.body.wipe()
        now += Ttl.READ_GRACE_MILLIS - 1
        conv.view(id, got)!!.body.wipe() // can view again within 60 s
        now += 1
        // The received one went away; the sender's copy and the outgoing queue stay (E8).
        assertNull(conv.view(id, got))
        assertEquals(listOf(keep, sent), db.ids(id, now))
        db.read(sent, now)!!.body.wipe()
    }


    @Test
    fun sweepDeletesExpiredAndClockGoingBackDoesNotResurrect() {
        val id = contact()
        val start = now
        db.insert(id, Direction.SENT, Retention(Ttl.DAY_1.millis, false), now, body(1))
        now += 2 * Ttl.DAY_1.millis
        assertTrue(conv.open(id)!!.isEmpty()) // the monotonic clock stores the largest time
        now = start // the clock moved backwards
        assertTrue(conv.open(id)!!.isEmpty())
        assertEquals(1, coordinator.sweep())
        assertEquals(0, coordinator.sweep())
    }
}
