package app.ashleaf.storage

import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import app.ashleaf.crypto.SecretBuffer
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
import java.security.SecureRandom

/**
 * A29: read-time timer (E4), counters and replay, page numbers,
 * outgoing until ACK (E8) and `lastMsgId`. Runs on the emulator (SQLCipher).
 */
@RunWith(AndroidJUnit4::class)
class MessagingStoreTest {

    private val random = SecureRandom()
    private lateinit var dir: File
    private lateinit var file: File
    private val day = 86_400_000L

    private fun key() = SecretBuffer.takeOwnership(ByteArray(32) { (it * 5 + 1).toByte() })

    /** A body whose page number (group 0) is [page]. */
    private fun body(page: Int, seed: Int = 0) = SecretBuffer.takeOwnership(
        ByteArray(PadBody.DIGITS) { i ->
            if (i < PadBody.GROUP_DIGITS) page.toString().padStart(5, '0')[i].digitToInt().toByte() else ((i + seed) % 10).toByte()
        },
    )

    private fun secret(size: Int, v: Int) = SecretBuffer.takeOwnership(ByteArray(size) { v.toByte() })

    private fun contact(db: MessageDatabase): Long {
        val id = db.insertContact(
            ContactRecord(
                ContactState.ACTIVE, ByteArray(32) { 1 }, ByteArray(2592) { 1 }, ByteArray(91) { 1 }, ByteArray(10) { 1 },
                secret(32, 3), secret(32, 4), Role.A,
            ),
        )
        db.createSession(id, ByteArray(33) { 9 }, secret(100, 1))
        db.setPad(id, Direction.SENT, Pad(1, 1, Pad.MAX))
        db.setPad(id, Direction.RECEIVED, Pad(2, 1, Pad.MAX))
        return id
    }

    private fun version(db: MessageDatabase, id: Long): Long = db.loadSession(id)!!.let { it.session.wipe(); it.version }

    private fun receive(db: MessageDatabase, id: Long, counter: Long, page: Int, ttl: Ttl, now: Long, digest: Byte = counter.toByte()): Long =
        db.commitReceived(
            id, version(db, id), secret(100, counter.toInt()),
            InboundFrame(counter, ByteArray(32) { digest }, body(page), Retention.effective(ttl, Ttl.DAY_7)), now,
        )

    @Before
    fun setUp() {
        val ctx = ApplicationProvider.getApplicationContext<android.content.Context>()
        dir = File(ctx.noBackupFilesDir, "msgstore").apply { deleteRecursively(); mkdirs() }
        file = File(dir, MessageDatabase.FILE_NAME)
    }

    @After
    fun tearDown() {
        dir.deleteRecursively()
    }

    @Test
    fun e4ReceivedTimerStartsAtFirstReadAndSurvivesReopen() {
        val id: Long
        val msg: Long
        MessageDatabase.open(file, key(), random).use { db ->
            id = contact(db)
            msg = receive(db, id, 1, 101, Ttl.MIN_5, now = 0)
            // An unread message does not expire by retention time (owner: otherwise a message could vanish).
            assertEquals(0, db.deleteExpired(10 * day))
            assertEquals(listOf(msg), db.ids(id, 10 * day))
            db.read(msg, now = 10 * day)!!.body.wipe()
        }
        MessageDatabase.open(file, key(), random).use { db ->
            // The read time is stored: the timer is not reset on reopening.
            db.read(msg, now = 10 * day + Ttl.MIN_5.millis - 1)!!.body.wipe()
            assertNull(db.read(msg, now = 10 * day + Ttl.MIN_5.millis))
            assertTrue(db.ids(id, 10 * day).isEmpty())
        }
    }

    @Test
    fun e4UnreadReceivedDeletedAfter30Days() {
        MessageDatabase.open(file, key(), random).use { db ->
            val id = contact(db)
            receive(db, id, 1, 101, Ttl.MIN_5, now = 0)
            receive(db, id, 2, 102, Ttl.ON_READ, now = 0)
            assertEquals(0, db.deleteExpired(Ttl.MAX_MILLIS - 1))
            assertEquals(2, db.deleteExpired(Ttl.MAX_MILLIS))
        }
    }

    @Test
    fun e4ReadingNeverExtendsBeyond30DaysFromReceipt() {
        MessageDatabase.open(file, key(), random).use { db ->
            val id = contact(db)
            val msg = receive(db, id, 1, 101, Ttl.DAY_7, now = 0)
            db.read(msg, now = 29 * day)!!.body.wipe()
            assertNull(db.read(msg, now = Ttl.MAX_MILLIS))
        }
    }

    @Test
    fun e4OnReadDeletesSixtySecondsAfterFirstView() {
        MessageDatabase.open(file, key(), random).use { db ->
            val id = contact(db)
            val msg = receive(db, id, 1, 101, Ttl.ON_READ, now = 0)
            db.read(msg, now = 5 * day)!!.body.wipe()
            db.read(msg, now = 5 * day + Ttl.READ_GRACE_MILLIS - 1)!!.body.wipe()
            assertNull(db.read(msg, now = 5 * day + Ttl.READ_GRACE_MILLIS))
        }
    }

    @Test
    fun receivedCounterMustIncreaseAndFailureRollsBack() {
        MessageDatabase.open(file, key(), random).use { db ->
            val id = contact(db)
            receive(db, id, 5, 101, Ttl.DAY_1, now = 0)
            val v = version(db, id)
            // Replay or an old counter: no message, no state change.
            for (c in listOf(5L, 4L)) {
                assertThrows(ReplayException::class.java) {
                    db.commitReceived(id, v, secret(100, 7), InboundFrame(c, ByteArray(32) { 50 }, body(200), Retention.effective(Ttl.DAY_1, Ttl.DAY_7)), 0)
                }
            }
            assertEquals(v, version(db, id))
            assertEquals(1, db.ids(id, 0).size)
            // Control frame (ACK) without a body: the counter and the session update, no message appears.
            assertEquals(0L, db.commitReceived(id, v, secret(100, 8), InboundFrame(6, ByteArray(32) { 51 }, null, null), 0))
            assertEquals(1, db.ids(id, 0).size)
        }
    }

    @Test
    fun sendCounterIncreasesAndSurvivesReopen() {
        val id: Long
        MessageDatabase.open(file, key(), random).use { db ->
            id = contact(db)
            assertEquals(1L, db.nextSendCounter(id))
            assertEquals(2L, db.nextSendCounter(id))
        }
        MessageDatabase.open(file, key(), random).use { db -> assertEquals(3L, db.nextSendCounter(id)) }
    }

    @Test
    fun pageReuseBlocksSendingAndFlagsReceived() {
        MessageDatabase.open(file, key(), random).use { db ->
            val id = contact(db)
            val sent = db.commitSentMessage(id, version(db, id), secret(100, 2), 1, ByteArray(40) { 1 }, body(77), Retention(Ttl.DAY_1.millis, false), 0)
            assertTrue(db.isPageUsed(id, Direction.SENT, 77))
            assertFalse(db.isPageUsed(id, Direction.RECEIVED, 77))
            // Reusing the same page is blocked when sending.
            val v = version(db, id)
            assertThrows(PageReusedException::class.java) {
                db.commitSentMessage(id, v, secret(100, 3), 2, ByteArray(40) { 2 }, body(77), Retention(Ttl.DAY_1.millis, false), 0)
            }
            assertEquals(v, version(db, id))
            // Received reuse is marked with a warning.
            val first = receive(db, id, 1, 300, Ttl.DAY_1, 0)
            val again = receive(db, id, 2, 300, Ttl.DAY_1, 0)
            db.read(first, 1)!!.also { assertFalse(it.pageReused) }.body.wipe()
            db.read(again, 1)!!.also { assertTrue(it.pageReused) }.body.wipe()
            // The pages stay even when messages are deleted (reuse is still blocked).
            db.deleteConversation(id)
            assertTrue(db.isPageUsed(id, Direction.SENT, 77))
            assertTrue(sent != 0L)
        }
    }

    @Test
    fun e8OutboxKeepsCiphertextUntilAck() {
        val id: Long
        val msg: Long
        MessageDatabase.open(file, key(), random).use { db ->
            id = contact(db)
            msg = db.commitSentMessage(id, version(db, id), secret(100, 2), 1, ByteArray(40) { 1 }, body(10), Retention(Ttl.DAY_1.millis, false), 0)
            db.commitSentMessage(id, version(db, id), secret(100, 3), 2, ByteArray(40) { 2 }, body(11), Retention(Ttl.DAY_1.millis, false), 0)
        }
        MessageDatabase.open(file, key(), random).use { db ->
            // A restart does not lose the outgoing entry (E8).
            val pending = db.pendingOutbox(id)
            assertEquals(listOf(1L, 2L), pending.map { it.counter })
            assertArrayEquals(ByteArray(40) { 1 }, pending[0].ciphertext)
            db.read(msg, 1)!!.also { assertFalse(it.delivered) }.body.wipe()
            assertTrue(db.acknowledge(id, 1))
            assertFalse(db.acknowledge(id, 1))
            db.read(msg, 1)!!.also { assertTrue(it.delivered) }.body.wipe()
            assertEquals(listOf(2L), db.pendingOutbox(id).map { it.counter })
            // Expiry of the copy ends the retries.
            db.deleteExpired(Ttl.DAY_1.millis)
            assertTrue(db.pendingOutbox(id).isEmpty())
        }
    }

    @Test
    fun e8DuplicateCanBeAcknowledgedAgain() {
        MessageDatabase.open(file, key(), random).use { db ->
            val id = contact(db)
            receive(db, id, 9, 101, Ttl.DAY_1, now = 0, digest = 42)
            assertEquals(9L, db.ackCounterFor(id, ByteArray(32) { 42 }))
            assertNull(db.ackCounterFor(id, ByteArray(32) { 43 }))
            // The identifiers expire after the maximum retention.
            db.deleteExpired(Ttl.MAX_MILLIS)
            assertNull(db.ackCounterFor(id, ByteArray(32) { 42 }))
        }
    }

    @Test
    fun lastMsgIdSurvivesReopenAndContactDeleteClearsAll() {
        val id: Long
        MessageDatabase.open(file, key(), random).use { db ->
            id = contact(db)
            assertEquals(0L, db.loadLastMsgId(id))
            db.saveLastMsgId(id, 77)
        }
        MessageDatabase.open(file, key(), random).use { db ->
            assertEquals(77L, db.loadLastMsgId(id))
            db.commitSentMessage(id, version(db, id), secret(100, 2), 1, ByteArray(40) { 1 }, body(10), Retention(Ttl.DAY_1.millis, false), 0)
            receive(db, id, 1, 20, Ttl.DAY_1, 0)
            db.deleteContact(id)
            assertTrue(db.pendingOutbox(id).isEmpty())
            assertFalse(db.isPageUsed(id, Direction.SENT, 10))
            assertNull(db.ackCounterFor(id, ByteArray(32) { 1 }))
        }
    }

    /** A32: piece = msg_id(8) ‖ index(1) ‖ count(1) ‖ data. */
    private fun part(msgId: Long, index: Int, count: Int, fill: Int = index) =
        java.nio.ByteBuffer.allocate(10 + 20).putLong(msgId).put(index.toByte()).put(count.toByte()).put(ByteArray(20) { fill.toByte() }).array()

    private fun receivePart(db: MessageDatabase, id: Long, counter: Long, p: ByteArray, now: Long = 0) =
        db.commitReceived(id, version(db, id), secret(100, counter.toInt()), InboundFrame(counter, ByteArray(32) { counter.toByte() }, null, null, p), now)

    @Test
    fun a32PartsAreStoredInOrderAndCompleteOnce() {
        MessageDatabase.open(file, key(), random).use { db ->
            val id = contact(db)
            receivePart(db, id, 1, part(5, 0, 3))
            assertNull(db.completedSigned(id))
            receivePart(db, id, 2, part(5, 1, 3))
            receivePart(db, id, 3, part(5, 2, 3))
            val done = db.completedSigned(id)!!
            assertEquals(listOf(0, 1, 2), done.map { it[8].toInt() })
            assertEquals(5L, db.loadLastMsgId(id))
            db.deleteSignedParts(id)
            assertNull(db.completedSigned(id))
            // Replay: the same or a smaller msg_id is rejected (not stored).
            receivePart(db, id, 4, part(5, 0, 2))
            receivePart(db, id, 5, part(5, 1, 2))
            assertNull(db.completedSigned(id))
        }
    }

    @Test
    fun a32WrongOrderOrCountDiscardsAndNewerReplaces() {
        MessageDatabase.open(file, key(), random).use { db ->
            val id = contact(db)
            receivePart(db, id, 1, part(7, 1, 2)) // no start
            receivePart(db, id, 2, part(8, 0, 3))
            receivePart(db, id, 3, part(8, 1, 2)) // count contradicts → the whole message is dropped
            receivePart(db, id, 4, part(8, 2, 3))
            assertNull(db.completedSigned(id))
            receivePart(db, id, 5, part(9, 0, 2))
            receivePart(db, id, 6, part(10, 0, 2)) // a newer one replaces
            receivePart(db, id, 7, part(10, 1, 2))
            assertEquals(10L, java.nio.ByteBuffer.wrap(db.completedSigned(id)!![0]).long)
        }
    }

    @Test
    fun a32PartsExpireAndGoWithContact() {
        MessageDatabase.open(file, key(), random).use { db ->
            val id = contact(db)
            receivePart(db, id, 1, part(3, 0, 2), now = 0)
            db.commitSentPart(id, version(db, id), secret(100, 9), db.nextSendCounter(id), byteArrayOf(1, 2), now = 0)
            assertEquals(1, db.pendingOutbox(id).size)
            assertTrue(db.acknowledge(id, db.pendingOutbox(id).single().counter))
            db.commitSentPart(id, version(db, id), secret(100, 9), db.nextSendCounter(id), byteArrayOf(3), now = 0)
            db.deleteExpired(Ttl.MAX_MILLIS + 1)
            assertTrue(db.pendingOutbox(id).isEmpty())
            receivePart(db, id, 2, part(3, 1, 2), now = Ttl.MAX_MILLIS + 2) // the start expired
            assertNull(db.completedSigned(id))
            receivePart(db, id, 3, part(4, 0, 2), now = Ttl.MAX_MILLIS + 3)
            db.deleteContact(id)
            assertNull(db.completedSigned(id))
        }
    }
}
