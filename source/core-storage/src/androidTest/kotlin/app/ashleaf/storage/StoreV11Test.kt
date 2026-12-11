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

/** A40: database v11. Message type, counter of a received message (DELETE_MESSAGE) and the 7-day cap. */
@RunWith(AndroidJUnit4::class)
class StoreV11Test {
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
        dir = File(ctx.noBackupFilesDir, "storev11").apply { deleteRecursively(); mkdirs() }
        file = File(dir, MessageDatabase.FILE_NAME)
    }

    @After
    fun tearDown() {
        dir.deleteRecursively()
    }

    private fun send(db: MessageDatabase, id: Long, counter: Long, page: Int) =
        db.commitSentMessage(id, version(db, id), secret(100, 2), counter, ByteArray(40) { 1 }, body(page), Retention(Ttl.DAY_1.millis, false), 0)



    @Test
    fun receivedCounterFindsMessageForDeletion() {
        MessageDatabase.open(file, key(), random).use { db ->
            val id = contact(db)
            val m = receive(db, id, 5, 10, Ttl.DAY_1, 0)
            val own = send(db, id, 1, 3)
            assertEquals(m, db.receivedMessageId(id, 5))
            assertNull(db.receivedMessageId(id, 1)) // one's own sent message is not a received one
            assertNull(db.receivedMessageId(id, 6))
            assertNull(db.receivedMessageId(contact(db), 5)) // another contact's
            db.read(m, 1)!!.also { assertEquals(MessageKind.PAD, it.kind) }.body.wipe()
            db.read(own, 1)!!.also { assertEquals(MessageKind.PAD, it.kind) }.body.wipe()
        }
    }

    @Test
    fun sevenDaysIsTheMaximumEvenIfAskedLonger() {
        MessageDatabase.open(file, key(), random).use { db ->
            val id = contact(db)
            val msg = db.commitSentMessage(id, version(db, id), secret(100, 2), 1, ByteArray(40) { 1 }, body(4), Retention(30 * day, false), 0)
            db.read(msg, 7 * day - 1)!!.body.wipe()
            assertNull(db.read(msg, 7 * day))
        }
    }

    @Test
    fun migrationFromV10CapsOldThirtyDayMessages() {
        val msg: Long
        val contactId: Long
        MessageDatabase.open(file, key(), random).use { db ->
            val id = contact(db)
            msg = send(db, id, 1, 8)
            contactId = id
        }
        // An old v10 row: 30-day retention.
        System.loadLibrary("sqlcipher")
        val raw = MessageDatabase.rawKey(key())
        val old = net.zetetic.database.sqlcipher.SQLiteDatabase.openOrCreateDatabase(file, raw, null, null, null)
        try {
            val sealed = MessageSeal.seal(random, MessageMeta(msg, contactId, Direction.SENT, 30 * day), body(8))
            sealed.key.withBytes { k ->
                old.execSQL(
                    "UPDATE messages SET ttl_millis = ?, expires_at = ?, ciphertext = ? WHERE id = ?",
                    arrayOf<Any>(30 * day, 30 * day, sealed.ciphertext, msg),
                )
                old.execSQL("UPDATE message_keys SET key = ? WHERE message_id = ?", arrayOf<Any>(k, msg))
            }
            sealed.key.wipe()
            // A genuine v10 format: the v11 columns and index removed.
            old.execSQL("DROP INDEX messages_counter")
            old.execSQL("DROP TABLE deleted_counters")
            old.execSQL("ALTER TABLE messages DROP COLUMN counter")
            old.execSQL("ALTER TABLE messages DROP COLUMN kind")
            old.execSQL("ALTER TABLE pads DROP COLUMN recorded_at") // v12
            old.execSQL("PRAGMA user_version = 10")
        } finally {
            old.close()
            raw.fill(0)
        }
        MessageDatabase.open(file, key(), random).use { db ->
            db.read(msg, 7 * day - 1)!!.body.wipe()
            assertNull(db.read(msg, 7 * day))
        }
    }

    /** Text message body in the database: length (2 bytes) ‖ 600 character slots (fixed size, A40). */
    private fun text(n: Int) = SecretBuffer.takeOwnership(
        ByteArray(MessageDatabase.TEXT_STORED) { i -> if (i == 0) (n ushr 8).toByte() else if (i == 1) n.toByte() else ((i * 3) % 87).toByte() },
    )

    @Test
    fun textMessagesIgnorePadsAndLockAndKeepCounters() {
        MessageDatabase.open(file, key(), random).use { db ->
            val id = contact(db)
            db.setPadLock(id, PadLock.OWN_COMPROMISED) // A40/T7: the lock applies only to pad messages
            val sent = db.commitSentMessage(
                id, version(db, id), secret(100, 2), 9, ByteArray(40) { 1 }, text(12), Retention(Ttl.HOUR_1.millis, false), 0,
                kind = MessageKind.TEXT,
            )
            assertEquals(9L, db.sentCounter(id, sent))
            val got = db.commitReceived(
                id, version(db, id), secret(100, 3),
                InboundFrame(4, ByteArray(32) { 4 }, text(5), Retention(Ttl.HOUR_1.millis, false), kind = MessageKind.TEXT), 0,
            )
            assertTrue(got > 0)
            assertEquals(got, db.receivedMessageId(id, 4))
            assertNull(db.sentCounter(id, got))
            db.read(got, 1)!!.also {
                assertEquals(MessageKind.TEXT, it.kind)
                assertEquals(MessageDatabase.TEXT_STORED, it.body.size)
            }.body.wipe()
            assertFalse(db.isPageUsed(id, Direction.SENT, 0))
            // Deletion: only this contact's message; key and row removed.
            assertFalse(db.deleteMessage(contact(db), sent))
            assertTrue(db.deleteMessage(id, sent))
            assertNull(db.read(sent, 1))
            assertFalse(db.deleteMessage(id, sent))
            assertNull(db.sentCounter(id, sent))
        }
    }

    @Test
    fun deleteBeforeArrivalBlocksLateMessage() {
        MessageDatabase.open(file, key(), random).use { db ->
            val id = contact(db)
            assertFalse(db.deleteReceivedByCounter(id, 7, 0))
            val late = db.commitReceived(
                id, version(db, id), secret(100, 3),
                InboundFrame(7, ByteArray(32) { 7 }, text(3), Retention(Ttl.HOUR_1.millis, false), kind = MessageKind.TEXT), 0,
            )
            assertEquals(MessageDatabase.REJECTED_DELETED, late)
            assertTrue(db.ids(id, 0).isEmpty())
            val m = db.commitReceived(
                id, version(db, id), secret(100, 4),
                InboundFrame(8, ByteArray(32) { 8 }, text(3), Retention(Ttl.HOUR_1.millis, false), kind = MessageKind.TEXT), 0,
            )
            assertTrue(db.deleteReceivedByCounter(id, 8, 0))
            assertNull(db.read(m, 1))
        }
    }

    /** A41/M4 (database v12): pads 30 days old → reminder (no lock). */
    @Test
    fun padsDueAfterThirtyDaysAndReplacingResets() {
        MessageDatabase.open(file, key(), random).use { db ->
            val id = contact(db)
            assertFalse(db.padsDue(id, 0)) // no pads: no reminder
            db.setPad(id, Direction.SENT, Pad(11, 1, 50), now = 1_000)
            db.setPad(id, Direction.RECEIVED, Pad(12, 1, 50), now = 2_000)
            assertFalse(db.padsDue(id, 1_000 + MessageDatabase.PAD_RENEW_MILLIS - 1))
            assertTrue(db.padsDue(id, 1_000 + MessageDatabase.PAD_RENEW_MILLIS))
            // The same pad again does not reset the age.
            db.setPad(id, Direction.SENT, Pad(11, 1, 50), now = 5 * day)
            assertTrue(db.padsDue(id, 1_000 + MessageDatabase.PAD_RENEW_MILLIS))
            assertTrue(db.replacePads(id, Pad(13, 1, 50), Pad(14, 1, 50), now = 40 * day))
            assertFalse(db.padsDue(id, 40 * day + MessageDatabase.PAD_RENEW_MILLIS - 1))
            assertTrue(db.padsDue(id, 40 * day + MessageDatabase.PAD_RENEW_MILLIS))
        }
    }
}
