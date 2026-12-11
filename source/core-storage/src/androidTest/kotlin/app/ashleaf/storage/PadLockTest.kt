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
 * A39/L1–L4: pad mode lock, new pad, pages per pad and the "Check failed" counter.
 * Runs on the emulator (SQLCipher).
 */
@RunWith(AndroidJUnit4::class)
class PadLockTest {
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
        dir = File(ctx.noBackupFilesDir, "padlock").apply { deleteRecursively(); mkdirs() }
        file = File(dir, MessageDatabase.FILE_NAME)
    }

    @After
    fun tearDown() {
        dir.deleteRecursively()
    }

    private fun send(db: MessageDatabase, id: Long, counter: Long, page: Int) =
        db.commitSentMessage(id, version(db, id), secret(100, 2), counter, ByteArray(40) { 1 }, body(page), Retention(Ttl.DAY_1.millis, false), 0)

    @Test
    fun lockBlocksSendingAndRejectsReceivedWithoutStoring() {
        MessageDatabase.open(file, key(), random).use { db ->
            val id = contact(db)
            assertNull(db.padLock(id))
            db.setPadLock(id, PadLock.OWN_COMPROMISED)
            db.setPadLock(id, PadLock.CHECK_FAILED) // the first reason is kept
            assertEquals(PadLock.OWN_COMPROMISED, db.padLock(id))
            val v = version(db, id)
            assertThrows(PadLockedException::class.java) { send(db, id, 1, 5) }
            assertEquals(v, version(db, id))
            assertFalse(db.isPageUsed(id, Direction.SENT, 5))
            // An incoming pad message is rejected: the session and the counter advance, neither the message nor the page is stored.
            assertEquals(MessageDatabase.REJECTED_PAD_LOCKED, receive(db, id, 1, 9, Ttl.DAY_1, 0))
            assertTrue(version(db, id) > v)
            assertEquals(0, db.ids(id, 1).size)
            assertFalse(db.isPageUsed(id, Direction.RECEIVED, 9))
        }
    }

    @Test
    fun replacePadsNeedsNewIdsUnlocksAndKeepsPagesPerPad() {
        MessageDatabase.open(file, key(), random).use { db ->
            val id = contact(db)
            send(db, id, 1, 77)
            db.setPadLock(id, PadLock.PEER_COMPROMISED)
            // L4: an earlier identifier (either direction) or the same in both directions is rejected.
            assertFalse(db.replacePads(id, Pad(1, 1, 500), Pad(20, 1, 500)))
            assertFalse(db.replacePads(id, Pad(10, 1, 500), Pad(2, 1, 500)))
            assertFalse(db.replacePads(id, Pad(10, 1, 500), Pad(10, 1, 500)))
            assertEquals(PadLock.PEER_COMPROMISED, db.padLock(id))
            assertTrue(db.replacePads(id, Pad(10, 1, 500), Pad(11, 1, 500)))
            assertNull(db.padLock(id))
            assertEquals(10, db.loadPad(id, Direction.SENT)!!.padId)
            assertTrue(db.isPadIdUsed(id, 1) && db.isPadIdUsed(id, 2) && db.isPadIdUsed(id, 10))
            // The same page number in a new pad is a different page.
            assertFalse(db.isPageUsed(id, Direction.SENT, 77))
            send(db, id, 2, 77)
            assertThrows(PageReusedException::class.java) { send(db, id, 3, 77) }
            // setPad does not accept an old identifier, but the same current one can be recorded again.
            assertThrows(IllegalStateException::class.java) { db.setPad(id, Direction.RECEIVED, Pad(2, 1, 9)) }
            db.setPad(id, Direction.RECEIVED, Pad(11, 1, 600))
        }
    }

    @Test
    fun checkFailedCountsPerPadOnceAndLocksAtTwo() {
        MessageDatabase.open(file, key(), random).use { db ->
            val id = contact(db)
            val m1 = receive(db, id, 1, 10, Ttl.DAY_1, 0)
            val m2 = receive(db, id, 2, 11, Ttl.DAY_1, 0)
            val own = send(db, id, 1, 3)
            assertEquals(1, db.markCheckFailed(id, m1))
            assertNull(db.markCheckFailed(id, m1)) // the same message only once
            assertNull(db.markCheckFailed(id, own)) // only a received one
            db.read(m1, 1)!!.also { assertTrue(it.checkFailed) }.body.wipe()
            assertNull(db.padLock(id))
            assertEquals(2, db.markCheckFailed(id, m2))
            assertEquals(PadLock.CHECK_FAILED, db.padLock(id))
            // Sender side: the peer's 0x09 counts against the outgoing pad.
            val other = contact(db)
            assertEquals(1, db.peerCheckFailed(other))
            assertNull(db.padLock(other))
            assertEquals(2, db.peerCheckFailed(other))
            assertEquals(PadLock.CHECK_FAILED, db.padLock(other))
            // A new pad resets the counters.
            assertTrue(db.replacePads(other, Pad(30, 1, 9), Pad(31, 1, 9)))
            assertEquals(1, db.peerCheckFailed(other))
            // A message of an earlier pad does not raise the new pad's counter.
            val old = receive(db, other, 1, 12, Ttl.DAY_1, 0)
            assertTrue(db.replacePads(other, Pad(32, 1, 9), Pad(33, 1, 9)))
            assertNull(db.markCheckFailed(other, old))
        }
    }

    @Test
    fun exhaustedWhenLastPageOfEitherDirectionUsed() {
        MessageDatabase.open(file, key(), random).use { db ->
            val id = contact(db)
            assertTrue(db.replacePads(id, Pad(40, 1, 2), Pad(41, 1, 2)))
            assertFalse(db.padsExhausted(id))
            send(db, id, 1, 1)
            assertFalse(db.padsExhausted(id))
            receive(db, id, 1, 2, Ttl.DAY_1, 0)
            assertTrue(db.padsExhausted(id))
        }
    }
}
