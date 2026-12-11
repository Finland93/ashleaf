package app.ashleaf.storage

import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import app.ashleaf.crypto.CryptoException
import app.ashleaf.crypto.SecretBuffer
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.SecureRandom

/** Review 01 K4–K5. Runs on the emulator (SQLCipher native library). */
@RunWith(AndroidJUnit4::class)
class MessageDatabaseTest {

    private val random = SecureRandom()
    private lateinit var dir: File
    private lateinit var file: File

    private fun key(seed: Int) = SecretBuffer.takeOwnership(ByteArray(32) { (it * 3 + seed).toByte() })

    private fun body(seed: Int) = SecretBuffer.takeOwnership(ByteArray(PadBody.DIGITS) { ((it + seed) % 10).toByte() })

    private val keep = Retention(Ttl.DAY_7.millis, false)

    @Before
    fun setUp() {
        val ctx = ApplicationProvider.getApplicationContext<android.content.Context>()
        dir = File(ctx.noBackupFilesDir, "dbtest").apply { deleteRecursively(); mkdirs() }
        file = File(dir, MessageDatabase.FILE_NAME)
    }

    @After
    fun tearDown() {
        dir.deleteRecursively()
    }

    @Test
    fun insertAndReadBack() {
        MessageDatabase.open(file, key(1), random).use { db ->
            val b = body(4)
            val id = db.insert(7, Direction.RECEIVED, keep, now = 1_000, body = b)
            val m = db.read(id, now = 2_000)
            assertNotNull(m)
            m!!
            m.body.withBytes { got -> b.withBytes { exp -> assertArrayEquals(exp, got) } }
            assertEquals(7, m.meta.conversationId)
            m.body.wipe(); b.wipe()
        }
    }

    @Test
    fun wrongKeyCannotOpen() {
        MessageDatabase.open(file, key(1), random).use { it.insert(1, Direction.SENT, keep, 1, body(0)) }
        val e = assertThrows(CryptoException::class.java) { MessageDatabase.open(file, key(2), random) }
        assertEquals(CryptoException.Reason.AUTH, e.reason)
    }

    @Test
    fun fileContainsNoPlainSqliteHeaderNorBody() {
        val b = body(0)
        val bodyBytes = b.withBytes { it.copyOf() }
        MessageDatabase.open(file, key(1), random).use { it.insert(1, Direction.SENT, keep, 1, b) }
        val raw = MessageDatabase.files(dir).filter { it.exists() }.map { it.readBytes() }
        for (bytes in raw) {
            assertFalse(String(bytes, 0, minOf(16, bytes.size), Charsets.ISO_8859_1).startsWith("SQLite format 3"))
            assertFalse(indexOf(bytes, bodyBytes.copyOfRange(0, 20)) >= 0)
        }
        bodyBytes.fill(0); b.wipe()
    }

    @Test
    fun expiredMessagesAreDeletedAndNotReturned() {
        MessageDatabase.open(file, key(1), random).use { db ->
            val short = db.insert(1, Direction.SENT, Retention(Ttl.MIN_5.millis, false), 0, body(1))
            val long = db.insert(1, Direction.SENT, keep, 0, body(2))
            assertNull(db.read(short, now = Ttl.MIN_5.millis))
            assertEquals(0, db.deleteExpired(Ttl.MIN_5.millis))
            assertEquals(listOf(long), db.ids(1, Ttl.MIN_5.millis))
            assertEquals(1, db.deleteExpired(Ttl.DAY_7.millis))
            assertTrue(db.ids(1, 0).isEmpty())
        }
    }

    @Test
    fun deleteOnReadRemovesSixtySecondsAfterFirstView() {
        // A40/T4 (owner decision 2026-12-10): "Read" is not destroyed at once; 60 s from the first view, viewable again meanwhile.
        MessageDatabase.open(file, key(1), random).use { db ->
            val id = db.insert(1, Direction.RECEIVED, Retention(Ttl.DAY_1.millis, true), 0, body(1))
            db.read(id, 1)!!.body.wipe()
            db.read(id, 1 + Ttl.READ_GRACE_MILLIS - 1)!!.body.wipe()
            assertNull(db.read(id, 1 + Ttl.READ_GRACE_MILLIS))
            assertTrue(db.ids(1, 0).isEmpty())
        }
    }

    @Test
    fun headersDoNotDecryptOrStartTimer() {
        MessageDatabase.open(file, key(1), random).use { db ->
            val got = db.insert(1, Direction.RECEIVED, Retention(Ttl.HOUR_1.millis, true), 0, body(1))
            val sent = db.insert(1, Direction.SENT, Retention(Ttl.DAY_1.millis, false), 0, body(2))
            val h = db.headers(1, 5)
            assertEquals(listOf(got, sent), h.map { it.id })
            assertTrue(h[0].deleteOnRead && !h[0].sent && !h[0].viewed)
            assertTrue(h[1].sent)
            assertEquals(MessageKind.PAD, h[0].kind)
            // The timer did not start: an unread message stays over an hour.
            db.read(got, Ttl.HOUR_1.millis * 2)!!.body.wipe()
            assertTrue(db.headers(1, Ttl.HOUR_1.millis * 2)[0].viewed)
        }
    }

    @Test
    fun deleteConversationRemovesOnlyThatConversation() {
        MessageDatabase.open(file, key(1), random).use { db ->
            db.insert(1, Direction.SENT, keep, 0, body(1))
            val other = db.insert(2, Direction.SENT, keep, 0, body(1))
            assertEquals(1, db.deleteConversation(1))
            assertTrue(db.ids(1, 0).isEmpty())
            assertEquals(listOf(other), db.ids(2, 0))
        }
    }

    @Test
    fun clockStateSurvivesReopen() {
        MessageDatabase.open(file, key(1), random).use { db -> MonotonicClock(db) { 5_000 }.now() }
        MessageDatabase.open(file, key(1), random).use { db -> assertEquals(5_000, MonotonicClock(db) { 10 }.now()) }
    }

    @Test
    fun walIsTruncatedAfterDelete() {
        MessageDatabase.open(file, key(1), random).use { db ->
            repeat(20) { db.insert(1, Direction.SENT, keep, 0, body(it)) }
            db.deleteConversation(1)
            val wal = File(dir, MessageDatabase.FILE_NAME + "-wal")
            assertTrue(!wal.exists() || wal.length() == 0L)
        }
    }

    @Test
    fun identityIsStoredOnceAndSurvivesReopen() {
        MessageDatabase.open(file, key(1), random).use { db ->
            assertNull(db.loadIdentity())
            db.saveIdentity(IdentitySeeds(SecretBuffer.takeOwnership(ByteArray(32) { 1 }), SecretBuffer.takeOwnership(ByteArray(32) { 2 })))
            // The identity is never replaced (rule 6).
            assertThrows(IllegalStateException::class.java) {
                db.saveIdentity(IdentitySeeds(SecretBuffer.takeOwnership(ByteArray(32)), SecretBuffer.takeOwnership(ByteArray(32))))
            }
        }
        MessageDatabase.open(file, key(1), random).use { db ->
            val s = db.loadIdentity()!!
            s.ed.withBytes { assertArrayEquals(ByteArray(32) { 1 }, it) }
            s.ml.withBytes { assertArrayEquals(ByteArray(32) { 2 }, it) }
            s.wipe()
        }
    }

    private fun contact(seed: Byte) = ContactRecord(
        state = ContactState.PENDING_CONFIRMATION,
        edPublic = ByteArray(32) { seed },
        mlPublic = ByteArray(2592) { seed },
        kdevPublic = ByteArray(91) { seed },
        chain = ByteArray(500) { seed },
        ownConnSeed = SecretBuffer.takeOwnership(ByteArray(32) { 3 }),
        peerConnSeed = SecretBuffer.takeOwnership(ByteArray(32) { 4 }),
        role = Role.A,
    )

    @Test
    fun f5PadsAreValidatedStoredAndDeletedWithContact() {
        for (bad in listOf(intArrayOf(-1, 1, 1), intArrayOf(100_000, 1, 1), intArrayOf(1, 0, 5), intArrayOf(1, 6, 5), intArrayOf(1, 1, 100_000))) {
            assertThrows(IllegalArgumentException::class.java) { Pad(bad[0], bad[1], bad[2]) }
        }
        assertEquals("Pad(***)", Pad(12345, 1, 99_999).toString())
        MessageDatabase.open(file, key(1), random).use { db ->
            val id = db.insertContact(contact(5))
            assertNull(db.loadPad(id, Direction.SENT))
            assertFalse(db.isPageAllowed(id, 1))
            db.setPad(id, Direction.SENT, Pad(4711, 10, 20))
            db.setPad(id, Direction.RECEIVED, Pad(815, 1, 99_999))
            assertEquals(4711, db.loadPad(id, Direction.SENT)!!.padId)
            assertTrue(db.isPageAllowed(id, 10) && db.isPageAllowed(id, 20))
            assertFalse(db.isPageAllowed(id, 9) || db.isPageAllowed(id, 21))
            db.setPad(id, Direction.SENT, Pad(4712, 30, 40)) // replaces
            assertEquals(30, db.loadPad(id, Direction.SENT)!!.firstPage)
            assertThrows(IllegalStateException::class.java) { db.setPad(id + 1, Direction.SENT, Pad(1, 1, 1)) }
            db.deleteContact(id)
            assertNull(db.loadPad(id, Direction.SENT))
            assertNull(db.loadPad(id, Direction.RECEIVED))
        }
    }

    @Test
    fun e6PseudonymIsValidatedStoredAndDeletedWithContact() {
        MessageDatabase.open(file, key(1), random).use { db ->
            val id = db.insertContact(contact(5))
            assertNull(db.loadPseudonym(id)) // F6: "Unnamed"
            fun name(s: String) = SecretBuffer.takeOwnership(s.toByteArray(Charsets.US_ASCII))
            for (bad in listOf("", "ab", "A B", "A-1", "ABCDEFGHIJKLMNOPQ")) {
                val n = name(bad)
                assertThrows(IllegalArgumentException::class.java) { db.setPseudonym(id, n) }
                assertTrue(n.isWiped)
            }
            val n = name("RAVEN7")
            db.setPseudonym(id, n)
            assertTrue(n.isWiped)
            db.loadPseudonym(id)!!.let { p -> p.withBytes { assertArrayEquals("RAVEN7".toByteArray(), it) }; p.wipe() }
            db.setPseudonym(id, name("A"))
            db.loadPseudonym(id)!!.let { p -> p.withBytes { assertArrayEquals("A".toByteArray(), it) }; p.wipe() }
            assertThrows(IllegalStateException::class.java) { db.setPseudonym(id + 1, name("X")) }
            db.deleteContact(id)
            assertNull(db.loadPseudonym(id))
        }
    }

    @Test
    fun contactRoundTripAndDeleteRemovesConversation() {
        MessageDatabase.open(file, key(1), random).use { db ->
            val id = db.insertContact(contact(7))
            val other = db.insertContact(contact(8))
            assertEquals(setOf(id, other), db.contactIds().toSet())
            val c = db.loadContact(id)!!
            assertEquals(ContactState.PENDING_CONFIRMATION, c.state)
            assertArrayEquals(ByteArray(2592) { 7 }, c.mlPublic)
            assertArrayEquals(ByteArray(500) { 7 }, c.chain)
            c.ownConnSeed.withBytes { assertArrayEquals(ByteArray(32) { 3 }, it) }
            c.peerConnSeed.withBytes { assertArrayEquals(ByteArray(32) { 4 }, it) }
            c.wipe()

            db.insert(id, Direction.RECEIVED, keep, 0, body(1))
            val keepMsg = db.insert(other, Direction.RECEIVED, keep, 0, body(1))
            db.deleteContact(id)
            assertNull(db.loadContact(id))
            assertTrue(db.ids(id, 0).isEmpty())
            assertEquals(listOf(keepMsg), db.ids(other, 0))
        }
    }

    /**
     * A version 1 database is upgraded to version 2: old messages and the clock stay,
     * there is no identity, and the new tables work. The schema is a frozen copy of version 1.
     */
    @Test
    fun upgradesVersion1Database() {
        System.loadLibrary("sqlcipher")
        val raw = MessageDatabase.rawKey(key(1))
        val v1 = net.zetetic.database.sqlcipher.SQLiteDatabase.openOrCreateDatabase(file, raw, null, null, null)
        try {
            v1.execSQL(
                "CREATE TABLE messages(id INTEGER PRIMARY KEY, conversation_id INTEGER NOT NULL, direction INTEGER NOT NULL, " +
                    "expires_at INTEGER NOT NULL, delete_on_read INTEGER NOT NULL, ciphertext BLOB NOT NULL)",
            )
            v1.execSQL("CREATE INDEX messages_expiry ON messages(expires_at)")
            v1.execSQL("CREATE INDEX messages_conversation ON messages(conversation_id)")
            v1.execSQL("CREATE TABLE message_keys(message_id INTEGER PRIMARY KEY, key BLOB NOT NULL)")
            v1.execSQL("CREATE TABLE clock(id INTEGER PRIMARY KEY CHECK (id = 1), max_millis INTEGER NOT NULL)")
            v1.execSQL("INSERT INTO clock(id, max_millis) VALUES (1, 777)")
            v1.execSQL("INSERT INTO messages VALUES (42, 5, 1, ${Long.MAX_VALUE}, 0, x'00')")
            v1.execSQL("INSERT INTO message_keys VALUES (42, x'00')")
            v1.execSQL("PRAGMA user_version = 1")
        } finally {
            v1.close()
            raw.fill(0)
        }

        MessageDatabase.open(file, key(1), random).use { db ->
            assertEquals(777, db.loadMax())
            // A40/v11: a row stored as filler (key and ciphertext 0x00) does not open, so the migration crypto-wipes it.
            assertEquals(emptyList<Long>(), db.ids(5, 0))
            assertNull(db.loadIdentity())
            db.saveIdentity(IdentitySeeds(SecretBuffer.takeOwnership(ByteArray(32) { 1 }), SecretBuffer.takeOwnership(ByteArray(32) { 2 })))
            val c = db.insertContact(contact(3))
            assertEquals(listOf(c), db.contactIds())
        }
        // A second open does not run the upgrade again.
        MessageDatabase.open(file, key(1), random).use { db ->
            assertNotNull(db.loadIdentity()?.also { it.wipe() })
            assertEquals(emptyList<Long>(), db.ids(5, 0))
        }
    }

    /** Role (onion key derivation) and the `:tor` handle 0–255 (the contact id is random). */
    @Test
    fun roleAndTorHandleAreStoredAndHandlesReused() {
        MessageDatabase.open(file, key(1), random).use { db ->
            val a = db.insertContact(contact(1))
            val b = db.insertContact(ContactRecord(
                ContactState.ACTIVE, ByteArray(32), ByteArray(2592), ByteArray(91), ByteArray(10),
                SecretBuffer.takeOwnership(ByteArray(32)), SecretBuffer.takeOwnership(ByteArray(32)), Role.B,
            ))
            assertEquals(Role.A, db.loadContact(a)!!.also { it.wipe() }.role)
            assertEquals(Role.B, db.loadContact(b)!!.also { it.wipe() }.role)
            assertEquals(mapOf(a to 0, b to 1), db.torHandles())
            assertEquals(1, db.torHandle(b))
            assertEquals(b, db.contactForHandle(1))
            assertNull(db.contactForHandle(2))
            assertNull(db.torHandle(12345))
            // The handle of a deleted contact is freed as the smallest free one.
            db.deleteContact(a)
            assertNull(db.contactForHandle(0))
            val c = db.insertContact(contact(3))
            assertEquals(0, db.torHandle(c))
        }
    }

    @Test
    fun contactLimitMatchesTor() {
        MessageDatabase.open(file, key(1), random).use { db ->
            repeat(MessageDatabase.MAX_CONTACTS) { db.insertContact(contact(it.toByte())) }
            assertEquals((0 until MessageDatabase.MAX_CONTACTS).toSet(), db.torHandles().values.toSet())
            val extra = contact(9)
            assertThrows(ContactLimitException::class.java) { db.insertContact(extra) }
            // The seeds were wiped also in the rejected insert.
            assertTrue(extra.ownConnSeed.isWiped && extra.peerConnSeed.isWiped)
            assertEquals(MessageDatabase.MAX_CONTACTS, db.contactIds().size)
        }
    }

    @Test
    fun unknownNewerVersionIsRefused() {
        MessageDatabase.open(file, key(1), random).close()
        System.loadLibrary("sqlcipher")
        val raw = MessageDatabase.rawKey(key(1))
        val d = net.zetetic.database.sqlcipher.SQLiteDatabase.openOrCreateDatabase(file, raw, null, null, null)
        try {
            d.execSQL("PRAGMA user_version = 99")
        } finally {
            d.close()
            raw.fill(0)
        }
        assertThrows(IllegalStateException::class.java) { MessageDatabase.open(file, key(1), random) }
    }

    private fun indexOf(hay: ByteArray, needle: ByteArray): Int {
        outer@ for (i in 0..hay.size - needle.size) {
            for (j in needle.indices) if (hay[i + j] != needle[j]) continue@outer
            return i
        }
        return -1
    }
}
