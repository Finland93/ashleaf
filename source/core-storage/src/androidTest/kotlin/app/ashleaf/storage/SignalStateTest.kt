package app.ashleaf.storage

import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import app.ashleaf.crypto.SecretBuffer
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.SecureRandom

/**
 * Storing the libsignal state (review 04, 2.4 and 2.6). Runs on the emulator.
 */
@RunWith(AndroidJUnit4::class)
class SignalStateTest {

    private val random = SecureRandom()
    private lateinit var dir: File
    private lateinit var file: File
    private val keep = Retention(Ttl.DAY_7.millis, false)

    private fun key() = SecretBuffer.takeOwnership(ByteArray(32) { (it * 5 + 1).toByte() })

    private fun secret(n: Int, v: Int) = SecretBuffer.takeOwnership(ByteArray(n) { v.toByte() })

    private fun contact() = ContactRecord(
        state = ContactState.PENDING_CONFIRMATION,
        edPublic = ByteArray(32) { 1 },
        mlPublic = ByteArray(2592) { 2 },
        kdevPublic = ByteArray(91) { 3 },
        chain = ByteArray(100) { 4 },
        ownConnSeed = secret(32, 5),
        peerConnSeed = secret(32, 6),
        role = Role.B,
    )

    private val peer = ByteArray(33) { 9 }

    @Before
    fun setUp() {
        val ctx = ApplicationProvider.getApplicationContext<android.content.Context>()
        dir = File(ctx.noBackupFilesDir, "signaltest").apply { deleteRecursively(); mkdirs() }
        file = File(dir, MessageDatabase.FILE_NAME)
    }

    @After
    fun tearDown() {
        dir.deleteRecursively()
    }

    @Test
    fun signalIdentitySavedOnceNeverReplaced() {
        MessageDatabase.open(file, key(), random).use { db ->
            assertNull(db.loadSignalIdentity())
            db.saveSignalIdentity(secret(70, 7))
            db.loadSignalIdentity()!!.also { got -> got.withBytes { assertArrayEquals(ByteArray(70) { 7 }, it) } }.wipe()
            assertThrows(IllegalStateException::class.java) { db.saveSignalIdentity(secret(70, 8)) }
            db.loadSignalIdentity()!!.also { got -> got.withBytes { assertArrayEquals(ByteArray(70) { 7 }, it) } }.wipe()
        }
    }

    /** 2.6: a stale version = the save is rejected (prevents double use of the same chain key). */
    @Test
    fun sessionCommitIsCompareAndSwap() {
        MessageDatabase.open(file, key(), random).use { db ->
            val id = db.insertContact(contact())
            db.createSession(id, peer, secret(100, 1))
            val s0 = db.loadSession(id)!!
            assertArrayEquals(peer, s0.peerIdentity)
            s0.session.withBytes { assertArrayEquals(ByteArray(100) { 1 }, it) }
            db.commitSession(id, s0.version, secret(120, 2))
            // A second encryption from the same old state: rejected, the state does not change.
            assertThrows(StaleSessionException::class.java) { db.commitSession(id, s0.version, secret(120, 3)) }
            val s1 = db.loadSession(id)!!
            s1.session.withBytes { assertArrayEquals(ByteArray(120) { 2 }, it) }
            assertEquals(s0.version + 1, s1.version)
            s0.session.wipe()
            s1.session.wipe()
        }
    }

    /** 2.6: the decrypted message and the new state are stored together or not at all. */
    @Test
    fun receivedMessageAndSessionAreAtomic() {
        MessageDatabase.open(file, key(), random).use { db ->
            val id = db.insertContact(contact())
            db.createSession(id, peer, secret(100, 1))
            val s0 = db.loadSession(id)!!
            val body = SecretBuffer.takeOwnership(ByteArray(PadBody.DIGITS) { (it % 10).toByte() })
            val msgId = db.commitReceived(id, s0.version, secret(110, 4), InboundFrame(1, ByteArray(32) { 1 }, body, keep), now = 1_000)
            assertEquals(listOf(msgId), db.ids(id, 1_000))
            // Stale version: no message, no state change.
            val body2 = SecretBuffer.takeOwnership(ByteArray(PadBody.DIGITS) { 1 })
            assertThrows(StaleSessionException::class.java) {
                db.commitReceived(id, s0.version, secret(110, 5), InboundFrame(2, ByteArray(32) { 2 }, body2, keep), 1_000)
            }
            assertEquals(listOf(msgId), db.ids(id, 1_000))
            db.loadSession(id)!!.also { s -> s.session.withBytes { assertArrayEquals(ByteArray(110) { 4 }, it) } }.session.wipe()
            s0.session.wipe()
        }
    }

    @Test
    fun deleteContactRemovesSessionAndActivateChangesState() {
        MessageDatabase.open(file, key(), random).use { db ->
            val id = db.insertContact(contact())
            db.createSession(id, peer, secret(100, 1))
            assertThrows(IllegalStateException::class.java) { db.createSession(id, peer, secret(100, 2)) }
            db.activateContact(id)
            assertEquals(ContactState.ACTIVE, db.loadContact(id)!!.also { it.wipe() }.state)
            db.deleteContact(id)
            assertNull(db.loadSession(id))
            assertNull(db.loadContact(id))
        }
    }

    /** A version 2 database is upgraded to version 3; the contacts stay. Frozen v2 schema. */
    @Test
    fun upgradesVersion2Database() {
        System.loadLibrary("sqlcipher")
        val raw = MessageDatabase.rawKey(key())
        val v2 = net.zetetic.database.sqlcipher.SQLiteDatabase.openOrCreateDatabase(file, raw, null, null, null)
        try {
            v2.execSQL(
                "CREATE TABLE messages(id INTEGER PRIMARY KEY, conversation_id INTEGER NOT NULL, direction INTEGER NOT NULL, " +
                    "expires_at INTEGER NOT NULL, delete_on_read INTEGER NOT NULL, ciphertext BLOB NOT NULL)",
            )
            v2.execSQL("CREATE TABLE message_keys(message_id INTEGER PRIMARY KEY, key BLOB NOT NULL)")
            v2.execSQL("CREATE TABLE clock(id INTEGER PRIMARY KEY CHECK (id = 1), max_millis INTEGER NOT NULL)")
            v2.execSQL("INSERT INTO clock(id, max_millis) VALUES (1, 5)")
            v2.execSQL("CREATE TABLE identity(id INTEGER PRIMARY KEY CHECK (id = 1), ed_seed BLOB NOT NULL, ml_seed BLOB NOT NULL)")
            v2.execSQL(
                "CREATE TABLE contacts(id INTEGER PRIMARY KEY, state INTEGER NOT NULL, " +
                    "ed_public BLOB NOT NULL, ml_public BLOB NOT NULL, kdev_public BLOB NOT NULL, chain BLOB NOT NULL, " +
                    "own_conn_seed BLOB NOT NULL, peer_conn_seed BLOB NOT NULL)",
            )
            v2.execSQL("INSERT INTO contacts VALUES (77, 1, x'01', x'02', x'03', x'04', x'05', x'06')")
            v2.execSQL("PRAGMA user_version = 2")
        } finally {
            v2.close()
            raw.fill(0)
        }
        MessageDatabase.open(file, key(), random).use { db ->
            assertEquals(listOf(77L), db.contactIds())
            assertNull(db.loadSession(77))
            assertNull(db.loadSignalIdentity())
            db.createSession(77, peer, secret(10, 1))
            assertNotNull(db.loadSession(77)?.also { it.session.wipe() })
        }
        MessageDatabase.open(file, key(), random).use { db -> assertTrue(db.contactIds().contains(77L)) }
    }
}
