package app.ashleaf.storage

import android.database.Cursor
import app.ashleaf.crypto.CryptoException
import app.ashleaf.crypto.SecretBuffer
import net.zetetic.database.sqlcipher.SQLiteConnection
import net.zetetic.database.sqlcipher.SQLiteDatabase
import net.zetetic.database.sqlcipher.SQLiteDatabaseHook
import java.io.File
import java.security.SecureRandom

/**
 * A40/V3: message header for the conversation list without decryption. No content and no key; [viewed] = timer started.
 */
class MessageHeader(
    val id: Long,
    val sent: Boolean,
    val kind: MessageKind,
    val delivered: Boolean,
    val pageWarning: Boolean,
    val deleteOnRead: Boolean,
    val checkFailed: Boolean,
    val viewed: Boolean,
)

/**
 * A stored message, opened. [body] is wiped after use. [pageReused]: the page number of a received message
 * was already used (warning). [delivered]: the sent message has been acknowledged (E8).
 */
class StoredMessage(
    val meta: MessageMeta,
    val deleteOnRead: Boolean,
    val body: SecretBuffer,
    val pageReused: Boolean = false,
    val delivered: Boolean = false,
    /** A39/L2: the user marked a received message "Check failed" (only once). */
    val checkFailed: Boolean = false,
    /** A40: pad or text message. */
    val kind: MessageKind = MessageKind.PAD,
)

/**
 * SQLCipher database (review 01 K4–K5). Messages are in the database only
 * as digit groups encrypted with a per-message key.
 *
 * SECURITY-REVIEW: [CRYPTO] K_db as a raw key (no PBKDF2, no String); PRAGMA settings;
 * WAL checkpoint after deletions; the key copy is wiped on close.
 */
class MessageDatabase private constructor(
    private val db: SQLiteDatabase,
    private val keyBytes: ByteArray,
    private val random: SecureRandom,
) : AutoCloseable, MonotonicClock.Store {

    companion object {
        const val FILE_NAME = "messages.db"
        private const val SCHEMA_VERSION = 12

        /** A39/L3: [commitReceived] rejected a pad message because pad mode is locked (the session advanced). */
        const val REJECTED_PAD_LOCKED = -1L

        /** A39/L2: number of rejections that locks the pad. */
        const val CHECK_FAILED_LOCK = 2

        /** A40: stored body of a text message = length (2 bytes) ‖ 600 character slots (fixed size). */
        const val TEXT_STORED = TextBody.STORED

        /** A40/V5: the sender deleted the message before it arrived; not stored. */
        const val REJECTED_DELETED = -2L

        /** A41/M4: pads and the table are renewed every 30 days (a reminder, not a lock; fixed, not a setting). */
        const val PAD_RENEW_MILLIS = 30 * 86_400_000L

        /** The same limit as in `:tor` (TorHostCore.MAX_CONTACTS): handles 0 until MAX_CONTACTS. */
        const val MAX_CONTACTS = 256

        /** The database files that the crypto wipe deletes. */
        fun files(dir: File): List<File> =
            listOf("", "-wal", "-shm", "-journal").map { File(dir, FILE_NAME + it) }

        /**
         * Opens or creates the database. A wrong K_db = [CryptoException] (AUTH); the database is not changed.
         */
        fun open(file: File, kDb: SecretBuffer, random: SecureRandom): MessageDatabase {
            System.loadLibrary("sqlcipher")
            require(kDb.size == KeyHierarchy.KEY_BYTES)
            val raw = rawKey(kDb)
            val hook = object : SQLiteDatabaseHook {
                override fun preKey(connection: SQLiteConnection) = Unit

                override fun postKey(connection: SQLiteConnection) {
                    pragma(connection, "PRAGMA cipher_memory_security = ON")
                    pragma(connection, "PRAGMA secure_delete = ON")
                    pragma(connection, "PRAGMA temp_store = MEMORY")
                }
            }
            val db = try {
                SQLiteDatabase.openOrCreateDatabase(file, raw, null, null, hook)
            } catch (e: android.database.sqlite.SQLiteException) {
                raw.fill(0)
                throw CryptoException(CryptoException.Reason.AUTH).apply { initCause(e) }
            }
            try {
                // Forces the key check: with a wrong key this fails.
                db.rawQuery("SELECT count(*) FROM sqlite_master").use { it.moveToFirst() }
            } catch (e: android.database.sqlite.SQLiteException) {
                db.close()
                raw.fill(0)
                throw CryptoException(CryptoException.Reason.AUTH).apply { initCause(e) }
            }
            db.enableWriteAheadLogging()
            // SECURITY-REVIEW: [CRYPTO] K5 – the settings are read back; if any is not on,
            // the database is not used.
            val ok = readPragma(db, "secure_delete") == "1" &&
                readPragma(db, "temp_store") == "2" &&
                readPragma(db, "cipher_memory_security") == "1"
            if (!ok) {
                db.close()
                raw.fill(0)
                throw IllegalStateException("SQLCipher security setting is not on")
            }
            val opened = MessageDatabase(db, raw, random)
            var migrated = false
            try {
                opened.migrate()
                migrated = true
            } finally {
                if (!migrated) opened.close() // closes the database and wipes the key copy
            }
            return opened
        }

        /** Some PRAGMA settings return a row, some do not; both are fine. The value is checked at the end of opening. */
        private fun pragma(connection: SQLiteConnection, sql: String) {
            try {
                connection.executeForString(sql, null, null)
            } catch (_: android.database.sqlite.SQLiteDoneException) {
                // No result row: the setting is done.
            }
        }

        private fun readPragma(db: SQLiteDatabase, name: String): String? =
            db.rawQuery("PRAGMA $name").use { if (it.moveToFirst()) it.getString(0) else null }

        /** `x'<64 hex>'` as ASCII bytes without a String (K4). */
        internal fun rawKey(kDb: SecretBuffer): ByteArray {
            val hex = "0123456789abcdef".toByteArray(Charsets.US_ASCII)
            val out = ByteArray(2 + kDb.size * 2 + 1)
            out[0] = 'x'.code.toByte()
            out[1] = '\''.code.toByte()
            kDb.withBytes { k ->
                for (i in k.indices) {
                    val v = k[i].toInt() and 0xff
                    out[2 + 2 * i] = hex[v ushr 4]
                    out[3 + 2 * i] = hex[v and 0x0f]
                }
            }
            out[out.size - 1] = '\''.code.toByte()
            return out
        }
    }

    private fun migrate() {
        val version = db.rawQuery("PRAGMA user_version").use { it.moveToFirst(); it.getInt(0) }
        if (version == SCHEMA_VERSION) return
        check(version in 0 until SCHEMA_VERSION) { "unknown database version" }
        db.beginTransaction()
        try {
            if (version < 1) createV1()
            if (version < 2) createV2()
            if (version < 3) createV3()
            if (version < 4) createV4()
            if (version < 5) createV5()
            if (version < 6) createV6()
            if (version < 7) createV7()
            if (version < 8) createV8()
            if (version < 9) createV9()
            if (version < 10) createV10()
            if (version < 11) createV11()
            if (version < 12) createV12()
            db.execSQL("PRAGMA user_version = $SCHEMA_VERSION")
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
    }

    /**
     * Pairing role (onion key derivation) and the `:tor` handle. The contact id is a random
     * 63-bit value; the handle is a small local number for the `:tor` process and service socket names.
     * Older versions did not store contacts across the network, so old rows have no role
     * (0): they are not loaded and get no keys.
     */
    /**
     * A36 (review 08 sections 3–4): handshake state per contact and direction, and
     * the contact failure block entries (digests only). The challenges are single-use random values.
     */
    /**
     * A40: message type (pad / text), the counter of a received message for deleting one's own message
     * (DELETE_MESSAGE) and a 7-day cap for old rows (read or sent: retention starts at the same moment).
     */
    // SECURITY-REVIEW: retention never grows in migration; unread stays at most 30 days from receipt.
    private fun createV11() {
        db.execSQL("ALTER TABLE messages ADD COLUMN kind INTEGER NOT NULL DEFAULT 0")
        db.execSQL("ALTER TABLE messages ADD COLUMN counter INTEGER")
        db.execSQL("CREATE INDEX messages_counter ON messages(conversation_id, counter)")
        // V5: the delete request arrived before the message; a message arriving later is rejected (expires like unread).
        db.execSQL("CREATE TABLE deleted_counters(contact_id INTEGER NOT NULL, counter INTEGER NOT NULL, expires_at INTEGER NOT NULL, PRIMARY KEY(contact_id, counter))")
        // The expiry time is in the message AAD (MessageSeal): the row is opened with the old key and sealed with a new one.
        // A crypto error aborts the migration (the transaction is rolled back, rule 19).
        class Old(val id: Long, val conversation: Long, val direction: Int, val expiresAt: Long, val ttl: Long, val ct: ByteArray, val key: ByteArray)
        val old = db.rawQuery(
            "SELECT m.id, m.conversation_id, m.direction, m.expires_at, m.ttl_millis, m.ciphertext, k.key FROM messages m " +
                "JOIN message_keys k ON k.message_id = m.id WHERE m.ttl_millis > ? AND (m.direction = ? OR m.read_at != 0)",
            Ttl.SEND_MAX_MILLIS, Direction.SENT.code.toInt(),
        ).use { c ->
            buildList { while (c.moveToNext()) add(Old(c.getLong(0), c.getLong(1), c.getInt(2), c.getLong(3), c.getLong(4), c.getBlob(5), c.getBlob(6))) }
        }
        for (r in old) {
            val key = SecretBuffer.takeOwnership(r.key)
            val direction = Direction.entries.firstOrNull { it.code.toInt() == r.direction }
            if (direction == null) {
                key.wipe()
                throw CryptoException(CryptoException.Reason.FAILURE)
            }
            val meta = MessageMeta(r.id, r.conversation, direction, r.expiresAt)
            // SECURITY-REVIEW: a row that does not open is unreadable in read() too. It is crypto-wiped (key and row
            // removed) and the migration is not aborted; the rest of the database stays. Only CryptoException (rule 19).
            val body = try {
                MessageSeal.open(key, meta, r.ct)
            } catch (_: CryptoException) {
                db.execSQL("DELETE FROM message_keys WHERE message_id = ?", arrayOf<Any>(r.id))
                db.execSQL("DELETE FROM outbox WHERE message_id = ?", arrayOf<Any>(r.id))
                db.execSQL("DELETE FROM messages WHERE id = ?", arrayOf<Any>(r.id))
                continue
            } finally {
                key.wipe()
            }
            // Retention started at expires_at − ttl; the new limit is 7 days from that (never later than before).
            val start = if (r.expiresAt >= r.ttl) r.expiresAt - r.ttl else 0L
            val newMeta = meta.copy(expiresAt = minOf(r.expiresAt, Ttl.expiresAt(start, Ttl.SEND_MAX_MILLIS)))
            val sealed = try {
                MessageSeal.seal(random, newMeta, body)
            } finally {
                body.wipe()
            }
            try {
                db.execSQL("UPDATE messages SET expires_at = ?, ciphertext = ? WHERE id = ?", arrayOf<Any>(newMeta.expiresAt, sealed.ciphertext, r.id))
                sealed.key.withBytes { k -> db.execSQL("UPDATE message_keys SET key = ? WHERE message_id = ?", arrayOf<Any>(k, r.id)) }
            } finally {
                sealed.key.wipe()
            }
        }
        db.execSQL("UPDATE messages SET ttl_millis = ${Ttl.SEND_MAX_MILLIS} WHERE ttl_millis > ${Ttl.SEND_MAX_MILLIS}")
    }

    /** A41/M4: pad recording time (no content). Old rows = 0 = unknown → reminder at once. */
    private fun createV12() {
        db.execSQL("ALTER TABLE pads ADD COLUMN recorded_at INTEGER NOT NULL DEFAULT 0")
    }

    /**
     * A39: pad mode lock, "Check failed" counters per pad, the identifiers of all the contact's pads
     * (L4: no repeat) and used pages per pad. Old pages belong to the current pad.
     */
    private fun createV10() {
        db.execSQL("ALTER TABLE contacts ADD COLUMN pad_lock INTEGER NOT NULL DEFAULT 0")
        db.execSQL("ALTER TABLE pads ADD COLUMN check_failed INTEGER NOT NULL DEFAULT 0")
        db.execSQL("ALTER TABLE messages ADD COLUMN check_failed INTEGER NOT NULL DEFAULT 0")
        db.execSQL("ALTER TABLE messages ADD COLUMN pad_id INTEGER") // the incoming pad at receipt (L2)
        db.execSQL("CREATE TABLE pad_history(contact_id INTEGER NOT NULL, pad_id INTEGER NOT NULL, PRIMARY KEY(contact_id, pad_id))")
        db.execSQL("INSERT OR IGNORE INTO pad_history(contact_id, pad_id) SELECT contact_id, pad_id FROM pads")
        db.execSQL(
            "CREATE TABLE pad_pages_v10(contact_id INTEGER NOT NULL, direction INTEGER NOT NULL, pad_id INTEGER NOT NULL, " +
                "page INTEGER NOT NULL, PRIMARY KEY(contact_id, direction, pad_id, page))",
        )
        db.execSQL(
            "INSERT INTO pad_pages_v10(contact_id, direction, pad_id, page) SELECT p.contact_id, p.direction, " +
                "COALESCE((SELECT pad_id FROM pads WHERE contact_id = p.contact_id AND direction = p.direction), -1), p.page FROM pad_pages p",
        )
        db.execSQL("DROP TABLE pad_pages")
        db.execSQL("ALTER TABLE pad_pages_v10 RENAME TO pad_pages")
    }

    /** A25/G9: persistent warning of a third-party notice (the user acknowledges or deletes). */
    private fun createV9() {
        db.execSQL("ALTER TABLE contacts ADD COLUMN reported INTEGER NOT NULL DEFAULT 0")
    }

    private fun createV8() {
        db.execSQL(
            "CREATE TABLE handshakes(contact_id INTEGER PRIMARY KEY, init_challenge BLOB, init_at INTEGER NOT NULL DEFAULT 0, " +
                "resp_peer BLOB, resp_own BLOB, resp_at INTEGER NOT NULL DEFAULT 0, next_at INTEGER NOT NULL DEFAULT 0)",
        )
        db.execSQL("CREATE TABLE blocked(digest BLOB PRIMARY KEY)")
    }

    /** A32: chunks of signed messages (received) and expiry of outgoing chunks. */
    private fun createV7() {
        // Display order: the id is random (and the rowid), so the order needs its own column. MAX+1
        // of the current rows: no timestamp and no all-time count.
        db.execSQL("ALTER TABLE messages ADD COLUMN seq INTEGER NOT NULL DEFAULT 0")
        db.execSQL("ALTER TABLE outbox ADD COLUMN expires_at INTEGER NOT NULL DEFAULT 0")
        db.execSQL(
            "CREATE TABLE signed_parts(contact_id INTEGER NOT NULL, msg_id INTEGER NOT NULL, idx INTEGER NOT NULL, " +
                "count INTEGER NOT NULL, data BLOB NOT NULL, expires_at INTEGER NOT NULL, PRIMARY KEY(contact_id, idx))",
        )
    }

    /** Pseudonym (E6/F6; NULL = "Unnamed") and pads (F5). */
    private fun createV6() {
        db.execSQL("ALTER TABLE contacts ADD COLUMN pseudonym BLOB")
        db.execSQL(
            "CREATE TABLE pads(contact_id INTEGER NOT NULL, direction INTEGER NOT NULL, pad_id INTEGER NOT NULL, " +
                "first_page INTEGER NOT NULL, last_page INTEGER NOT NULL, PRIMARY KEY(contact_id, direction))",
        )
    }

    private fun createV5() {
        db.execSQL("ALTER TABLE contacts ADD COLUMN role INTEGER NOT NULL DEFAULT 0")
        db.execSQL("ALTER TABLE contacts ADD COLUMN tor_handle INTEGER")
        db.execSQL("CREATE UNIQUE INDEX contacts_tor_handle ON contacts(tor_handle)")
    }

    /**
     * A29: read time and retention (E4), delivery state (E8), page reuse warning;
     * contact counters and `lastMsgId`; used pages, outgoing until ACK
     * and identifiers of received ciphertexts for re-acknowledgement.
     * Earlier messages are marked read (`read_at` = 1), so their expiry does not change.
     */
    private fun createV4() {
        db.execSQL("ALTER TABLE messages ADD COLUMN ttl_millis INTEGER NOT NULL DEFAULT ${Ttl.MAX_MILLIS}")
        db.execSQL("ALTER TABLE messages ADD COLUMN read_at INTEGER NOT NULL DEFAULT 1")
        db.execSQL("ALTER TABLE messages ADD COLUMN delivered INTEGER NOT NULL DEFAULT 0")
        db.execSQL("ALTER TABLE messages ADD COLUMN page_reused INTEGER NOT NULL DEFAULT 0")
        db.execSQL("ALTER TABLE contacts ADD COLUMN send_counter INTEGER NOT NULL DEFAULT 0")
        db.execSQL("ALTER TABLE contacts ADD COLUMN recv_counter INTEGER NOT NULL DEFAULT 0")
        db.execSQL("ALTER TABLE contacts ADD COLUMN last_msg_id INTEGER NOT NULL DEFAULT 0")
        db.execSQL(
            "CREATE TABLE pad_pages(contact_id INTEGER NOT NULL, direction INTEGER NOT NULL, page INTEGER NOT NULL, " +
                "PRIMARY KEY(contact_id, direction, page))",
        )
        db.execSQL(
            "CREATE TABLE outbox(contact_id INTEGER NOT NULL, counter INTEGER NOT NULL, message_id INTEGER NOT NULL, " +
                "ciphertext BLOB NOT NULL, PRIMARY KEY(contact_id, counter))",
        )
        db.execSQL(
            "CREATE TABLE received_digests(contact_id INTEGER NOT NULL, digest BLOB NOT NULL, counter INTEGER NOT NULL, " +
                "expires_at INTEGER NOT NULL, PRIMARY KEY(contact_id, digest))",
        )
    }

    /**
     * libsignal identity (one row) and per-contact sessions
     * (review 04, 2.4). Prekeys never go into the database: they live in memory only during pairing.
     */
    private fun createV3() {
        db.execSQL("CREATE TABLE signal_identity(id INTEGER PRIMARY KEY CHECK (id = 1), pair BLOB NOT NULL)")
        db.execSQL(
            "CREATE TABLE signal_sessions(contact_id INTEGER PRIMARY KEY, peer_identity BLOB NOT NULL, " +
                "session BLOB NOT NULL, version INTEGER NOT NULL)",
        )
    }

    /** Own identity (one row) and contacts. */
    private fun createV2() {
        db.execSQL(
            "CREATE TABLE identity(id INTEGER PRIMARY KEY CHECK (id = 1), " +
                "ed_seed BLOB NOT NULL, ml_seed BLOB NOT NULL)",
        )
        db.execSQL(
            "CREATE TABLE contacts(id INTEGER PRIMARY KEY, state INTEGER NOT NULL, " +
                "ed_public BLOB NOT NULL, ml_public BLOB NOT NULL, kdev_public BLOB NOT NULL, chain BLOB NOT NULL, " +
                "own_conn_seed BLOB NOT NULL, peer_conn_seed BLOB NOT NULL)",
        )
    }

    private fun createV1() {
        db.execSQL(
            "CREATE TABLE messages(" +
                "id INTEGER PRIMARY KEY, conversation_id INTEGER NOT NULL, direction INTEGER NOT NULL, " +
                "expires_at INTEGER NOT NULL, delete_on_read INTEGER NOT NULL, ciphertext BLOB NOT NULL)",
        )
        db.execSQL("CREATE INDEX messages_expiry ON messages(expires_at)")
        db.execSQL("CREATE INDEX messages_conversation ON messages(conversation_id)")
        db.execSQL("CREATE TABLE message_keys(message_id INTEGER PRIMARY KEY, key BLOB NOT NULL)")
        db.execSQL("CREATE TABLE clock(id INTEGER PRIMARY KEY CHECK (id = 1), max_millis INTEGER NOT NULL)")
        db.execSQL("INSERT INTO clock(id, max_millis) VALUES (1, 0)")
    }

    fun loadIdentity(): IdentitySeeds? =
        db.rawQuery("SELECT ed_seed, ml_seed FROM identity WHERE id = 1").use { c ->
            if (c.moveToFirst()) IdentitySeeds(SecretBuffer.takeOwnership(c.getBlob(0)), SecretBuffer.takeOwnership(c.getBlob(1))) else null
        }

    /**
     * Stores the identity. An existing one is never replaced (rule 6): a second call =
     * [IllegalStateException]. The seeds are wiped after storing.
     */
    // SECURITY-REVIEW: the identity is created only once; no transfer, backup or restore.
    fun saveIdentity(seeds: IdentitySeeds) {
        try {
            db.beginTransaction()
            try {
                check(!identityExists()) { "identity already exists" }
                seeds.ed.withBytes { ed ->
                    seeds.ml.withBytes { ml ->
                        db.execSQL("INSERT INTO identity(id, ed_seed, ml_seed) VALUES (1, ?, ?)", arrayOf<Any>(ed, ml))
                    }
                }
                db.setTransactionSuccessful()
            } finally {
                db.endTransaction()
            }
        } finally {
            seeds.wipe()
        }
    }

    private fun identityExists(): Boolean =
        db.rawQuery("SELECT 1 FROM identity WHERE id = 1").use { it.moveToFirst() }

    /**
     * Stores a contact with a random id (= conversation id) and the smallest free
     * `:tor` handle. The connection seeds are always wiped. Full = [ContactLimitException].
     */
    fun insertContact(c: ContactRecord): Long {
        try {
            while (true) {
                val id = random.nextLong() and Long.MAX_VALUE
                if (id == 0L) continue
                db.beginTransaction()
                try {
                    val exists = db.rawQuery("SELECT 1 FROM contacts WHERE id = ?", id).use { it.moveToFirst() }
                    if (exists) continue
                    val used = db.rawQuery("SELECT tor_handle FROM contacts WHERE tor_handle IS NOT NULL").use { r ->
                        buildSet { while (r.moveToNext()) add(r.getInt(0)) }
                    }
                    val handle = (0 until MAX_CONTACTS).firstOrNull { it !in used } ?: throw ContactLimitException()
                    c.ownConnSeed.withBytes { own ->
                        c.peerConnSeed.withBytes { peer ->
                            db.execSQL(
                                "INSERT INTO contacts(id, state, ed_public, ml_public, kdev_public, chain, own_conn_seed, peer_conn_seed, " +
                                    "role, tor_handle) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                                arrayOf<Any>(id, c.state.code, c.edPublic, c.mlPublic, c.kdevPublic, c.chain, own, peer, c.role.code, handle),
                            )
                        }
                    }
                    db.setTransactionSuccessful()
                    return id
                } finally {
                    db.endTransaction()
                }
            }
        } finally {
            c.wipe()
        }
    }

    fun contactIds(): List<Long> =
        db.rawQuery("SELECT id FROM contacts ORDER BY rowid").use { c -> buildList { while (c.moveToNext()) add(c.getLong(0)) } }

    fun loadContact(id: Long): ContactRecord? =
        db.rawQuery(
            "SELECT state, ed_public, ml_public, kdev_public, chain, own_conn_seed, peer_conn_seed, role FROM contacts WHERE id = ?",
            id,
        ).use { c ->
            if (!c.moveToFirst()) return null
            val own = SecretBuffer.takeOwnership(c.getBlob(5))
            val peer = SecretBuffer.takeOwnership(c.getBlob(6))
            val state = ContactState.entries.firstOrNull { it.code == c.getInt(0) }
            val role = Role.entries.firstOrNull { it.code == c.getInt(7) }
            if (state == null || role == null) {
                own.wipe()
                peer.wipe()
                throw IllegalStateException("unknown contact state or role")
            }
            ContactRecord(state, c.getBlob(1), c.getBlob(2), c.getBlob(3), c.getBlob(4), own, peer, role)
        }

    /** Contacts with a role and a `:tor` handle: id → handle. */
    fun torHandles(): Map<Long, Int> =
        db.rawQuery("SELECT id, tor_handle FROM contacts WHERE tor_handle IS NOT NULL AND role IN (1, 2) ORDER BY tor_handle").use { c ->
            buildMap { while (c.moveToNext()) put(c.getLong(0), c.getInt(1)) }
        }

    fun torHandle(contactId: Long): Int? =
        db.rawQuery("SELECT tor_handle FROM contacts WHERE id = ? AND tor_handle IS NOT NULL AND role IN (1, 2)", contactId).use { c ->
            if (c.moveToFirst()) c.getInt(0) else null
        }

    fun contactForHandle(handle: Int): Long? =
        db.rawQuery("SELECT id FROM contacts WHERE tor_handle = ? AND role IN (1, 2)", handle).use { c ->
            if (c.moveToFirst()) c.getLong(0) else null
        }

    /** A25: the "reported as compromised" warning on or off (acknowledgement). Deletes nothing. */
    fun setReported(id: Long, reported: Boolean) {
        db.execSQL("UPDATE contacts SET reported = ? WHERE id = ?", arrayOf<Any>(if (reported) 1 else 0, id))
        checkpoint()
    }

    fun isReported(id: Long): Boolean =
        db.rawQuery("SELECT reported FROM contacts WHERE id = ?", id).use { c -> c.moveToFirst() && c.getInt(0) != 0 }

    /** A25/G6: a reported contact is handshaken again at once (next schedule now). */
    fun handshakeNow(id: Long, now: Long) {
        db.execSQL("UPDATE handshakes SET next_at = ? WHERE contact_id = ?", arrayOf<Any>(now, id))
    }

    /** A37/J5: REVOCATION received; only an active contact changes. Messages and the contact stay. */
    fun revokeContact(id: Long) {
        db.execSQL(
            "UPDATE contacts SET state = ? WHERE id = ? AND state = ?",
            arrayOf<Any>(ContactState.REVOKED.code, id, ContactState.ACTIVE.code),
        )
        checkpoint()
    }

    /**
     * A37/J2: SIGNED_PART decrypted from a NOTIFY record (no libsignal session and no counter). Replay is blocked by
     * last_msg_id as with other chunks; msg_id must be in the notification range (top bit).
     */
    // SECURITY-REVIEW: the same [storePart] (order, count, last_msg_id) in its own transaction.
    fun storeNotifyPart(contactId: Long, part: ByteArray, now: Long): Boolean {
        if (part.size < 10 || java.nio.ByteBuffer.wrap(part).long >= 0) return false
        db.beginTransaction()
        try {
            storePart(contactId, part, now)
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
        return true
    }

    /** Both confirmed the safety number (review 04, 3.2). */
    fun activateContact(id: Long) {
        db.execSQL(
            "UPDATE contacts SET state = ? WHERE id = ? AND state = ?",
            arrayOf<Any>(ContactState.ACTIVE.code, id, ContactState.PENDING_CONFIRMATION.code),
        )
    }

    fun loadSignalIdentity(): SecretBuffer? =
        db.rawQuery("SELECT pair FROM signal_identity WHERE id = 1").use { c ->
            if (c.moveToFirst()) SecretBuffer.takeOwnership(c.getBlob(0)) else null
        }

    /** The libsignal identity is stored once and never replaced (rule 6). The key is wiped. */
    // SECURITY-REVIEW: the identity is created only once; no transfer, backup or restore.
    fun saveSignalIdentity(pair: SecretBuffer) {
        try {
            db.beginTransaction()
            try {
                val exists = db.rawQuery("SELECT 1 FROM signal_identity WHERE id = 1").use { it.moveToFirst() }
                check(!exists) { "libsignal identity already exists" }
                pair.withBytes { p -> db.execSQL("INSERT INTO signal_identity(id, pair) VALUES (1, ?)", arrayOf<Any>(p)) }
                db.setTransactionSuccessful()
            } finally {
                db.endTransaction()
            }
        } finally {
            pair.wipe()
        }
    }

    /**
     * A30/F1: a finished pairing in the same transaction: the contact (ACTIVE), the pinned libsignal identity,
     * the session and the pairing frame counters (A: sent 1 / received 2, B: 2 / 1). The seeds and the session
     * are wiped. SECURITY-REVIEW: no partial contact; the session is stored before B sends M5 (2.6).
     */
    fun insertPairedContact(c: ContactRecord, peerIdentity: ByteArray, session: SecretBuffer, sendCounter: Long, recvCounter: Long): Long {
        try {
            require(c.state == ContactState.ACTIVE && sendCounter > 0 && recvCounter > 0)
            db.beginTransaction()
            try {
                val id = insertContact(c)
                createSession(id, peerIdentity, session)
                db.execSQL("UPDATE contacts SET send_counter = ?, recv_counter = ? WHERE id = ?", arrayOf<Any>(sendCounter, recvCounter, id))
                db.setTransactionSuccessful()
                return id
            } finally {
                db.endTransaction()
            }
        } finally {
            c.wipe()
            session.wipe()
        }
    }

    /**
     * E6/F6: the contact pseudonym (1–16 characters A–Z, 0–9, ASCII). [name] is always wiped.
     * @throws IllegalArgumentException wrong format; IllegalStateException no such contact.
     */
    // SECURITY-REVIEW: the name only in a SecretBuffer and SQLCipher, never in a String (rule 10).
    fun setPseudonym(contactId: Long, name: SecretBuffer) {
        try {
            name.withBytes { n ->
                require(Pseudonym.isValid(n))
                val exists = db.rawQuery("SELECT 1 FROM contacts WHERE id = ?", contactId).use { it.moveToFirst() }
                check(exists) { "no such contact" }
                db.execSQL("UPDATE contacts SET pseudonym = ? WHERE id = ?", arrayOf<Any>(n, contactId))
            }
        } finally {
            name.wipe()
        }
    }

    /** The pseudonym or null ("Unnamed"). The caller wipes it. */
    fun loadPseudonym(contactId: Long): SecretBuffer? =
        db.rawQuery("SELECT pseudonym FROM contacts WHERE id = ? AND pseudonym IS NOT NULL", contactId).use { c ->
            if (c.moveToFirst()) SecretBuffer.takeOwnership(c.getBlob(0)) else null
        }

    /** After pairing M3: the pinned identity and the first session state. Never replaces an existing one. */
    fun createSession(contactId: Long, peerIdentity: ByteArray, session: SecretBuffer) {
        try {
            db.beginTransaction()
            try {
                val exists = db.rawQuery("SELECT 1 FROM signal_sessions WHERE contact_id = ?", contactId).use { it.moveToFirst() }
                check(!exists) { "session already exists" }
                session.withBytes { s ->
                    db.execSQL(
                        "INSERT INTO signal_sessions(contact_id, peer_identity, session, version) VALUES (?, ?, ?, 0)",
                        arrayOf<Any>(contactId, peerIdentity, s),
                    )
                }
                db.setTransactionSuccessful()
            } finally {
                db.endTransaction()
            }
        } finally {
            session.wipe()
        }
    }

    fun loadSession(contactId: Long): SignalSessionRow? =
        db.rawQuery("SELECT peer_identity, session, version FROM signal_sessions WHERE contact_id = ?", contactId).use { c ->
            if (c.moveToFirst()) SignalSessionRow(c.getBlob(0), SecretBuffer.takeOwnership(c.getBlob(1)), c.getLong(2)) else null
        }

    /**
     * After encryption: the new state is stored only if the version is the same as when loaded.
     * The ciphertext goes to the outgoing queue only after this succeeds (review 04, 2.6).
     * A stale version = [StaleSessionException]: the ciphertext must not be sent.
     */
    // SECURITY-REVIEW: compare-and-swap prevents using the same chain key for two messages.
    fun commitSession(contactId: Long, expectedVersion: Long, newSession: SecretBuffer) {
        try {
            db.beginTransaction()
            try {
                swapSession(contactId, expectedVersion, newSession)
                db.setTransactionSuccessful()
            } finally {
                db.endTransaction()
            }
        } finally {
            newSession.wipe()
        }
    }

    /**
     * After decryption (review 04, 2.6): the new session state, counter, message and ciphertext identifier
     * in the same transaction before acknowledging. A counter that does not grow = [ReplayException], a stale
     * session = [StaleSessionException]; in neither case is anything stored.
     * Returns the message id, or 0 for a control frame. The session and the body are always wiped.
     */
    // SECURITY-REVIEW: replay protection and the session compare-and-swap in the same transaction.
    fun commitReceived(contactId: Long, expectedVersion: Long, newSession: SecretBuffer, frame: InboundFrame, now: Long): Long {
        try {
            require(frame.counter > 0) { "counter" }
            db.beginTransaction()
            try {
                swapSession(contactId, expectedVersion, newSession)
                val advanced = db.compileStatement("UPDATE contacts SET recv_counter = ? WHERE id = ? AND recv_counter < ?").use { st ->
                    st.bindLong(1, frame.counter)
                    st.bindLong(2, contactId)
                    st.bindLong(3, frame.counter)
                    st.executeUpdateDelete()
                }
                if (advanced != 1) throw ReplayException()
                db.execSQL(
                    "INSERT OR REPLACE INTO received_digests(contact_id, digest, counter, expires_at) VALUES (?, ?, ?, ?)",
                    arrayOf<Any>(contactId, frame.digest, frame.counter, Ttl.expiresAt(now, Ttl.MAX_MILLIS)),
                )
                var id = 0L
                val body = frame.body
                if (body != null && isDeletedCounter(contactId, frame.counter)) {
                    // SECURITY-REVIEW: V5: the sender already deleted it; the body is not stored (the page is not recorded).
                    id = REJECTED_DELETED
                } else if (body != null && frame.kind == MessageKind.TEXT) {
                    // A40: a text message does not use a pad, and the pad mode lock does not apply to it (T7).
                    require(body.size == TEXT_STORED) { "text size" }
                    id = insertRow(contactId, Direction.RECEIVED, frame.retention!!, now, body, false, MessageKind.TEXT, frame.counter)
                } else if (body != null && padLock(contactId) != null) {
                    // SECURITY-REVIEW: A39/L3. When locked, a pad message is not stored and its page is not recorded; the session and
                    // the counter advance (replay is blocked), and the receiver gets a notice.
                    id = REJECTED_PAD_LOCKED
                } else if (body != null) {
                    val page = pageNumber(body)
                    // F5: a page outside the incoming pad (or no pad recorded) = the same warning.
                    val inPad = loadPad(contactId, Direction.RECEIVED)?.let { page in it } ?: false
                    val reused = !usePage(contactId, Direction.RECEIVED, page) || !inPad
                    id = insertRow(contactId, Direction.RECEIVED, frame.retention!!, now, body, reused, MessageKind.PAD, frame.counter)
                    loadPad(contactId, Direction.RECEIVED)?.let { db.execSQL("UPDATE messages SET pad_id = ? WHERE id = ?", arrayOf<Any>(it.padId, id)) }
                }
                frame.part?.let { storePart(contactId, it, now) }
                db.setTransactionSuccessful()
                return id
            } finally {
                db.endTransaction()
            }
        } finally {
            newSession.wipe()
            frame.body?.wipe()
        }
    }

    /** The next outgoing counter, stored before use. A gap appears if encryption fails. */
    fun nextSendCounter(contactId: Long): Long {
        db.beginTransaction()
        try {
            db.execSQL("UPDATE contacts SET send_counter = send_counter + 1 WHERE id = ?", arrayOf<Any>(contactId))
            val c = db.rawQuery("SELECT send_counter FROM contacts WHERE id = ?", contactId).use { c ->
                check(c.moveToFirst()) { "no such contact" }
                c.getLong(0)
            }
            db.setTransactionSuccessful()
            return c
        } finally {
            db.endTransaction()
        }
    }

    /**
     * After encryption, before sending (2.6, E8): the new session state, own copy of the message, the used page and
     * the ciphertext as outgoing until ACK, all in the same transaction. Page already used =
     * [PageReusedException]; stale session = [StaleSessionException]. The session and the body are wiped.
     */
    // SECURITY-REVIEW: the ciphertext is not given to `:tor` before this succeeds (no chain key reuse).
    fun commitSentMessage(
        contactId: Long,
        expectedVersion: Long,
        newSession: SecretBuffer,
        counter: Long,
        ciphertext: ByteArray,
        body: SecretBuffer,
        retention: Retention,
        now: Long,
        kind: MessageKind = MessageKind.PAD,
    ): Long {
        try {
            db.beginTransaction()
            try {
                swapSession(contactId, expectedVersion, newSession)
                // SECURITY-REVIEW: A39/F5 apply only to pad messages; a text message (A40) uses no pad.
                if (kind == MessageKind.PAD) {
                    if (padLock(contactId) != null) throw PadLockedException()
                    if (!isPageAllowed(contactId, pageNumber(body))) throw PageOutOfRangeException()
                    if (!usePage(contactId, Direction.SENT, pageNumber(body))) throw PageReusedException()
                } else {
                    require(body.size == TEXT_STORED) { "text size" }
                }
                val id = insertRow(contactId, Direction.SENT, retention, now, body, pageReused = false, kind = kind, counter = counter)
                db.execSQL(
                    "INSERT INTO outbox(contact_id, counter, message_id, ciphertext) VALUES (?, ?, ?, ?)",
                    arrayOf<Any>(contactId, counter, id, ciphertext),
                )
                db.setTransactionSuccessful()
                return id
            } finally {
                db.endTransaction()
            }
        } finally {
            newSession.wipe()
            body.wipe()
        }
    }

    /**
     * A32: a chunk of a signed message to the outgoing queue in the same transaction as the session. Resent
     * at unlocks until ACK (E8); expires in 30 days.
     */
    fun commitSentPart(contactId: Long, expectedVersion: Long, newSession: SecretBuffer, counter: Long, ciphertext: ByteArray, now: Long) {
        try {
            db.beginTransaction()
            try {
                swapSession(contactId, expectedVersion, newSession)
                db.execSQL(
                    "INSERT INTO outbox(contact_id, counter, message_id, ciphertext, expires_at) VALUES (?, ?, 0, ?, ?)",
                    arrayOf<Any>(contactId, counter, ciphertext, Ttl.expiresAt(now, Ttl.MAX_MILLIS)),
                )
                db.setTransactionSuccessful()
            } finally {
                db.endTransaction()
            }
        } finally {
            newSession.wipe()
        }
    }

    /**
     * A32 (rules as in `PartAssembler`): one unfinished message per contact; chunks in order;
     * a contradictory count or order rejects the whole message; a new message only with msg_id > previous
     * (unsigned) and index 0, in which case the unfinished one is rejected. msg_id is recorded from the first chunk.
     */
    // SECURITY-REVIEW: replay protection (last_msg_id) in the same transaction as the session; at most 16 chunks (A36).
    private fun storePart(contactId: Long, part: ByteArray, now: Long) {
        val b = java.nio.ByteBuffer.wrap(part)
        val msgId = b.long
        val index = part[8].toInt() and 0xFF
        val count = part[9].toInt() and 0xFF
        db.execSQL("DELETE FROM signed_parts WHERE contact_id = ? AND expires_at <= ?", arrayOf<Any>(contactId, now))
        val (cur, curCount, stored) = db.rawQuery(
            "SELECT msg_id, count, COUNT(*) FROM signed_parts WHERE contact_id = ? GROUP BY msg_id, count", contactId,
        ).use { c ->
            if (!c.moveToFirst()) Triple(0L, 0, 0) else if (c.count != 1) Triple(-1L, 0, 0) else Triple(c.getLong(0), c.getInt(1), c.getInt(2))
        }
        fun reject() = db.execSQL("DELETE FROM signed_parts WHERE contact_id = ?", arrayOf<Any>(contactId))
        // A36/H1: at most 16 at frame level (HANDSHAKE); the inner type limit is checked on assembly (SignedParser).
        if (count !in 2..16 || index >= count) return reject()
        if (stored > 0 && msgId == cur) {
            if (count != curCount || index != stored) return reject()
        } else {
            if (java.lang.Long.compareUnsigned(msgId, loadLastMsgId(contactId)) <= 0 || index != 0) {
                if (stored > 0 && cur != msgId) reject()
                return
            }
            reject() // a newer one replaces the unfinished one
            saveLastMsgId(contactId, msgId)
        }
        db.execSQL(
            "INSERT INTO signed_parts(contact_id, msg_id, idx, count, data, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
            arrayOf<Any>(contactId, msgId, index, count, part, Ttl.expiresAt(now, Ttl.MAX_MILLIS)),
        )
    }

    /** A32: the chunks of a finished message in order, or null. The caller deletes them after processing. */
    fun completedSigned(contactId: Long): List<ByteArray>? {
        val rows = db.rawQuery("SELECT count, data FROM signed_parts WHERE contact_id = ? ORDER BY idx", contactId).use { c ->
            buildList { while (c.moveToNext()) add(c.getInt(0) to c.getBlob(1)) }
        }
        if (rows.isEmpty() || rows.size != rows[0].first) {
            rows.forEach { it.second.fill(0) }
            return null
        }
        return rows.map { it.second }
    }

    fun deleteSignedParts(contactId: Long) {
        db.execSQL("DELETE FROM signed_parts WHERE contact_id = ?", arrayOf<Any>(contactId))
        checkpoint()
    }

    /** After encrypting a control frame (ACK): only the session state. ACKs are not acknowledged or kept (E8). */
    fun commitSentControl(contactId: Long, expectedVersion: Long, newSession: SecretBuffer) = commitSession(contactId, expectedVersion, newSession)

    /**
     * F5: pad for [direction] (SENT = outgoing, RECEIVED = incoming). A39/L4: the identifier must not be any
     * earlier pad of the contact; recording the same current pad again changes nothing (the counter stays).
     */
    // SECURITY-REVIEW: sending is blocked without an outgoing pad or outside its range (commitSentMessage).
    fun setPad(contactId: Long, direction: Direction, pad: Pad, now: Long = 0L) {
        val exists = db.rawQuery("SELECT 1 FROM contacts WHERE id = ?", contactId).use { it.moveToFirst() }
        check(exists) { "no such contact" }
        val current = loadPad(contactId, direction)
        if (current != null && current.padId == pad.padId && current.firstPage == pad.firstPage && current.lastPage == pad.lastPage) return
        check(current?.padId == pad.padId || !isPadIdUsed(contactId, pad.padId)) { "pad identifier already used" }
        db.beginTransaction()
        try {
            db.execSQL(
                "INSERT OR REPLACE INTO pads(contact_id, direction, pad_id, first_page, last_page, recorded_at, check_failed) VALUES (?, ?, ?, ?, ?, ?, " +
                    "COALESCE((SELECT check_failed FROM pads WHERE contact_id = ? AND direction = ? AND pad_id = ?), 0))",
                arrayOf<Any>(contactId, direction.code.toInt(), pad.padId, pad.firstPage, pad.lastPage, now, contactId, direction.code.toInt(), pad.padId),
            )
            db.execSQL("INSERT OR IGNORE INTO pad_history(contact_id, pad_id) VALUES (?, ?)", arrayOf<Any>(contactId, pad.padId))
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
    }

    fun loadPad(contactId: Long, direction: Direction): Pad? =
        db.rawQuery(
            "SELECT pad_id, first_page, last_page FROM pads WHERE contact_id = ? AND direction = ?",
            contactId, direction.code.toLong(),
        ).use { c -> if (c.moveToFirst()) Pad(c.getInt(0), c.getInt(1), c.getInt(2)) else null }

    /** A39/L4: [padId] has been this contact's pad in either direction. */
    fun isPadIdUsed(contactId: Long, padId: Int): Boolean =
        db.rawQuery("SELECT 1 FROM pad_history WHERE contact_id = ? AND pad_id = ?", contactId, padId).use { it.moveToFirst() }

    /**
     * A39/L4: new pads in both directions (recorded in person on both devices). False if either
     * identifier was used before or they are the same. Removes the lock; the counters start from zero.
     */
    // SECURITY-REVIEW: the only way to remove the pad mode lock.
    fun replacePads(contactId: Long, sent: Pad, received: Pad, now: Long = 0L): Boolean {
        if (sent.padId == received.padId || isPadIdUsed(contactId, sent.padId) || isPadIdUsed(contactId, received.padId)) return false
        db.beginTransaction()
        try {
            setPad(contactId, Direction.SENT, sent, now)
            setPad(contactId, Direction.RECEIVED, received, now)
            db.execSQL("UPDATE contacts SET pad_lock = 0 WHERE id = ?", arrayOf<Any>(contactId))
            db.setTransactionSuccessful()
            return true
        } finally {
            db.endTransaction()
        }
    }

    /** A41/M4: both pads recorded and the older is at least 30 days old (reminder "New pads"). */
    fun padsDue(contactId: Long, now: Long): Boolean =
        db.rawQuery(
            "SELECT COUNT(*), MIN(recorded_at) FROM pads WHERE contact_id = ?",
            contactId,
        ).use { c -> c.moveToFirst() && c.getInt(0) == 2 && now - c.getLong(1) >= PAD_RENEW_MILLIS }

    /** A39/L3: reason for the lock, null = not locked. */
    fun padLock(contactId: Long): PadLock? =
        db.rawQuery("SELECT pad_lock FROM contacts WHERE id = ?", contactId).use { c ->
            if (c.moveToFirst()) PadLock.ofCode(c.getInt(0)) else null
        }

    /** A39/L3: locks pad mode; the first reason is kept. */
    fun setPadLock(contactId: Long, lock: PadLock) {
        db.execSQL("UPDATE contacts SET pad_lock = ? WHERE id = ? AND pad_lock = 0", arrayOf<Any>(lock.code, contactId))
    }

    /**
     * A39/L2: the user marked a received message "Check failed". Returns the new rejection count of the incoming pad
     * or null (not a received message, already marked, received with an earlier pad). The second rejection locks.
     */
    fun markCheckFailed(contactId: Long, messageId: Long): Int? {
        db.beginTransaction()
        try {
            val marked = db.compileStatement(
                "UPDATE messages SET check_failed = 1 WHERE id = ? AND conversation_id = ? AND direction = ? AND check_failed = 0 " +
                    "AND pad_id = (SELECT pad_id FROM pads WHERE contact_id = ? AND direction = ?)",
            ).use { st ->
                st.bindLong(1, messageId)
                st.bindLong(2, contactId)
                st.bindLong(3, Direction.RECEIVED.code.toLong())
                st.bindLong(4, contactId)
                st.bindLong(5, Direction.RECEIVED.code.toLong())
                st.executeUpdateDelete()
            }
            if (marked != 1) return null
            val n = countCheckFailure(contactId, Direction.RECEIVED) ?: return null
            db.setTransactionSuccessful()
            return n
        } finally {
            db.endTransaction()
        }
    }

    /** A39/L2: the peer's STATUS 0x09 about the outgoing pad. Returns the new count (0 = no pad). */
    fun peerCheckFailed(contactId: Long): Int {
        db.beginTransaction()
        try {
            val n = countCheckFailure(contactId, Direction.SENT) ?: 0
            db.setTransactionSuccessful()
            return n
        } finally {
            db.endTransaction()
        }
    }

    private fun countCheckFailure(contactId: Long, direction: Direction): Int? {
        db.execSQL(
            "UPDATE pads SET check_failed = check_failed + 1 WHERE contact_id = ? AND direction = ?",
            arrayOf<Any>(contactId, direction.code.toInt()),
        )
        val n = db.rawQuery("SELECT check_failed FROM pads WHERE contact_id = ? AND direction = ?", contactId, direction.code.toInt())
            .use { c -> if (c.moveToFirst()) c.getInt(0) else null } ?: return null
        if (n >= CHECK_FAILED_LOCK) setPadLock(contactId, PadLock.CHECK_FAILED)
        return n
    }

    /** A39/L4: the last page in either direction is used (or the pad is missing). */
    fun padsExhausted(contactId: Long): Boolean = Direction.entries.any { d ->
        val pad = loadPad(contactId, d) ?: return@any true
        isPageUsed(contactId, d, pad.lastPage)
    }

    /** F5: outgoing pad recorded and [page] within its range. */
    fun isPageAllowed(contactId: Long, page: Int): Boolean = loadPad(contactId, Direction.SENT)?.let { page in it } ?: false

    /** The page is used in the direction's current pad (A39/L4: per pad; without a pad the identifier is -1). */
    fun isPageUsed(contactId: Long, direction: Direction, page: Int): Boolean =
        db.rawQuery(
            "SELECT 1 FROM pad_pages WHERE contact_id = ? AND direction = ? AND page = ? AND " +
                "pad_id = COALESCE((SELECT pad_id FROM pads WHERE contact_id = ? AND direction = ?), -1)",
            contactId, direction.code.toInt(), page, contactId, direction.code.toInt(),
        ).use { it.moveToFirst() }

    /** Records the page in the current pad; false if it was already used. */
    private fun usePage(contactId: Long, direction: Direction, page: Int): Boolean {
        if (isPageUsed(contactId, direction, page)) return false
        db.execSQL(
            "INSERT INTO pad_pages(contact_id, direction, pad_id, page) VALUES (?, ?, " +
                "COALESCE((SELECT pad_id FROM pads WHERE contact_id = ? AND direction = ?), -1), ?)",
            arrayOf<Any>(contactId, direction.code.toInt(), contactId, direction.code.toInt(), page),
        )
        return true
    }

    /** Unacknowledged outgoing ones by counter (E8). Given to `:tor` again on unlock. */
    fun pendingOutbox(contactId: Long): List<OutboxEntry> =
        db.rawQuery("SELECT counter, ciphertext FROM outbox WHERE contact_id = ? ORDER BY counter", contactId).use { c ->
            buildList { while (c.moveToNext()) add(OutboxEntry(c.getLong(0), c.getBlob(1))) }
        }

    /** The peer's ACK (A23/P1): removes the outgoing one and marks the message delivered. False if it was not waiting. */
    fun acknowledge(contactId: Long, counter: Long): Boolean {
        db.beginTransaction()
        try {
            val msg = db.rawQuery("SELECT message_id FROM outbox WHERE contact_id = ? AND counter = ?", contactId, counter)
                .use { c -> if (c.moveToFirst()) c.getLong(0) else null } ?: return false
            db.execSQL("DELETE FROM outbox WHERE contact_id = ? AND counter = ?", arrayOf<Any>(contactId, counter))
            db.execSQL("UPDATE messages SET delivered = 1 WHERE id = ?", arrayOf<Any>(msg))
            db.setTransactionSuccessful()
            return true
        } finally {
            db.endTransaction()
        }
    }

    /** An already decrypted ciphertext (libsignal DUPLICATE): its counter, so the ACK can be sent again (E8). */
    fun ackCounterFor(contactId: Long, digest: ByteArray): Long? =
        db.rawQuery("SELECT counter FROM received_digests WHERE contact_id = ? AND digest = ?", contactId, digest)
            .use { c -> if (c.moveToFirst()) c.getLong(0) else null }

    /** The latest msg_id of the SIGNED_PART assembler: replay is blocked also after a restart. */
    // --- A36: handshake state (review 08 section 3) ---

    /** Active contacts whose next handshake is due (no row = right after pairing). */
    fun handshakesDue(now: Long): List<Long> = db.rawQuery(
        "SELECT c.id FROM contacts c LEFT JOIN handshakes h ON h.contact_id = c.id " +
            "WHERE c.state = ? AND c.role IN (1, 2) AND (h.contact_id IS NULL OR h.next_at <= ?)",
        ContactState.ACTIVE.code, now,
    ).use { c -> buildList { while (c.moveToNext()) add(c.getLong(0)) } }

    private fun ensureHandshakeRow(contactId: Long) =
        db.execSQL("INSERT OR IGNORE INTO handshakes(contact_id) VALUES (?)", arrayOf<Any>(contactId))

    /** The initiator's new challenge replaces the previous one; next handshake at [nextAt]. */
    fun beginHandshake(contactId: Long, challenge: ByteArray, now: Long, nextAt: Long) {
        ensureHandshakeRow(contactId)
        db.execSQL(
            "UPDATE handshakes SET init_challenge = ?, init_at = ?, next_at = ? WHERE contact_id = ?",
            arrayOf<Any>(challenge, now, nextAt, contactId),
        )
    }

    /** The initiator's pending challenge, if it is at most [maxAgeMs] old. */
    fun pendingInitChallenge(contactId: Long, now: Long, maxAgeMs: Long): ByteArray? =
        db.rawQuery("SELECT init_challenge, init_at FROM handshakes WHERE contact_id = ?", contactId).use { c ->
            if (!c.moveToFirst() || c.isNull(0)) null else {
                val at = c.getLong(1)
                if (now < at || now - at > maxAgeMs) null else c.getBlob(0)
            }
        }

    fun clearInitChallenge(contactId: Long) =
        db.execSQL("UPDATE handshakes SET init_challenge = NULL WHERE contact_id = ?", arrayOf<Any>(contactId))

    /** Time of the responder's previous response (0 = never); limits key creation. */
    fun lastResponseAt(contactId: Long): Long =
        db.rawQuery("SELECT resp_at FROM handshakes WHERE contact_id = ?", contactId).use { c -> if (c.moveToFirst()) c.getLong(0) else 0L }

    /** Responder: the received challenge and the own challenge wait for step 3. */
    fun saveResponderChallenges(contactId: Long, peer: ByteArray, own: ByteArray, now: Long) {
        ensureHandshakeRow(contactId)
        db.execSQL(
            "UPDATE handshakes SET resp_peer = ?, resp_own = ?, resp_at = ? WHERE contact_id = ?",
            arrayOf<Any>(peer, own, now, contactId),
        )
    }

    /** (received, own), if at most [maxAgeMs] old. */
    fun pendingResponderChallenges(contactId: Long, now: Long, maxAgeMs: Long): Pair<ByteArray, ByteArray>? =
        db.rawQuery("SELECT resp_peer, resp_own, resp_at FROM handshakes WHERE contact_id = ?", contactId).use { c ->
            if (!c.moveToFirst() || c.isNull(0) || c.isNull(1)) null else {
                val at = c.getLong(2)
                if (now < at || now - at > maxAgeMs) null else c.getBlob(0) to c.getBlob(1)
            }
        }

    fun clearResponderChallenges(contactId: Long) =
        db.execSQL("UPDATE handshakes SET resp_peer = NULL, resp_own = NULL WHERE contact_id = ?", arrayOf<Any>(contactId))

    fun loadLastMsgId(contactId: Long): Long =
        db.rawQuery("SELECT last_msg_id FROM contacts WHERE id = ?", contactId).use { c -> if (c.moveToFirst()) c.getLong(0) else 0L }

    fun saveLastMsgId(contactId: Long, msgId: Long) {
        db.execSQL("UPDATE contacts SET last_msg_id = ? WHERE id = ?", arrayOf<Any>(msgId, contactId))
    }

    private fun swapSession(contactId: Long, expectedVersion: Long, newSession: SecretBuffer) {
        val changed = newSession.withBytes { s ->
            db.compileStatement("UPDATE signal_sessions SET session = ?, version = version + 1 WHERE contact_id = ? AND version = ?").use { st ->
                st.bindBlob(1, s)
                st.bindLong(2, contactId)
                st.bindLong(3, expectedVersion)
                st.executeUpdateDelete()
            }
        }
        if (changed != 1) throw StaleSessionException()
    }

    /** Deletes the contact, its session, the conversation and all bookkeeping. */
    // SECURITY-REVIEW: secure_delete + WAL checkpoint also for contacts and the session state.
    fun deleteContact(id: Long) = deleteContact(id, emptyList())

    /**
     * Contact failure (A36, review 08 section 4): block entry ([blockDigests]: SHA-256(K_dev) and
     * SHA-256(Ed25519 ‖ ML-DSA-87)) and complete deletion of the contact in the same transaction.
     */
    // SECURITY-REVIEW: nothing but the digests stays in the block entry; everything else is deleted.
    fun blockAndDeleteContact(id: Long, blockDigests: List<ByteArray>) {
        require(blockDigests.size == 2 && blockDigests.all { it.size == 32 })
        deleteContact(id, blockDigests)
    }

    /** Is any of the digests blocked (pairing is rejected, A36). */
    fun isBlocked(digests: List<ByteArray>): Boolean = digests.any { d ->
        db.rawQuery("SELECT 1 FROM blocked WHERE digest = ?", d).use { it.moveToFirst() }
    }

    private fun deleteContact(id: Long, blockDigests: List<ByteArray>) {
        db.beginTransaction()
        try {
            for (d in blockDigests) db.execSQL("INSERT OR IGNORE INTO blocked(digest) VALUES (?)", arrayOf<Any>(d))
            db.execSQL("DELETE FROM message_keys WHERE message_id IN (SELECT id FROM messages WHERE conversation_id = ?)", arrayOf<Any>(id))
            db.execSQL("DELETE FROM messages WHERE conversation_id = ?", arrayOf<Any>(id))
            db.execSQL("DELETE FROM outbox WHERE contact_id = ?", arrayOf<Any>(id))
            db.execSQL("DELETE FROM pad_pages WHERE contact_id = ?", arrayOf<Any>(id))
            db.execSQL("DELETE FROM pad_history WHERE contact_id = ?", arrayOf<Any>(id))
            db.execSQL("DELETE FROM pads WHERE contact_id = ?", arrayOf<Any>(id))
            db.execSQL("DELETE FROM signed_parts WHERE contact_id = ?", arrayOf<Any>(id))
            db.execSQL("DELETE FROM received_digests WHERE contact_id = ?", arrayOf<Any>(id))
            db.execSQL("DELETE FROM signal_sessions WHERE contact_id = ?", arrayOf<Any>(id))
            db.execSQL("DELETE FROM handshakes WHERE contact_id = ?", arrayOf<Any>(id))
            db.execSQL("DELETE FROM contacts WHERE id = ?", arrayOf<Any>(id))
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
        checkpoint()
    }

    /**
     * Stores a message. Returns a random id (not a running number, which would reveal the count).
     * E4: the timer of a sent message starts now; a received one is unread, and it expires only from reading
     * (at most 30 days from receipt).
     */
    fun insert(conversationId: Long, direction: Direction, retention: Retention, now: Long, body: SecretBuffer): Long =
        insertRow(conversationId, direction, retention, now, body, pageReused = false)

    private fun insertRow(
        conversationId: Long,
        direction: Direction,
        retention: Retention,
        now: Long,
        body: SecretBuffer,
        pageReused: Boolean,
        kind: MessageKind = MessageKind.PAD,
        counter: Long? = null,
    ): Long {
        val ttl = minOf(retention.maxMillis, Ttl.SEND_MAX_MILLIS) // A40: at most 7 days
        val unread = direction == Direction.RECEIVED
        // SECURITY-REVIEW: unread at most 30 days from receipt (rule 8, A29/E4).
        val expiresAt = Ttl.expiresAt(now, if (unread) Ttl.MAX_MILLIS else ttl)
        while (true) {
            val id = random.nextLong() and Long.MAX_VALUE
            if (id == 0L) continue
            val meta = MessageMeta(id, conversationId, direction, expiresAt)
            val sealed = MessageSeal.seal(random, meta, body, kind)
            try {
                // Check before the transaction: aborting a nested transaction (commitReceived)
                // would also roll back the outer transaction.
                val exists = db.rawQuery("SELECT 1 FROM messages WHERE id = ?", id).use { it.moveToFirst() }
                if (exists) continue
                db.beginTransaction()
                try {
                    db.execSQL(
                        "INSERT INTO messages(id, conversation_id, direction, expires_at, delete_on_read, ciphertext, " +
                            "ttl_millis, read_at, delivered, page_reused, kind, counter, seq) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, " +
                            "(SELECT COALESCE(MAX(seq), 0) + 1 FROM messages))",
                        arrayOf<Any>(
                            id, conversationId, direction.code.toInt(), expiresAt, if (retention.deleteOnRead) 1 else 0,
                            sealed.ciphertext, ttl, if (unread) 0L else maxOf(now, 1L), if (pageReused) 1 else 0, kind.code,
                            counter ?: 0L,
                        ),
                    )
                    sealed.key.withBytes { k ->
                        db.execSQL("INSERT INTO message_keys(message_id, key) VALUES (?, ?)", arrayOf<Any>(id, k))
                    }
                    db.setTransactionSuccessful()
                    return id
                } finally {
                    db.endTransaction()
                }
            } finally {
                sealed.key.wipe()
            }
        }
    }

    /**
     * Reads a message. An expired message is deleted and never returned. An "on reading" message is deleted right
     * after reading. A modified or moved row = [CryptoException].
     * E4: the first read of an unread received message starts the timer: the row is encrypted with a new
     * key with the new expiry (bound by the AAD) and the read time is stored at once.
     */
    // SECURITY-REVIEW: the new expiry never exceeds the old one (30 days from receipt).
    fun read(id: Long, now: Long): StoredMessage? {
        val row = db.rawQuery(
            "SELECT m.conversation_id, m.direction, m.expires_at, m.delete_on_read, m.ciphertext, k.key, " +
                "m.ttl_millis, m.read_at, m.delivered, m.page_reused, m.check_failed, m.kind " +
                "FROM messages m JOIN message_keys k ON k.message_id = m.id WHERE m.id = ?",
            id,
        ).use { c -> if (c.moveToFirst()) Row.from(c) else null } ?: return null
        val key = SecretBuffer.takeOwnership(row.key)
        try {
            val direction = Direction.entries.firstOrNull { it.code.toInt() == row.direction }
                ?: throw CryptoException(CryptoException.Reason.FAILURE)
            val meta = MessageMeta(id, row.conversationId, direction, row.expiresAt)
            if (Ttl.isExpired(row.expiresAt, now)) {
                delete("id = ?", id)
                return null
            }
            val body = MessageSeal.open(key, meta, row.ciphertext, MessageKind.ofCode(row.kind))
            // SECURITY-REVIEW: A40/T4: an "on reading" received message is removed READ_GRACE_MILLIS after it is first viewed
            // (the new expiry is sealed into the AAD, never later than before). The sender's copy and the
            // outgoing queue stay until ACK and the retention time (E8).
            if (row.readAt != 0L) return StoredMessage(meta, row.deleteOnRead, body, row.pageReused, row.delivered, row.checkFailed, MessageKind.ofCode(row.kind))
            val grace = row.deleteOnRead && direction == Direction.RECEIVED
            val newMeta = meta.copy(
                expiresAt = minOf(row.expiresAt, Ttl.expiresAt(now, if (grace) Ttl.READ_GRACE_MILLIS else row.ttlMillis)),
            )
            val sealed = try {
                MessageSeal.seal(random, newMeta, body, MessageKind.ofCode(row.kind))
            } catch (e: IllegalArgumentException) {
                body.wipe()
                throw e
            }
            try {
                db.beginTransaction()
                try {
                    db.execSQL(
                        "UPDATE messages SET expires_at = ?, ciphertext = ?, read_at = ? WHERE id = ?",
                        arrayOf<Any>(newMeta.expiresAt, sealed.ciphertext, maxOf(now, 1L), id),
                    )
                    sealed.key.withBytes { k -> db.execSQL("UPDATE message_keys SET key = ? WHERE message_id = ?", arrayOf<Any>(k, id)) }
                    db.setTransactionSuccessful()
                } finally {
                    db.endTransaction()
                }
            } finally {
                sealed.key.wipe()
            }
            checkpoint()
            return StoredMessage(newMeta, row.deleteOnRead, body, row.pageReused, row.delivered, row.checkFailed, MessageKind.ofCode(row.kind))
        } finally {
            key.wipe()
        }
    }

    /** Message ids in the conversation (not expired ones). */
    /** A40/V3: conversation headers from oldest to newest without decryption (the timer does not start). */
    fun headers(conversationId: Long, now: Long): List<MessageHeader> =
        db.rawQuery(
            "SELECT id, direction, kind, delivered, page_reused, delete_on_read, check_failed, read_at FROM messages " +
                "WHERE conversation_id = ? AND expires_at > ? ORDER BY seq",
            conversationId, now,
        ).use { c ->
            buildList {
                while (c.moveToNext()) {
                    add(
                        MessageHeader(
                            c.getLong(0), c.getInt(1) == Direction.SENT.code.toInt(), MessageKind.ofCode(c.getInt(2)),
                            c.getInt(3) == 1, c.getInt(4) == 1, c.getInt(5) == 1, c.getInt(6) == 1, c.getLong(7) != 0L,
                        ),
                    )
                }
            }
        }

    /** The conversation of a message (view check: the viewed message belongs to the open conversation); null = none. */
    fun conversationOf(messageId: Long): Long? =
        db.rawQuery("SELECT conversation_id FROM messages WHERE id = ?", messageId).use { c -> if (c.moveToFirst()) c.getLong(0) else null }

    fun ids(conversationId: Long, now: Long): List<Long> =
        db.rawQuery(
            "SELECT id FROM messages WHERE conversation_id = ? AND expires_at > ? ORDER BY seq",
            conversationId, now,
        ).use { c -> buildList { while (c.moveToNext()) add(c.getLong(0)) } }

    /**
     * Deletes expired ones (start, unlock, every minute). The outgoing entries of deleted messages
     * end (E8) and old ciphertext identifiers are removed. Returns the number of deleted messages.
     */
    fun deleteExpired(now: Long): Int {
        val digests = db.delete("received_digests", "expires_at <= ?", arrayOf<Any>(now)) +
            db.delete("signed_parts", "expires_at <= ?", arrayOf<Any>(now)) +
            db.delete("deleted_counters", "expires_at <= ?", arrayOf<Any>(now)) +
            db.delete("outbox", "message_id = 0 AND expires_at <= ?", arrayOf<Any>(now))
        val count = delete("expires_at <= ?", now)
        if (digests > 0 && count == 0) checkpoint()
        return count
    }

    /** A40/V5: counter of one's own sent message (DELETE_MESSAGE); null = not sent or already deleted. */
    fun sentCounter(contactId: Long, messageId: Long): Long? =
        db.rawQuery(
            "SELECT counter FROM messages WHERE id = ? AND conversation_id = ? AND direction = ? AND counter > 0",
            messageId, contactId, Direction.SENT.code.toInt(),
        )
            .use { c -> if (c.moveToFirst()) c.getLong(0) else null }

    /** A40/V5: crypto wipe of a single message (key, row and outgoing queue). False = not this contact's message. */
    fun deleteMessage(contactId: Long, messageId: Long): Boolean {
        val owned = db.rawQuery("SELECT 1 FROM messages WHERE id = ? AND conversation_id = ?", messageId, contactId).use { it.moveToFirst() }
        return owned && delete("id = ?", messageId) == 1
    }

    /**
     * A40/V5: the sender deleted their message. A received one is crypto-wiped; if it has not arrived yet, an entry blocks
     * storing it when it arrives later (at most 30 days). Returns true if the message was in the database.
     */
    // SECURITY-REVIEW: only messages received from this contact; one's own sent messages cannot be deleted remotely.
    fun deleteReceivedByCounter(contactId: Long, counter: Long, now: Long): Boolean {
        require(counter > 0)
        val id = receivedMessageId(contactId, counter)
        if (id != null) return delete("id = ?", id) == 1
        db.execSQL(
            "INSERT OR IGNORE INTO deleted_counters(contact_id, counter, expires_at) VALUES (?, ?, ?)",
            arrayOf<Any>(contactId, counter, Ttl.expiresAt(now, Ttl.MAX_MILLIS)),
        )
        return false
    }

    private fun isDeletedCounter(contactId: Long, counter: Long): Boolean =
        db.rawQuery("SELECT 1 FROM deleted_counters WHERE contact_id = ? AND counter = ?", contactId, counter).use { it.moveToFirst() }

    /** A40/V5: the received message whose sender counter is [counter]; null = none (already deleted). */
    fun receivedMessageId(contactId: Long, counter: Long): Long? =
        db.rawQuery(
            "SELECT id FROM messages WHERE conversation_id = ? AND direction = ? AND counter = ? AND counter > 0",
            contactId, Direction.RECEIVED.code.toInt(), counter,
        ).use { c -> if (c.moveToFirst()) c.getLong(0) else null }

    /** Deleting a shared conversation (rule 7). Page bookkeeping stays. */
    fun deleteConversation(conversationId: Long): Int = delete("conversation_id = ?", conversationId)

    private fun delete(where: String, arg: Long): Int {
        var count: Int
        db.beginTransaction()
        try {
            db.execSQL("DELETE FROM message_keys WHERE message_id IN (SELECT id FROM messages WHERE $where)", arrayOf<Any>(arg))
            db.execSQL("DELETE FROM outbox WHERE message_id IN (SELECT id FROM messages WHERE $where)", arrayOf<Any>(arg))
            count = db.delete("messages", where, arrayOf<Any>(arg))
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
        if (count > 0) checkpoint()
        return count
    }

    /** K5: old versions of deleted pages removed from the WAL file. */
    private fun checkpoint() {
        db.rawQuery("PRAGMA wal_checkpoint(TRUNCATE)").use { it.moveToFirst() }
    }

    override fun loadMax(): Long =
        db.rawQuery("SELECT max_millis FROM clock WHERE id = 1").use { it.moveToFirst(); it.getLong(0) }

    override fun saveMax(millis: Long) {
        db.execSQL("UPDATE clock SET max_millis = ? WHERE id = 1 AND max_millis < ?", arrayOf<Any>(millis, millis))
    }

    override fun close() {
        db.close()
        keyBytes.fill(0)
    }

    private class Row(
        val conversationId: Long,
        val direction: Int,
        val expiresAt: Long,
        val deleteOnRead: Boolean,
        val ciphertext: ByteArray,
        val key: ByteArray,
        val ttlMillis: Long,
        val readAt: Long,
        val delivered: Boolean,
        val pageReused: Boolean,
        val checkFailed: Boolean,
        val kind: Int,
    ) {
        companion object {
            fun from(c: Cursor) = Row(
                c.getLong(0), c.getInt(1), c.getLong(2), c.getInt(3) == 1, c.getBlob(4), c.getBlob(5),
                c.getLong(6), c.getLong(7), c.getInt(8) == 1, c.getInt(9) == 1, c.getInt(10) == 1, c.getInt(11),
            )
        }
    }
}
