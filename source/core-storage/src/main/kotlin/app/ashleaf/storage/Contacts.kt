package app.ashleaf.storage

import app.ashleaf.crypto.SecretBuffer

/** Seeds of the own identity (review 02 section 2). Kept only in SQLCipher. */
class IdentitySeeds(val ed: SecretBuffer, val ml: SecretBuffer) {
    fun wipe() {
        ed.wipe()
        ml.wipe()
    }
}

/**
 * Contact state. The codes are stored in the database; they must never be renumbered.
 * PENDING_CONFIRMATION: pairing done, safety number not confirmed. No messaging allowed.
 * ACTIVE: both confirmed the safety number (M4–M5, review 04 3.2).
 */
enum class ContactState(val code: Int) {
    PENDING_CONFIRMATION(1),
    ACTIVE(2),

    /** A37/J5: the peer revoked their identity (REVOCATION). No sending or receiving; the data stays until the user deletes it. */
    REVOKED(3),
}

/**
 * The libsignal session of a contact (review 04, 2.4). [version] grows with every save;
 * saving succeeds only if the version has not changed since loading (2.6).
 */
class SignalSessionRow(val peerIdentity: ByteArray, val session: SecretBuffer, val version: Long)

/** The session state changed after loading: the ciphertext must not be sent and the message must not be stored. */
class StaleSessionException : IllegalStateException("session state is stale")

/**
 * Pairing role (A shows the words, B enters them). Determines the onion key derivation
 * (`PRK_conn` seeds A ‖ B, the letter of the service owner). Codes in the database, no renumbering.
 */
enum class Role(val code: Int, val letter: Char) {
    A(1, 'A'),
    B(2, 'B'),
    ;

    val peer: Role get() = if (this == A) B else A
}

/** There are already [MessageDatabase.MAX_CONTACTS] contacts (the `:tor` limit, TorHostCore.MAX_CONTACTS). */
class ContactLimitException : IllegalStateException("contact limit reached")

/** A36: the peer's K_dev or identity is blocked; the pairing is not stored. */
class BlockedContactException : IllegalStateException("blocked")

/**
 * Contact (review 02 section 6). The public keys and the chain are not secrets;
 * the connection seeds are ([SecretBuffer]). The pseudonym is entered separately.
 */
class ContactRecord(
    val state: ContactState,
    val edPublic: ByteArray,
    val mlPublic: ByteArray,
    val kdevPublic: ByteArray,
    val chain: ByteArray,
    val ownConnSeed: SecretBuffer,
    val peerConnSeed: SecretBuffer,
    val role: Role,
) {
    fun wipe() {
        ownConnSeed.wipe()
        peerConnSeed.wipe()
    }
}

/** E6: pseudonym format. Entered with the app's own keyboard (rule 5). */
object Pseudonym {
    const val MAX = 16

    /** Allowed characters in order: A–Z, then 0–9 (keyboard indices 0–35). */
    const val ALPHABET_SIZE = 36

    fun charAt(index: Int): Byte = if (index < 26) ('A'.code + index).toByte() else ('0'.code + index - 26).toByte()

    fun isValid(n: ByteArray): Boolean =
        n.size in 1..MAX && n.all { it in 'A'.code.toByte()..'Z'.code.toByte() || it in '0'.code.toByte()..'9'.code.toByte() }
}
