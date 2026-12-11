package app.ashleaf.storage

import app.ashleaf.crypto.SecretBuffer
import app.ashleaf.crypto.Sodium
import java.nio.ByteBuffer
import java.security.SecureRandom

/**
 * Pad message body (A29/E3): 23 groups × 5 digits, stored as digit values 0–9
 * (not as text). Group 0 = page number, 1–2 = check groups, 3–22 = content. The phone does not
 * interpret or check the digits (rule 20).
 */
object PadBody {
    const val GROUPS = 23
    const val GROUP_DIGITS = 5
    const val DIGITS = GROUPS * GROUP_DIGITS

    /** Rule 14: everything stored and received is checked. */
    fun requireValid(body: SecretBuffer) {
        require(body.size == DIGITS) { "body length" }
        val ok = body.withBytes { b -> b.all { it in 0..9 } }
        require(ok) { "body contains a value other than a digit 0–9" }
    }
}

/**
 * A40: stored body of a text message: length (2 bytes, 1–600) ‖ 600 character slots, each < 87
 * (also the padding). Fixed size; no UTF-8 and no String.
 */
object TextBody {
    const val MAX = 600
    const val GLYPHS = 87
    const val STORED = 2 + MAX

    fun isValid(b: ByteArray): Boolean {
        if (b.size != STORED) return false
        val n = ((b[0].toInt() and 0xFF) shl 8) or (b[1].toInt() and 0xFF)
        if (n !in 1..MAX) return false
        for (i in 2 until STORED) if ((b[i].toInt() and 0xFF) >= GLYPHS) return false
        return true
    }

    fun requireValid(body: SecretBuffer) = require(body.withBytes { isValid(it) }) { "text body" }
}

enum class Direction(val code: Byte) { SENT(1), RECEIVED(2) }

/** The cleartext fields of the message row, bound to the encryption with AAD. */
data class MessageMeta(val id: Long, val conversationId: Long, val direction: Direction, val expiresAt: Long)

class SealedMessage(val key: SecretBuffer, val ciphertext: ByteArray)

/**
 * Per-message encryption (review 01 K3, A16): every message has its own random key,
 * XChaCha20-Poly1305, AAD = prefix ‖ id ‖ conversation ‖ direction ‖ expiry. The prefix is
 * "ashleaf/v1/msg|" for a pad message and "ashleaf/v1/txt|" for a text message (A40).
 *
 * SECURITY-REVIEW: [CRYPTO] the AAD fields and order; the type is bound to the prefix; the key comes from SecureRandom.
 */
object MessageSeal {
    private val PREFIX = "ashleaf/v1/msg|".toByteArray(Charsets.US_ASCII)
    private val TEXT_PREFIX = "ashleaf/v1/txt|".toByteArray(Charsets.US_ASCII)

    fun associatedData(meta: MessageMeta, kind: MessageKind = MessageKind.PAD): ByteArray {
        val prefix = if (kind == MessageKind.TEXT) TEXT_PREFIX else PREFIX
        return ByteBuffer.allocate(prefix.size + 8 + 8 + 1 + 8)
            .put(prefix)
            .putLong(meta.id)
            .putLong(meta.conversationId)
            .put(meta.direction.code)
            .putLong(meta.expiresAt)
            .array()
    }

    fun seal(random: SecureRandom, meta: MessageMeta, body: SecretBuffer, kind: MessageKind = MessageKind.PAD): SealedMessage {
        if (kind == MessageKind.TEXT) TextBody.requireValid(body) else PadBody.requireValid(body)
        val key = SecretBuffer.allocate(Sodium.AEAD_KEY_BYTES)
        key.withBytes { random.nextBytes(it) }
        val ct = body.withBytes { b -> Sodium.aeadEncrypt(key, associatedData(meta, kind), b) }
        return SealedMessage(key, ct)
    }

    /** Throws [app.ashleaf.crypto.CryptoException] if the row was modified, moved or its type changed. */
    fun open(key: SecretBuffer, meta: MessageMeta, ciphertext: ByteArray, kind: MessageKind = MessageKind.PAD): SecretBuffer {
        val body = Sodium.aeadDecrypt(key, associatedData(meta, kind), ciphertext)
        val ok = body.withBytes { b -> if (kind == MessageKind.TEXT) TextBody.isValid(b) else b.size == PadBody.DIGITS && b.all { it in 0..9 } }
        if (!ok) {
            body.wipe()
            throw app.ashleaf.crypto.CryptoException(app.ashleaf.crypto.CryptoException.Reason.FAILURE)
        }
        return body
    }
}
