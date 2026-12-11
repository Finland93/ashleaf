package app.ashleaf.identity

import app.ashleaf.crypto.SecretBuffer
import app.ashleaf.crypto.Sodium
import app.ashleaf.parser.FrameParser
import app.ashleaf.parser.RecordParser

/**
 * Encryption of wipe notices (A37/J2, review 07 section 2).
 *
 * ```text
 * K_notify(X) = HKDF-Expand(PRK_conn, "ashleaf/v1/notify/" ‖ X, 32)   X = sender role A/B
 * sealed      = XChaCha20-Poly1305(K_notify(X), nonce 24 random, AD "ashleaf/v1/notify" ‖ X, frame 1 024)
 *             = nonce(24) ‖ ciphertext(1 024) ‖ tag(16) = 1 064 bytes (NOTIFY record content)
 * msg_id      = 2^63 | time_ms  (always greater than ordinary msg_ids; the receiver's last_msg_id blocks replay)
 * ```
 *
 * SECURITY-REVIEW: [CRYPTO] no forward secrecy (A34/G7: the content is only a status code); different keys per direction;
 * the frame content is a signed SIGNED_PART (both signatures are verified on assembly).
 */
object Notify {
    const val SEALED_BYTES = 24 + FrameParser.CLASS_1K + 16
    private const val INFO = "ashleaf/v1/notify/"
    private const val AD = "ashleaf/v1/notify"

    init {
        check(SEALED_BYTES == RecordParser.NOTIFY_LEN)
    }

    /** Key of the sender [role] (A/B). The caller wipes it. */
    fun key(prk: SecretBuffer, role: Char): SecretBuffer {
        require(role == 'A' || role == 'B')
        return Sodium.hkdfExpand(prk, (INFO + role).toByteArray(Charsets.US_ASCII), 32)
    }

    fun msgId(nowMs: Long): Long {
        require(nowMs > 0)
        return Long.MIN_VALUE or nowMs
    }

    /** Recognises a msg_id in the notification range (top bit). */
    fun isNotifyMsgId(msgId: Long): Boolean = msgId < 0

    fun seal(key: SecretBuffer, role: Char, frame: ByteArray): ByteArray {
        require(frame.size == FrameParser.CLASS_1K)
        return Sodium.aeadEncrypt(key, ad(role), frame)
    }

    /** Decryption. A wrong key, direction or modified data = CryptoException (AUTH). */
    fun open(key: SecretBuffer, role: Char, sealed: ByteArray): SecretBuffer {
        require(sealed.size == SEALED_BYTES)
        return Sodium.aeadDecrypt(key, ad(role), sealed)
    }

    private fun ad(role: Char): ByteArray {
        require(role == 'A' || role == 'B')
        return (AD + role).toByteArray(Charsets.US_ASCII)
    }
}
