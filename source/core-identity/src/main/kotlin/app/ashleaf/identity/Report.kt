package app.ashleaf.identity

import app.ashleaf.crypto.SecretBuffer
import app.ashleaf.crypto.Sodium
import java.security.MessageDigest

/**
 * Third-party report 0x0A (A25, A34/G9; review 09).
 *
 * ```text
 * K_report = HKDF-Expand(PRK_conn(reporter, receiver), "ashleaf/v1/report", 32)   (the pair's own, same for both)
 * tag      = HMAC-SHA256(K_report, "ashleaf/v1/report-tag" ‖ fpid(reported))
 * ```
 *
 * The receiver computes the tag for each of its own contacts and compares in constant time.
 * A contact who does not know the reported one sees only a random-looking tag.
 *
 * SECURITY-REVIEW: [CRYPTO] the key is per pair (another pair cannot compute the same tag);
 * comparison with MessageDigest.isEqual (rule 13); the caller wipes the key.
 */
object Report {
    const val TAG_BYTES = 32
    private val INFO = "ashleaf/v1/report".toByteArray(Charsets.US_ASCII)
    private val LABEL = "ashleaf/v1/report-tag".toByteArray(Charsets.US_ASCII)

    fun key(prk: SecretBuffer): SecretBuffer = Sodium.hkdfExpand(prk, INFO, 32)

    fun tag(key: SecretBuffer, fpid: ByteArray): ByteArray {
        require(fpid.size == SignedMessages.FPID_BYTES)
        return Sodium.hmacSha256(key, LABEL + fpid)
    }

    fun matches(key: SecretBuffer, fpid: ByteArray, tag: ByteArray): Boolean {
        val mine = tag(key, fpid)
        try {
            return tag.size == TAG_BYTES && MessageDigest.isEqual(mine, tag)
        } finally {
            mine.fill(0)
        }
    }
}
