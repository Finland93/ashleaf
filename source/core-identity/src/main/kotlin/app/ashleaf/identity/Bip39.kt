package app.ashleaf.identity

import app.ashleaf.crypto.SecretBuffer
import app.ashleaf.crypto.Sodium
import java.security.MessageDigest

/**
 * BIP39 English for 256 bits (review 02 section 3). Presentation only:
 * the PBKDF2 seed is not used.
 *
 * The words are secrets (rule 10): they are never built into Strings. The word selection is
 * in a [SecretBuffer] as word indices (24 × 2 bytes, big-endian); the view draws the words from the list's
 * constant strings, like digits from `DIGIT_TEXT`.
 */
object Bip39 {
    const val WORDS = 24
    const val ENTROPY_BYTES = 32
    const val INDEX_BYTES = WORDS * 2
    const val PREFIX = 4

    /** SHA-256 of the file `bip39-english.txt` (github.com/bitcoin/bips, checked 2026-12-06). */
    private const val LIST_SHA256 = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"

    class InvalidWordsException : Exception("invalid words")

    private val list: List<String> by lazy { load() }

    val size: Int get() = list.size

    fun word(index: Int): String = list[index]

    // SECURITY-REVIEW: a modified word list = the app does not start pairing (no silent error).
    private fun load(): List<String> {
        val bytes = checkNotNull(Bip39::class.java.getResourceAsStream("bip39-english.txt")) { "word list missing" }
            .use { it.readBytes() }
        val hex = Sodium.sha256(bytes).joinToString("") { "%02x".format(it) }
        check(MessageDigest.isEqual(hex.toByteArray(), LIST_SHA256.toByteArray())) { "word list checksum does not match" }
        val words = bytes.toString(Charsets.US_ASCII).split('\n').filter { it.isNotEmpty() }
        check(words.size == 2048) { "word list length" }
        return words
    }

    fun indexAt(indices: ByteArray, i: Int): Int =
        ((indices[2 * i].toInt() and 0xff) shl 8) or (indices[2 * i + 1].toInt() and 0xff)

    fun setIndex(indices: ByteArray, i: Int, value: Int) {
        require(value in 0 until 2048)
        indices[2 * i] = (value ushr 8).toByte()
        indices[2 * i + 1] = value.toByte()
    }

    /** 264 bits = entropy ‖ SHA-256(entropy)[0]. */
    private fun bits(entropy: ByteArray): ByteArray {
        val checksum = Sodium.sha256(entropy)[0]
        val all = ByteArray(ENTROPY_BYTES + 1)
        entropy.copyInto(all)
        all[ENTROPY_BYTES] = checksum
        return all
    }

    private fun bit(b: ByteArray, n: Int): Int = (b[n / 8].toInt() ushr (7 - n % 8)) and 1

    /** SECURITY-REVIEW: [CRYPTO] BIP39 encoding (presentation), checksum is the first byte of SHA-256. */
    fun encode(entropy: SecretBuffer): SecretBuffer {
        require(entropy.size == ENTROPY_BYTES)
        val out = SecretBuffer.allocate(INDEX_BYTES)
        val all = entropy.withBytes { bits(it) }
        try {
            out.withBytes { o ->
                for (w in 0 until WORDS) {
                    var v = 0
                    for (k in 0 until 11) v = (v shl 1) or bit(all, w * 11 + k)
                    setIndex(o, w, v)
                }
            }
        } finally {
            all.fill(0)
        }
        return out
    }

    /** From word indices to entropy. A wrong checksum or length = [InvalidWordsException]. */
    fun decode(indices: SecretBuffer): SecretBuffer {
        if (indices.size != INDEX_BYTES) throw InvalidWordsException()
        val all = ByteArray(ENTROPY_BYTES + 1)
        try {
            indices.withBytes { b ->
                for (w in 0 until WORDS) {
                    val v = indexAt(b, w)
                    if (v !in 0 until 2048) throw InvalidWordsException()
                    for (k in 0 until 11) {
                        if ((v ushr (10 - k)) and 1 == 1) {
                            val n = w * 11 + k
                            all[n / 8] = (all[n / 8].toInt() or (1 shl (7 - n % 8))).toByte()
                        }
                    }
                }
            }
            val entropy = all.copyOf(ENTROPY_BYTES)
            val expected = Sodium.sha256(entropy)[0]
            // SECURITY-REVIEW: constant-time comparison (rule 13).
            if (!MessageDigest.isEqual(byteArrayOf(expected), byteArrayOf(all[ENTROPY_BYTES]))) {
                entropy.fill(0)
                throw InvalidWordsException()
            }
            return SecretBuffer.takeOwnership(entropy)
        } finally {
            all.fill(0)
        }
    }

    /**
     * A word by its first four letters (or the whole word, if it is shorter).
     * [letters] = lower-case ASCII letters. Always goes through the whole list (no early exit).
     * Returns -1 if the word does not exist or the input is ambiguous.
     */
    fun indexOfPrefix(letters: ByteArray, length: Int): Int {
        if (length <= 0 || length > PREFIX) return -1
        var found = -1
        var count = 0
        for (i in list.indices) {
            val w = list[i]
            val need = minOf(PREFIX, w.length)
            var eq = if (length == need) 1 else 0
            for (k in 0 until length) {
                val c = if (k < w.length) w[k].code else 0
                eq = eq and (if (c == (letters[k].toInt() and 0xff)) 1 else 0)
            }
            if (eq == 1) {
                found = i
                count++
            }
        }
        return if (count == 1) found else -1
    }
}
