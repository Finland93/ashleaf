package app.ashleaf.lock

import app.ashleaf.crypto.SecretBuffer
import app.ashleaf.storage.Pseudonym
import java.security.SecureRandom

/**
 * E6: pseudonym input with the app's own keyboard (A–Z, 0–9; 1–16 characters). Characters as ASCII bytes
 * in a fixed array, never in a String or in Compose state (rule 10).
 *
 * SECURITY-REVIEW: wiped in [take], [backspace] and [clear]; no growing buffer.
 */
class NameEntry {
    private val buf = ByteArray(Pseudonym.MAX)

    var length: Int = 0
        private set

    /** [key] = 0–25 A–Z, 26–35 0–9. */
    fun append(key: Int): Boolean {
        if (key !in 0 until Pseudonym.ALPHABET_SIZE || length == buf.size) return false
        buf[length++] = Pseudonym.charAt(key)
        return true
    }

    fun backspace() {
        if (length > 0) buf[--length] = 0
    }

    /** The view draws one character at a time (no String in state). */
    fun charAt(i: Int): Byte = buf[i]

    /** The name to a SecretBuffer, or null if empty. The internal array is wiped. */
    fun take(): SecretBuffer? {
        if (length == 0) return null
        val out = buf.copyOf(length)
        clear()
        return SecretBuffer.takeOwnership(out)
    }

    fun clear() {
        buf.fill(0)
        length = 0
    }

    internal fun isInternalBufferZero(): Boolean = buf.all { it == 0.toByte() }

    override fun toString(): String = "NameEntry(***)"

    companion object {
        /** Shuffled order (E6, as for pairing words). The lock screen is never shuffled. */
        fun shuffledKeys(random: SecureRandom): IntArray {
            val a = IntArray(Pseudonym.ALPHABET_SIZE) { it }
            for (i in a.size - 1 downTo 1) {
                val j = random.nextInt(i + 1)
                val t = a[i]; a[i] = a[j]; a[j] = t
            }
            return a
        }
    }
}
