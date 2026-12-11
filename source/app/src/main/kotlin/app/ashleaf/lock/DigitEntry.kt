package app.ashleaf.lock

import app.ashleaf.crypto.SecretBuffer

/**
 * Input of the app's own keyboard. Digits as ASCII bytes in a fixed array, never in a String
 * or in Compose state (rule 10). The UI sees only the [length] value.
 *
 * SECURITY-REVIEW: wiped in [take] and [clear]; no growing buffer (no copies in memory).
 */
class DigitEntry(private val capacity: Int) {
    private val buf = ByteArray(capacity)

    var length: Int = 0
        private set

    fun append(digit: Int): Boolean {
        if (digit !in 0..9 || length == capacity) return false
        buf[length++] = ('0'.code + digit).toByte()
        return true
    }

    fun backspace() {
        if (length > 0) buf[--length] = 0
    }

    /** Input to a SecretBuffer; the internal array is wiped. */
    fun take(): SecretBuffer {
        val out = buf.copyOf(length)
        clear()
        return SecretBuffer.takeOwnership(out)
    }

    fun clear() {
        buf.fill(0)
        length = 0
    }

    internal fun isInternalBufferZero(): Boolean = buf.all { it == 0.toByte() }

    override fun toString(): String = "DigitEntry(***)"
}
