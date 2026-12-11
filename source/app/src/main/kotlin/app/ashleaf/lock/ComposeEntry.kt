package app.ashleaf.lock

import app.ashleaf.crypto.SecretBuffer
import app.ashleaf.storage.PadBody
import java.security.SecureRandom

/**
 * The digit groups of a pad message with the app's own digit keyboard. The first group is the page number;
 * the trailing digits the user leaves out are filled with SecureRandom (a message is always 23 groups).
 * Digits as values 0–9 in a fixed array, never in a String or in Compose state (rule 10).
 *
 * SECURITY-REVIEW: filler from SecureRandom; the internal array is wiped in [take], [backspace] and [clear].
 */
class ComposeEntry {
    private val buf = ByteArray(PadBody.DIGITS)

    var length: Int = 0
        private set

    fun digit(d: Int) {
        if (d !in 0..9 || length == buf.size) return
        buf[length++] = d.toByte()
    }

    fun backspace() {
        if (length > 0) buf[--length] = 0
    }

    fun digitAt(i: Int): Int = buf[i].toInt()

    /** The finished message, or null if the page number is unfinished. The internal array is wiped. */
    fun take(random: SecureRandom): SecretBuffer? {
        if (length < PadBody.GROUP_DIGITS) return null
        val out = buf.copyOf()
        for (i in length until out.size) out[i] = random.nextInt(10).toByte()
        clear()
        return SecretBuffer.takeOwnership(out)
    }

    fun clear() {
        buf.fill(0)
        length = 0
    }

    internal fun isInternalBufferZero(): Boolean = buf.all { it == 0.toByte() }

    override fun toString(): String = "ComposeEntry(***)"
}
