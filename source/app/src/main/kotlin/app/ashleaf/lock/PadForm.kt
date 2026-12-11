package app.ashleaf.lock

import app.ashleaf.storage.Pad

/**
 * A30/F5: recording pads from paper. Fields: the outgoing identifier, first and last page,
 * then the same for incoming. Every field is one 5-digit group. The digit keyboard is not shuffled.
 * The values are not secrets (F5), but they are never logged or turned into Strings.
 */
class PadForm {
    private val values = IntArray(FIELDS)
    private val digits = IntArray(GROUP)

    var field: Int = 0
        private set
    var length: Int = 0
        private set

    /** The previous pad was rejected (wrong range); entry started from its first field. */
    var invalid: Boolean = false
        private set

    fun digit(d: Int) {
        if (d !in 0..9 || length == GROUP || field == FIELDS) return
        digits[length++] = d
    }

    fun backspace() {
        if (length > 0) digits[--length] = 0
    }

    fun digitAt(i: Int): Int = digits[i]

    /** Group finished → next field. false if the group does not have 5 digits. */
    fun ok(): Boolean {
        if (length != GROUP || field == FIELDS) return false
        var v = 0
        for (d in digits) v = v * 10 + d
        values[field++] = v
        digits.fill(0)
        length = 0
        invalid = false
        if (field % 3 == 0 && pad(field - 3) == null) {
            field -= 3
            invalid = true
        }
        return true
    }

    /** Outgoing and incoming pad, once all fields are entered. */
    fun result(): Pair<Pad, Pad>? {
        if (field != FIELDS) return null
        return Pair(pad(0) ?: return null, pad(3) ?: return null)
    }

    private fun pad(at: Int): Pad? = try {
        Pad(values[at], values[at + 1], values[at + 2])
    } catch (_: IllegalArgumentException) {
        null
    }

    override fun toString(): String = "PadForm(***)"

    companion object {
        const val FIELDS = 6
        const val GROUP = 5
    }
}
