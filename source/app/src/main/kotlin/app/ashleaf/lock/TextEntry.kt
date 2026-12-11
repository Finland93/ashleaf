package app.ashleaf.lock

import app.ashleaf.crypto.SecretBuffer

/**
 * A40: a fixed table of 87 characters. Index = byte on the network and in the database. Characters are drawn from these
 * constants one at a time; the message text is never assembled into a String (rule 10).
 */
object TextGlyphs {
    val CHARS: List<String> = buildList {
        add(" ")
        add("\n")
        for (c in 'A'..'Z') add(c.toString())
        for (c in 'a'..'z') add(c.toString())
        addAll(listOf("Å", "Ä", "Ö", "å", "ä", "ö"))
        for (c in '0'..'9') add(c.toString())
        addAll(listOf(".", ",", "?", "!", "-", ":", ";", "'", "\"", "(", ")", "/", "@", "+", "&", "%", "#"))
    }

    const val SPACE = 0
    const val NEWLINE = 1

    /** Shift key: lower case → upper case, the others unchanged. */
    fun upper(g: Int): Int = when (g) {
        in 28..53 -> g - 26
        in 57..59 -> g - 3
        else -> g
    }

    /** Character index for the key's character (only characters of the constant table). */
    fun of(c: String): Int = CHARS.indexOf(c).also { require(it >= 0) }
}

/**
 * A40: writing a text message with the app's own keyboard as character indices into a fixed array. No String, no
 * Compose state for the content, no saved drafts.
 *
 * SECURITY-REVIEW: the internal array is wiped in [take], [backspace] and [clear] (lock, background, cancel).
 */
class TextEntry {
    private val buf = ByteArray(MAX)

    var length: Int = 0
        private set

    fun glyph(g: Int) {
        if (g !in 0 until TextGlyphs.CHARS.size || length == MAX) return
        buf[length++] = g.toByte()
    }

    fun backspace() {
        if (length > 0) buf[--length] = 0
    }

    fun glyphAt(i: Int): Int = buf[i].toInt()

    /** The written text (1–600 character indices), or null if empty. The internal array is wiped. */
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

    override fun toString(): String = "TextEntry(***)"

    companion object {
        const val MAX = 600
    }
}
