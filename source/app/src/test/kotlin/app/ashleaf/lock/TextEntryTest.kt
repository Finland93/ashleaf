package app.ashleaf.lock

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** A40: writing text as character indices and the fixed character set. */
class TextEntryTest {

    @Test
    fun glyphTableMatchesSpec() {
        val g = TextGlyphs.CHARS
        assertEquals(87, g.size)
        assertEquals(" ", g[0])
        assertEquals("\n", g[1])
        assertEquals("A", g[2]); assertEquals("Z", g[27])
        assertEquals("a", g[28]); assertEquals("z", g[53])
        assertEquals(listOf("Å", "Ä", "Ö", "å", "ä", "ö"), g.slice(54..59))
        assertEquals("0", g[60]); assertEquals("9", g[69])
        assertEquals(listOf(".", ",", "?", "!", "-", ":", ";", "'", "\"", "(", ")", "/", "@", "+", "&", "%", "#"), g.slice(70..86))
        assertEquals(87, g.toSet().size)
        assertTrue(g.all { it.length == 1 })
    }

    @Test
    fun shiftPairsLettersOnly() {
        assertEquals(2, TextGlyphs.upper(28)) // a → A
        assertEquals(54, TextGlyphs.upper(57)) // å → Å
        assertEquals(60, TextGlyphs.upper(60)) // digit unchanged
        assertEquals(2, TextGlyphs.upper(2))
    }

    @Test
    fun typingBackspaceAndTake() {
        val e = TextEntry()
        assertNull(e.take()) // empty is not sent
        e.glyph(9); e.glyph(32); e.glyph(36); e.glyph(87); e.glyph(-1) // invalid ones are skipped
        assertEquals(3, e.length)
        e.backspace()
        e.glyph(36)
        val b = e.take()!!
        b.withBytes { assertArrayEquals(byteArrayOf(9, 32, 36), it) }
        b.wipe()
        assertEquals(0, e.length)
        assertTrue(e.isInternalBufferZero())
    }

    @Test
    fun limitIs600AndClearWipes() {
        val e = TextEntry()
        repeat(700) { e.glyph(5) }
        assertEquals(600, e.length)
        assertEquals(5, e.glyphAt(599))
        e.clear()
        assertEquals(0, e.length)
        assertTrue(e.isInternalBufferZero())
        assertFalse(e.toString().contains("5"))
    }
}
