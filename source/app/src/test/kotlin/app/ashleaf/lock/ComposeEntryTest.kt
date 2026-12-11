package app.ashleaf.lock

import app.ashleaf.storage.PadBody
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.SecureRandom

/** Writing a pad message (page number + groups, the rest random digits). */
class ComposeEntryTest {

    @Test
    fun needsPageGroupAndFillsRestWithRandomDigits() {
        val e = ComposeEntry()
        "1234".forEach { e.digit(it - '0') }
        assertNull(e.take(SecureRandom())) // page number unfinished
        e.digit(5)
        e.digit(9); e.digit(8)
        assertEquals(7, e.length)
        val b = e.take(SecureRandom())!!
        b.withBytes { d ->
            assertEquals(PadBody.DIGITS, d.size)
            assertEquals(listOf<Byte>(1, 2, 3, 4, 5, 9, 8), d.take(7))
            assertTrue(d.all { it in 0..9 })
        }
        b.wipe()
        assertEquals(0, e.length)
        assertTrue(e.isInternalBufferZero())
    }

    @Test
    fun fillIsRandomAndCapacityIsLimited() {
        val e = ComposeEntry()
        val fills = (1..2).map {
            repeat(5) { e.digit(1) }
            e.take(SecureRandom())!!.let { b -> b.withBytes { it.copyOfRange(5, it.size) }.also { b.wipe() } }
        }
        assertTrue(!fills[0].contentEquals(fills[1]))
        repeat(PadBody.DIGITS + 10) { e.digit(3) }
        assertEquals(PadBody.DIGITS, e.length)
        e.backspace()
        assertEquals(PadBody.DIGITS - 1, e.length)
        assertEquals(3, e.digitAt(0))
        e.clear()
        assertTrue(e.isInternalBufferZero())
        assertEquals("ComposeEntry(***)", e.toString())
    }
}
