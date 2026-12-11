package app.ashleaf.lock

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Digit input: ASCII digits in a ByteArray, no String (rule 10), wiped on take and clear. */
class DigitEntryTest {

    @Test
    fun appendBackspaceTake() {
        val e = DigitEntry(24)
        listOf(1, 2, 3).forEach { e.append(it) }
        e.backspace()
        e.append(9)
        assertEquals(3, e.length)
        val b = e.take()
        b.withBytes { assertArrayEquals("129".toByteArray(Charsets.US_ASCII), it) }
        assertEquals(0, e.length)
        assertTrue(e.isInternalBufferZero())
        b.wipe()
    }

    @Test
    fun capacityIsEnforced() {
        val e = DigitEntry(4)
        repeat(10) { assertEquals(it < 4, e.append(it % 10)) }
        assertEquals(4, e.length)
    }

    @Test
    fun clearZeroesBuffer() {
        val e = DigitEntry(24)
        repeat(24) { e.append(8) }
        e.clear()
        assertEquals(0, e.length)
        assertTrue(e.isInternalBufferZero())
    }

    @Test
    fun backspaceOnEmptyIsHarmless() {
        val e = DigitEntry(3)
        e.backspace()
        assertEquals(0, e.length)
        assertFalse(e.append(10))
        assertFalse(e.append(-1))
    }

    @Test
    fun toStringRevealsNothing() {
        val e = DigitEntry(5)
        e.append(4)
        assertFalse(e.toString().contains('4'))
    }
}
