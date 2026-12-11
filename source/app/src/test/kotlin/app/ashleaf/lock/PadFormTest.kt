package app.ashleaf.lock

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** A30/F5: recording pads with the digit keyboard (6 fields, 5 digits each). */
class PadFormTest {

    private fun PadForm.type(group: String): Boolean {
        group.forEach { digit(it - '0') }
        return ok()
    }

    @Test
    fun sixGroupsGiveOutgoingAndIncomingPads() {
        val f = PadForm()
        listOf("04711", "00010", "00020", "00815", "00001", "99999").forEachIndexed { i, g ->
            assertEquals(i, f.field)
            assertTrue(f.type(g))
        }
        val r = assertNotNull(f.result()).let { f.result()!! }
        assertEquals(4711, r.first.padId)
        assertEquals(10, r.first.firstPage)
        assertEquals(20, r.first.lastPage)
        assertEquals(815, r.second.padId)
        assertEquals(99_999, r.second.lastPage)
    }

    @Test
    fun groupNeedsFiveDigitsAndBackspaceWorks() {
        val f = PadForm()
        f.digit(1); f.digit(2)
        assertFalse(f.ok())
        assertEquals(2, f.length)
        f.backspace()
        assertEquals(1, f.length)
        assertEquals(1, f.digitAt(0))
        repeat(10) { f.digit(9) }
        assertEquals(5, f.length)
        assertTrue(f.ok())
        assertEquals(1, f.field)
    }

    @Test
    fun invalidRangeRestartsThatPad() {
        val f = PadForm()
        listOf("00001", "00020", "00010").forEach { f.type(it) } // first > last
        assertTrue(f.invalid)
        assertEquals(0, f.field)
        assertNull(f.result())
        listOf("00001", "00000").forEach { f.type(it) } // page 0 is not accepted
        f.type("00005")
        assertTrue(f.invalid)
        assertEquals(0, f.field)
    }
}
