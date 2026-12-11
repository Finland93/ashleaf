package app.ashleaf.lock

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** The panic digit 5 times in a row within 3 seconds. */
class PanicDetectorTest {

    private fun press(d: PanicDetector, key: Int, times: List<Long>): Boolean =
        times.map { d.onKey(key, it) }.last()

    @Test
    fun fiveFastPressesTrigger() {
        val d = PanicDetector(7)
        assertTrue(press(d, 7, listOf(0, 100, 200, 300, 400)))
    }

    @Test
    fun fourPressesDoNotTrigger() {
        assertFalse(press(PanicDetector(7), 7, listOf(0, 100, 200, 300)))
    }

    @Test
    fun exactlyThreeSecondsTriggersButSlowerDoesNot() {
        assertTrue(press(PanicDetector(2), 2, listOf(0, 750, 1500, 2250, 3000)))
        assertFalse(press(PanicDetector(2), 2, listOf(0, 750, 1500, 2250, 3001)))
    }

    @Test
    fun otherKeyBreaksSequence() {
        val d = PanicDetector(1)
        press(d, 1, listOf(0, 100, 200, 300))
        assertFalse(d.onKey(4, 350))
        assertFalse(d.onKey(1, 400))
        assertFalse(press(d, 1, listOf(500, 600, 700)))
        assertTrue(d.onKey(1, 800))
    }

    @Test
    fun backspaceAndOkBreakSequence() {
        val d = PanicDetector(1)
        press(d, 1, listOf(0, 100, 200, 300))
        assertFalse(d.onKey(PanicDetector.NON_DIGIT, 350))
        assertFalse(d.onKey(1, 400))
    }

    @Test
    fun slidingWindowUsesLastFivePresses() {
        val d = PanicDetector(9)
        // The first press too early, but the last five fit in 3 seconds.
        assertTrue(press(d, 9, listOf(0, 4000, 4100, 4200, 4300, 4400)))
    }

    @Test
    fun anyDigitCanBePanicDigit() {
        for (digit in 0..9) assertTrue(press(PanicDetector(digit), digit, listOf(0, 1, 2, 3, 4)))
    }
}
