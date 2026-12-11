package app.ashleaf.net

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** A29/E9: "No contact for X hours" (default 12 h). */
class SilenceTest {

    private val hour = 3_600_000L

    @Test
    fun shownOnlyAfterThreshold() {
        assertEquals(12 * hour, Silence.DEFAULT_THRESHOLD_MS)
        assertNull(Silence.hours(12 * hour - 1))
        assertEquals(12, Silence.hours(12 * hour))
        assertEquals(30, Silence.hours(30 * hour + 59 * 60_000))
        assertNull(Silence.hours(-1))
        assertEquals(2, Silence.hours(2 * hour, thresholdMs = 2 * hour))
    }

    @Test
    fun fixedEnglishText() {
        assertEquals("No contact for 12 hours", Silence.text(12))
        assertEquals("No contact for 400 hours", Silence.text(400))
    }
}
