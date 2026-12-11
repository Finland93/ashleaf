package app.ashleaf.lock

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Screen face down locks (accelerometer, no permissions). */
class FaceDownDetectorTest {

    @Test
    fun faceDownHeldTriggersOnce() {
        val d = FaceDownDetector()
        assertFalse(d.onSample(-9.8f, 0))
        assertFalse(d.onSample(-9.8f, 300))
        assertTrue(d.onSample(-9.7f, FaceDownDetector.HOLD_MS))
        assertFalse(d.onSample(-9.7f, FaceDownDetector.HOLD_MS + 100)) // only once
    }

    @Test
    fun briefFlipDoesNotTrigger() {
        val d = FaceDownDetector()
        d.onSample(-9.8f, 0)
        d.onSample(9.8f, 200)
        assertFalse(d.onSample(-9.8f, 450))
        assertFalse(d.onSample(-9.8f, 600))
    }

    @Test
    fun faceUpOrTiltedNeverTriggers() {
        val d = FaceDownDetector()
        for (t in 0L..5_000L step 100) {
            assertFalse(d.onSample(9.8f, t))
            assertFalse(d.onSample(-3f, t))
        }
    }

    @Test
    fun rearmsAfterTurningBack() {
        val d = FaceDownDetector()
        d.onSample(-9.8f, 0)
        assertTrue(d.onSample(-9.8f, 600))
        d.onSample(9.8f, 700)
        d.onSample(-9.8f, 800)
        assertTrue(d.onSample(-9.8f, 1_400))
    }
}
