package app.ashleaf.storage

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

/** Dead man's switch, time manipulation (threat model U3.8). */
class DeadManSwitchTest {

    @get:Rule val tmp = TemporaryFolder()

    private val h = 3_600_000L

    private fun dms() = DeadManSwitch(tmp.root)

    @Test
    fun offByDefault() {
        val d = dms()
        assertNull(d.deadline())
        assertEquals(DeadManSwitch.Check.DISARMED, d.check(1_000))
    }

    @Test
    fun expiresAfterPeriod() {
        val d = dms()
        d.arm(DmsPeriod.H24, now = 0)
        assertEquals(24 * h, d.deadline())
        assertEquals(DeadManSwitch.Check.OK, d.check(24 * h - 1))
        assertEquals(DeadManSwitch.Check.EXPIRED, d.check(24 * h))
    }

    @Test
    fun rearmOnUnlockMovesDeadline() {
        val d = dms()
        d.arm(DmsPeriod.D3, now = 0)
        d.arm(DmsPeriod.D3, now = 50 * h)
        assertEquals(DeadManSwitch.Check.OK, d.check(100 * h))
        assertEquals(DeadManSwitch.Check.EXPIRED, d.check(122 * h))
    }

    @Test
    fun clockSetBackDoesNotExtendDeadline() {
        val d = dms()
        d.arm(DmsPeriod.H24, now = 10 * h)
        assertEquals(DeadManSwitch.Check.OK, d.check(30 * h)) // largest seen = 30 h
        // The clock is moved back and unlocked: the deadline is computed from the largest time seen.
        d.arm(DmsPeriod.H24, now = 1 * h)
        assertEquals(54 * h, d.deadline())
    }

    @Test
    fun clockSetForwardThenBackStillExpires() {
        val d = dms()
        d.arm(DmsPeriod.H24, now = 0)
        assertEquals(DeadManSwitch.Check.EXPIRED, d.check(25 * h))
        assertEquals(DeadManSwitch.Check.EXPIRED, d.check(1 * h))
    }

    @Test
    fun disarmRemovesFile() {
        val d = dms()
        d.arm(DmsPeriod.D7, now = 0)
        d.arm(DmsPeriod.OFF, now = 1)
        assertNull(d.deadline())
        assertFalse(File(tmp.root, DeadManSwitch.FILE).exists())
        assertEquals(DeadManSwitch.Check.DISARMED, d.check(1_000 * h))
    }

    @Test
    fun corruptedFileCountsAsExpired() {
        File(tmp.root, DeadManSwitch.FILE).writeBytes(ByteArray(5) { 9 })
        assertEquals(DeadManSwitch.Check.EXPIRED, dms().check(0))
        File(tmp.root, DeadManSwitch.FILE).writeBytes(ByteArray(17).also { it[0] = 2 })
        assertEquals(DeadManSwitch.Check.EXPIRED, dms().check(0))
    }

    @Test
    fun stateSurvivesNewInstance() {
        dms().arm(DmsPeriod.H24, now = 0)
        assertEquals(DeadManSwitch.Check.OK, dms().check(23 * h))
        assertEquals(DeadManSwitch.Check.EXPIRED, dms().check(24 * h))
    }

    @Test
    fun pendingWipeMarker() {
        val d = dms()
        assertFalse(d.wipePending())
        d.markWipePending()
        assertTrue(d.wipePending())
        d.clearAll()
        assertFalse(d.wipePending())
        assertNull(d.deadline())
    }

    @Test
    fun periodCodesRoundTrip() {
        for (p in DmsPeriod.entries) assertEquals(p, DmsPeriod.fromCode(p.code))
        assertNull(DmsPeriod.fromCode(9))
    }
}
