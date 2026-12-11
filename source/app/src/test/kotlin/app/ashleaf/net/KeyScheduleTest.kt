package app.ashleaf.net

import app.ashleaf.identity.OnionKeys
import app.ashleaf.tor.TorHostCore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Random

/** Key schedule for `:tor` (A26/P1, A27/C6, A29/E2). Time computation only; derivation is tested on a device. */
class KeyScheduleTest {

    private val hour = 3_600_000L
    private val day = 24 * hour
    private val offset = 12_345

    /** Start of epoch [e] (the boundary) in milliseconds. */
    private fun start(e: Long) = e * day + offset * 1000L

    @Test
    fun unlockedMidEpochGivesCurrentAndNext() {
        val e = 20_000L
        val slots = KeySchedule.slots(start(e) + 6 * hour, offset, locked = false)
        assertEquals(listOf(e, e + 1), slots.map { it.epoch })
    }

    @Test
    fun previousEpochKeptOnlyDuringFirstHour() {
        val e = 20_000L
        assertEquals(listOf(e - 1, e, e + 1), KeySchedule.slots(start(e) + 10 * 60_000, offset, false).map { it.epoch })
        assertEquals(listOf(e, e + 1), KeySchedule.slots(start(e) + hour, offset, false).map { it.epoch })
    }

    @Test
    fun c6LockedCoversSevenDaysAhead() {
        val e = 20_000L
        val slots = KeySchedule.slots(start(e) + 6 * hour, offset, locked = true)
        assertEquals((e..e + OnionKeys.LOCKED_AHEAD).toList(), slots.map { it.epoch })
        assertTrue(KeySchedule.slots(start(e) + 1, offset, true).size <= TorHostCore.MAX_KEYS)
    }

    @Test
    fun e2HostStartsAnHourBeforeBoundaryClientOnlyAtBoundary() {
        val e = 20_000L
        val next = KeySchedule.slots(start(e) + 6 * hour, offset, false).single { it.epoch == e + 1 }
        assertEquals(start(e + 1) - hour, next.host.from)
        assertEquals(start(e + 1), next.client.from)
        assertEquals(start(e + 2) + hour, next.host.until)
        assertEquals(next.host.until, next.client.until)
    }

    @Test
    fun e2ClientWindowNeverStartsBeforeHostWindowAndNothingExpiredIsGiven() {
        val r = Random(7)
        repeat(2_000) {
            val off = r.nextInt(OnionKeys.DAY_SECONDS.toInt())
            val now = 1_700_000_000_000L + (r.nextLong() and Long.MAX_VALUE) % (400 * day)
            for (locked in listOf(false, true)) {
                for (s in KeySchedule.slots(now, off, locked)) {
                    assertTrue(s.client.from >= s.host.from + OnionKeys.OVERLAP_MS)
                    assertTrue(s.client.until <= s.host.until)
                    assertTrue(s.host.until > now)
                }
                // The keys of the current epoch are always valid now (no gap).
                val e = OnionKeys.epoch(now, off)
                val cur = KeySchedule.slots(now, off, locked).single { it.epoch == e }
                assertTrue(now in cur.host && now in cur.client)
            }
        }
    }
}
