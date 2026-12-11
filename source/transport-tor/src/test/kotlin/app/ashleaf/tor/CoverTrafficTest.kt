package app.ashleaf.tor

import app.ashleaf.parser.RecordParser
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Random

/** B2 and A26/P3: cover traffic at random intervals and the outgoing queue (RAM of the `:tor` process). */
class CoverTrafficTest {

    private class Fixed(vararg val values: Double) : SlotTimer.Uniform {
        var i = 0
        override fun next(): Double = values[i++]
    }

    private class Seeded(seed: Long) : SlotTimer.Uniform {
        private val r = Random(seed)
        override fun next(): Double = 1.0 - r.nextDouble() // (0, 1]
    }

    @Test
    fun exponentialWithRejection() {
        // −ln(u) × 30 s
        assertEquals(30_000L, SlotTimer(Fixed(Math.exp(-1.0))).nextDelayMillis())
        // Below 1 s (u ≈ 1) and above 180 s (u small) are drawn again.
        val t = SlotTimer(Fixed(0.999, 1e-9, Math.exp(-2.0)))
        assertEquals(60_000L, t.nextDelayMillis())
    }

    @Test
    fun distributionStaysInBoundsWithExpectedMean() {
        val t = SlotTimer(Seeded(42))
        var sum = 0.0
        val n = 100_000
        repeat(n) {
            val d = t.nextDelayMillis()
            assertTrue(d in SlotTimer.MIN_MS..SlotTimer.MAX_MS)
            sum += d
        }
        // The mean of the truncated exponential distribution on [1, 180] s ≈ 30.5 s.
        val mean = sum / n / 1000
        assertTrue("mean $mean", mean in 29.8..31.2)
    }

    @Test
    fun defaultUsesSecureRandomAndStaysInBounds() {
        val t = SlotTimer()
        repeat(1000) { assertTrue(t.nextDelayMillis() in SlotTimer.MIN_MS..SlotTimer.MAX_MS) }
    }

    private var now = 1_000_000L

    private fun lane(vararg u: Double) = OutboundLane(SlotTimer(Fixed(*u)), clock = { now })

    private fun record(b: Int) = RecordParser.signal(ByteArray(1100) { b.toByte() })

    @Test
    fun dummyWhenQueueEmpty() {
        val l = lane(Math.exp(-1.0), Math.exp(-1.0))
        assertEquals(now + 30_000, l.nextSlotAt)
        now += 30_000
        assertArrayEquals(RecordParser.dummy(), l.take())
        assertEquals(now + 30_000, l.nextSlotAt)
    }

    @Test
    fun realRecordReplacesNextSlotWithoutChangingTimer() {
        val l = lane(Math.exp(-1.0), Math.exp(-2.0), Math.exp(-1.0))
        val slot = l.nextSlotAt
        assertTrue(l.enqueue(record(1)))
        assertTrue(l.enqueue(record(2)))
        // Enqueue neither advances nor moves the next slot.
        assertEquals(slot, l.nextSlotAt)
        now = slot
        assertArrayEquals(record(1), l.take())
        now = l.nextSlotAt
        assertArrayEquals(record(2), l.take())
        now = l.nextSlotAt
        assertTrue(l.isEmpty)
    }

    @Test
    fun takeBeforeSlotIsRefused() {
        val l = lane(Math.exp(-1.0))
        now = l.nextSlotAt - 1
        assertEquals(null, l.take())
    }

    @Test
    fun expiredRecordsDroppedAndWiped() {
        val l = lane(Math.exp(-1.0), Math.exp(-1.0))
        val r = record(7)
        assertTrue(l.enqueue(r))
        now += OutboundLane.TTL_MS + 1
        assertArrayEquals(RecordParser.dummy(), l.take())
        assertEquals(1, l.expiredCount)
        assertTrue(r.all { it == 0.toByte() })
    }

    @Test
    fun queueIsBounded() {
        val l = lane(Math.exp(-1.0))
        repeat(OutboundLane.MAX_QUEUE) { assertTrue(l.enqueue(record(1))) }
        assertFalse(l.enqueue(record(2)))
        assertFalse(l.enqueue(ByteArray(10))) // only whole records
    }

    @Test
    fun wipeClearsQueue() {
        val l = lane(Math.exp(-1.0))
        val r = record(3)
        l.enqueue(r)
        l.wipe()
        assertTrue(l.isEmpty)
        assertTrue(r.all { it == 0.toByte() })
    }

    @Test
    fun independentLanesPerContact() {
        val s = CoverScheduler(timerFactory = { SlotTimer(Seeded(it.toLong())) }, clock = { now })
        s.add(1)
        s.add(2)
        assertTrue(s.nextWake() > now)
        now = s.nextWake()
        val due = s.due()
        assertTrue(due.isNotEmpty())
        due.forEach { (_, rec) -> assertEquals(RecordParser.SIZE, rec.size) }
        s.remove(1)
        s.wipe()
    }
}
