package app.ashleaf.storage

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RetentionTest {

    private class MemStore(var value: Long = 0) : MonotonicClock.Store {
        override fun loadMax(): Long = value
        override fun saveMax(millis: Long) { value = millis }
    }

    @Test
    fun ttlOptionsMatchSpec() {
        // A40: 5 min, 30 min, 1 h, 6 h, 1 day, 7 days; the sender's maximum 7 days.
        assertEquals(
            listOf(5 * 60_000L, 30 * 60_000L, 3_600_000L, 6 * 3_600_000L, 86_400_000L, 7 * 86_400_000L),
            listOf(Ttl.MIN_5, Ttl.MIN_30, Ttl.HOUR_1, Ttl.HOUR_6, Ttl.DAY_1, Ttl.DAY_7).map { it.millis },
        )
        assertEquals(7 * 86_400_000L, Ttl.SEND_MAX_MILLIS)
        assertEquals(30 * 86_400_000L, Ttl.MAX_MILLIS) // unread at most 30 days
        assertTrue(Ttl.entries.all { it.millis <= Ttl.SEND_MAX_MILLIS })
    }

    @Test
    fun a40RetentionCodesAreFixed() {
        // A29/E4, A40: frame retention codes. Codes are never renumbered; 5 (30 days) removed.
        val codes = mapOf(0 to Ttl.ON_READ, 1 to Ttl.MIN_5, 2 to Ttl.HOUR_1, 3 to Ttl.DAY_1, 4 to Ttl.DAY_7, 6 to Ttl.MIN_30, 7 to Ttl.HOUR_6)
        for ((c, t) in codes) {
            assertEquals(t, Ttl.ofCode(c))
            assertEquals(c, t.code)
        }
        for (bad in listOf(-1, 5, 8)) assertEquals(null, Ttl.ofCode(bad))
        assertEquals(codes.size, Ttl.entries.size)
    }

    @Test
    fun receiverMayOnlyShortenAndSevenDaysIsMax() {
        assertEquals(Retention(Ttl.HOUR_1.millis, false), Retention.effective(sender = Ttl.DAY_7, receiver = Ttl.HOUR_1))
        assertEquals(Retention(Ttl.HOUR_1.millis, false), Retention.effective(sender = Ttl.HOUR_1, receiver = Ttl.DAY_7))
        // "On reading" stays even if the receiver chooses a shorter maximum.
        assertEquals(Retention(Ttl.DAY_1.millis, true), Retention.effective(sender = Ttl.ON_READ, receiver = Ttl.DAY_1))
        assertEquals(Retention(Ttl.DAY_7.millis, true), Retention.effective(sender = Ttl.DAY_7, receiver = Ttl.ON_READ))
        assertEquals(Retention(Ttl.SEND_MAX_MILLIS, true), Retention.effective(sender = Ttl.ON_READ, receiver = Ttl.ON_READ))
    }

    @Test
    fun clockNeverGoesBackwards() {
        val store = MemStore()
        var wall = 1_000_000L
        val clock = MonotonicClock(store) { wall }
        assertEquals(1_000_000L, clock.now())
        wall = 500_000L // the user or an attacker moves the clock backwards
        assertEquals(1_000_000L, clock.now())
        wall = 2_000_000L
        assertEquals(2_000_000L, clock.now())
        assertEquals(2_000_000L, store.value)
    }

    @Test
    fun clockResumesFromStoredMaximum() {
        val store = MemStore(5_000_000L)
        val clock = MonotonicClock(store) { 1_000L }
        assertEquals(5_000_000L, clock.now())
    }

    @Test
    fun expiryComputationSaturates() {
        assertEquals(Long.MAX_VALUE, Ttl.expiresAt(Long.MAX_VALUE - 10, Ttl.DAY_7))
        assertEquals(1_000L + Ttl.MIN_5.millis, Ttl.expiresAt(1_000L, Ttl.MIN_5))
    }

    @Test
    fun isExpired() {
        assertTrue(Ttl.isExpired(expiresAt = 100, now = 100))
        assertFalse(Ttl.isExpired(expiresAt = 101, now = 100))
    }
}
