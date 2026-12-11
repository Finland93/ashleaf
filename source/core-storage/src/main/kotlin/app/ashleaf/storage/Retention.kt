package app.ashleaf.storage

/** Message retention times. [code] travels in the frame (A29/E4); codes are never renumbered; 5 removed (A40). */
enum class Ttl(val millis: Long, val code: Int) {
    MIN_5(5 * 60_000L, 1),
    MIN_30(30 * 60_000L, 6),
    HOUR_1(3_600_000L, 2),
    HOUR_6(6 * 3_600_000L, 7),
    DAY_1(86_400_000L, 3),
    DAY_7(7 * 86_400_000L, 4),

    /** Deleted on reading (A40: after a short delay); unread at most 30 days ([MAX_MILLIS]). */
    ON_READ(7 * 86_400_000L, 0),
    ;

    companion object {
        /** An unread message and technical rows at most 30 days (A40: the device may be off). */
        const val MAX_MILLIS = 30 * 86_400_000L

        /** A40: the longest time the sender can choose, and retention of a read message, at most 7 days. */
        const val SEND_MAX_MILLIS = 7 * 86_400_000L

        /** A40/T4 (owner decision 2026-12-10): a "Read" message is removed 60 s after it is first viewed; it can be viewed again until then. */
        const val READ_GRACE_MILLIS = 60_000L

        fun ofCode(code: Int): Ttl? = entries.firstOrNull { it.code == code }

        fun expiresAt(now: Long, millis: Long): Long =
            if (now > Long.MAX_VALUE - millis) Long.MAX_VALUE else now + millis

        fun expiresAt(now: Long, ttl: Ttl): Long = expiresAt(now, ttl.millis)

        fun isExpired(expiresAt: Long, now: Long): Boolean = now >= expiresAt
    }
}

/** Final retention: the sender's setting applies to both, the receiver can only shorten it. */
data class Retention(val maxMillis: Long, val deleteOnRead: Boolean) {
    companion object {
        fun effective(sender: Ttl, receiver: Ttl): Retention = Retention(
            maxMillis = minOf(sender.millis, receiver.millis, Ttl.SEND_MAX_MILLIS),
            deleteOnRead = sender == Ttl.ON_READ || receiver == Ttl.ON_READ,
        )
    }
}

/**
 * A clock that never goes backwards: the largest wall-clock value seen
 * is stored. Moving the clock backwards does not extend retention.
 *
 * SECURITY-REVIEW: the stored maximum is in the encrypted database; an attacker cannot lower it
 * without K_db.
 */
class MonotonicClock(private val store: Store, private val wall: () -> Long = System::currentTimeMillis) {
    interface Store {
        fun loadMax(): Long
        fun saveMax(millis: Long)
    }

    @Synchronized
    fun now(): Long {
        val stored = store.loadMax()
        val w = wall()
        return if (w > stored) {
            store.saveMax(w)
            w
        } else {
            stored
        }
    }
}
