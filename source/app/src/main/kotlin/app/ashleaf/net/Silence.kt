package app.ashleaf.net

/**
 * A29/E9: contact silence alarm. While online a device sends cover traffic
 * continuously (also when locked); when none arrives for [DEFAULT_THRESHOLD_MS], the app shows
 * a fixed text. Needs nothing from the peer's device, so cutting the network does not prevent it.
 */
object Silence {
    private const val HOUR_MS = 3_600_000L
    const val DEFAULT_THRESHOLD_MS = 12 * HOUR_MS

    /** Whole hours, if the silence is at least [thresholdMs]; otherwise null. */
    fun hours(ageMs: Long, thresholdMs: Long = DEFAULT_THRESHOLD_MS): Int? =
        if (ageMs < 0 || ageMs < thresholdMs) null else (ageMs / HOUR_MS).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()

    /** The app's fixed English status notice (never sent over the network). */
    fun text(hours: Int): String = "No contact for $hours hours"
}
