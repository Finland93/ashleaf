package app.ashleaf.lock

/**
 * The panic digit [PRESSES] times in a row within [WINDOW_MS] milliseconds.
 * Any other key breaks the run. The time is monotonic (SystemClock.elapsedRealtime).
 *
 * SECURITY-REVIEW: no confirmation, no delay; the caller starts the crypto wipe at once.
 */
class PanicDetector(private val digit: Int) {
    private val times = LongArray(PRESSES)
    private var count = 0

    /** [key] 0–9 or [NON_DIGIT] (⌫, OK). Returns true when the panic fires. */
    fun onKey(key: Int, now: Long): Boolean {
        if (key != digit) {
            count = 0
            return false
        }
        if (count == PRESSES) {
            times.copyInto(times, 0, 1, PRESSES)
            count--
        }
        times[count++] = now
        return count == PRESSES && now - times[0] <= WINDOW_MS
    }

    fun reset() {
        count = 0
    }

    companion object {
        const val PRESSES = 5
        const val WINDOW_MS = 3_000L
        const val NON_DIGIT = -1
    }
}
