package app.ashleaf.lock

/**
 * Screen face down: the accelerometer z axis below [THRESHOLD] continuously
 * for [HOLD_MS]. Fires once; again only after the phone has been turned back.
 */
class FaceDownDetector {
    private var since: Long? = null
    private var fired = false

    fun onSample(z: Float, now: Long): Boolean {
        if (z > THRESHOLD) {
            since = null
            fired = false
            return false
        }
        val start = since ?: now.also { since = it }
        if (!fired && now - start >= HOLD_MS) {
            fired = true
            return true
        }
        return false
    }

    companion object {
        const val THRESHOLD = -7.5f // m/s², gravity -9.81 with the screen straight down
        const val HOLD_MS = 500L
    }
}
