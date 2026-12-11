package app.ashleaf.lock

/**
 * T-04 and T-08: input and screen leak paths that block or lock.
 * Pure decision logic; MainActivity reads the devices and settings and calls these.
 *
 * - T-04: an external keyboard (also a HID injector) can enter the code or record presses.
 *   The presses are rejected and connecting one locks.
 * - T-08: "Show taps" and "Pointer location" draw touches visibly also on top of a FLAG_SECURE window
 *   (screen, filming with another device). Either one on → use blocked.
 */
object InputGuard {
    // The same values as android.view.InputDevice (constants, so the logic is tested on the JVM).
    const val SOURCE_KEYBOARD = 0x00000101
    const val KEYBOARD_TYPE_NONE = 0
    const val KEYBOARD_TYPE_NON_ALPHABETIC = 1
    const val KEYBOARD_TYPE_ALPHABETIC = 2

    enum class Blocker { ACCESSIBILITY, POINTER_OVERLAY }

    /** An external, non-virtual device with a keyboard source (regardless of type). */
    fun isExternalKeyboard(sources: Int, keyboardType: Int, external: Boolean, virtual: Boolean): Boolean =
        external && !virtual && (sources and SOURCE_KEYBOARD) == SOURCE_KEYBOARD && keyboardType != KEYBOARD_TYPE_NONE

    // SECURITY-REVIEW: T-04. Only the device's own buttons (and virtual ones, e.g. the back gesture) are accepted;
    // an unknown device is rejected.
    fun acceptKey(deviceKnown: Boolean, external: Boolean): Boolean = deviceKnown && !external

    // SECURITY-REVIEW: T-08. An unreadable setting (null) is taken as on (fail closed).
    fun pointerOverlay(showTouches: Int?, pointerLocation: Int?): Boolean =
        showTouches != 0 || pointerLocation != 0

    /** The fixed text of the block view; accessibility first. null = no block. */
    fun blockText(active: Set<Blocker>): String? = when {
        Blocker.ACCESSIBILITY in active -> "Turn off accessibility services to use Ashleaf."
        Blocker.POINTER_OVERLAY in active -> "Turn off \"Show taps\" and \"Pointer location\" in developer options to use Ashleaf."
        else -> null
    }
}
