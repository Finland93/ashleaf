package app.ashleaf.lock

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** T-04 and T-08: external keyboard and showing touches. */
class InputGuardTest {
    private val keyboard = InputGuard.SOURCE_KEYBOARD
    private val alpha = InputGuard.KEYBOARD_TYPE_ALPHABETIC
    private val nonAlpha = InputGuard.KEYBOARD_TYPE_NON_ALPHABETIC

    @Test
    fun externalKeyboardOfAnyKindIsDetected() {
        assertTrue(InputGuard.isExternalKeyboard(keyboard, alpha, external = true, virtual = false))
        // E.g. a HID injector that reports itself as a numeric keypad.
        assertTrue(InputGuard.isExternalKeyboard(keyboard, nonAlpha, external = true, virtual = false))
    }

    @Test
    fun builtInButtonsAndVirtualDevicesAreNotExternalKeyboards() {
        // Power and volume buttons, the gesture back key (virtual).
        assertFalse(InputGuard.isExternalKeyboard(keyboard, nonAlpha, external = false, virtual = false))
        assertFalse(InputGuard.isExternalKeyboard(keyboard, alpha, external = false, virtual = true))
        // An external mouse or game controller without a keyboard source.
        assertFalse(InputGuard.isExternalKeyboard(0, InputGuard.KEYBOARD_TYPE_NONE, external = true, virtual = false))
    }

    @Test
    fun keysFromExternalOrUnknownDevicesAreRejected() {
        assertFalse(InputGuard.acceptKey(deviceKnown = true, external = true))
        assertFalse(InputGuard.acceptKey(deviceKnown = false, external = false))
        assertTrue(InputGuard.acceptKey(deviceKnown = true, external = false))
    }

    @Test
    fun showTouchesOrPointerLocationBlocks() {
        assertFalse(InputGuard.pointerOverlay(0, 0))
        assertTrue(InputGuard.pointerOverlay(1, 0))
        assertTrue(InputGuard.pointerOverlay(0, 1))
    }

    @Test
    fun unreadableSettingFailsClosed() {
        assertTrue(InputGuard.pointerOverlay(null, 0))
        assertTrue(InputGuard.pointerOverlay(0, null))
    }

    @Test
    fun blockTextNamesEveryActiveReasonInFixedOrder() {
        assertEquals(null, InputGuard.blockText(emptySet()))
        assertEquals("Turn off accessibility services to use Ashleaf.", InputGuard.blockText(setOf(InputGuard.Blocker.ACCESSIBILITY)))
        assertEquals(
            "Turn off \"Show taps\" and \"Pointer location\" in developer options to use Ashleaf.",
            InputGuard.blockText(setOf(InputGuard.Blocker.POINTER_OVERLAY)),
        )
        assertEquals(
            "Turn off accessibility services to use Ashleaf.",
            InputGuard.blockText(setOf(InputGuard.Blocker.POINTER_OVERLAY, InputGuard.Blocker.ACCESSIBILITY)),
        )
    }
}
