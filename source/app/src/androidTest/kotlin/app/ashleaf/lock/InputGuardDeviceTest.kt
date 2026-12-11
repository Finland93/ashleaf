package app.ashleaf.lock

import android.hardware.input.InputManager
import android.provider.Settings
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** T-04 and T-08 on a device: the settings are readable by the app, and the device's own inputs are not external. */
class InputGuardDeviceTest {
    private val ins = InstrumentationRegistry.getInstrumentation()
    private val ctx = ins.targetContext

    private fun shell(cmd: String) {
        val pfd = ins.uiAutomation.executeShellCommand(cmd)
        val n = android.os.ParcelFileDescriptor.AutoCloseInputStream(pfd).use { s -> s.readBytes().size }
        check(n >= 0)
    }

    private fun read(name: String): Int? = try {
        Settings.System.getInt(ctx.contentResolver, name, 0)
    } catch (_: SecurityException) {
        null
    }

    @After
    fun restore() {
        shell("settings put system show_touches 0")
        shell("settings put system pointer_location 0")
    }

    @Test
    fun settingsAreReadableAndFollowChanges() {
        restore()
        assertEquals(0, read("show_touches"))
        assertEquals(0, read("pointer_location"))
        assertFalse(InputGuard.pointerOverlay(read("show_touches"), read("pointer_location")))
        shell("settings put system show_touches 1")
        assertTrue(InputGuard.pointerOverlay(read("show_touches"), read("pointer_location")))
        shell("settings put system show_touches 0")
        shell("settings put system pointer_location 1")
        assertTrue(InputGuard.pointerOverlay(read("show_touches"), read("pointer_location")))
    }

    @Test
    fun builtInDevicesAreNotExternalKeyboards() {
        val im = ctx.getSystemService(InputManager::class.java)
        for (id in im.inputDeviceIds) {
            val d = im.getInputDevice(id) ?: continue
            if (d.isExternal) continue // the emulator's host devices may show as external
            assertFalse(d.name, InputGuard.isExternalKeyboard(d.sources, d.keyboardType, d.isExternal, d.isVirtual))
        }
    }
}
