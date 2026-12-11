package app.ashleaf

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.Activity
import android.app.KeyguardManager
import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.hardware.input.InputManager
import android.database.ContentObserver
import android.provider.Settings
import android.view.InputDevice
import android.view.KeyEvent
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.view.MotionEvent
import android.view.Window
import android.view.WindowManager
import android.view.accessibility.AccessibilityManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import app.ashleaf.lock.AccessController
import app.ashleaf.lock.DeadManAlarm
import app.ashleaf.lock.DeviceAuthenticator
import app.ashleaf.lock.FaceDownDetector
import app.ashleaf.lock.InputGuard
import app.ashleaf.lock.appDirs
import app.ashleaf.net.AttestationChecks
import app.ashleaf.net.KeystoreDeviceKeys
import app.ashleaf.net.TorCoordinator
import app.ashleaf.storage.KeystoreKeys
import app.ashleaf.net.TorHostPort
import app.ashleaf.parser.IsolatedParser
import app.ashleaf.parser.PairingParser
import app.ashleaf.ui.AshleafRoot
import java.util.function.Consumer
import javax.crypto.Cipher

/**
 * The only activity. The state is in [AccessController]; this class handles the window protections,
 * the system PIN prompt and the auto-lock triggers.
 */
class MainActivity : ComponentActivity() {

    private lateinit var controller: AccessController
    private val main = Handler(Looper.getMainLooper())
    private val idleLock = Runnable { controller.lock() }
    private val faceDown = FaceDownDetector()
    private lateinit var sensors: SensorManager
    private lateinit var a11y: AccessibilityManager

    private val sensorListener = object : SensorEventListener {
        override fun onSensorChanged(event: SensorEvent) {
            if (faceDown.onSample(event.values[2], SystemClock.elapsedRealtime())) controller.lock()
        }

        override fun onAccuracyChanged(sensor: Sensor, accuracy: Int) = Unit
    }

    /** Screen recording running (API 35+) → lock. FLAG_SECURE covers the content in any case. */
    private val recordingCallback = Consumer<Int> { state ->
        if (state == WindowManager.SCREEN_RECORDING_STATE_VISIBLE) controller.lock()
    }

    /** Screenshot attempt → lock. */
    private val captureCallback = Activity.ScreenCaptureCallback { controller.lock() }

    private val a11yListener = AccessibilityManager.AccessibilityStateChangeListener { checkAccessibility() }

    private lateinit var inputs: InputManager

    /** T-04: connecting an external keyboard (also a changed device) locks. */
    private val inputListener = object : InputManager.InputDeviceListener {
        override fun onInputDeviceAdded(deviceId: Int) = checkKeyboard(deviceId)
        override fun onInputDeviceChanged(deviceId: Int) = checkKeyboard(deviceId)
        override fun onInputDeviceRemoved(deviceId: Int) = Unit
    }

    /** T-08: a settings change is checked at once. */
    private val pointerObserver = object : ContentObserver(main) {
        override fun onChange(selfChange: Boolean) = checkPointerOverlay()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        // SECURITY-REVIEW: FLAG_SECURE is set before the first draw and is never removed
        // (rule 4). The recents screenshot is blocked separately.
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE,
        )
        // SECURITY-REVIEW: overlays of other apps hidden while this window is visible (T-02).
        window.setHideOverlayWindows(true)
        super.onCreate(savedInstanceState)
        setRecentsScreenshotEnabled(false)

        sensors = getSystemService(SensorManager::class.java)
        a11y = getSystemService(AccessibilityManager::class.java)
        inputs = getSystemService(InputManager::class.java)
        val keyguard = getSystemService(KeyguardManager::class.java)
        controller = AccessController(
            dirs = appDirs(this),
            deviceSecure = { keyguard.isDeviceSecure },
            auth = DeviceAuthenticator(::authenticate),
            wake = DeadManAlarm.scheduler(this),
            tor = TorCoordinator(
                TorHostPort(this), System::currentTimeMillis, ownDevice = KeystoreKeys::devicePublicKey,
                attestation = AttestationChecks.create(this),
                deviceKeys = KeystoreDeviceKeys,
            ),
        )
        // SECURITY-REVIEW: rule 14: all external data is parsed in the isolated process.
        // The service starts only on the first call.
        if (PairingParser.backend == null) PairingParser.backend = IsolatedParser(applicationContext)
        // E7: notification permission only after the first successful pairing; refusing does not block use.
        controller.onPaired = {
            if (checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) != android.content.pm.PackageManager.PERMISSION_GRANTED) {
                requestPermissions(arrayOf(android.Manifest.permission.POST_NOTIFICATIONS), 1)
            }
        }
        setContent { AshleafRoot(controller) }
        DeadManAlarm.onWiped = { main.post { controller.onExternalWipe() } }
        window.decorView.filterTouchesWhenObscured = true
        window.callback = KeyFilter(window.callback)
        window.decorView.setAccessibilityDataSensitive(android.view.View.ACCESSIBILITY_DATA_SENSITIVE_YES)
        checkAccessibility()
        checkPointerOverlay()
        controller.start()
    }

    /**
     * The system's own PIN prompt. Only the device credential, no biometrics.
     * SECURITY-REVIEW: the CryptoObject binds the confirmation to exactly this K_wrap operation.
     */
    private fun authenticate(cipher: Cipher?, onResult: (Cipher?) -> Unit) {
        val prompt = BiometricPrompt.Builder(this)
            .setTitle("Confirm device PIN")
            .setAllowedAuthenticators(BiometricManager.Authenticators.DEVICE_CREDENTIAL)
            .build()
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                onResult(if (cipher == null) null else result.cryptoObject?.cipher)
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                onResult(null)
            }
        }
        if (cipher == null) {
            prompt.authenticate(CancellationSignal(), mainExecutor, callback)
        } else {
            prompt.authenticate(BiometricPrompt.CryptoObject(cipher), CancellationSignal(), mainExecutor, callback)
        }
    }

    /**
     * SECURITY-REVIEW: touches coming through an obscured window are rejected (tapjacking, T-02).
     * Also partially obscured: otherwise an overlay could steer keyboard presses.
     */
    override fun dispatchTouchEvent(ev: MotionEvent): Boolean {
        val obscuredFlags = MotionEvent.FLAG_WINDOW_IS_OBSCURED or MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED
        if (ev.flags and obscuredFlags != 0) return false
        return super.dispatchTouchEvent(ev)
    }

    /**
     * SECURITY-REVIEW: T-04. Key presses of an external or unknown device are rejected entirely
     * (not to the lock screen, not to views) at window level, before any view sees them. The device's own
     * buttons pass normally. A Window.Callback wrapper, because ComponentActivity.dispatchKeyEvent is restricted.
     */
    private class KeyFilter(private val inner: Window.Callback) : Window.Callback by inner {
        override fun dispatchKeyEvent(event: KeyEvent): Boolean {
            val device = event.device
            if (!InputGuard.acceptKey(device != null, device?.isExternal ?: true)) return true
            return inner.dispatchKeyEvent(event)
        }

        override fun dispatchKeyShortcutEvent(event: KeyEvent): Boolean {
            val device = event.device
            if (!InputGuard.acceptKey(device != null, device?.isExternal ?: true)) return true
            return inner.dispatchKeyShortcutEvent(event)
        }
    }

    private fun checkKeyboard(deviceId: Int) {
        val d = inputs.getInputDevice(deviceId) ?: return
        if (InputGuard.isExternalKeyboard(d.sources, d.keyboardType, d.isExternal, d.isVirtual)) controller.onExternalKeyboard()
    }

    /** T-08: "Show taps" or "Pointer location" on → use blocked. An unreadable setting = on. */
    private fun checkPointerOverlay() {
        controller.setPointerOverlayActive(InputGuard.pointerOverlay(systemInt(SHOW_TOUCHES), systemInt(POINTER_LOCATION)))
    }

    private fun systemInt(name: String): Int? = try {
        Settings.System.getInt(contentResolver, name, 0)
    } catch (_: SecurityException) {
        null
    }

    /** Every touch resets the inactivity timer. */
    override fun onUserInteraction() {
        super.onUserInteraction()
        resetIdleTimer()
    }

    private fun resetIdleTimer() {
        main.removeCallbacks(idleLock)
        main.postDelayed(idleLock, IDLE_LOCK_MS)
    }

    /** T-02: any enabled accessibility service blocks use. */
    private fun checkAccessibility() {
        val active = a11y.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK).isNotEmpty()
        controller.setAccessibilityActive(active)
    }

    override fun onStart() {
        super.onStart()
        a11y.addAccessibilityStateChangeListener(a11yListener)
        inputs.registerInputDeviceListener(inputListener, main)
        for (name in listOf(SHOW_TOUCHES, POINTER_LOCATION)) {
            contentResolver.registerContentObserver(Settings.System.getUriFor(name), false, pointerObserver)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) {
            val state = windowManager.addScreenRecordingCallback(mainExecutor, recordingCallback)
            if (state == WindowManager.SCREEN_RECORDING_STATE_VISIBLE) controller.lock()
        }
        registerScreenCaptureCallback(mainExecutor, captureCallback)
    }

    override fun onResume() {
        super.onResume()
        controller.obscured = false
        checkAccessibility()
        checkPointerOverlay()
        controller.onForeground()
        sensors.getDefaultSensor(Sensor.TYPE_ACCELEROMETER)?.let {
            sensors.registerListener(sensorListener, it, SensorManager.SENSOR_DELAY_NORMAL)
        }
        resetIdleTimer()
    }

    override fun onPause() {
        // Rule 11: an empty view before going to the background.
        controller.obscured = true
        controller.releaseMessage() // A40/V3: the text out at once, also in the notification shade and task switching
        sensors.unregisterListener(sensorListener)
        main.removeCallbacks(idleLock)
        super.onPause()
    }

    override fun onStop() {
        controller.lock()
        unregisterScreenCaptureCallback(captureCallback)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) {
            windowManager.removeScreenRecordingCallback(recordingCallback)
        }
        a11y.removeAccessibilityStateChangeListener(a11yListener)
        inputs.unregisterInputDeviceListener(inputListener)
        contentResolver.unregisterContentObserver(pointerObserver)
        super.onStop()
    }

    override fun onDestroy() {
        DeadManAlarm.onWiped = null
        controller.detachTor()
        super.onDestroy()
    }

    private companion object {
        const val IDLE_LOCK_MS = 2 * 60_000L

        // Settings.System keys (@Readable, no public constant in the SDK).
        const val SHOW_TOUCHES = "show_touches"
        const val POINTER_LOCATION = "pointer_location"
    }
}
