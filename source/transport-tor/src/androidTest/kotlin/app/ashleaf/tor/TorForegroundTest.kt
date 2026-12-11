package app.ashleaf.tor

import android.Manifest
import android.app.ActivityManager
import android.app.Notification
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.os.SystemClock
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/** A27/C5: `:tor` as a foreground service, the notification only "Running". The network stays closed. */
@RunWith(AndroidJUnit4::class)
class TorForegroundTest {

    private val ctx = ApplicationProvider.getApplicationContext<Context>()

    @After
    fun tearDown() {
        ctx.stopService(Intent(ctx, TorHostService::class.java))
    }

    @Suppress("DEPRECATION") // getRunningServices still returns the app's own services.
    private fun torForeground(): Boolean = ctx.getSystemService(ActivityManager::class.java)
        .getRunningServices(50)
        .any { it.service.className == TorHostService::class.java.name && it.foreground && it.process.endsWith(":tor") }

    @Test
    fun runsAsForegroundServiceWithMinimalNotification() {
        InstrumentationRegistry.getInstrumentation().uiAutomation
            .grantRuntimePermission(ctx.packageName, Manifest.permission.POST_NOTIFICATIONS)
        assertTrue(TorHostClient(ctx).startForeground())
        val deadline = SystemClock.elapsedRealtime() + 20_000
        while (!torForeground() && SystemClock.elapsedRealtime() < deadline) SystemClock.sleep(200)
        assertTrue(torForeground())

        val nm = ctx.getSystemService(NotificationManager::class.java)
        val n = nm.activeNotifications.single().notification
        assertEquals("Running", n.extras.getCharSequence(Notification.EXTRA_TITLE).toString())
        // Rule 8: no other text, no time, not on the lock screen.
        assertNull(n.extras.getCharSequence(Notification.EXTRA_TEXT))
        assertNull(n.extras.getCharSequence(Notification.EXTRA_SUB_TEXT))
        assertEquals(Notification.VISIBILITY_SECRET, n.visibility)
        assertNull(n.publicVersion)
        val ch = nm.getNotificationChannel(n.channelId)
        assertEquals(NotificationManager.IMPORTANCE_LOW, ch.importance)
        // The app cannot set the channel's lock screen setting (the system overrides it); the notification's own is enough.
        assertNull(ch.sound)

        // The network does not open with the foreground state.
        TorHostClient(ctx).use { c -> assertEquals(0, c.status()!!.activeServices) }
    }
}
