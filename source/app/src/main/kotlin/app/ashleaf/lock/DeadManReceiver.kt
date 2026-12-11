package app.ashleaf.lock

import android.app.AlarmManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.UserManager
import app.ashleaf.net.TorHostPort
import app.ashleaf.storage.CryptoWipe
import app.ashleaf.storage.DeadManSwitch

/** The app folders from a context: CE = noBackupFilesDir, DE = device-protected noBackupFilesDir. */
fun appDirs(context: Context) = AppDirs(
    ceFiles = context.noBackupFilesDir,
    deFiles = context.createDeviceProtectedStorageContext().noBackupFilesDir,
)

/**
 * Dead man's switch wake-up. An inexact alarm is enough: the check is also done
 * at boot and when the app is unlocked. Needs no SCHEDULE_EXACT_ALARM permission.
 */
object DeadManAlarm {
    const val ACTION = "app.ashleaf.action.DMS_CHECK"

    /** An open view in the same process: after the wipe it must not keep showing the old state. */
    @Volatile var onWiped: (() -> Unit)? = null

    fun scheduler(context: Context) = WakeScheduler { at -> schedule(context.applicationContext, at) }

    fun schedule(context: Context, atWallMillis: Long?) {
        val am = context.getSystemService(AlarmManager::class.java)
        val pi = PendingIntent.getBroadcast(
            context,
            0,
            Intent(context, DeadManReceiver::class.java).setAction(ACTION),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        if (atWallMillis == null) am.cancel(pi) else am.setAndAllowWhileIdle(AlarmManager.RTC_WAKEUP, atWallMillis, pi)
    }
}

/**
 * Checks the deadline on wake-up and after boot, also before the first unlock (BFU).
 *
 * BFU: CE files are not available. The marker `wipe-pending` is written first, then
 * the Keystore keys are destroyed (this already makes the data unreadable). The files are deleted
 * at BOOT_COMPLETED or when the app starts.
 *
 * SECURITY-REVIEW: exported=false (only the system and the app itself can send),
 * fail-safe (a corrupted timer = exceeded), BFU order marker → keys.
 */
class DeadManReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        when (intent.action) {
            DeadManAlarm.ACTION, Intent.ACTION_LOCKED_BOOT_COMPLETED, Intent.ACTION_BOOT_COMPLETED -> Unit
            else -> return
        }
        val pending = goAsync()
        Thread {
            try {
                run(context.applicationContext)
            } finally {
                pending.finish()
            }
        }.start()
    }

    private fun run(context: Context) {
        val de = context.createDeviceProtectedStorageContext().noBackupFilesDir
        val dms = DeadManSwitch(de)
        val unlocked = context.getSystemService(UserManager::class.java).isUserUnlocked
        val expired = dms.check(System.currentTimeMillis()) == DeadManSwitch.Check.EXPIRED
        when {
            !expired && !dms.wipePending() -> DeadManAlarm.schedule(context, dms.deadline())
            unlocked -> {
                // A37/J1: the armed notifications (0x04) of a `:tor` started while unlocked, before the wipe. J3: in BFU
                // (not unlocked after boot) there is no `:tor`, and no notifications go out.
                val port = TorHostPort(context)
                val fired = port.fire(app.ashleaf.net.Messenger.STATUS_WIPED_TIMER) >= 0
                if (fired) port.release()
                val dirs = appDirs(context)
                CryptoWipe.wipeAll(if (fired) dirs.all else dirs.all + dirs.tor, emptyList())
                // SECURITY-REVIEW: `:tor` off (the locked-state keys e…e+7). If the activity is bound, its
                // coordinator stops the service in onWiped.
                if (!fired) TorHostPort.stop(context)
                DeadManAlarm.schedule(context, null)
                DeadManAlarm.onWiped?.invoke()
            }
            else -> {
                dms.markWipePending()
                CryptoWipe.wipeAll(emptyList(), emptyList())
            }
        }
    }
}
