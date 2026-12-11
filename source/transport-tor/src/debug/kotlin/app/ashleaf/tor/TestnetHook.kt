package app.ashleaf.tor

import android.content.Context
import java.io.File

/**
 * A33/D7: DEBUG BUILD ONLY. Whole-app A/B test in a private Tor network. If the test has
 * written the file `noBackupFilesDir/testnet.conf` (`device.txt`: 3 × DirAuthority, 1 × Bridge),
 * `:tor` uses the test network's directory servers and its bridge instead of the real ones.
 *
 * SECURITY-REVIEW: an empty counterpart in the release sources (`src/release`); `verifyReleaseDex` checks
 * that the release APK contains neither the string `TestingTorNetwork` nor `DirAuthority`. The device is in
 * airplane mode in the test; the only connection is `adb reverse` to the bridge port on 127.0.0.1 (D2).
 */
internal object TestnetHook {
    private fun lines(ctx: Context): List<String>? {
        val f = File(ctx.noBackupFilesDir, "testnet.conf")
        if (!f.isFile) return null
        return f.readLines(Charsets.US_ASCII).map { it.trim() }.filter { it.isNotEmpty() }
    }

    /** Extra arguments for Tor, or empty. A wrong file = error (no half test network). */
    fun torArgs(ctx: Context): List<String> {
        val l = lines(ctx) ?: return emptyList()
        val auths = l.filter { it.startsWith("DirAuthority ") }.map { it.removePrefix("DirAuthority ") }
        check(auths.size == 3 && l.count { it.startsWith("Bridge ") } == 1) { "testnet.conf" }
        return listOf("--TestingTorNetwork", "1") + auths.flatMap { listOf("--DirAuthority", it) }
    }

    /** The test network bridge (obfs4), or null = the production bridges. */
    fun bridges(ctx: Context): List<String>? = lines(ctx)?.single { it.startsWith("Bridge ") }?.removePrefix("Bridge ")?.let { listOf(it) }
}
