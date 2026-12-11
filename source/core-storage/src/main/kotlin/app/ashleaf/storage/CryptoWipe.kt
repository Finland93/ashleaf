package app.ashleaf.storage

import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import java.security.GeneralSecurityException
import java.security.KeyStore

/** Reason for the wipe. The wipe is always complete whatever the reason. */
enum class WipeReason { WRONG_PASSCODE, PANIC, DURESS, TIMER, CLONE_DETECTED }

/** What was left undone in the wipe. Empty = everything succeeded. Contains no paths or names. */
data class WipeReport(val keystoreFailures: Int, val fileFailures: Int) {
    val complete: Boolean get() = keystoreFailures == 0 && fileFailures == 0
}

/**
 * Crypto wipe, in order:
 * 1. wipe notifications to the Tor process ([beforeKeys]),
 * 2. all the app's Keystore keys removed (K_wrap, K_aux, K_dev, …) — this makes the files
 *    unreadable even if flash keeps remnants of them,
 * 3. the files are overwritten with zeros and deleted (vault/, database, Tor directory),
 * 4. the caller wipes memory and shows the setup screen.
 *
 * Needs no authentication. A single error does not stop the wipe: every step is attempted.
 *
 * SECURITY-REVIEW: order (keys before files), so nothing is left half done because of an exception.
 * Note: overwriting flash memory is not guaranteed (wear levelling); the protection relies on destroying
 * the keys in StrongBox (A12: without rollback protection a residual risk).
 */
object CryptoWipe {

    fun wipeAll(
        directories: List<File>,
        extraFiles: List<File>,
        keyStore: () -> KeyStore = KeystoreKeys::keyStore,
        beforeKeys: () -> Unit = {},
    ): WipeReport {
        beforeKeys()
        val keyFailures = deleteAllKeys(keyStore)
        var fileFailures = 0
        for (f in extraFiles) if (!shred(f)) fileFailures++
        for (d in directories) fileFailures += shredTree(d)
        return WipeReport(keyFailures, fileFailures)
    }

    private fun deleteAllKeys(keyStore: () -> KeyStore): Int {
        var failures = 0
        val ks = try {
            keyStore()
        } catch (e: GeneralSecurityException) {
            return 1
        } catch (e: IOException) {
            return 1
        }
        val aliases = try {
            ks.aliases().toList()
        } catch (e: GeneralSecurityException) {
            return 1
        }
        for (alias in aliases) {
            try {
                ks.deleteEntry(alias)
            } catch (e: GeneralSecurityException) {
                failures++
            }
        }
        return failures
    }

    /** Overwrites with zeros, syncs and deletes. Returns false if the file remained. */
    fun shred(file: File): Boolean {
        if (!file.exists()) return true
        try {
            RandomAccessFile(file, "rws").use { raf ->
                val zeros = ByteArray(64 * 1024)
                var left = raf.length()
                raf.seek(0)
                while (left > 0) {
                    val n = minOf(left, zeros.size.toLong()).toInt()
                    raf.write(zeros, 0, n)
                    left -= n
                }
                raf.fd.sync()
            }
        } catch (e: IOException) {
            // Continue to deletion; overwriting is not the basis of the protection (the keys are already destroyed).
        }
        return file.delete() || !file.exists()
    }

    private fun shredTree(dir: File): Int {
        if (!dir.exists()) return 0
        var failures = 0
        dir.listFiles()?.forEach { child ->
            failures += if (child.isDirectory) shredTree(child) else if (shred(child)) 0 else 1
        }
        if (!dir.delete() && dir.exists()) failures++
        return failures
    }
}
