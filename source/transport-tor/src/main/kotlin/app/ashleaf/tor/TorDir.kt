package app.ashleaf.tor

import java.io.File
import java.io.IOException
import java.io.RandomAccessFile

/**
 * A37/J4: destroying Tor's disk state in the `:tor` process after the notifications are sent (the same method as
 * the main process CryptoWipe: zeros, sync, delete). The folder holds no messages and no keys
 * (onion keys only in RAM, DiscardPK), only Tor's cache and state.
 *
 * SECURITY-REVIEW: an error does not stop it; overwriting flash memory is not guaranteed (as in CryptoWipe).
 */
internal object TorDir {
    fun shred(dir: File) {
        val all = dir.walkBottomUp().toList()
        for (f in all) {
            if (f.isFile) overwrite(f)
            f.delete()
        }
    }

    private fun overwrite(f: File) {
        try {
            RandomAccessFile(f, "rws").use { raf ->
                val zeros = ByteArray(64 * 1024)
                var left = raf.length()
                raf.seek(0)
                while (left > 0) {
                    val n = minOf(left, zeros.size.toLong()).toInt()
                    raf.write(zeros, 0, n)
                    left -= n
                }
            }
        } catch (_: IOException) {
            // Deletion is attempted anyway.
        }
    }
}
