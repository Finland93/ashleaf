package app.ashleaf.tor

import android.os.ParcelFileDescriptor

/**
 * JNI: `transport-tor/rust/src/jni.rs` (A27/C1). First loads tor-android's `libtor.so`,
 * whose `tor_api` functions the Rust layer calls. tor-android's `TorService` is not used.
 */
internal object NativeTor {
    const val OK = 0
    const val ERR_ARGS = -1
    const val ERR_LOAD = -2
    const val ERR_CONFIG = -3
    const val ERR_ALREADY = -4
    const val ERR_NOT_CREATED = -5
    const val RUN_STATE_ERR = -100

    init {
        System.loadLibrary("tor")
        System.loadLibrary("ashleaf_tor")
    }

    @JvmStatic external fun create(args: Array<ByteArray>): Int

    @JvmStatic external fun controlSocket(): Int

    @JvmStatic external fun run(): Int
}

/** Starting or running Tor failed. No keys or paths in the message. */
class TorStartException(val code: Int) : Exception("tor $code")

/**
 * One Tor run in the `:tor` process. Tor can run only once per process; a restart
 * is done by ending the `:tor` process.
 *
 * SECURITY-REVIEW: the returned control connection is owning (Tor shuts down when it is closed). It is never
 * handed outside the process.
 */
object TorRuntime {
    /** Starts Tor on a background thread and returns the control connection. [onExit] gets Tor's exit code. */
    fun start(args: List<String>, onExit: (Int) -> Unit): ParcelFileDescriptor {
        val rc = NativeTor.create(args.map { it.toByteArray(Charsets.UTF_8) }.toTypedArray())
        if (rc != NativeTor.OK) throw TorStartException(rc)
        val fd = NativeTor.controlSocket()
        if (fd < 0) throw TorStartException(NativeTor.ERR_CONFIG)
        val control = ParcelFileDescriptor.adoptFd(fd)
        Thread({ onExit(NativeTor.run()) }, "tor").apply { isDaemon = true }.start()
        return control
    }
}
