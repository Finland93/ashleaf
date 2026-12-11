package app.ashleaf.tor

/**
 * Tor's command line (A27/C2). No torrc files: all settings here, in memory.
 *
 * SECURITY-REVIEW:
 * - No TCP listeners: the only SOCKS is a Unix socket with the `OnionTrafficOnly` flag (not out
 *   to the open network even by accident). The control connection is an owning socketpair (NativeTor).
 * - `DisableNetwork 1` always at start. Bridges are given only over the control connection
 *   (`ControlClient.setBridges`, always `UseBridges=1`), and opening the network requires them: without bridges Tor cannot
 *   make a direct connection. The network is opened only over the control connection (TorHost).
 * - `ExtendedErrors`: onion errors as SOCKS codes 0xF0–0xF7 (e.g. 0xF4 = client auth missing).
 *   Applies only to Tor's reply on its own Unix socket; nothing more goes to the network.
 * - No logs (rule 3), `SafeLogging 1`.
 * - The arguments contain no secrets; keys only over the control connection (A26/P4).
 */
object TorArgs {
    /** The same limits as in the Rust layer (transport-tor/rust/src/lib.rs). */
    const val MAX_ARGS = 96
    const val MAX_LINE = 1024
    private const val MAX_SOCKET_PATH = 107

    fun build(baseDir: String, transports: List<String> = emptyList()): List<String> {
        require(baseDir.startsWith("/") && baseDir.all { it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it in "/._-" }) { "directory" }
        val socks = "$baseDir/s"
        require(socks.toByteArray().size <= MAX_SOCKET_PATH) { "path" }
        transports.forEach(::checkLine)
        val a = mutableListOf(
            "tor",
            "--quiet",
            "-f", "/dev/null",
            "--defaults-torrc", "/dev/null",
            "--ignore-missing-torrc",
            "--DataDirectory", "$baseDir/d",
            "--ClientOnly", "1",
            "--AvoidDiskWrites", "1",
            "--SocksPort", "unix:$socks OnionTrafficOnly ExtendedErrors",
            "--Log", "err file /dev/null",
            "--SafeLogging", "1",
            "--DisableNetwork", "1",
        )
        transports.forEach { a += listOf("--ClientTransportPlugin", it) }
        require(a.size <= MAX_ARGS) { "too many arguments" }
        return a
    }

    /**
     * Target socket for the onion services of contact [handle] (ADD_ONION Port=1,unix:...).
     * Its own socket for every contact: an incoming connection maps to the sender without
     * the peer being able to claim to be someone else (only they know the address and the client auth key).
     */
    fun serviceSocket(baseDir: String, handle: Int): String {
        require(handle >= 0)
        return "$baseDir/h$handle".also { require(it.toByteArray().size <= MAX_SOCKET_PATH) { "path" } }
    }

    /** A30: target socket of the temporary pairing address (one pairing at a time). */
    fun pairSocket(baseDir: String): String = "$baseDir/p".also { require(it.toByteArray().size <= MAX_SOCKET_PATH) { "path" } }

    private fun checkLine(s: String) {
        require(s.isNotEmpty() && s.toByteArray().size <= MAX_LINE) { "line length" }
        require(s.all { it in ' '..'~' }) { "forbidden character" }
    }
}
