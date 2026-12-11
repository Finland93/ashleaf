package app.ashleaf.tor

/** Start error of the PT listeners (obfs4, snowflake). */
class TransportException(message: String) : Exception(message)

/** Bridge protocols (IPtProxy). [start] returns transport name → loopback port. */
interface Transports {
    @Throws(TransportException::class)
    fun start(): Map<String, Int>

    fun stop()
}

/**
 * Opening and closing the network in `:tor` (A27/C2, C4).
 *
 * SECURITY-REVIEW:
 * - Order: PT listeners → bridges (`UseBridges=1`) → `DisableNetwork=0`. Without bridges the network
 *   is not opened (ControlClient checks the same), so no direct Tor connection is made.
 * - Any error: the network stays closed and the PT listeners are closed.
 * - Closing: the network first, then the listeners; the `127.0.0.1` ports are open only while the network is open.
 */
class TorNetwork(
    private val control: NetworkControl,
    private val transports: Transports,
    private val bridges: List<String> = Bridges.ALL,
) {

    var enabled = false
        private set

    @Synchronized
    fun enable() {
        if (enabled) return
        try {
            val ports = transports.start()
            val plugins = listOf(Bridges.OBFS4_TRANSPORT, Bridges.SNOWFLAKE_TRANSPORT).map {
                Bridges.plugin(it, ports[it] ?: throw TransportException(it))
            }
            control.setBridges(bridges, plugins)
            control.setNetworkEnabled(true)
            enabled = true
        } finally {
            if (!enabled) transports.stop()
        }
    }

    @Synchronized
    fun disable() {
        try {
            control.setNetworkEnabled(false)
        } finally {
            enabled = false
            transports.stop()
        }
    }
}
