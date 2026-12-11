package app.ashleaf.tor

import IPtProxy.Controller
import IPtProxy.IPtProxy
import IPtProxy.OnTransportEvents

/**
 * obfs4 (Lyrebird) and the Snowflake client through IPtProxy in the `:tor` process (A27/C4).
 *
 * SECURITY-REVIEW:
 * - Client side only: IPtProxy's Snowflake proxy (a bridge for others) is never used;
 *   the build forbids referring to it (scanForbiddenApis).
 * - Logging off (`enableLogging=false`, rule 3). The state directory is in the app's no_backup area,
 *   not in Tor's default directory (rule 12).
 * - No upstream proxy (`proxy=""`). The listener is always `127.0.0.1:<random>`;
 *   the address is checked (residual C2: other network apps on the device may find the port).
 * - The Snowflake broker, front domains and ICE servers come from the bridge line ([Bridges]);
 *   the Controller fields are left empty, so no defaults are used.
 */
internal class IptTransports(private val stateDir: String) : Transports {

    private val names = listOf(IPtProxy.Obfs4, IPtProxy.Snowflake)
    private var controller: Controller? = null

    // Events are not logged (rule 3); the state is read from Tor.
    private val events = object : OnTransportEvents {
        override fun connected(name: String) = Unit
        override fun error(name: String, e: java.lang.Exception?) = Unit
        override fun stopped(name: String, e: java.lang.Exception?) = Unit
    }

    @Synchronized
    override fun start(): Map<String, Int> {
        val c = controller ?: (IPtProxy.newController(stateDir, false, false, "ERROR", events) ?: throw TransportException("controller"))
        controller = c
        val ports = HashMap<String, Int>()
        for (name in names) {
            try {
                c.start(name, "")
            } catch (_: java.lang.Exception) {
                // gomobile declares only java.lang.Exception; not a crypto path, error = no network (TorNetwork).
                throw TransportException(name)
            }
            val port = c.port(name).toInt()
            if (port !in 1..65535 || c.localAddress(name) != "127.0.0.1:$port") throw TransportException(name)
            ports[name] = port
        }
        return ports
    }

    @Synchronized
    override fun stop() {
        controller?.let { c -> names.forEach { c.stop(it) } }
    }
}
