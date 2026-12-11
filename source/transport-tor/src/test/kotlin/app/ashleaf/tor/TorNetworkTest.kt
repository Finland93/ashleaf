package app.ashleaf.tor

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class TorNetworkTest {

    private val log = mutableListOf<String>()
    private var failBridges = false
    private var failStart = false

    private val transports = object : Transports {
        override fun start(): Map<String, Int> {
            log += "pt-start"
            if (failStart) throw TransportException("x")
            return mapOf("obfs4" to 4000, "snowflake" to 4001)
        }

        override fun stop() {
            log += "pt-stop"
        }
    }

    private val control = object : NetworkControl {
        override fun setBridges(lines: List<String>, plugins: List<String>) {
            if (failBridges) throw ControlException(513)
            log += "bridges ${lines.size} ${plugins.joinToString()}"
        }

        override fun setNetworkEnabled(enabled: Boolean) {
            log += "net $enabled"
        }
    }

    private val net = TorNetwork(control, transports)

    @Test
    fun enableStartsTransportsThenBridgesThenNetwork() {
        net.enable()
        assertTrue(net.enabled)
        assertEquals(
            listOf("pt-start", "bridges ${Bridges.ALL.size} obfs4 socks5 127.0.0.1:4000, snowflake socks5 127.0.0.1:4001", "net true"),
            log,
        )
        log.clear()
        net.enable()
        assertTrue(log.isEmpty())
        net.disable()
        assertFalse(net.enabled)
        // The network off first, then the PT listeners closed (C2 residual: the port is open only while in use).
        assertEquals(listOf("net false", "pt-stop"), log)
    }

    @Test
    fun failureLeavesNetworkOffAndTransportsStopped() {
        failBridges = true
        assertThrows(ControlException::class.java) { net.enable() }
        assertFalse(net.enabled)
        assertEquals(listOf("pt-start", "pt-stop"), log)
        log.clear()
        failBridges = false
        failStart = true
        assertThrows(TransportException::class.java) { net.enable() }
        assertEquals(listOf("pt-start", "pt-stop"), log)
        assertFalse(net.enabled)
    }
}
