package app.ashleaf.tor

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class TorArgsTest {

    private val dir = "/data/user/0/app.ashleaf/no_backup/t"

    private fun value(args: List<String>, key: String): List<String> =
        args.indices.filter { args[it] == key }.map { args[it + 1] }

    @Test
    fun startsWithNetworkDisabledAndNoBridgesOnCommandLine() {
        val a = TorArgs.build(dir)
        assertEquals("tor", a.first())
        assertEquals(listOf("1"), value(a, "--DisableNetwork"))
        assertEquals(listOf("1"), value(a, "--ClientOnly"))
        assertEquals(listOf("1"), value(a, "--AvoidDiskWrites"))
        assertEquals(listOf("1"), value(a, "--SafeLogging"))
        // Bridges only over the control connection (ControlClient.setBridges); Tor would reject UseBridges 1 without them.
        assertTrue(a.none { it == "--Bridge" || it == "--UseBridges" })
    }

    @Test
    fun noTcpListenersOnlyUnixOnionSocks() {
        // A27/C2: the only SOCKS is a Unix socket that allows only .onion targets.
        val a = TorArgs.build(dir)
        // ExtendedErrors: onion errors as codes 0xF0–0xF7 (tests 4–5); only a local reply.
        assertEquals(listOf("unix:$dir/s OnionTrafficOnly ExtendedErrors"), value(a, "--SocksPort"))
        assertTrue(a.none { it.startsWith("--ControlPort") || it.startsWith("--HTTPTunnelPort") })
        assertTrue(a.none { it.contains("127.0.0.1") || it.contains("9050") })
    }

    @Test
    fun noTorrcFilesAndNoLogs() {
        val a = TorArgs.build(dir)
        assertEquals(listOf("/dev/null"), value(a, "-f"))
        assertEquals(listOf("/dev/null"), value(a, "--defaults-torrc"))
        assertTrue("--ignore-missing-torrc" in a)
        assertTrue("--quiet" in a)
        assertEquals(listOf("err file /dev/null"), value(a, "--Log"))
        assertEquals(listOf("$dir/d"), value(a, "--DataDirectory"))
    }

    @Test
    fun transportsAppended() {
        val a = TorArgs.build(dir, transports = listOf("obfs4 socks5 127.0.0.1:41234"))
        assertEquals(listOf("obfs4 socks5 127.0.0.1:41234"), value(a, "--ClientTransportPlugin"))
        assertEquals(listOf("1"), value(a, "--DisableNetwork"))
    }

    @Test
    fun rejectsUnsafePaths() {
        assertThrows(IllegalArgumentException::class.java) { TorArgs.build("relative/dir") }
        assertThrows(IllegalArgumentException::class.java) { TorArgs.build("/a b") }
        assertThrows(IllegalArgumentException::class.java) { TorArgs.build("/a\"b") }
        assertThrows(IllegalArgumentException::class.java) { TorArgs.build("/a\nb") }
        assertThrows(IllegalArgumentException::class.java) { TorArgs.build("/ä") }
        // The Unix socket path at most 107 bytes.
        assertThrows(IllegalArgumentException::class.java) { TorArgs.build("/" + "a".repeat(110)) }
    }

    @Test
    fun rejectsInjectionInTransportLines() {
        assertThrows(IllegalArgumentException::class.java) { TorArgs.build(dir, listOf("obfs4 x\nSocksPort 9050")) }
        assertThrows(IllegalArgumentException::class.java) { TorArgs.build(dir, listOf("obfs4 socks5 1\u0000")) }
        assertThrows(IllegalArgumentException::class.java) { TorArgs.build(dir, listOf("x".repeat(TorArgs.MAX_LINE + 1))) }
        assertThrows(IllegalArgumentException::class.java) { TorArgs.build(dir, listOf("")) }
    }

    @Test
    fun fitsNativeLimits() {
        val a = TorArgs.build(dir, List(30) { "t$it socks5 127.0.0.1:1" })
        assertTrue(a.size <= TorArgs.MAX_ARGS)
        assertFalse(a.any { it.toByteArray().size > TorArgs.MAX_LINE })
        assertThrows(IllegalArgumentException::class.java) { TorArgs.build(dir, List(60) { "t$it" }) }
    }

    @Test
    fun serviceSocketPerContactWithinPathLimit() {
        assertEquals("/data/t/h0", TorArgs.serviceSocket("/data/t", 0))
        assertEquals("/data/t/h${Int.MAX_VALUE}", TorArgs.serviceSocket("/data/t", Int.MAX_VALUE))
        assertThrows(IllegalArgumentException::class.java) { TorArgs.serviceSocket("/data/t", -1) }
        assertThrows(IllegalArgumentException::class.java) { TorArgs.serviceSocket("/" + "a".repeat(100), 12345) }
    }
}
