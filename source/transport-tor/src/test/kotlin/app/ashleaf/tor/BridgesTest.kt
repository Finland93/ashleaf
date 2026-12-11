package app.ashleaf.tor

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream

class BridgesTest {

    private val fp = Regex("[0-9A-F]{40}")

    @Test
    fun onlyObfs4AndSnowflakeFromPinnedSource() {
        assertEquals(7, Bridges.OBFS4.size)
        assertEquals(2, Bridges.SNOWFLAKE.size)
        assertEquals(Bridges.SNOWFLAKE + Bridges.OBFS4, Bridges.ALL)
        assertTrue(Bridges.ALL.size <= ControlClient.MAX_BRIDGES)
        Bridges.OBFS4.forEach { l ->
            val p = l.split(' ')
            assertEquals(5, p.size)
            assertEquals("obfs4", p[0])
            assertTrue(fp.matches(p[2]))
            assertTrue(p[3].startsWith("cert=") && p[3].length == 5 + 70)
            assertTrue(p[4] == "iat-mode=0" || p[4] == "iat-mode=1")
        }
        Bridges.SNOWFLAKE.forEach { l ->
            val p = l.split(' ')
            assertEquals("snowflake", p[0])
            assertEquals("fingerprint=${p[2]}", p[3])
            assertTrue(fp.matches(p[2]))
        }
    }

    @Test
    fun noGoogleStunNoMoatNoOtherTransports() {
        // C4: no Google STUN servers, no meek/webtunnel/dnstt, no Moat.
        Bridges.ALL.forEach { l ->
            assertFalse(l.contains("google", ignoreCase = true))
            assertFalse(l.contains("moat", ignoreCase = true))
            assertTrue(l.startsWith("obfs4 ") || l.startsWith("snowflake "))
        }
        Bridges.SNOWFLAKE.forEach { l ->
            val ice = l.split(' ').single { it.startsWith("ice=") }.removePrefix("ice=").split(',')
            assertTrue(ice.isNotEmpty())
            ice.forEach { assertTrue(it, Regex("stun:[a-z0-9.-]+:3478").matches(it)) }
        }
    }

    @Test
    fun acceptedByControlClientValidation() {
        val out = ByteArrayOutputStream()
        val c = ControlClient(ByteArrayInputStream("250 OK\r\n".toByteArray()), out)
        c.setBridges(Bridges.ALL, listOf("obfs4 socks5 127.0.0.1:1000", "snowflake socks5 127.0.0.1:1001"))
        assertTrue(out.toString(Charsets.US_ASCII).startsWith("SETCONF UseBridges=1 "))
    }

    @Test
    fun pluginLines() {
        assertEquals("obfs4 socks5 127.0.0.1:4000", Bridges.plugin("obfs4", 4000))
        assertThrows(IllegalArgumentException::class.java) { Bridges.plugin("meek_lite", 4000) }
        assertThrows(IllegalArgumentException::class.java) { Bridges.plugin("obfs4", 0) }
        assertThrows(IllegalArgumentException::class.java) { Bridges.plugin("obfs4", 65536) }
    }
}
