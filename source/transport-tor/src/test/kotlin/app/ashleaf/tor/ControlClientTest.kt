package app.ashleaf.tor

import app.ashleaf.crypto.SecretBuffer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream

/** Reply formats: Tor control-spec (torspec, control-spec.txt, sections 2.3 and 3). */
class ControlClientTest {

    private val out = ByteArrayOutputStream()

    private fun client(replies: String) = ControlClient(ByteArrayInputStream(replies.toByteArray()), out)

    private fun sent(): String = out.toString(Charsets.US_ASCII)

    private val address = "25njqamcweflpvkl73j4szahhihoc4xt3ktcgjnpaingr5yhkenl5sid"

    private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

    // RFC 7748 6.1, Alice's public key; base32/base64 computed with coreutils.
    private val alicePub = hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")

    @Test
    fun getInfoSingleLine() {
        val c = client("250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=0 TAG=starting\r\n250 OK\r\n")
        assertEquals("NOTICE BOOTSTRAP PROGRESS=0 TAG=starting", c.getInfo(ControlClient.Info.BOOTSTRAP))
        assertEquals("GETINFO status/bootstrap-phase\r\n", sent())
    }

    @Test
    fun getInfoDataBlock() {
        val c = client("250+version=\r\n0.4.9.18\r\n.\r\n250 OK\r\n")
        assertEquals("0.4.9.18", c.getInfo(ControlClient.Info.VERSION))
    }

    @Test
    fun errorReplyThrowsWithCode() {
        val c = client("552 Unrecognized key\r\n")
        assertEquals(552, assertThrows(ControlException::class.java) { c.getInfo(ControlClient.Info.VERSION) }.code)
    }

    @Test
    fun networkOpensOnlyAfterBridges() {
        val c = client("250 OK\r\n250 OK\r\n250 OK\r\n")
        // No direct Tor connection.
        assertThrows(IllegalStateException::class.java) { c.setNetworkEnabled(true) }
        c.setNetworkEnabled(false)
        c.setBridges(listOf("obfs4 192.0.2.1:443 FP cert=c iat-mode=0"), listOf("obfs4 socks5 127.0.0.1:4000"))
        c.setNetworkEnabled(true)
        assertEquals(
            "SETCONF DisableNetwork=1\r\nSETCONF UseBridges=1 ClientTransportPlugin=\"obfs4 socks5 127.0.0.1:4000\" Bridge=\"obfs4 192.0.2.1:443 FP cert=c iat-mode=0\"\r\nSETCONF DisableNetwork=0\r\n",
            sent(),
        )
    }

    @Test
    fun failedBridgeSetupDoesNotUnlockNetwork() {
        val c = client("513 Unacceptable option value\r\n")
        assertThrows(ControlException::class.java) { c.setBridges(listOf("bad"), listOf("obfs4 socks5 127.0.0.1:4000")) }
        assertThrows(IllegalStateException::class.java) { c.setNetworkEnabled(true) }
    }

    @Test
    fun addOnionSendsExpandedKeyAndClientAuth() {
        val key = SecretBuffer.takeOwnership(ByteArray(64) { 1 })
        val c = client("250-ServiceID=$address\r\n250 OK\r\n")
        c.addOnion(key, alicePub, "/data/x/h", address)
        assertEquals(
            "ADD_ONION ED25519-V3:" + "AQEB".repeat(21) + "AQ==" +
                " Flags=DiscardPK,V3Auth Port=1,unix:/data/x/h ClientAuthV3=QUQPACMJGCTVI5ELPXOLIPXXLIG36OQNEY4BV5HLUSUY5KU3JZVA\r\n",
            sent(),
        )
        // The caller owns the key; the client does not wipe it.
        assertFalse(key.isWiped)
    }

    @Test
    fun addOnionWrongServiceIdIsRemovedAndRejected() {
        // A wrong address = a wrong key; the service is removed at once.
        val other = "a".repeat(56)
        val c = client("250-ServiceID=$other\r\n250 OK\r\n250 OK\r\n")
        assertThrows(ControlException::class.java) {
            c.addOnion(SecretBuffer.takeOwnership(ByteArray(64)), alicePub, "/data/x/h", address)
        }
        assertTrue(sent().endsWith("DEL_ONION $other\r\n"))
    }

    @Test
    fun clientAuthAdd() {
        val c = client("250 OK\r\n251 Client for onion existed and replaced\r\n")
        c.clientAuthAdd(address, SecretBuffer.takeOwnership(alicePub.copyOf()))
        c.clientAuthAdd(address, SecretBuffer.takeOwnership(alicePub.copyOf()))
        val line = "ONION_CLIENT_AUTH_ADD $address x25519:hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=\r\n"
        assertEquals(line + line, sent())
    }

    @Test
    fun removeAndShutdown() {
        val c = client("250 OK\r\n250 OK\r\n250 OK\r\n")
        c.delOnion(address)
        c.clientAuthRemove(address)
        c.shutdown()
        assertEquals("DEL_ONION $address\r\nONION_CLIENT_AUTH_REMOVE $address\r\nSIGNAL SHUTDOWN\r\n", sent())
    }

    @Test
    fun bridgesSetWithQuoting() {
        val c = client("250 OK\r\n")
        c.setBridges(listOf("obfs4 192.0.2.1:443 FP cert=a+b/c= iat-mode=0", "snowflake 192.0.2.3:80 FP2 url=https://x/"), listOf("obfs4 socks5 127.0.0.1:1", "snowflake socks5 127.0.0.1:65535"))
        assertEquals(
            "SETCONF UseBridges=1 ClientTransportPlugin=\"obfs4 socks5 127.0.0.1:1\" ClientTransportPlugin=\"snowflake socks5 127.0.0.1:65535\" Bridge=\"obfs4 192.0.2.1:443 FP cert=a+b/c= iat-mode=0\" Bridge=\"snowflake 192.0.2.3:80 FP2 url=https://x/\"\r\n",
            sent(),
        )
    }

    @Test
    fun rejectsInjection() {
        val c = client("")
        val plugins = listOf("obfs4 socks5 127.0.0.1:4000")
        assertThrows(IllegalArgumentException::class.java) { c.setBridges(listOf("x\" SocksPort=\"9050"), plugins) }
        assertThrows(IllegalArgumentException::class.java) { c.setBridges(listOf("x\r\nSIGNAL SHUTDOWN"), plugins) }
        assertThrows(IllegalArgumentException::class.java) { c.setBridges(emptyList(), plugins) }
        // PT only on loopback, only obfs4 and snowflake, only the socks5 form (no exec: no programs started).
        listOf("obfs4 socks5 0.0.0.0:1", "obfs4 socks5 127.0.0.1:0", "obfs4 socks5 127.0.0.1:65536", "meek_lite socks5 127.0.0.1:1", "obfs4 exec /bin/sh", "obfs4 socks5 127.0.0.1:1 x").forEach { p ->
            assertThrows(IllegalArgumentException::class.java) { c.setBridges(listOf("obfs4 192.0.2.1:443 FP"), listOf(p)) }
        }
        assertThrows(IllegalArgumentException::class.java) { c.setBridges(listOf("obfs4 192.0.2.1:443 FP"), emptyList()) }
        assertThrows(IllegalArgumentException::class.java) { c.delOnion("$address\r\nSIGNAL SHUTDOWN") }
        assertThrows(IllegalArgumentException::class.java) { c.delOnion(address.uppercase()) }
        assertThrows(IllegalArgumentException::class.java) {
            c.addOnion(SecretBuffer.takeOwnership(ByteArray(64)), alicePub, "/a b", address)
        }
        assertThrows(IllegalArgumentException::class.java) {
            c.addOnion(SecretBuffer.takeOwnership(ByteArray(32)), alicePub, "/a", address)
        }
        assertEquals("", sent())
    }

    @Test
    fun oversizedOrMalformedReplyClosesConnection() {
        val long = "250-" + "x".repeat(ControlClient.MAX_LINE) + "\r\n250 OK\r\n"
        assertThrows(ControlException::class.java) { client(long).getInfo(ControlClient.Info.VERSION) }
        val many = "250-a\r\n".repeat(ControlClient.MAX_LINES + 1) + "250 OK\r\n"
        assertThrows(ControlException::class.java) { client(many).getInfo(ControlClient.Info.VERSION) }
        assertThrows(ControlException::class.java) { client("25 OK\r\n").getInfo(ControlClient.Info.VERSION) }
        assertThrows(ControlException::class.java) { client("250 OK\n").getInfo(ControlClient.Info.VERSION) }
        // An asynchronous event: we do not subscribe to them, so it is a protocol error.
        assertThrows(ControlException::class.java) { client("650 CIRC 1 BUILT\r\n").getInfo(ControlClient.Info.VERSION) }
        // The connection was cut midway.
        assertThrows(ControlException::class.java) { client("250-a\r\n").getInfo(ControlClient.Info.VERSION) }
    }

    @Test
    fun brokenConnectionStaysBroken() {
        val c = client("999 x\r\n250 OK\r\n")
        assertThrows(ControlException::class.java) { c.getInfo(ControlClient.Info.VERSION) }
        assertThrows(ControlException::class.java) { c.setNetworkEnabled(false) }
    }

    @Test
    fun base32MatchesCoreutils() {
        assertEquals("QUQPACMJGCTVI5ELPXOLIPXXLIG36OQNEY4BV5HLUSUY5KU3JZVA", ControlClient.base32(alicePub))
        assertEquals("AAAAAAAA", ControlClient.base32(ByteArray(5)))
        assertEquals("", ControlClient.base32(ByteArray(0)))
    }
}
