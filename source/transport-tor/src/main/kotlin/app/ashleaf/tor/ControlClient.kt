package app.ashleaf.tor

import app.ashleaf.crypto.SecretBuffer
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.util.Base64

/** Tor control connection error. [code] = Tor's reply code (4xx/5xx) or a negative code of our own. */
class ControlException(val code: Int) : Exception("control $code")

/** The control commands TorHostCore needs (testability: a fake in JVM tests). */
interface TorControl {
    fun addOnion(expandedKey: SecretBuffer, clientAuthPublic: ByteArray, target: String, expectedAddress: String)
    fun delOnion(address: String)
    fun clientAuthAdd(address: String, authPrivate: SecretBuffer)
    fun clientAuthRemove(address: String)
}

/** Opening the network and the bridges (TorNetwork; a fake in JVM tests). */
interface NetworkControl {
    fun setBridges(lines: List<String>, plugins: List<String>)
    fun setNetworkEnabled(enabled: Boolean)
}

/**
 * Own Tor control connection client (B1, A27/C3). Runs in the `:tor` process over the owning socketpair
 * on (NativeTor). Supports only the commands this app needs.
 *
 * SECURITY-REVIEW:
 * - Keys (ADD_ONION, ONION_CLIENT_AUTH_ADD) are built in a ByteArray, not a String, and wiped
 *   right after sending (rule 10). The caller owns and wipes the SecretBuffers.
 * - No `Flags=Permanent` and no HiddenServiceDir: the keys live only in Tor's memory (A26/P4, rule 12).
 * - Every value going into a command is checked (no CR/LF, quote or backslash),
 *   so commands cannot be injected.
 * - Replies are bounded ([MAX_LINE], [MAX_LINES]); a protocol error cuts the connection for good
 *   (and because the connection is owning, Tor shuts down).
 */
class ControlClient(private val input: InputStream, private val output: OutputStream) : TorControl, NetworkControl, AutoCloseable {

    enum class Info(val key: String) {
        VERSION("version"),
        BOOTSTRAP("status/bootstrap-phase"),
        CIRCUIT_ESTABLISHED("status/circuit-established"),
        SOCKS_LISTENERS("net/listeners/socks"),
    }

    companion object {
        const val MAX_LINE = 4096
        const val MAX_LINES = 64
        const val MAX_BRIDGES = 32
        private val PLUGIN = Regex("""(obfs4|snowflake) socks5 127\.0\.0\.1:([1-9][0-9]{0,4})""")
        const val PROTOCOL = -1
        const val CLOSED = -2
        const val WRONG_SERVICE = -3
        const val EXPANDED_KEY_BYTES = 64
        const val X25519_BYTES = 32

        private val ADDRESS = Regex("[a-z2-7]{56}")
        private const val CR: Byte = 13
        private const val B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

        /** RFC 4648 base32 without padding (Tor's ClientAuthV3 format). */
        fun base32(b: ByteArray): String {
            val sb = StringBuilder((b.size * 8 + 4) / 5)
            var buf = 0
            var bits = 0
            for (x in b) {
                buf = (buf shl 8) or (x.toInt() and 0xff)
                bits += 8
                while (bits >= 5) {
                    sb.append(B32[(buf ushr (bits - 5)) and 31])
                    bits -= 5
                }
            }
            if (bits > 0) sb.append(B32[(buf shl (5 - bits)) and 31])
            return sb.toString()
        }
    }

    private class Entry(val text: String, val data: List<String>?)

    private var broken = false

    /** SECURITY-REVIEW: the network is opened only with bridges (no direct Tor connection). */
    private var bridgesSet = false

    @Synchronized
    fun getInfo(info: Info): String {
        val entries = command(ascii("GETINFO ${info.key}"))
        val prefix = info.key + "="
        val e = entries.firstOrNull { it.text.startsWith(prefix) } ?: fail(PROTOCOL)
        return e.data?.joinToString("\n") ?: e.text.removePrefix(prefix)
    }

    @Synchronized
    override fun setNetworkEnabled(enabled: Boolean) {
        check(!enabled || bridgesSet) { "network only with bridges" }
        command(ascii("SETCONF DisableNetwork=" + if (enabled) "0" else "1"))
    }

    /**
     * A27/C4: built-in bridges and their PT listeners. Always `UseBridges=1` (no direct connection).
     * SECURITY-REVIEW: [plugins] only of the form `obfs4|snowflake socks5 127.0.0.1:<port>`: no `exec`
     * (Tor starts no programs) and no other addresses.
     */
    @Synchronized
    override fun setBridges(lines: List<String>, plugins: List<String>) {
        require(lines.isNotEmpty() && lines.size <= MAX_BRIDGES)
        require(plugins.isNotEmpty() && plugins.size <= 2)
        lines.forEach(::checkValue)
        plugins.forEach { p ->
            val m = requireNotNull(PLUGIN.matchEntire(p))
            require(m.groupValues[2].toInt() in 1..65535)
        }
        command(
            ascii(
                "SETCONF UseBridges=1" + plugins.joinToString("") { " ClientTransportPlugin=\"$it\"" } +
                    lines.joinToString("") { " Bridge=\"$it\"" },
            ),
        )
        bridgesSet = true
    }

    /**
     * Hosts the onion service of one epoch (A26). [expandedKey] = 64 bytes in `ED25519-V3` format,
     * [clientAuthPublic] = X25519, [target] = Unix socket, [expectedAddress] = computed by OnionKeys.
     * If Tor reports a different address, the service is removed and [WRONG_SERVICE] is thrown.
     */
    @Synchronized
    override fun addOnion(expandedKey: SecretBuffer, clientAuthPublic: ByteArray, target: String, expectedAddress: String) {
        require(expandedKey.size == EXPANDED_KEY_BYTES && clientAuthPublic.size == X25519_BYTES)
        checkPath(target)
        checkAddress(expectedAddress)
        val entries = secretCommand(
            "ADD_ONION ED25519-V3:",
            expandedKey,
            " Flags=DiscardPK,V3Auth Port=1,unix:$target ClientAuthV3=${base32(clientAuthPublic)}",
        )
        val id = entries.firstOrNull { it.text.startsWith("ServiceID=") }?.text?.removePrefix("ServiceID=")
            ?: fail(PROTOCOL)
        if (id != expectedAddress) {
            if (ADDRESS.matches(id)) command(ascii("DEL_ONION $id"))
            throw ControlException(WRONG_SERVICE)
        }
    }

    @Synchronized
    override fun delOnion(address: String) {
        checkAddress(address)
        command(ascii("DEL_ONION $address"))
    }

    /** Client access key for the peer's service, only in Tor's memory (no `Flags=Permanent`). */
    @Synchronized
    override fun clientAuthAdd(address: String, authPrivate: SecretBuffer) {
        checkAddress(address)
        require(authPrivate.size == X25519_BYTES)
        secretCommand("ONION_CLIENT_AUTH_ADD $address x25519:", authPrivate, "")
    }

    @Synchronized
    override fun clientAuthRemove(address: String) {
        checkAddress(address)
        command(ascii("ONION_CLIENT_AUTH_REMOVE $address"))
    }

    @Synchronized
    fun shutdown() {
        command(ascii("SIGNAL SHUTDOWN"))
    }

    @Synchronized
    override fun close() {
        broken = true
        try {
            output.close()
        } catch (_: IOException) {
            // The connection is already cut; nothing can be done.
        }
        try {
            input.close()
        } catch (_: IOException) {
            // As above.
        }
    }

    private fun ascii(s: String): ByteArray = s.toByteArray(Charsets.US_ASCII)

    private fun secretCommand(prefix: String, secret: SecretBuffer, suffix: String): List<Entry> {
        val b64 = secret.withBytes { Base64.getEncoder().encode(it) }
        val p = ascii(prefix)
        val s = ascii(suffix)
        val cmd = ByteArray(p.size + b64.size + s.size)
        try {
            p.copyInto(cmd)
            b64.copyInto(cmd, p.size)
            s.copyInto(cmd, p.size + b64.size)
            return command(cmd)
        } finally {
            // SECURITY-REVIEW: the base64 copy of the key and the command are wiped.
            b64.fill(0)
            cmd.fill(0)
        }
    }

    /** Sends a command (without CRLF) and reads the reply. 4xx/5xx = ControlException, the connection stays. */
    private fun command(cmd: ByteArray): List<Entry> {
        if (broken) throw ControlException(CLOSED)
        try {
            output.write(cmd)
            output.write(byteArrayOf('\r'.code.toByte(), '\n'.code.toByte()))
            output.flush()
        } catch (_: IOException) {
            fail(CLOSED)
        }
        return readReply()
    }

    private fun readReply(): List<Entry> {
        val entries = mutableListOf<Entry>()
        var lines = 0
        while (true) {
            val line = readLine()
            if (++lines > MAX_LINES || line.length < 4) fail(PROTOCOL)
            val code = line.substring(0, 3).toIntOrNull() ?: fail(PROTOCOL)
            if (!line[0].isDigit() || code !in 200..599) fail(PROTOCOL)
            val text = line.substring(4)
            when (line[3]) {
                '-' -> entries += Entry(text, null)
                '+' -> {
                    val data = mutableListOf<String>()
                    while (true) {
                        val d = readLine()
                        if (++lines > MAX_LINES) fail(PROTOCOL)
                        if (d == ".") break
                        data += if (d.startsWith("..")) d.substring(1) else d
                    }
                    entries += Entry(text, data)
                }
                ' ' -> {
                    if (code in 400..599) throw ControlException(code)
                    if (code !in 200..299) fail(PROTOCOL)
                    entries += Entry(text, null)
                    return entries
                }
                else -> fail(PROTOCOL)
            }
        }
    }

    private fun readLine(): String {
        val buf = ByteArray(MAX_LINE)
        var n = 0
        while (true) {
            val b = try {
                input.read()
            } catch (_: IOException) {
                fail(CLOSED)
            }
            when {
                b < 0 -> fail(CLOSED)
                b == '\n'.code -> {
                    if (n == 0 || buf[n - 1] != '\r'.code.toByte()) fail(PROTOCOL)
                    return String(buf, 0, n - 1, Charsets.US_ASCII)
                }
                n >= MAX_LINE -> fail(PROTOCOL)
                n > 0 && buf[n - 1] == CR -> fail(PROTOCOL)
                b !in 0x20..0x7e && b != '\r'.code && b != '\t'.code -> fail(PROTOCOL)
                else -> buf[n++] = b.toByte()
            }
        }
    }

    private fun fail(code: Int): Nothing {
        close()
        throw ControlException(code)
    }

    private fun checkValue(s: String) {
        require(s.isNotEmpty() && s.length <= TorArgs.MAX_LINE)
        require(s.all { it in ' '..'~' && it != '"' && it != '\\' })
    }

    private fun checkPath(p: String) {
        require(p.startsWith("/") && p.length <= 107 && p.all { it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it in "/._-" })
    }

    private fun checkAddress(a: String) {
        require(ADDRESS.matches(a))
    }
}
