package app.ashleaf.tor

import app.ashleaf.parser.OuterRecord
import app.ashleaf.parser.ParseException
import app.ashleaf.parser.RecordKind
import app.ashleaf.parser.RecordParser
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream

/** SOCKS5 error: [code] = the server reply code (Tor's extended 0xF0–0xF7) or [Socks5.ERR_PROTOCOL]. */
class Socks5Exception(val code: Int) : IOException("socks $code")

/**
 * Minimal SOCKS5 client (RFC 1928) for Tor's Unix SOCKS socket (A27/C2): no authentication,
 * only CONNECT to the domain `<address>.onion`. Tor allows only onion targets
 * (`OnionTrafficOnly`), and this checks the same before sending.
 */
object Socks5 {
    const val ERR_PROTOCOL = -1
    private val ADDRESS = Regex("[a-z2-7]{56}")

    fun handshake(input: InputStream, output: OutputStream, address: String, port: Int) {
        require(ADDRESS.matches(address) && port in 1..65535)
        val host = "$address.onion".toByteArray(Charsets.US_ASCII)
        output.write(byteArrayOf(5, 1, 0))
        output.flush()
        val g = readExact(input, 2)
        if (g[0] != 5.toByte() || g[1] != 0.toByte()) throw Socks5Exception(ERR_PROTOCOL)
        output.write(byteArrayOf(5, 1, 0, 3, host.size.toByte()) + host + byteArrayOf((port ushr 8).toByte(), port.toByte()))
        output.flush()
        val r = readExact(input, 4)
        if (r[0] != 5.toByte() || r[2] != 0.toByte()) throw Socks5Exception(ERR_PROTOCOL)
        val rep = r[1].toInt() and 0xff
        val addrLen = when (r[3].toInt()) {
            1 -> 4
            4 -> 16
            3 -> readExact(input, 1)[0].toInt() and 0xff
            else -> throw Socks5Exception(ERR_PROTOCOL)
        }
        readExact(input, addrLen + 2)
        if (rep != 0) throw Socks5Exception(rep)
    }

    private fun readExact(input: InputStream, n: Int): ByteArray {
        val b = ByteArray(n)
        var off = 0
        while (off < n) {
            val k = input.read(b, off, n - off)
            if (k < 0) throw Socks5Exception(ERR_PROTOCOL)
            off += k
        }
        return b
    }
}

/** Sliding window: at most [max] events in [windowMs] milliseconds. */
class RateLimit(private val max: Int, private val windowMs: Long, private val clock: () -> Long) {
    private val times = ArrayDeque<Long>()

    fun allow(): Boolean {
        val now = clock()
        while (times.isNotEmpty() && now - times.first() >= windowMs) times.removeFirst()
        if (times.size >= max) return false
        times.addLast(now)
        return true
    }
}

/**
 * Incoming record stream from one contact (A26): fixed-size 1 156-byte records.
 *
 * SECURITY-REVIEW: rate limit before parsing (U4.8); parsing in the isolated process
 * ([parse] = RecordParser.parse); SIGNAL ciphertext and NOTIFY records (A37) are passed on, DUMMY is dropped;
 * the record buffer is zeroed. Any error cuts the stream.
 */
object InboundLink {
    enum class End { EOF, RATE, MALFORMED, TRUNCATED, IO }

    const val MAX_PER_SECOND = 4

    /**
     * Reads records until the stream ends or breaks the rules. [seen] is called for every
     * valid record (also DUMMY): A29/E9 "No contact for X hours".
     */
    fun run(input: InputStream, limiter: RateLimit, parse: (ByteArray) -> OuterRecord, seen: () -> Unit, deliver: (ByteArray) -> Unit): End {
        val buf = ByteArray(RecordParser.SIZE)
        try {
            while (true) {
                var off = 0
                while (off < buf.size) {
                    val k = try {
                        input.read(buf, off, buf.size - off)
                    } catch (_: IOException) {
                        return End.IO
                    }
                    if (k < 0) return if (off == 0) End.EOF else End.TRUNCATED
                    off += k
                }
                if (!limiter.allow()) return End.RATE
                val rec = try {
                    parse(buf)
                } catch (_: ParseException) {
                    return End.MALFORMED
                }
                seen()
                when (rec.kind) {
                    RecordKind.SIGNAL -> deliver(buf.copyOfRange(rec.ctOff, rec.ctOff + rec.ctLen))
                    // A37/J2: NOTIFY is passed on as the whole record (1 156 bytes > the 1 152-byte SIGNAL ciphertext), so
                    // the main process tells the kinds apart from the length unambiguously and parses the record again.
                    RecordKind.NOTIFY -> deliver(buf.copyOf())
                    RecordKind.DUMMY -> Unit
                }
            }
        } finally {
            buf.fill(0)
        }
    }
}

/**
 * Arrived ciphertexts while the main process is not connected (when locked, arrivals are kept
 * libsignal-encrypted in RAM). RAM only; bounded count and TTL; expired ones are zeroed.
 */
class InboundBuffer(
    private val maxItems: Int = 1024,
    private val ttlMs: Long = 24L * 60 * 60 * 1000,
    private val clock: () -> Long,
) {
    private class Item(val handle: Int, val ct: ByteArray, val at: Long)

    private val items = ArrayDeque<Item>()

    @Synchronized
    fun add(handle: Int, ct: ByteArray): Boolean {
        purge()
        if (items.size >= maxItems) return false
        items.addLast(Item(handle, ct, clock()))
        return true
    }

    /** All valid ones in order; the buffer is emptied. The caller owns the arrays. */
    @Synchronized
    fun drain(): List<Pair<Int, ByteArray>> {
        purge()
        return items.map { it.handle to it.ct }.also { items.clear() }
    }

    /** Arrivals of a deleted contact are zeroed. */
    @Synchronized
    fun remove(handle: Int) {
        val it = items.iterator()
        while (it.hasNext()) {
            val i = it.next()
            if (i.handle == handle) {
                i.ct.fill(0)
                it.remove()
            }
        }
    }

    @Synchronized
    fun wipe() {
        items.forEach { it.ct.fill(0) }
        items.clear()
    }

    private fun purge() {
        val now = clock()
        while (items.isNotEmpty() && (now - items.first().at > ttlMs || now < items.first().at)) {
            items.removeFirst().ct.fill(0)
        }
    }
}
