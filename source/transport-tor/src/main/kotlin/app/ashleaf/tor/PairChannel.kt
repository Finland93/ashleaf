package app.ashleaf.tor

import java.io.Closeable
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer

/** Length framing violation (length 0, negative or over [PairFrame.MAX]). */
class PairFrameException : IOException("length framing")

/**
 * Pairing length framing (review 06 section 6): `len(4, BE) ‖ data`, 1 ≤ len ≤ 32 KiB.
 * Only on the temporary pairing address; all other traffic is 1 156-byte records.
 *
 * SECURITY-REVIEW: the length is checked before allocation (no memory exhaustion with a hostile length).
 * The content is parsed only in the main process through `:parser` (M1–M3) or by libsignal (M4–M5).
 */
object PairFrame {
    const val MAX = 32 * 1024

    fun write(out: OutputStream, msg: ByteArray) {
        require(msg.size in 1..MAX)
        out.write(ByteBuffer.allocate(4).putInt(msg.size).array())
        out.write(msg)
        out.flush()
    }

    /** null = the stream ended cleanly between frames. A cut frame = [IOException]. */
    fun read(input: InputStream): ByteArray? {
        val header = ByteArray(4)
        val first = input.read(header, 0, 4)
        if (first < 0) return null
        readFully(input, header, first)
        val len = ByteBuffer.wrap(header).int
        if (len !in 1..MAX) throw PairFrameException()
        return ByteArray(len).also { readFully(input, it, 0) }
    }

    private fun readFully(input: InputStream, buf: ByteArray, from: Int) {
        var off = from
        while (off < buf.size) {
            val k = input.read(buf, off, buf.size - off)
            if (k < 0) throw EOFException()
            off += k
        }
    }
}

/** One bidirectional stream (a Unix socket from Tor or a SOCKS connection to Tor). */
class PairStream(val input: InputStream, val output: OutputStream, private val closer: Closeable) : Closeable {
    override fun close() = closer.close()
}

/**
 * One pairing in `:tor` (A30/F2–F3): A hosts ([runHost]), B connects ([runClient]).
 * Runs on its own thread; events to the [Events] interface (callback to the main process).
 *
 * SECURITY-REVIEW:
 * - At most [MAX_INBOUND] incoming messages (A gets M1, M3, M5; B gets M2, M4); exceeding cuts.
 * - B retries every [RETRY_MS] for at most [GIVE_UP_MS] (H1: Tor blocks a new lookup for about
 *   15 min after a failed lookup). The maximum time of the whole pairing is enforced in the service.
 * - [close] also cuts a pending connection attempt; [Events.closed] is called exactly once.
 * - Arrived messages are passed on as a copy; the own buffer is zeroed.
 */
class PairChannel(
    private val events: Events,
    private val clock: () -> Long,
    private val sleep: (Long) -> Unit,
) {
    interface Events {
        fun connected()
        fun message(bytes: ByteArray)
        fun closed(end: End)
    }

    enum class End { EOF, MALFORMED, TOO_MANY, IO, CLOSED, UNREACHABLE }

    companion object {
        const val MAX_INBOUND = 3
        const val RETRY_MS = 30_000L
        const val GIVE_UP_MS = 20 * 60_000L
        const val LIFETIME_MS = 30 * 60_000L
    }

    private val lock = Any()
    private var stream: PairStream? = null
    private var pending: Closeable? = null
    private var closed = false
    private var reported = false

    /** B: connecting ([connect] may register an interruptible socket with [track]). */
    fun runClient(connect: (PairChannel) -> PairStream) {
        val start = clock()
        while (true) {
            if (isClosed()) return finish(End.CLOSED)
            val s = try {
                connect(this)
            } catch (_: IOException) {
                if (isClosed()) return finish(End.CLOSED)
                if (clock() - start + RETRY_MS >= GIVE_UP_MS) return finish(End.UNREACHABLE)
                sleep(RETRY_MS)
                continue
            }
            return runHost(s)
        }
    }

    /** A: a stream relayed by Tor (or B's successful connection). Returns when the stream ends. */
    fun runHost(s: PairStream) {
        synchronized(lock) {
            if (closed) {
                closeQuietly(s)
                return finish(End.CLOSED)
            }
            stream = s
            pending = null
        }
        events.connected()
        var count = 0
        val end = try {
            while (true) {
                val m = PairFrame.read(s.input) ?: break
                if (++count > MAX_INBOUND) {
                    m.fill(0)
                    throw TooMany()
                }
                try {
                    events.message(m)
                } finally {
                    m.fill(0)
                }
            }
            End.EOF
        } catch (_: TooMany) {
            End.TOO_MANY
        } catch (_: PairFrameException) {
            End.MALFORMED
        } catch (_: IOException) {
            End.IO
        }
        closeQuietly(s)
        finish(if (isClosed()) End.CLOSED else end)
    }

    private class TooMany : RuntimeException()

    /** A pending SOCKS connection is closed in [close]. */
    fun track(c: Closeable) {
        val now = synchronized(lock) {
            if (!closed) pending = c
            closed
        }
        if (now) closeQuietly(c)
    }

    fun send(msg: ByteArray): Boolean {
        val s = synchronized(lock) { if (closed) null else stream } ?: return false
        return try {
            synchronized(s) { PairFrame.write(s.output, msg) }
            true
        } catch (_: IOException) {
            false
        }
    }

    fun close() {
        val (s, p) = synchronized(lock) {
            closed = true
            (stream to pending).also {
                stream = null
                pending = null
            }
        }
        s?.let(::closeQuietly)
        p?.let(::closeQuietly)
        // Also when there was no stream yet (A was waiting for a connection): the close is always reported.
        finish(End.CLOSED)
    }

    private fun isClosed() = synchronized(lock) { closed }

    private fun finish(end: End) {
        val first = synchronized(lock) {
            closed = true
            stream = null
            (!reported).also { reported = true }
        }
        if (first) events.closed(end)
    }

    private fun closeQuietly(c: Closeable) {
        try {
            c.close()
        } catch (_: IOException) {
            // Already closed.
        }
    }
}
