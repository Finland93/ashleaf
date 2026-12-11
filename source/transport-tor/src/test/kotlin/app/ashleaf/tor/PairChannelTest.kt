package app.ashleaf.tor

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.nio.ByteBuffer

/** A30: pairing length framing and channel (review 06 section 6, P5; A30/F2–F3). */
class PairChannelTest {

    private fun framed(vararg msgs: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        msgs.forEach { PairFrame.write(out, it) }
        return out.toByteArray()
    }

    private fun raw(len: Int, body: ByteArray = ByteArray(0)) = ByteBuffer.allocate(4).putInt(len).array() + body

    @Test
    fun frameRoundTripAndLimits() {
        val big = ByteArray(PairFrame.MAX) { 7 }
        val input = ByteArrayInputStream(framed(byteArrayOf(1, 2), big))
        assertArrayEquals(byteArrayOf(1, 2), PairFrame.read(input))
        assertArrayEquals(big, PairFrame.read(input))
        assertNull(PairFrame.read(input)) // clean end between frames
        assertEquals(32 * 1024, PairFrame.MAX)
        assertThrows(IllegalArgumentException::class.java) { PairFrame.write(ByteArrayOutputStream(), ByteArray(0)) }
        assertThrows(IllegalArgumentException::class.java) { PairFrame.write(ByteArrayOutputStream(), ByteArray(PairFrame.MAX + 1)) }
    }

    @Test
    fun hostileFramesAreRejectedBeforeAllocation() {
        assertThrows(PairFrameException::class.java) { PairFrame.read(ByteArrayInputStream(raw(0))) }
        assertThrows(PairFrameException::class.java) { PairFrame.read(ByteArrayInputStream(raw(PairFrame.MAX + 1))) }
        assertThrows(PairFrameException::class.java) { PairFrame.read(ByteArrayInputStream(raw(-1))) }
        // A cut header or data.
        assertThrows(IOException::class.java) { PairFrame.read(ByteArrayInputStream(byteArrayOf(0, 0))) }
        assertThrows(IOException::class.java) { PairFrame.read(ByteArrayInputStream(raw(10, ByteArray(3)))) }
    }

    private class Recorder : PairChannel.Events {
        val events = mutableListOf<String>()
        val messages = mutableListOf<ByteArray>()
        override fun connected() {
            events += "connected"
        }
        override fun message(bytes: ByteArray) {
            events += "message"
            messages += bytes.copyOf()
        }
        override fun closed(end: PairChannel.End) {
            events += "closed:$end"
        }
    }

    private fun stream(input: ByteArray, out: ByteArrayOutputStream = ByteArrayOutputStream()) =
        PairStream(ByteArrayInputStream(input), out) {}

    @Test
    fun hostDeliversMessagesThenEnds() {
        val r = Recorder()
        val c = PairChannel(r, clock = { 0 }, sleep = {})
        c.runHost(stream(framed(byteArrayOf(1), byteArrayOf(2))))
        assertEquals(listOf("connected", "message", "message", "closed:EOF"), r.events)
        assertArrayEquals(byteArrayOf(2), r.messages[1])
    }

    @Test
    fun moreThanThreeInboundMessagesClosesChannel() {
        // A gets M1, M3, M5; B gets M2, M4. A fourth message = protocol violation.
        val r = Recorder()
        PairChannel(r, { 0 }, {}).runHost(stream(framed(*Array(4) { byteArrayOf(it.toByte()) })))
        assertEquals(3, r.messages.size)
        assertEquals("closed:TOO_MANY", r.events.last())
    }

    @Test
    fun malformedOrTruncatedFrameClosesChannel() {
        val r = Recorder()
        PairChannel(r, { 0 }, {}).runHost(stream(framed(byteArrayOf(1)) + raw(PairFrame.MAX + 1)))
        assertEquals(listOf("connected", "message", "closed:MALFORMED"), r.events)
        val t = Recorder()
        PairChannel(t, { 0 }, {}).runHost(stream(raw(5, ByteArray(2))))
        assertEquals(listOf("connected", "closed:IO"), t.events)
    }

    @Test
    fun sendWritesFramesOnlyWhileConnected() {
        val out = ByteArrayOutputStream()
        val r = Recorder()
        val c = PairChannel(r, { 0 }, {})
        assertTrue(!c.send(byteArrayOf(9)))
        val pout = java.io.PipedOutputStream()
        val pin = java.io.PipedInputStream(pout)
        // Close interrupts reading like closing the socket.
        val t = Thread { c.runHost(PairStream(pin, out) { pout.close() }) }
        t.start()
        while (!r.events.contains("connected")) Thread.sleep(5)
        assertTrue(c.send(byteArrayOf(9, 8)))
        assertArrayEquals(framed(byteArrayOf(9, 8)), out.toByteArray())
        c.close()
        t.join(5_000)
        assertEquals("closed:CLOSED", r.events.last())
        assertTrue(!c.send(byteArrayOf(1)))
    }

    @Test
    fun f2ClientRetriesEvery30sForAtMost20Minutes() {
        var now = 0L
        val sleeps = mutableListOf<Long>()
        var attempts = 0
        val r = Recorder()
        val c = PairChannel(r, clock = { now }, sleep = { sleeps += it; now += it })
        c.runClient {
            attempts++
            if (attempts < 4) throw IOException("not published yet")
            stream(framed(byteArrayOf(5)))
        }
        assertEquals(4, attempts)
        assertEquals(listOf(30_000L, 30_000L, 30_000L), sleeps)
        assertEquals(listOf("connected", "message", "closed:EOF"), r.events)

        now = 0
        attempts = 0
        val g = Recorder()
        PairChannel(g, { now }, { now += it }).runClient {
            attempts++
            throw IOException("never")
        }
        assertEquals(listOf("closed:UNREACHABLE"), g.events)
        assertEquals(PairChannel.GIVE_UP_MS / PairChannel.RETRY_MS, attempts.toLong())
    }

    @Test
    fun closeDuringRetryStopsAttempts() {
        var attempts = 0
        val r = Recorder()
        lateinit var c: PairChannel
        c = PairChannel(r, { 0 }, { c.close() })
        c.runClient {
            attempts++
            throw IOException("x")
        }
        assertEquals(1, attempts)
        assertEquals(listOf("closed:CLOSED"), r.events)
    }
}
