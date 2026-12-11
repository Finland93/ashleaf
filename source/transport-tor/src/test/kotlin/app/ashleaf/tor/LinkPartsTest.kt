package app.ashleaf.tor

import app.ashleaf.parser.OuterRecord
import app.ashleaf.parser.ParseException
import app.ashleaf.parser.RecordKind
import app.ashleaf.parser.RecordParser
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException

class LinkPartsTest {

    private val onion = "25njqamcweflpvkl73j4szahhihoc4xt3ktcgjnpaingr5yhkenl5sid"

    // --- SOCKS5 (RFC 1928; Tor's extended error codes socks-extensions.txt) ---

    @Test
    fun socksHandshakeOnionDomain() {
        val out = ByteArrayOutputStream()
        val replies = byteArrayOf(5, 0) + byteArrayOf(5, 0, 0, 1, 0, 0, 0, 0, 0, 0)
        Socks5.handshake(ByteArrayInputStream(replies), out, onion, 1)
        val host = "$onion.onion".toByteArray()
        assertArrayEquals(
            byteArrayOf(5, 1, 0) + byteArrayOf(5, 1, 0, 3, host.size.toByte()) + host + byteArrayOf(0, 1),
            out.toByteArray(),
        )
    }

    @Test
    fun socksErrorsAndMalformedReplies() {
        fun run(reply: ByteArray) = assertThrows(Socks5Exception::class.java) {
            Socks5.handshake(ByteArrayInputStream(reply), ByteArrayOutputStream(), onion, 1)
        }
        // Tor 0xF1: the onion service descriptor is not found.
        assertEquals(0xF1, run(byteArrayOf(5, 0, 5, 0xF1.toByte(), 0, 1, 0, 0, 0, 0, 0, 0)).code)
        assertEquals(Socks5.ERR_PROTOCOL, run(byteArrayOf(5, 0xFF.toByte())).code)
        assertEquals(Socks5.ERR_PROTOCOL, run(byteArrayOf(4, 0)).code)
        assertEquals(Socks5.ERR_PROTOCOL, run(byteArrayOf(5, 0, 5, 0, 0, 9)).code)
        assertEquals(Socks5.ERR_PROTOCOL, run(byteArrayOf(5, 0, 5, 0, 0, 1, 0)).code)
        // Only .onion addresses (A26) and a valid port.
        assertThrows(IllegalArgumentException::class.java) {
            Socks5.handshake(ByteArrayInputStream(ByteArray(0)), ByteArrayOutputStream(), "example.com", 1)
        }
        assertThrows(IllegalArgumentException::class.java) {
            Socks5.handshake(ByteArrayInputStream(ByteArray(0)), ByteArrayOutputStream(), onion, 0)
        }
    }

    // --- Rate limit (over 4 records/s cuts) ---

    @Test
    fun rateLimitFourPerSecond() {
        var now = 0L
        val r = RateLimit(4, 1000) { now }
        repeat(4) { assertTrue(r.allow()) }
        assertFalse(r.allow())
        now = 999
        assertFalse(r.allow())
        now = 1000
        assertTrue(r.allow())
    }

    // --- Incoming stream ---

    private fun parse(b: ByteArray): OuterRecord = when (b[1].toInt()) {
        1 -> OuterRecord(RecordKind.SIGNAL, 4, ((b[2].toInt() and 0xff) shl 8) or (b[3].toInt() and 0xff))
        2 -> OuterRecord(RecordKind.DUMMY, 4, 0)
        3 -> OuterRecord(RecordKind.NOTIFY, 4, RecordParser.NOTIFY_LEN)
        else -> throw ParseException(RecordParser.ERR_RECORD_LAYOUT)
    }

    @Test
    fun inboundDeliversOnlySignalCiphertext() {
        val stream = RecordParser.dummy() + RecordParser.signal(byteArrayOf(7, 8, 9)) + RecordParser.dummy()
        val got = mutableListOf<ByteArray>()
        var now = 0L
        val end = InboundLink.run(ByteArrayInputStream(stream), RateLimit(4, 1000) { now }, ::parse, {}) { got += it }
        assertEquals(InboundLink.End.EOF, end)
        assertEquals(1, got.size)
        assertArrayEquals(byteArrayOf(7, 8, 9), got[0])
    }

    @Test
    fun a37NotifyDeliveredAsWholeRecordDistinctBySize() {
        val notify = RecordParser.notify(ByteArray(RecordParser.NOTIFY_LEN) { 5 })
        val stream = RecordParser.signal(ByteArray(RecordParser.CIPHERTEXT_MAX) { 1 }) + notify
        val got = mutableListOf<ByteArray>()
        val end = InboundLink.run(ByteArrayInputStream(stream), RateLimit(4, 1000) { 0L }, ::parse, {}) { got += it }
        assertEquals(InboundLink.End.EOF, end)
        assertEquals(2, got.size)
        // The largest SIGNAL ciphertext is shorter than the whole record, so the main process tells the kinds apart by length.
        assertEquals(RecordParser.CIPHERTEXT_MAX, got[0].size)
        assertTrue(RecordParser.CIPHERTEXT_MAX < RecordParser.SIZE)
        assertArrayEquals(notify, got[1])
    }

    @Test
    fun a37NotifyRetriedLikeSignalAndDrainedTracksQueues() {
        var now = 0L
        val sched = CoverScheduler({ SlotTimer { 0.5 } }, { now })
        sched.add(1)
        assertTrue(sched.allEmpty())
        val n = RecordParser.notify(ByteArray(RecordParser.NOTIFY_LEN) { 9 })
        assertTrue(sched.enqueue(1, n))
        assertFalse(sched.allEmpty())
        now = sched.nextWake()
        val sent = sched.due().single().second
        assertArrayEquals(n, sent)
        assertTrue(retriable(sent))
        assertTrue(sched.retry(1, sent))
        assertFalse(retriable(RecordParser.dummy()))
        sched.clearQueues()
        assertTrue(sched.allEmpty())
        assertTrue(sent.all { it == 0.toByte() })
    }

    @Test
    fun e9EveryValidRecordMarksPeerSeenIncludingDummy() {
        // A29/E9: cover traffic (DUMMY) is a sign of life; only valid records count.
        val stream = RecordParser.dummy() + RecordParser.signal(byteArrayOf(1)) + RecordParser.dummy()
        var seen = 0
        InboundLink.run(ByteArrayInputStream(stream), RateLimit(4, 1000) { 0 }, ::parse, { seen++ }) {}
        assertEquals(3, seen)
        seen = 0
        val bad = RecordParser.dummy().also { it[1] = 9 }
        InboundLink.run(ByteArrayInputStream(bad), RateLimit(4, 1000) { 0 }, ::parse, { seen++ }) {}
        assertEquals(0, seen)
        // A record over the rate limit is not a sign of life.
        val five = (0 until 5).fold(ByteArray(0)) { a, _ -> a + RecordParser.dummy() }
        InboundLink.run(ByteArrayInputStream(five), RateLimit(4, 1000) { 0 }, ::parse, { seen++ }) {}
        assertEquals(4, seen)
    }

    @Test
    fun inboundStopsOnRateLimitMalformedOrTruncated() {
        val now = 0L
        val five = (0 until 5).fold(ByteArray(0)) { a, _ -> a + RecordParser.dummy() }
        assertEquals(InboundLink.End.RATE, InboundLink.run(ByteArrayInputStream(five), RateLimit(4, 1000) { now }, ::parse, {}) {})
        val bad = RecordParser.dummy().also { it[1] = 9 }
        assertEquals(InboundLink.End.MALFORMED, InboundLink.run(ByteArrayInputStream(bad), RateLimit(4, 1000) { now }, ::parse, {}) {})
        val cut = RecordParser.dummy().copyOf(100)
        assertEquals(InboundLink.End.TRUNCATED, InboundLink.run(ByteArrayInputStream(cut), RateLimit(4, 1000) { now }, ::parse, {}) {})
    }

    @Test
    fun inboundIoErrorEndsCleanly() {
        val failing = object : java.io.InputStream() {
            override fun read(): Int = throw IOException("x")
            override fun read(b: ByteArray, off: Int, len: Int): Int = throw IOException("x")
        }
        assertEquals(InboundLink.End.IO, InboundLink.run(failing, RateLimit(4, 1000) { 0 }, ::parse, {}) {})
    }

    // --- Arrivals buffer (main process not connected) ---

    @Test
    fun inboundBufferBoundedWithTtl() {
        var now = 0L
        val b = InboundBuffer(maxItems = 3, ttlMs = 1000) { now }
        val first = byteArrayOf(1)
        assertTrue(b.add(1, first))
        assertTrue(b.add(2, byteArrayOf(2)))
        assertTrue(b.add(1, byteArrayOf(3)))
        assertFalse(b.add(1, byteArrayOf(4)))
        now = 1001
        assertTrue(b.add(3, byteArrayOf(5)))
        val drained = b.drain()
        assertEquals(listOf(3), drained.map { it.first })
        // Expired ones are zeroed.
        assertTrue(first.all { it == 0.toByte() })
        assertTrue(b.drain().isEmpty())
        val r = byteArrayOf(7)
        b.add(1, r)
        b.add(2, byteArrayOf(8))
        b.remove(1)
        assertTrue(r.all { it == 0.toByte() })
        b.add(1, byteArrayOf(6))
        b.wipe()
        assertTrue(b.drain().isEmpty())
    }

    // --- Outgoing queue retry ---

    @Test
    fun failedSignalReturnsToFrontDummyDropped() {
        var now = 0L
        val lane = OutboundLane(SlotTimer { 0.5 }, { now })
        val a = RecordParser.signal(byteArrayOf(1))
        val b = RecordParser.signal(byteArrayOf(2))
        lane.enqueue(a)
        lane.enqueue(b)
        now = lane.nextSlotAt
        val sent = lane.take()!!
        assertArrayEquals(a, sent)
        assertTrue(lane.retry(sent))
        assertFalse(lane.retry(RecordParser.dummy()))
        now = lane.nextSlotAt
        assertArrayEquals(a, lane.take())
        now = lane.nextSlotAt
        assertArrayEquals(b, lane.take())
        now = lane.nextSlotAt
        assertEquals(RecordKind.DUMMY.code.toByte(), lane.take()!![1])
        assertNull(lane.take())
    }
}
