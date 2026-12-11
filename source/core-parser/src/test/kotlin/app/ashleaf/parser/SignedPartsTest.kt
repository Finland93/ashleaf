package app.ashleaf.parser

import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.nio.ByteBuffer

/** A23/P2 (review 05 section 5.3): chunk assembly and the assembler state machine. */
@OptIn(InProcessParsing::class)
class SignedPartsTest {

    @Before
    fun install() {
        PairingParser.backend = InProcessParser
    }

    @After
    fun uninstall() {
        PairingParser.backend = null
    }

    private fun status(code: Int): ByteArray {
        val a = ByteArray(3 + 1 + SignedParser.SIGS) { ((it % 251) + 1).toByte() }
        a[0] = SignedParser.STATUS.toByte()
        a[1] = 0
        a[2] = 1
        a[3] = code.toByte()
        return a
    }

    private fun split(msgId: Long, assembled: ByteArray): List<ByteArray> {
        val chunks = assembled.toList().chunked(FrameParser.PART_DATA_MAX)
        return chunks.mapIndexed { i, c ->
            ByteBuffer.allocate(10 + c.size).putLong(msgId).put(i.toByte()).put(chunks.size.toByte()).put(c.toByteArray()).array()
        }
    }

    private fun frame(counter: Long, body: ByteArray): Pair<ByteArray, InnerFrame> {
        val f = ByteBuffer.allocate(FrameParser.CLASS_1K).put(1).put(0x0C).putLong(counter).putShort(body.size.toShort()).put(body).array()
        return f to FrameParser.parse(f)
    }

    @Test
    fun a25ReportedStatusCarriesTag() {
        val a = ByteArray(3 + 33 + SignedParser.SIGS) { ((it % 251) + 1).toByte() }
        a[0] = SignedParser.STATUS.toByte(); a[1] = 0; a[2] = 33; a[3] = SignedParser.STATUS_REPORTED.toByte()
        val m = SignedParser.assemble(split(5, a))
        assertEquals(33, m.payload().size)
        assertEquals(SignedParser.STATUS_REPORTED, m.payload()[0].toInt())
        m.wipe()
        // A tag with any other code is rejected.
        val other = a.copyOf().also { it[3] = 1 }
        assertEquals(-7, org.junit.Assert.assertThrows(ParseException::class.java) { SignedParser.assemble(split(5, other)) }.code)
    }


    @Test
    fun a40DeleteMessageCarriesNonZeroCounter() {
        fun msg(counter: Long, len: Int = 8): ByteArray {
            val a = ByteArray(3 + len + SignedParser.SIGS) { ((it % 251) + 1).toByte() }
            a[0] = SignedParser.DELETE_MESSAGE.toByte(); a[1] = 0; a[2] = len.toByte()
            for (i in 0 until len) a[3 + i] = (counter ushr (8 * (len - 1 - i))).toByte()
            return a
        }
        for (c in listOf(1L, Long.MAX_VALUE, -1L)) {
            val m = SignedParser.assemble(split(6, msg(c)))
            assertEquals(SignedParser.DELETE_MESSAGE, m.innerType)
            assertEquals(c, SignedParser.messageCounter(m.payload()))
            m.wipe()
        }
        for (bad in listOf(msg(0L), msg(1L, 7), msg(1L, 9))) {
            org.junit.Assert.assertThrows(ParseException::class.java) { SignedParser.assemble(split(6, bad)) }
        }
    }

    @Test
    fun a39PadCompromisedCarriesFiveDigitPadId() {
        fun msg(id: Long, len: Int = 4): ByteArray {
            val a = ByteArray(3 + len + SignedParser.SIGS) { ((it % 251) + 1).toByte() }
            a[0] = SignedParser.PAD_COMPROMISED.toByte(); a[1] = 0; a[2] = len.toByte()
            for (i in 0 until len) a[3 + i] = (id ushr (8 * (len - 1 - i))).toByte()
            return a
        }
        for (id in listOf(0L, 12_345L, 99_999L)) {
            val m = SignedParser.assemble(split(6, msg(id)))
            assertEquals(SignedParser.PAD_COMPROMISED, m.innerType)
            assertEquals(id.toInt(), SignedParser.padId(m.payload()))
            m.wipe()
        }
        for (bad in listOf(msg(100_000L), msg(0xFFFFFFFFL), msg(1L, 3), msg(1L, 5))) {
            org.junit.Assert.assertThrows(ParseException::class.java) { SignedParser.assemble(split(6, bad)) }
        }
    }

    @Test
    fun a37AssembleRevocationWithEmptyPayload() {
        val a = ByteArray(3 + SignedParser.SIGS) { ((it % 251) + 1).toByte() }
        a[0] = SignedParser.REVOCATION.toByte(); a[1] = 0; a[2] = 0
        val m = SignedParser.assemble(split(5, a))
        assertEquals(SignedParser.REVOCATION, m.innerType)
        assertEquals(0, m.payload().size)
        m.wipe()
    }

    @Test
    fun assembleDeleteConversationWithEmptyPayload() {
        val a = ByteArray(3 + SignedParser.SIGS) { ((it % 251) + 1).toByte() }
        a[0] = SignedParser.DELETE_CONVERSATION.toByte(); a[1] = 0; a[2] = 0
        val m = SignedParser.assemble(split(5, a))
        assertEquals(SignedParser.DELETE_CONVERSATION, m.innerType)
        assertEquals(0, m.payload().size)
        assertArrayEquals(a.copyOfRange(3, 67), m.ed25519())
        m.wipe()
        a[2] = 1 // payload is not allowed
        org.junit.Assert.assertThrows(ParseException::class.java) { SignedParser.assemble(split(5, a + byteArrayOf(0))) }
    }

    @Test
    fun assembleStatus() {
        val a = status(5)
        val m = SignedParser.assemble(split(77, a))
        assertEquals(77L, m.msgId)
        assertEquals(SignedParser.STATUS, m.innerType)
        assertArrayEquals(byteArrayOf(5), m.payload())
        assertArrayEquals(a.copyOfRange(4, 68), m.ed25519())
        assertArrayEquals(a.copyOfRange(68, a.size), m.mlDsa87())
        assertArrayEquals(a.copyOfRange(0, 4), m.headerAndPayload())
        m.wipe()
        assertTrue(m.bytes.all { it == 0.toByte() })
    }

    @Test
    fun invalidPartSetsRejected() {
        val parts = split(3, status(1))
        assertEquals(-9, assertThrows(ParseException::class.java) { SignedParser.assemble(parts.reversed()) }.code)
        assertEquals(-9, assertThrows(ParseException::class.java) { SignedParser.assemble(parts.dropLast(1)) }.code)
        assertEquals(-7, assertThrows(ParseException::class.java) { SignedParser.assemble(split(1, status(0x0A))) }.code) // without a tag
        assertEquals(-7, assertThrows(ParseException::class.java) { SignedParser.assemble(split(1, status(0x0B))) }.code)
        val other = status(1).also { it[0] = 0x09 } // reserved inner type (A22/P3)
        assertEquals(-5, assertThrows(ParseException::class.java) { SignedParser.assemble(split(1, other)) }.code)
        val revokeWithPayload = status(1).also { it[0] = 0x06 } // A37: REVOCATION payload is empty
        assertEquals(-7, assertThrows(ParseException::class.java) { SignedParser.assemble(split(1, revokeWithPayload)) }.code)
        val deleteWithPayload = status(1).also { it[0] = 0x04 } // A32: payload must be empty
        assertEquals(-7, assertThrows(ParseException::class.java) { SignedParser.assemble(split(1, deleteWithPayload)) }.code)
        assertThrows(ParseException::class.java) { SignedParser.assemble(emptyList()) }
    }

    @Test
    fun lyingBackendCannotSmuggleLayout() {
        val parts = split(9, status(2))
        val good = longArrayOf(9, 5, 3, 1, 4, 68, 3 + 1 + SignedParser.SIGS.toLong())
        val lies = listOf(
            good.copyOf().also { it[0] = 8 }, // different msg_id
            good.copyOf().also { it[1] = 4 }, // different type
            good.copyOf().also { it[3] = 2 }, // payload longer
            good.copyOf().also { it[4] = 5 }, // signature moved
            good.copyOf().also { it[6] = 4000 }, // wrong total length
        )
        for (l in lies) {
            PairingParser.backend = fake { out -> l.copyInto(out); 0 }
            assertEquals(SignedParser.ERR_SIGNED_LAYOUT, assertThrows(ParseException::class.java) { SignedParser.assemble(parts) }.code)
        }
        // Bytes the real parser would not accept do not pass a lying "valid" answer.
        PairingParser.backend = fake { out -> good.copyInto(out); 0 }
        assertTrue(runCatching { SignedParser.assemble(parts) }.isSuccess)
        assertThrows(ParseException::class.java) { SignedParser.assemble(split(9, status(0x0B))) }
        assertThrows(ParseException::class.java) { SignedParser.assemble(listOf(parts[0], parts[2], parts[1], parts[3], parts[4])) }
    }

    /** A36: HANDSHAKE answer for tests; the signatures are filler. */
    private fun handshake(step: Int, sigLen: Int, certs: IntArray): ByteArray {
        val chain = java.io.ByteArrayOutputStream()
        for (c in certs) {
            chain.write(c ushr 8)
            chain.write(c and 0xFF)
            chain.write(ByteArray(c) { 0x30 })
        }
        val p = byteArrayOf(step.toByte()) + ByteArray(64) { 7 } + byteArrayOf(sigLen.toByte()) + ByteArray(sigLen) { 2 } + chain.toByteArray()
        val a = ByteArray(3 + p.size + SignedParser.SIGS) { ((it % 251) + 1).toByte() }
        a[0] = SignedParser.HANDSHAKE.toByte()
        a[1] = (p.size ushr 8).toByte()
        a[2] = p.size.toByte()
        p.copyInto(a, 3)
        return a
    }

    @Test
    fun a36AssembleHandshakeUpToSixteenParts() {
        val a = handshake(SignedParser.HS_RESPONSE, 72, intArrayOf(3411, 3411, 3411))
        val parts = split(21, a)
        assertEquals(16, parts.size)
        val m = SignedParser.assemble(parts)
        assertEquals(SignedParser.HANDSHAKE, m.innerType)
        assertEquals(1 + 64 + 1 + 72 + 10239, m.payload().size)
        val req = byteArrayOf(1) + ByteArray(32) { 9 }
        val r = ByteArray(3 + req.size + SignedParser.SIGS) { 1 }
        r[0] = SignedParser.HANDSHAKE.toByte()
        r[1] = 0
        r[2] = req.size.toByte()
        req.copyInto(r, 3)
        assertEquals(33, SignedParser.assemble(split(22, r)).payload().size)
    }

    @Test
    fun a36HandshakeLayoutRecheckedInMainProcess() {
        // A lying parser says "valid": the main process's own check still rejects.
        val bad = listOf(
            handshake(SignedParser.HS_RESPONSE, 7, intArrayOf(600, 500)),
            handshake(SignedParser.HS_RESPONSE, 70, intArrayOf(600)),
            handshake(SignedParser.HS_RESPONSE, 70, intArrayOf(100, 100, 100, 100, 100, 100, 100)),
            handshake(SignedParser.HS_RESPONSE, 70, intArrayOf(4097, 500)),
            handshake(SignedParser.HS_RESPONSE, 70, intArrayOf(4096, 4096, 2043)),
            handshake(4, 70, intArrayOf(600, 500)),
        )
        for (a in bad) {
            val payloadLen = ((a[1].toInt() and 0xFF) shl 8) or (a[2].toInt() and 0xFF)
            val lie = longArrayOf(5, SignedParser.HANDSHAKE.toLong(), 3, payloadLen.toLong(), 3L + payloadLen, 3L + payloadLen + 64, a.size.toLong())
            PairingParser.backend = fake { out -> lie.copyInto(out); 0 }
            assertThrows(ParseException::class.java) { SignedParser.assemble(split(5, a)) }
        }
        // A STATUS type in more than 8 chunks is rejected in the main process.
        val big = ByteArray(3 + 6000 + SignedParser.SIGS) { 1 }
        big[0] = SignedParser.STATUS.toByte()
        big[1] = (6000 ushr 8).toByte()
        big[2] = 6000.toByte()
        val lie = longArrayOf(5, SignedParser.STATUS.toLong(), 3, 6000, 6003, 6067, big.size.toLong())
        PairingParser.backend = fake { out -> lie.copyInto(out); 0 }
        assertThrows(ParseException::class.java) { SignedParser.assemble(split(5, big)) }
    }

    private fun fake(assemble: (LongArray) -> Int) = object : ParserBackend {
        override fun parsePairing(msg: ByteArray, kind: Int, out: IntArray) = -1
        override fun parseFrame(frame: ByteArray, out: LongArray) = InProcessParser.parseFrame(frame, out)
        override fun envelopeKind(bytes: ByteArray) = -1
        override fun assembleSigned(input: ByteArray, out: LongArray): Int = assemble(out)
        override fun parseRecord(record: ByteArray, out: LongArray) = -1
    }

    // --- assembler ---

    private var now = 1_000_000L
    private fun assembler(last: Long = 0) = PartAssembler(lastMsgId = last, clock = { now })

    private fun feed(a: PartAssembler, msgId: Long, parts: List<ByteArray> = split(msgId, status(4)), from: Int = 0, to: Int = parts.size): List<PartAssembler.Outcome> {
        var c = 100L
        return (from until to).map { i ->
            val (bytes, f) = frame(c++, parts[i])
            a.offer(bytes, f)
        }
    }

    @Test
    fun completesInOrder() {
        val a = assembler()
        val out = feed(a, 5)
        assertTrue(out.dropLast(1).all { it is PartAssembler.Outcome.Pending })
        val done = out.last() as PartAssembler.Outcome.Complete
        assertArrayEquals(byteArrayOf(4), done.message.payload())
        assertEquals(5L, a.lastMsgId)
        assertFalse(a.inProgress)
    }

    @Test
    fun replayAndOldMessagesRejected() {
        val a = assembler()
        feed(a, 5)
        val again = feed(a, 5, to = 1).single()
        assertEquals(PartAssembler.Reason.REPLAY, (again as PartAssembler.Outcome.Rejected).reason)
        assertEquals(PartAssembler.Reason.REPLAY, (feed(a, 4, to = 1).single() as PartAssembler.Outcome.Rejected).reason)
        // Unsigned comparison: 2^63 is greater than 5.
        assertTrue(feed(a, Long.MIN_VALUE, to = 1).single() is PartAssembler.Outcome.Pending)
        // Persistent state (lastMsgId) blocks replay also after a restart.
        assertTrue(feed(assembler(last = 5), 5, to = 1).single() is PartAssembler.Outcome.Rejected)
    }

    @Test
    fun wrongOrderRejectsWholeMessage() {
        val a = assembler()
        val p = split(6, status(1))
        feed(a, 6, p, to = 2)
        val skip = feed(a, 6, p, from = 3, to = 4).single() as PartAssembler.Outcome.Rejected
        assertEquals(PartAssembler.Reason.ORDER, skip.reason)
        assertFalse(a.inProgress)
        // The remaining chunks are no longer accepted (msg_id used).
        assertTrue(feed(a, 6, p, from = 4).single() is PartAssembler.Outcome.Rejected)
        // The first chunk must be index 0.
        val b = assembler()
        assertEquals(PartAssembler.Reason.ORDER, (feed(b, 9, from = 1, to = 2).single() as PartAssembler.Outcome.Rejected).reason)
    }

    @Test
    fun conflictingCountRejected() {
        val a = assembler()
        val p = split(6, status(1))
        feed(a, 6, p, to = 1)
        val bad = p[1].copyOf().also { it[9] = 6 }
        val r = feed(a, 6, listOf(p[0], bad), from = 1, to = 2).single() as PartAssembler.Outcome.Rejected
        assertEquals(PartAssembler.Reason.ORDER, r.reason)
    }

    @Test
    fun newerMessageAbandonsIncompleteOne() {
        val a = assembler()
        feed(a, 6, to = 2)
        val first = feed(a, 7, to = 1).single() as PartAssembler.Outcome.Pending
        assertTrue(first.discardedIncomplete)
        assertTrue(feed(a, 7, from = 1).last() is PartAssembler.Outcome.Complete)
        // A chunk of an older msg_id in the middle of another = rejection, the unfinished one is removed.
        val b = assembler()
        feed(b, 10, to = 2)
        val old = feed(b, 8, to = 1).single() as PartAssembler.Outcome.Rejected
        assertTrue(old.discardedIncomplete)
        assertFalse(b.inProgress)
    }

    @Test
    fun timeoutAfter24Hours() {
        val a = assembler()
        feed(a, 6, to = 3)
        now += PartAssembler.TIMEOUT_MS + 1
        val r = feed(a, 6, from = 3, to = 4).single() as PartAssembler.Outcome.Rejected
        assertTrue(r.discardedIncomplete)
        assertFalse(a.inProgress)
        // Clock backwards = expired (does not extend).
        val b = assembler()
        feed(b, 6, to = 2)
        now -= 10
        assertTrue((feed(b, 6, from = 2, to = 3).single() as PartAssembler.Outcome.Rejected).discardedIncomplete)
    }

    @Test
    fun wipeClearsBuffers() {
        val a = assembler()
        feed(a, 6, to = 3)
        assertTrue(a.inProgress)
        a.wipe()
        assertFalse(a.inProgress)
        assertEquals(6L, a.lastMsgId)
    }

    @Test
    fun onlySignedPartFramesAccepted() {
        val a = assembler()
        val f = ByteBuffer.allocate(FrameParser.CLASS_1K).put(1).put(0x03).putLong(1).putShort(0).array()
        assertThrows(IllegalArgumentException::class.java) { a.offer(f, FrameParser.parse(f)) }
    }
}
