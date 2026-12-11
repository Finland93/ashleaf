package app.ashleaf.parser

import app.ashleaf.crypto.signal.Signal
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Before
import org.junit.Test
import java.nio.ByteBuffer

/**
 * Inner frame and A22/P1 (wrapper pre-check) on the JVM with the native parser in the same
 * process; on the device the same through the isolated service (IsolatedParserTest).
 */
@OptIn(InProcessParsing::class)
class FrameParserTest {

    @Before
    fun install() {
        PairingParser.backend = InProcessParser
    }

    @After
    fun uninstall() {
        PairingParser.backend = null
    }

    private fun frame(type: Int, counter: Long, body: ByteArray = ByteArray(0), size: Int = FrameParser.CLASS_1K): ByteArray =
        ByteBuffer.allocate(size).put(1).put(type.toByte()).putLong(counter).putShort(body.size.toShort()).put(body).array()

    private fun rejected(f: ByteArray): Int = assertThrows(ParseException::class.java) { FrameParser.parse(f) }.code

    @Test
    fun validFramesParse() {
        // A29/E4: 115 digit values + retention code.
        val pad = ByteArray(116) { if (it < 115) (it % 10).toByte() else 3 }
        val p = FrameParser.parse(frame(0x01, 42, pad))
        assertEquals(FrameType.PAD_MESSAGE, p.type)
        assertEquals(42L, p.counter)
        assertEquals(12, p.bodyOff)
        assertEquals(116, p.bodyLen)
        assertEquals(FrameType.PAIR_INIT, FrameParser.parse(frame(0x0A, 1)).type)
        assertEquals(FrameType.ACK, FrameParser.parse(frame(0x02, 5, ack(4))).type)
        val p2 = FrameParser.parse(frame(0x0C, 6, part(1, 7, 8, ByteArray(FrameParser.PART_DATA_MAX) { 3 })))
        assertEquals(FrameType.SIGNED_PART, p2.type)
        assertEquals(FrameParser.CLASS_1K - FrameParser.HEADER, p2.bodyLen)
        // The counter is unsigned: 2^64 − 1 is kept.
        assertEquals(-1L, FrameParser.parse(frame(0x03, -1L)).counter)
    }

    private fun ack(counter: Long): ByteArray = ByteBuffer.allocate(8).putLong(counter).array()

    private fun part(msgId: Long, index: Int, count: Int, data: ByteArray): ByteArray =
        ByteBuffer.allocate(10 + data.size).putLong(msgId).put(index.toByte()).put(count.toByte()).put(data).array()

    @Test
    fun a23SingleClassAndSignedTypesOnlyReassembled() {
        // A23/P2: all traffic 1 KiB; 0x04–0x08 only as SIGNED_PART chunks.
        assertEquals(-1, rejected(frame(0x0B, 1, size = 4096)))
        assertEquals(-1, rejected(frame(0x0C, 1, part(1, 0, 2, byteArrayOf(1)), size = 16 * 1024)))
        for (t in 0x04..0x08) {
            assertEquals(-5, rejected(frame(t, 1, byteArrayOf(1))))
        }
        // A23/P1: ACK body = acknowledged counter (8 bytes, ≠ 0), no signature.
        assertEquals(-7, rejected(frame(0x02, 1, ack(0))))
        assertEquals(-7, rejected(frame(0x02, 1, ByteArray(7) { 1 })))
        assertEquals(-7, rejected(frame(0x02, 1, ByteArray(9) { 1 })))
        // SIGNED_PART: count 2..=16 (A36/H1: over 8 only for HANDSHAKE, checked on assembly), index < count, data 1..=1002.
        assertEquals(-7, rejected(frame(0x0C, 1, part(1, 0, 1, byteArrayOf(1)))))
        assertEquals(-7, rejected(frame(0x0C, 1, part(1, 0, 17, byteArrayOf(1)))))
        assertEquals(-7, rejected(frame(0x0C, 1, part(1, 2, 2, byteArrayOf(1)))))
        assertEquals(-7, rejected(frame(0x0C, 1, part(1, 0, 2, ByteArray(0)))))
    }

    @Test
    fun a29PadMessageCarriesRetentionCode() {
        val pad = ByteArray(FrameParser.PAD_BODY) { if (it < FrameParser.PAD_DIGITS) 7 else 0 }
        for (code in FrameParser.RETENTION_CODES) {
            pad[FrameParser.PAD_DIGITS] = code.toByte()
            assertEquals(FrameType.PAD_MESSAGE, FrameParser.parse(frame(0x01, 1, pad)).type)
        }
        pad[FrameParser.PAD_DIGITS] = 5 // A40: 30 days removed
        assertEquals(-7, rejected(frame(0x01, 1, pad)))
        // The old format without a retention code is rejected.
        assertEquals(-7, rejected(frame(0x01, 1, ByteArray(FrameParser.PAD_DIGITS) { 1 })))
    }


    @Test
    fun a40TextMessageFixedSizeAndCharset() {
        val t = ByteArray(FrameParser.TEXT_BODY) { if (it < 3) 0 else ((it - 3) % FrameParser.TEXT_GLYPHS).toByte() }
        fun len(n: Int) { t[1] = (n ushr 8).toByte(); t[2] = n.toByte() }
        len(1)
        assertEquals(FrameType.TEXT_MESSAGE, FrameParser.parse(frame(0x0D, 1, t)).type)
        for (code in FrameParser.RETENTION_CODES) {
            t[0] = code.toByte()
            assertEquals(FrameType.TEXT_MESSAGE, FrameParser.parse(frame(0x0D, 1, t)).type)
        }
        for (bad in listOf(5, 8, 255)) {
            t[0] = bad.toByte()
            assertEquals(-7, rejected(frame(0x0D, 1, t)))
        }
        t[0] = 0
        for ((n, ok) in listOf(0 to false, 1 to true, 600 to true, 601 to false, 65_535 to false)) {
            len(n)
            if (ok) FrameParser.parse(frame(0x0D, 1, t)) else assertEquals(-7, rejected(frame(0x0D, 1, t)))
        }
        len(5)
        for (at in listOf(3, 7, FrameParser.TEXT_BODY - 1)) {
            val keep = t[at]
            for (bad in listOf(FrameParser.TEXT_GLYPHS, 255)) {
                t[at] = bad.toByte()
                assertEquals(-7, rejected(frame(0x0D, 1, t)))
            }
            t[at] = keep
        }
        assertEquals(-7, rejected(frame(0x0D, 1, t.copyOf(FrameParser.TEXT_BODY - 1))))
        assertEquals(-7, rejected(frame(0x0D, 1, t.copyOf(FrameParser.TEXT_BODY + 1))))
    }

    @Test
    fun invalidFramesRejectedWithReason() {
        assertEquals(-1, rejected(ByteArray(1000)))
        assertEquals(-5, rejected(frame(0x09, 1))) // reserved (A22/P3)
        assertEquals(-5, rejected(frame(0x10, 1))) // groups v2
        assertEquals(-5, rejected(frame(0x42, 1))) // unknown, e.g. media
        assertEquals(-8, rejected(frame(0x03, 0)))
        assertEquals(-7, rejected(frame(0x03, 1, byteArrayOf(0))))
        assertEquals(-7, rejected(frame(0x01, 1, ByteArray(115) { 10 })))
        assertEquals(-1, rejected(frame(0x03, 1, size = 4096)))
        assertEquals(-6, rejected(frame(0x03, 1).also { it[500] = 1 }))
        assertEquals(-2, rejected(frame(0x03, 1).also { it[0] = 2 }))
    }

    @Test
    fun lyingBackendCannotSmuggleLayout() {
        // A hijacked isolated process returns "valid" but wrong fields: the client rejects.
        val good = frame(0x0C, 9, part(1, 0, 2, ByteArray(10) { 1 }))
        val lies = listOf(
            longArrayOf(0x0C, 9, 12, 2000), // body beyond the frame
            longArrayOf(0x0C, 9, 0, 20), // body on top of the header
            longArrayOf(0x01, 9, 12, 20), // different type than in the bytes
            longArrayOf(0x0C, 8, 12, 20), // different counter
            longArrayOf(0x0C, 9, 12, 10), // shortened body: the rest would look like padding but is not zeros
            longArrayOf(0x09, 9, 12, 20), // reserved type
            longArrayOf(0x05, 9, 12, 20), // signed type sent directly (A23/P2)
        )
        // A hijacked process accepts bytes whose body is invalid: the client checks the body itself.
        val badBodies = listOf(
            frame(0x02, 9, ack(0)) to longArrayOf(0x02, 9, 12, 8),
            frame(0x0C, 9, part(1, 3, 2, byteArrayOf(1))) to longArrayOf(0x0C, 9, 12, 11),
            frame(0x0C, 9, part(1, 0, 17, byteArrayOf(1))) to longArrayOf(0x0C, 9, 12, 11),
            frame(0x01, 9, ByteArray(115) { 10 }) to longArrayOf(0x01, 9, 12, 115),
            // A29/E4: an unknown retention code is rejected also in the main-process check.
            frame(0x01, 9, ByteArray(116) { if (it < 115) 1 else 5 }) to longArrayOf(0x01, 9, 12, 116),
            // A40: a byte outside the character set in the padding is rejected also in the main process.
            frame(0x0D, 9, ByteArray(603) { if (it == 2) 1 else if (it == 602) 87.toByte() else 0 }) to longArrayOf(0x0D, 9, 12, 603),
            frame(0x03, 9, byteArrayOf(1)) to longArrayOf(0x03, 9, 12, 1),
        )
        for ((bytes, l) in badBodies) {
            PairingParser.backend = object : ParserBackend {
                override fun parsePairing(msg: ByteArray, kind: Int, out: IntArray) = -1
                override fun parseFrame(frame: ByteArray, out: LongArray): Int {
                    l.copyInto(out)
                    return 0
                }
                override fun envelopeKind(bytes: ByteArray) = 1
                override fun assembleSigned(input: ByteArray, out: LongArray) = -1
                override fun parseRecord(record: ByteArray, out: LongArray) = -1
            }
            assertEquals(FrameParser.ERR_FRAME_LAYOUT, assertThrows(ParseException::class.java) { FrameParser.parse(bytes) }.code)
        }
        for (l in lies) {
            PairingParser.backend = object : ParserBackend {
                override fun parsePairing(msg: ByteArray, kind: Int, out: IntArray) = -1
                override fun parseFrame(frame: ByteArray, out: LongArray): Int {
                    l.copyInto(out)
                    return 0
                }
                override fun envelopeKind(bytes: ByteArray) = 7
                override fun assembleSigned(input: ByteArray, out: LongArray) = -1
                override fun parseRecord(record: ByteArray, out: LongArray) = -1
            }
            assertThrows(ParseException::class.java) { FrameParser.parse(good) }
            assertEquals(FrameParser.ERR_ENVELOPE_REPLY, assertThrows(ParseException::class.java) { FrameParser.envelope(good) }.code)
        }
    }

    @Test
    fun noBackendRejectsEverything() {
        PairingParser.backend = null
        assertThrows(ParseException::class.java) { FrameParser.parse(frame(0x03, 1)) }
        assertThrows(ParseException::class.java) { FrameParser.envelope(ByteArray(100)) }
    }

    @Test
    fun envelopePrecheckUsesLibsignalDeserializers() {
        val now = 1_796_000_000_000L
        val aPair = Signal.identityGenerate()
        val bPair = Signal.identityGenerate()
        val a = Signal.identityPublic(aPair)
        val b = Signal.identityPublic(bPair)
        val pk = Signal.prekeysGenerate(aPair, now)
        val m3 = Signal.initiate(bPair, a, pk.bundle, now, ByteArray(1024))
        assertEquals(EnvelopeKind.PREKEY, FrameParser.envelope(m3.ciphertext))
        val opened = Signal.accept(aPair, b, pk, m3.ciphertext)
        val m4 = Signal.encrypt(aPair, b, opened.session, ByteArray(1024), now)
        assertEquals(EnvelopeKind.SIGNAL, FrameParser.envelope(m4.ciphertext))
        // A broken wrapper is rejected without keys.
        assertThrows(ParseException::class.java) { FrameParser.envelope(ByteArray(0)) }
        assertThrows(ParseException::class.java) { FrameParser.envelope(ByteArray(300) { 0x44 }) }
        assertThrows(ParseException::class.java) { FrameParser.envelope(m4.ciphertext.copyOf(20)) }
        listOf(pk, m3, opened, m4).forEach { it.close() }
        aPair.wipe()
        bPair.wipe()
    }
}
