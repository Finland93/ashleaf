package app.ashleaf.parser

/**
 * Types allowed directly as a frame (A23/P2). The signed 0x04–0x08 (DELETE_CONVERSATION,
 * STATUS, REVOCATION, PAD_COMPROMISED, HANDSHAKE) travel only as [SIGNED_PART] chunks and are
 * assembled by [SignedParser]. 0x09, 0x10–0x1F, media and direct 0x04–0x08 are rejected.
 */
enum class FrameType(val code: Int) {
    PAD_MESSAGE(0x01),
    ACK(0x02),
    COVER(0x03),
    PAIR_INIT(0x0A),
    PAIR_CONFIRM(0x0B),
    SIGNED_PART(0x0C),

    /** A40: text message. */
    TEXT_MESSAGE(0x0D),
    ;

    companion object {
        fun of(code: Long): FrameType? = entries.firstOrNull { it.code.toLong() == code }
    }
}

/**
 * Parsed frame. [counter] is unsigned 64-bit (compare with `java.lang.Long.compareUnsigned`);
 * comparing with the previous one (replay) is the caller's job. Body = `frame[bodyOff, bodyOff + bodyLen)`.
 */
class InnerFrame(val type: FrameType, val counter: Long, val bodyOff: Int, val bodyLen: Int)

/** Kind of the libsignal wrapper after the pre-check. */
enum class EnvelopeKind { SIGNAL, PREKEY }

/**
 * Parsing of the inner frame and the pre-check of the libsignal wrapper (A22/P1). Both run
 * through [PairingParser.backend], in the app in the isolated process.
 */
object FrameParser {
    const val FIELDS = 4
    const val HEADER = 12

    /** The only size class (A23/P2): a larger packet would reveal an event on the network (review 05, L1). */
    const val CLASS_1K = 1024
    const val PAD_DIGITS = 23 * 5

    /** A29/E4, A40: retention codes (0 on reading, 1 5 min, 6 30 min, 2 1 h, 7 6 h, 3 1 day, 4 7 days); 5 removed. */
    val RETENTION_CODES: Set<Int> = setOf(0, 1, 2, 3, 4, 6, 7)

    /** A40: size of the character set; a byte ≥ this is invalid. */
    const val TEXT_GLYPHS = 87
    const val TEXT_MAX = 600

    /** A40: retention code ‖ length (u16 BE, 1..=600) ‖ 600 character slots. */
    const val TEXT_BODY = 3 + TEXT_MAX
    const val PAD_BODY = PAD_DIGITS + 1
    const val ACK_BODY = 8
    const val PART_HEADER = 10
    const val PART_DATA_MAX = CLASS_1K - HEADER - PART_HEADER
    const val PART_COUNT_MIN = 2
    /** Frame level: HANDSHAKE at most 16 chunks (A36/H1); other inner types [PART_COUNT_MAX_SIGNED]. */
    const val PART_COUNT_MAX = 16
    const val PART_COUNT_MAX_SIGNED = 8
    const val ERR_FRAME_LAYOUT = -101
    const val ERR_ENVELOPE_REPLY = -102

    /** Checks the frame; error = [ParseException]. */
    fun parse(frame: ByteArray): InnerFrame {
        val b = PairingParser.backend ?: throw ParseException(PairingParser.ERR_NO_BACKEND)
        val out = LongArray(FIELDS)
        val code = b.parseFrame(frame, out)
        if (code != 0) throw ParseException(code)
        // SECURITY-REVIEW: the isolated process answer is not trusted blindly: size, fields, padding and
        // the type-specific body are checked again from the same bytes.
        val type = FrameType.of(out[0]) ?: throw ParseException(ERR_FRAME_LAYOUT)
        val bodyLen = out[3]
        val ok = frame.size == CLASS_1K && out[2] == HEADER.toLong() && bodyLen in 0..(CLASS_1K - HEADER).toLong() &&
            frame[0] == 1.toByte() && frame[1].toInt() == type.code &&
            out[1] != 0L && out[1] == readLong(frame, 2) &&
            bodyLen == (((frame[10].toInt() and 0xFF) shl 8) or (frame[11].toInt() and 0xFF)).toLong() &&
            zeroFrom(frame, HEADER + bodyLen.toInt()) &&
            bodyOk(type, frame, bodyLen.toInt())
        if (!ok) throw ParseException(ERR_FRAME_LAYOUT)
        return InnerFrame(type, out[1], HEADER, bodyLen.toInt())
    }

    /** Pre-check of the wrapper without keys before decryption in the main process; error = [ParseException]. */
    fun envelope(bytes: ByteArray): EnvelopeKind {
        val b = PairingParser.backend ?: throw ParseException(PairingParser.ERR_NO_BACKEND)
        return when (val k = b.envelopeKind(bytes)) {
            1 -> EnvelopeKind.SIGNAL
            2 -> EnvelopeKind.PREKEY
            else -> throw ParseException(if (k < 0) k else ERR_ENVELOPE_REPLY)
        }
    }

    /** The same type-specific rule as `check_body` in `frame.rs`. */
    private fun bodyOk(type: FrameType, f: ByteArray, len: Int): Boolean = when (type) {
        FrameType.COVER, FrameType.PAIR_INIT, FrameType.PAIR_CONFIRM -> len == 0
        FrameType.PAD_MESSAGE -> len == PAD_BODY && (HEADER until HEADER + PAD_DIGITS).all { f[it] in 0..9 } &&
            f[HEADER + PAD_DIGITS].toInt() in RETENTION_CODES
        // SECURITY-REVIEW: A40: fixed size, length 1..=600, every byte (also padding) in the character set.
        FrameType.TEXT_MESSAGE -> len == TEXT_BODY && f[HEADER].toInt() in RETENTION_CODES &&
            (((f[HEADER + 1].toInt() and 0xFF) shl 8) or (f[HEADER + 2].toInt() and 0xFF)) in 1..TEXT_MAX &&
            (HEADER + 3 until HEADER + TEXT_BODY).all { (f[it].toInt() and 0xFF) < TEXT_GLYPHS }
        // A23/P1: acknowledged counter, ≠ 0.
        FrameType.ACK -> len == ACK_BODY && readLong(f, HEADER) != 0L
        FrameType.SIGNED_PART -> {
            val index = f[HEADER + 8].toInt() and 0xFF
            val count = f[HEADER + 9].toInt() and 0xFF
            len - PART_HEADER in 1..PART_DATA_MAX && count in PART_COUNT_MIN..PART_COUNT_MAX && index < count
        }
    }

    private fun readLong(b: ByteArray, at: Int): Long {
        var v = 0L
        for (i in 0 until 8) v = (v shl 8) or (b[at + i].toLong() and 0xFF)
        return v
    }

    private fun zeroFrom(b: ByteArray, from: Int): Boolean {
        var acc = 0
        for (i in from until b.size) acc = acc or b[i].toInt()
        return acc == 0
    }
}
