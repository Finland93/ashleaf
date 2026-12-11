package app.ashleaf.parser

import java.io.ByteArrayOutputStream

/**
 * Assembled signed message (A23): `bytes = inner_type ‖ payload_len ‖ payload ‖ ed25519 ‖ mldsa87`.
 * The signatures are not verified yet: the caller verifies them before the message may trigger
 * anything (core-identity `SignedMessages.verify`).
 */
class AssembledSigned internal constructor(
    val msgId: Long,
    val innerType: Int,
    val bytes: ByteArray,
    private val payloadLen: Int,
) {
    private val payloadEnd = SignedParser.INNER_HEADER + payloadLen

    fun payload(): ByteArray = bytes.copyOfRange(SignedParser.INNER_HEADER, payloadEnd)

    /** inner_type ‖ payload_len ‖ payload (the part before the signatures). */
    fun headerAndPayload(): ByteArray = bytes.copyOfRange(0, payloadEnd)

    fun ed25519(): ByteArray = bytes.copyOfRange(payloadEnd, payloadEnd + SignedParser.ED25519_SIG)

    fun mlDsa87(): ByteArray = bytes.copyOfRange(payloadEnd + SignedParser.ED25519_SIG, bytes.size)

    fun wipe() = bytes.fill(0)
}

/** Chunk assembly in the isolated parser and checking the answer in the main process. */
object SignedParser {
    const val FIELDS = 7
    const val INNER_HEADER = 3
    const val ED25519_SIG = 64
    const val MLDSA87_SIG = 4627
    const val SIGS = ED25519_SIG + MLDSA87_SIG
    const val DELETE_CONVERSATION = 0x04
    const val STATUS = 0x05
    const val STATUS_MAX = 0x09

    /** A25/G9: third-party notice, payload = 0x0A ‖ HMAC-SHA256 tag (32). */
    const val STATUS_REPORTED = 0x0A
    const val REPORT_TAG = 32
    const val HANDSHAKE = 0x08

    /** A37/G8: revocation, empty payload. */
    const val REVOCATION = 0x06

    /** A39/L1: compromised pad, payload = pad_id (4 bytes big endian, 0..=99999). */
    const val PAD_COMPROMISED = 0x07
    const val PAD_ID_MAX = 99_999

    /** A40/V5: deleting one's own message, payload = the message counter (8 bytes BE, ≠ 0). */
    const val DELETE_MESSAGE = 0x0E

    /** Counter of a checked DELETE_MESSAGE payload. */
    fun messageCounter(payload: ByteArray): Long {
        require(payload.size == 8)
        var v = 0L
        for (b in payload) v = (v shl 8) or (b.toLong() and 0xFF)
        require(v != 0L)
        return v
    }

    private fun be32(b: ByteArray, at: Int): Long = ((b[at].toLong() and 0xFF) shl 24) or ((b[at + 1].toLong() and 0xFF) shl 16) or
        ((b[at + 2].toLong() and 0xFF) shl 8) or (b[at + 3].toLong() and 0xFF)

    /** Identifier of a checked PAD_COMPROMISED payload. */
    fun padId(payload: ByteArray): Int {
        require(payload.size == 4)
        val v = be32(payload, 0)
        require(v in 0..PAD_ID_MAX.toLong())
        return v.toInt()
    }

    const val ERR_SIGNED_LAYOUT = -103

    // A36 (review 08 section 1), the same as in `signed.rs`.
    const val HS_REQUEST = 1
    const val HS_RESPONSE = 2
    const val HS_FINAL = 3
    const val HS_CHALLENGE = 32
    const val HS_SIG_MIN = 8
    const val HS_SIG_MAX = 72
    const val HS_CHAIN_MAX = 10240
    const val HS_CERTS_MIN = 2
    const val HS_CERTS_MAX = 6
    const val HS_CERT_MAX = 4096

    /**
     * A36: structure of the HANDSHAKE payload `bytes[off, off + len)`: `1 ‖ c` or
     * `2|3 ‖ c_ver ‖ c_att ‖ sig_len ‖ sig ‖ (u16 len ‖ DER){2..=6}`. Never reads out of bounds.
     */
    // SECURITY-REVIEW: main-process recheck from the same bytes (rule 14); matches signed.rs.
    fun handshakeLayoutValid(bytes: ByteArray, off: Int, len: Int): Boolean {
        if (off < 0 || len < 1 || off + len > bytes.size) return false
        val end = off + len
        return when (bytes[off].toInt() and 0xFF) {
            HS_REQUEST -> len == 1 + HS_CHALLENGE
            HS_RESPONSE, HS_FINAL -> {
                val sigAt = off + 1 + 2 * HS_CHALLENGE
                if (sigAt >= end) return false
                val sigLen = bytes[sigAt].toInt() and 0xFF
                if (sigLen !in HS_SIG_MIN..HS_SIG_MAX) return false
                var at = sigAt + 1 + sigLen
                val chainLen = end - at
                if (chainLen !in 1..HS_CHAIN_MAX) return false
                var certs = 0
                while (at < end) {
                    if (end - at < 2) return false
                    val l = ((bytes[at].toInt() and 0xFF) shl 8) or (bytes[at + 1].toInt() and 0xFF)
                    if (l !in 1..HS_CERT_MAX || end - at - 2 < l) return false
                    at += 2 + l
                    if (++certs > HS_CERTS_MAX) return false
                }
                certs >= HS_CERTS_MIN
            }
            else -> false
        }
    }

    /** [parts] = SIGNED_PART bodies in order. Error = [ParseException]. */
    fun assemble(parts: List<ByteArray>): AssembledSigned {
        val b = PairingParser.backend ?: throw ParseException(PairingParser.ERR_NO_BACKEND)
        if (parts.size !in FrameParser.PART_COUNT_MIN..FrameParser.PART_COUNT_MAX) throw ParseException(ERR_SIGNED_LAYOUT)
        val input = ByteArrayOutputStream()
        for (p in parts) {
            if (p.size !in FrameParser.PART_HEADER + 1..FrameParser.PART_HEADER + FrameParser.PART_DATA_MAX) {
                throw ParseException(ERR_SIGNED_LAYOUT)
            }
            input.write(p.size ushr 8)
            input.write(p.size and 0xFF)
            input.write(p)
        }
        val inBytes = input.toByteArray()
        val out = LongArray(FIELDS)
        val code = try {
            b.assembleSigned(inBytes, out)
        } finally {
            inBytes.fill(0)
        }
        if (code != 0) throw ParseException(code)
        // SECURITY-REVIEW: the isolated process answer is not trusted: chunk headers, canonical
        // form, lengths and the STATUS code are checked again from the same bytes.
        val joined = ByteArrayOutputStream()
        val msgId = readLong(parts[0], 0)
        var ok = msgId != 0L && msgId == out[0]
        parts.forEachIndexed { i, p ->
            ok = ok && readLong(p, 0) == msgId && (p[8].toInt() and 0xFF) == i && (p[9].toInt() and 0xFF) == parts.size &&
                (i == parts.size - 1 || p.size == FrameParser.PART_HEADER + FrameParser.PART_DATA_MAX)
            joined.write(p, FrameParser.PART_HEADER, p.size - FrameParser.PART_HEADER)
        }
        val bytes = joined.toByteArray()
        val total = bytes.size
        val payloadLen = if (total >= INNER_HEADER) ((bytes[1].toInt() and 0xFF) shl 8) or (bytes[2].toInt() and 0xFF) else -1
        val type = if (total > 0) bytes[0].toInt() and 0xFF else -1
        val payloadOk = when (type) {
            STATUS -> total > INNER_HEADER && (
                (payloadLen == 1 && bytes[INNER_HEADER].toInt() in 1..STATUS_MAX) ||
                    (payloadLen == 1 + REPORT_TAG && bytes[INNER_HEADER].toInt() == STATUS_REPORTED)
                )
            DELETE_CONVERSATION, REVOCATION -> payloadLen == 0
            DELETE_MESSAGE -> payloadLen == 8 && total >= INNER_HEADER + 8 &&
                (INNER_HEADER until INNER_HEADER + 8).any { bytes[it].toInt() != 0 }
            // A39/L1: recheck in the main process from the same bytes.
            PAD_COMPROMISED -> payloadLen == 4 && total >= INNER_HEADER + 4 &&
                be32(bytes, INNER_HEADER) in 0..PAD_ID_MAX.toLong()
            HANDSHAKE -> total >= INNER_HEADER + payloadLen && handshakeLayoutValid(bytes, INNER_HEADER, payloadLen)
            else -> false
        }
        ok = ok && total >= INNER_HEADER + SIGS && (total + FrameParser.PART_DATA_MAX - 1) / FrameParser.PART_DATA_MAX == parts.size &&
            (type == HANDSHAKE || parts.size <= FrameParser.PART_COUNT_MAX_SIGNED) && out[1] == type.toLong() &&
            out[2] == INNER_HEADER.toLong() && out[3] == payloadLen.toLong() &&
            out[4] == (INNER_HEADER + payloadLen).toLong() && out[5] == out[4] + ED25519_SIG &&
            out[6] == total.toLong() && total == INNER_HEADER + payloadLen + SIGS && payloadOk
        if (!ok) {
            bytes.fill(0)
            throw ParseException(ERR_SIGNED_LAYOUT)
        }
        return AssembledSigned(msgId, type, bytes, payloadLen)
    }

    internal fun readLong(b: ByteArray, at: Int): Long {
        var v = 0L
        for (i in 0 until 8) v = (v shl 8) or (b[at + i].toLong() and 0xFF)
        return v
    }
}

/**
 * Chunk assembler for one contact (review 05 section 5.3). The state is in memory only;
 * the caller stores [lastMsgId] in the contact state, so replay is blocked also
 * after a restart.
 *
 * Rules: at most one unfinished message; chunks in order (the frame counter grows
 * strictly, so a wrong index is an error, not a reordering); a contradictory msg_id or count
 * rejects the whole message; msg_id grows unsigned; an unfinished message expires in 24 hours.
 * A newer msg_id with index 0 rejects the unfinished one (e.g. the sender's queue expired) and starts a new one.
 *
 * SECURITY-REVIEW: memory is bounded (8 × 1 012 bytes); buffers are wiped on completion, rejection and
 * in [wipe]. The clock is monotonic (`SystemClock.elapsedRealtime`); moved backwards = expired.
 */
class PartAssembler(lastMsgId: Long, private val clock: () -> Long) {

    companion object {
        const val TIMEOUT_MS = 24L * 60 * 60 * 1000
    }

    enum class Reason { REPLAY, ORDER, MALFORMED }

    sealed class Outcome(val discardedIncomplete: Boolean) {
        class Pending(discardedIncomplete: Boolean) : Outcome(discardedIncomplete)
        class Complete(val message: AssembledSigned, discardedIncomplete: Boolean) : Outcome(discardedIncomplete)
        class Rejected(val reason: Reason, val code: Int, discardedIncomplete: Boolean) : Outcome(discardedIncomplete)
    }

    var lastMsgId: Long = lastMsgId
        private set

    private var current = 0L
    private var count = 0
    private var startedAt = 0L
    private val parts = ArrayList<ByteArray>(FrameParser.PART_COUNT_MAX)

    val inProgress: Boolean get() = parts.isNotEmpty()

    /** [f] is the result of [FrameParser.parse] on the same [frame] bytes. */
    fun offer(frame: ByteArray, f: InnerFrame): Outcome {
        require(f.type == FrameType.SIGNED_PART)
        val body = frame.copyOfRange(f.bodyOff, f.bodyOff + f.bodyLen)
        val msgId = SignedParser.readLong(body, 0)
        val index = body[8].toInt() and 0xFF
        val partCount = body[9].toInt() and 0xFF
        val now = clock()
        var discarded = false
        if (inProgress && (now < startedAt || now - startedAt > TIMEOUT_MS)) {
            clear()
            discarded = true
        }
        if (inProgress) {
            if (msgId != current) {
                if (java.lang.Long.compareUnsigned(msgId, current) > 0 && index == 0) {
                    clear()
                    discarded = true
                } else {
                    clear()
                    body.fill(0)
                    return Outcome.Rejected(Reason.ORDER, 0, discardedIncomplete = true)
                }
            } else if (partCount != count || index != parts.size) {
                clear()
                body.fill(0)
                return Outcome.Rejected(Reason.ORDER, 0, discardedIncomplete = discarded)
            } else {
                parts.add(body)
                return if (parts.size == count) finish(discarded) else Outcome.Pending(discarded)
            }
        }
        if (java.lang.Long.compareUnsigned(msgId, lastMsgId) <= 0) {
            body.fill(0)
            return Outcome.Rejected(Reason.REPLAY, 0, discarded)
        }
        lastMsgId = msgId
        if (index != 0) {
            body.fill(0)
            return Outcome.Rejected(Reason.ORDER, 0, discarded)
        }
        current = msgId
        count = partCount
        startedAt = now
        parts.add(body)
        return Outcome.Pending(discarded)
    }

    private fun finish(discarded: Boolean): Outcome = try {
        Outcome.Complete(SignedParser.assemble(parts), discarded)
    } catch (e: ParseException) {
        Outcome.Rejected(Reason.MALFORMED, e.code, discarded)
    } finally {
        clear()
    }

    private fun clear() {
        parts.forEach { it.fill(0) }
        parts.clear()
        current = 0
        count = 0
    }

    fun wipe() = clear()
}
