package app.ashleaf.identity

import app.ashleaf.crypto.CryptoException
import app.ashleaf.crypto.Sodium
import app.ashleaf.parser.AssembledSigned
import app.ashleaf.parser.FrameParser
import app.ashleaf.parser.SignedParser
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.security.SecureRandom

/**
 * Signed app messages (A23/P2, review 05 section 5.3).
 *
 * ```text
 * signed    = "ashleaf/v1/signed-" ‖ inner_type(1) ‖ fpid(sender, 32) ‖ fpid(receiver, 32) ‖ msg_id(8) ‖ payload
 * assembled = inner_type(1) ‖ payload_len(2) ‖ payload ‖ Ed25519(64) ‖ ML-DSA-87(4627)
 * chunks    = msg_id(8) ‖ index(1) ‖ count(1) ‖ data(1..=1002)
 * ```
 *
 * All fields before the payload have a fixed length, so the encoding is unambiguous.
 * fpid = safety number identifier (`Signal.fingerprintId`).
 *
 * SECURITY-REVIEW: [CRYPTO] both signatures are always verified (no shortcut); the context
 * binds the message to the conversation and direction; only defined inner types (STATUS; DELETE_CONVERSATION A32/E5).
 */
object SignedMessages {
    private val LABEL = "ashleaf/v1/signed-".toByteArray(Charsets.US_ASCII)
    const val FPID_BYTES = 32

    fun signedBytes(innerType: Int, senderFpid: ByteArray, receiverFpid: ByteArray, msgId: Long, payload: ByteArray): ByteArray {
        require(innerType in 0..0xFF && senderFpid.size == FPID_BYTES && receiverFpid.size == FPID_BYTES)
        return LABEL + byteArrayOf(innerType.toByte()) + senderFpid + receiverFpid +
            ByteBuffer.allocate(8).putLong(msgId).array() + payload
    }

    /** STATUS notice as chunks. [msgId] grows per contact (sender state). */
    fun status(
        code: Int,
        msgId: Long,
        identity: IdentityKeys,
        senderFpid: ByteArray,
        receiverFpid: ByteArray,
        random: SecureRandom,
    ): List<ByteArray> {
        require(code in 1..SignedParser.STATUS_MAX)
        return build(SignedParser.STATUS, byteArrayOf(code.toByte()), msgId, identity, senderFpid, receiverFpid, random)
    }

    /** A32/E5: conversation deletion, empty payload. The context binds the direction and the conversation. */
    fun deleteConversation(
        msgId: Long,
        identity: IdentityKeys,
        senderFpid: ByteArray,
        receiverFpid: ByteArray,
        random: SecureRandom,
    ): List<ByteArray> = build(SignedParser.DELETE_CONVERSATION, ByteArray(0), msgId, identity, senderFpid, receiverFpid, random)

    /** A25/G9: third-party report, STATUS 0x0A ‖ [Report.tag]. */
    fun reported(
        tag: ByteArray,
        msgId: Long,
        identity: IdentityKeys,
        senderFpid: ByteArray,
        receiverFpid: ByteArray,
        random: SecureRandom,
    ): List<ByteArray> {
        require(tag.size == Report.TAG_BYTES)
        return build(SignedParser.STATUS, byteArrayOf(SignedParser.STATUS_REPORTED.toByte()) + tag, msgId, identity, senderFpid, receiverFpid, random)
    }

    /** A37/G8: identity revocation (duress), empty payload. */
    fun revocation(
        msgId: Long,
        identity: IdentityKeys,
        senderFpid: ByteArray,
        receiverFpid: ByteArray,
        random: SecureRandom,
    ): List<ByteArray> = build(SignedParser.REVOCATION, ByteArray(0), msgId, identity, senderFpid, receiverFpid, random)

    /** A40/V5: deleting one's own sent message; payload = the message counter (8 bytes big endian, > 0). */
    fun deleteMessage(
        counter: Long,
        msgId: Long,
        identity: IdentityKeys,
        senderFpid: ByteArray,
        receiverFpid: ByteArray,
        random: SecureRandom,
    ): List<ByteArray> {
        require(counter > 0)
        val payload = ByteArray(8) { (counter ushr (8 * (7 - it))).toByte() }
        return build(SignedParser.DELETE_MESSAGE, payload, msgId, identity, senderFpid, receiverFpid, random)
    }

    /** A39/L1: identifier of the compromised pad (00000–99999), 4 bytes big endian. */
    fun padCompromised(
        padId: Int,
        msgId: Long,
        identity: IdentityKeys,
        senderFpid: ByteArray,
        receiverFpid: ByteArray,
        random: SecureRandom,
    ): List<ByteArray> {
        require(padId in 0..SignedParser.PAD_ID_MAX)
        val payload = byteArrayOf((padId ushr 24).toByte(), (padId ushr 16).toByte(), (padId ushr 8).toByte(), padId.toByte())
        return build(SignedParser.PAD_COMPROMISED, payload, msgId, identity, senderFpid, receiverFpid, random)
    }

    /** A36: the handshake payload ([Handshake.request] / [Handshake.response]) as chunks, at most 16. */
    fun handshake(
        payload: ByteArray,
        msgId: Long,
        identity: IdentityKeys,
        senderFpid: ByteArray,
        receiverFpid: ByteArray,
        random: SecureRandom,
    ): List<ByteArray> {
        require(SignedParser.handshakeLayoutValid(payload, 0, payload.size))
        return build(SignedParser.HANDSHAKE, payload, msgId, identity, senderFpid, receiverFpid, random)
    }

    private fun build(
        type: Int,
        payload: ByteArray,
        msgId: Long,
        identity: IdentityKeys,
        senderFpid: ByteArray,
        receiverFpid: ByteArray,
        random: SecureRandom,
    ): List<ByteArray> {
        require(msgId != 0L)
        val m = signedBytes(type, senderFpid, receiverFpid, msgId, payload)
        val ed = Sodium.ed25519Sign(identity.edSeed, m)
        val ml = MlDsa87.sign(identity.mlSeed, m, random)
        val assembled = ByteArrayOutputStream().apply {
            write(type)
            write(payload.size ushr 8)
            write(payload.size and 0xFF)
            write(payload)
            write(ed)
            write(ml)
        }.toByteArray()
        val chunks = (assembled.indices step FrameParser.PART_DATA_MAX).map { assembled.copyOfRange(it, minOf(it + FrameParser.PART_DATA_MAX, assembled.size)) }
        val max = if (type == SignedParser.HANDSHAKE) FrameParser.PART_COUNT_MAX else FrameParser.PART_COUNT_MAX_SIGNED
        check(chunks.size in FrameParser.PART_COUNT_MIN..max)
        return chunks.mapIndexed { i, c ->
            ByteBuffer.allocate(FrameParser.PART_HEADER + c.size).putLong(msgId).put(i.toByte()).put(chunks.size.toByte()).put(c).array()
        }
    }

    /**
     * Verifies both signatures of the assembled message and returns a copy of the payload.
     * Error = [CryptoException.Reason.AUTH]: the message is rejected and the event is shown to the user (rule 19).
     */
    fun verify(
        message: AssembledSigned,
        senderEd: ByteArray,
        senderMl: ByteArray,
        senderFpid: ByteArray,
        receiverFpid: ByteArray,
    ): ByteArray {
        val payload = message.payload()
        val m = signedBytes(message.innerType, senderFpid, receiverFpid, message.msgId, payload)
        Sodium.ed25519Verify(message.ed25519(), m, senderEd)
        MlDsa87.verify(senderMl, m, message.mlDsa87())
        return payload
    }
}
