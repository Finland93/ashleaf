package app.ashleaf.identity

import app.ashleaf.crypto.Sodium
import app.ashleaf.parser.SignedParser
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.params.ECPublicKeyParameters
import org.bouncycastle.crypto.signers.DSADigestSigner
import org.bouncycastle.crypto.signers.ECDSASigner
import org.bouncycastle.crypto.util.PublicKeyFactory
import java.security.GeneralSecurityException

/**
 * Handshake failure (A36, review 08 section 3). Carries no data.
 * - MALFORMED: the structure is invalid; rejected without deletion.
 * - CLONE: the K_dev signature is missing or wrong (identity keys on another device) → contact failure handling.
 * - DEVICE: attestation failed → contact failure handling.
 */
class HandshakeException(val reason: Reason) : GeneralSecurityException(reason.name) {
    enum class Reason { MALFORMED, CLONE, DEVICE }
}

/**
 * K_dev signature check: ECDSA P-256 / SHA-256, DER (Keystore). Bouncy Castle lightweight API,
 * the same as in the attestation chain check (G3; review 08 section 2).
 */
// SECURITY-REVIEW: [CRYPTO] P-256 only; any parse error = invalid; no exception escapes.
object DeviceSignature {
    private const val P256_FIELD_BITS = 256

    fun valid(spki: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
        val key = try {
            PublicKeyFactory.createKey(spki)
        } catch (_: java.io.IOException) {
            return false
        } catch (_: IllegalArgumentException) {
            return false
        } catch (_: IllegalStateException) {
            return false
        }
        if (key !is ECPublicKeyParameters || key.parameters.curve.fieldSize != P256_FIELD_BITS) return false
        val signer = DSADigestSigner(ECDSASigner(), SHA256Digest())
        signer.init(false, key)
        signer.update(message, 0, message.size)
        return try {
            signer.verifySignature(signature)
        } catch (_: IllegalArgumentException) {
            false
        } catch (_: IllegalStateException) {
            false
        }
    }
}

/**
 * Handshake (A36, review 08).
 *
 * ```text
 * payload  = 1 ‖ c(32)                                                    request
 *          | 2|3 ‖ c_ver(32) ‖ c_att(32) ‖ sig_len(1) ‖ sig ‖ chain       response (2 = Y→X, 3 = X→Y)
 * T        = "ashleaf/v1/handshake" ‖ fpid(attester) ‖ fpid(verifier) ‖ c_ver ‖ c_att   (148 bytes)
 * challenge = SHA-256(T)                      challenge of a fresh StrongBox attestation key
 * sig      = ECDSA_K_dev(T ‖ SHA-256(chain))
 * ```
 * The payload travels as a signed message (Ed25519 + ML-DSA-87, [SignedMessages]); the structure
 * is checked in the isolated parser and again here from the same bytes.
 */
object Handshake {
    private val LABEL = "ashleaf/v1/handshake".toByteArray(Charsets.US_ASCII)
    const val CHALLENGE = SignedParser.HS_CHALLENGE
    const val TRANSCRIPT_BYTES = 20 + 4 * 32

    enum class Step(val code: Int) { RESPONSE(SignedParser.HS_RESPONSE), FINAL(SignedParser.HS_FINAL) }

    sealed class Payload {
        class Request(val challenge: ByteArray) : Payload()
        class Response(
            val step: Step,
            val verifierChallenge: ByteArray,
            val attesterChallenge: ByteArray,
            val signature: ByteArray,
            val chain: ByteArray,
        ) : Payload()
    }

    fun transcript(attesterFpid: ByteArray, verifierFpid: ByteArray, verifierChallenge: ByteArray, attesterChallenge: ByteArray): ByteArray {
        require(attesterFpid.size == SignedMessages.FPID_BYTES && verifierFpid.size == SignedMessages.FPID_BYTES)
        require(verifierChallenge.size == CHALLENGE && attesterChallenge.size == CHALLENGE)
        return LABEL + attesterFpid + verifierFpid + verifierChallenge + attesterChallenge
    }

    fun attestationChallenge(transcript: ByteArray): ByteArray = Sodium.sha256(transcript)

    fun deviceMessage(transcript: ByteArray, chain: ByteArray): ByteArray = transcript + Sodium.sha256(chain)

    fun request(challenge: ByteArray): ByteArray {
        require(challenge.size == CHALLENGE)
        return byteArrayOf(SignedParser.HS_REQUEST.toByte()) + challenge
    }

    fun response(step: Step, verifierChallenge: ByteArray, attesterChallenge: ByteArray, signature: ByteArray, chain: ByteArray): ByteArray {
        require(verifierChallenge.size == CHALLENGE && attesterChallenge.size == CHALLENGE)
        require(signature.size in SignedParser.HS_SIG_MIN..SignedParser.HS_SIG_MAX)
        val p = byteArrayOf(step.code.toByte()) + verifierChallenge + attesterChallenge + byteArrayOf(signature.size.toByte()) + signature + chain
        require(SignedParser.handshakeLayoutValid(p, 0, p.size)) { "chain format" }
        return p
    }

    // SECURITY-REVIEW: the same structure as check_handshake in signed.rs; a check before every read.
    fun decode(payload: ByteArray): Payload {
        if (!SignedParser.handshakeLayoutValid(payload, 0, payload.size)) throw HandshakeException(HandshakeException.Reason.MALFORMED)
        return when (payload[0].toInt()) {
            SignedParser.HS_REQUEST -> Payload.Request(payload.copyOfRange(1, 1 + CHALLENGE))
            else -> {
                val step = if (payload[0].toInt() == SignedParser.HS_RESPONSE) Step.RESPONSE else Step.FINAL
                val sigAt = 1 + 2 * CHALLENGE
                val sigLen = payload[sigAt].toInt() and 0xFF
                Payload.Response(
                    step,
                    payload.copyOfRange(1, 1 + CHALLENGE),
                    payload.copyOfRange(1 + CHALLENGE, sigAt),
                    payload.copyOfRange(sigAt + 1, sigAt + 1 + sigLen),
                    payload.copyOfRange(sigAt + 1 + sigLen, payload.size),
                )
            }
        }
    }

    /**
     * Checks the response (review 08 section 3, steps 3–4). The caller checks that the challenges match
     * its state before this. Order: K_dev first (CLONE), then
     * attestation with all conditions (DEVICE). [nowMs] = the largest time seen (patch level age).
     */
    // SECURITY-REVIEW: [CRYPTO] K_dev = pinned at pairing; the chain digest binds the attestation to the device.
    fun verify(
        response: Payload.Response,
        attesterFpid: ByteArray,
        verifierFpid: ByteArray,
        pinnedKdev: ByteArray,
        attestation: AttestationCheck,
        nowMs: Long,
    ) {
        val t = transcript(attesterFpid, verifierFpid, response.verifierChallenge, response.attesterChallenge)
        if (!DeviceSignature.valid(pinnedKdev, deviceMessage(t, response.chain), response.signature)) {
            throw HandshakeException(HandshakeException.Reason.CLONE)
        }
        try {
            attestation.verify(response.chain, attestationChallenge(t), nowMs, null)
        } catch (e: AttestationException) {
            throw HandshakeException(HandshakeException.Reason.DEVICE).apply { initCause(e) }
        }
    }
}
