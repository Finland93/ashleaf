package app.ashleaf.crypto.signal

import app.ashleaf.crypto.CryptoException
import app.ashleaf.crypto.SecretBuffer
import app.ashleaf.crypto.Sodium
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer

/**
 * libsignal wrapper (review 04). No cryptography of its own (rule 1).
 *
 * The calls are stateless: the session and prekeys are passed in and the new state is returned.
 * SECURITY-REVIEW (review 04, 2.6): the caller must store the returned session state
 * and the ciphertext in the same transaction before sending, and the decrypted message and the new state
 * in the same transaction before acknowledging. An old state must never be reused for encryption.
 *
 * Secret results are in [SecretBuffer]s; error = [CryptoException], intermediate buffers are wiped.
 */
object Signal {
    const val IDENTITY_PUBLIC_BYTES = 33
    const val BUNDLE_BYTES = 1775
    const val FINGERPRINT_ID_BYTES = 32
    const val FINGERPRINT_DIGITS = 60

    /** Largest allowed result buffer (the session state can grow from skipped message keys). */
    private const val MAX_OUTPUT = 16 * 1024 * 1024
    private val FP_LABEL = "ashleaf/v1/fp".encodeToByteArray()

    class Prekeys internal constructor(
        /** Public bundle for the pairing body_A. */
        val bundle: ByteArray,
        val signed: SecretBuffer,
        val kyber: SecretBuffer,
        val oneTime: SecretBuffer,
    ) : AutoCloseable {
        fun wipe() {
            signed.wipe()
            kyber.wipe()
            oneTime.wipe()
        }

        override fun close() = wipe()
    }

    class Sealed internal constructor(val session: SecretBuffer, val ciphertext: ByteArray) : AutoCloseable {
        override fun close() = session.wipe()
    }

    class Opened internal constructor(val session: SecretBuffer, val plaintext: SecretBuffer) : AutoCloseable {
        override fun close() {
            session.wipe()
            plaintext.wipe()
        }
    }

    enum class Envelope { SIGNAL, PREKEY }

    /**
     * Runs the native call. If the buffer is too small, the call is repeated with a doubled
     * buffer: being stateless, the repeat changes nothing stored.
     */
    private fun call(initial: Int, sections: Int, f: (ByteArray) -> Int): Array<ByteArray> {
        var size = initial.coerceAtLeast(256)
        while (true) {
            val out = ByteArray(size)
            val code = f(out)
            if (code == NativeSignal.SPACE && size < MAX_OUTPUT) {
                out.fill(0)
                size = (size * 2).coerceAtMost(MAX_OUTPUT)
                continue
            }
            if (code < 0) {
                out.fill(0)
                throw CryptoException.fromNative(code)
            }
            try {
                return split(out, code, sections)
            } finally {
                out.fill(0)
            }
        }
    }

    private fun split(out: ByteArray, total: Int, sections: Int): Array<ByteArray> {
        if (total > out.size) throw CryptoException(CryptoException.Reason.FAILURE)
        val buf = ByteBuffer.wrap(out, 0, total)
        val parts = ArrayList<ByteArray>(sections)
        try {
            repeat(sections) {
                if (buf.remaining() < 4) throw CryptoException(CryptoException.Reason.FAILURE)
                val n = buf.int
                if (n < 0 || n > buf.remaining()) throw CryptoException(CryptoException.Reason.FAILURE)
                parts.add(ByteArray(n).also { buf.get(it) })
            }
            if (buf.remaining() != 0) throw CryptoException(CryptoException.Reason.FAILURE)
        } catch (e: CryptoException) {
            parts.forEach { it.fill(0) }
            throw e
        }
        return parts.toTypedArray()
    }

    /** New libsignal identity (first start). */
    fun identityGenerate(): SecretBuffer =
        SecretBuffer.takeOwnership(call(256, 1) { NativeSignal.identityGenerate(it) }[0])

    /** Public key (33 bytes) for the pairing body. */
    fun identityPublic(pair: SecretBuffer): ByteArray =
        call(256, 1) { o -> pair.withBytes { p -> NativeSignal.identityPublic(o, p) } }[0]

    /** Role A: per-contact prekeys (review 04, 2.3). */
    fun prekeysGenerate(pair: SecretBuffer, nowMs: Long): Prekeys {
        val r = call(16 * 1024, 4) { o -> pair.withBytes { p -> NativeSignal.prekeysGenerate(o, p, nowMs) } }
        if (r[0].size != BUNDLE_BYTES) {
            r.forEach { it.fill(0) }
            throw CryptoException(CryptoException.Reason.FAILURE)
        }
        return Prekeys(r[0], SecretBuffer.takeOwnership(r[1]), SecretBuffer.takeOwnership(r[2]), SecretBuffer.takeOwnership(r[3]))
    }

    /** Role B, M3: opens the session from A's bundle and encrypts the PAIR_INIT frame (only after auth_A). */
    fun initiate(pair: SecretBuffer, peer: ByteArray, bundle: ByteArray, nowMs: Long, plaintext: ByteArray): Sealed {
        val r = call(16 * 1024 + plaintext.size, 2) { o ->
            pair.withBytes { p -> NativeSignal.initiate(o, p, peer, bundle, nowMs, plaintext) }
        }
        return Sealed(SecretBuffer.takeOwnership(r[0]), r[1])
    }

    /** Role A, receiving M3 (only after auth_B). On success all three prekeys are deleted. */
    fun accept(pair: SecretBuffer, peer: ByteArray, prekeys: Prekeys, ciphertext: ByteArray): Opened {
        val r = call(16 * 1024 + ciphertext.size, 2) { o ->
            pair.withBytes { p ->
                prekeys.signed.withBytes { s ->
                    prekeys.kyber.withBytes { k ->
                        prekeys.oneTime.withBytes { t -> NativeSignal.accept(o, p, peer, s, k, t, ciphertext) }
                    }
                }
            }
        }
        return Opened(SecretBuffer.takeOwnership(r[0]), SecretBuffer.takeOwnership(r[1]))
    }

    /** Encryption in a session. Session not acknowledged (B before M4) = [CryptoException.Reason.STATE]. */
    fun encrypt(pair: SecretBuffer, peer: ByteArray, session: SecretBuffer, plaintext: ByteArray, nowMs: Long): Sealed {
        val r = call(session.size + plaintext.size + 4096, 2) { o ->
            pair.withBytes { p -> session.withBytes { s -> NativeSignal.encrypt(o, p, peer, s, plaintext, nowMs) } }
        }
        return Sealed(SecretBuffer.takeOwnership(r[0]), r[1])
    }

    /** Decryption in a session; SignalMessage only. Replay = [CryptoException.Reason.DUPLICATE]. */
    fun decrypt(pair: SecretBuffer, peer: ByteArray, session: SecretBuffer, ciphertext: ByteArray): Opened {
        val r = call(session.size + ciphertext.size + 4096, 2) { o ->
            pair.withBytes { p -> session.withBytes { s -> NativeSignal.decrypt(o, p, peer, s, ciphertext) } }
        }
        return Opened(SecretBuffer.takeOwnership(r[0]), SecretBuffer.takeOwnership(r[1]))
    }

    /**
     * Safety number identifier (review 04, section 4):
     * SHA-256(lp("ashleaf/v1/fp") ‖ lp(Ed25519) ‖ lp(ML-DSA-87) ‖ lp(K_dev SPKI)).
     */
    fun fingerprintId(edPublic: ByteArray, mlPublic: ByteArray, kDevSpki: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        for (b in listOf(FP_LABEL, edPublic, mlPublic, kDevSpki)) {
            out.write(ByteBuffer.allocate(4).putInt(b.size).array())
            out.write(b)
        }
        return Sodium.sha256(out.toByteArray())
    }

    /** Safety number: 60 digits as values 0–9 (the same for both parties). */
    fun fingerprint(localId: ByteArray, localKey: ByteArray, remoteId: ByteArray, remoteKey: ByteArray): ByteArray {
        val d = call(256, 1) { o -> NativeSignal.fingerprint(o, localId, localKey, remoteId, remoteKey) }[0]
        if (d.size != FINGERPRINT_DIGITS) throw CryptoException(CryptoException.Reason.FAILURE)
        return d
    }

    /** Pre-check for `:parser` (A22/P1). Broken = [CryptoException]. */
    fun envelopeKind(bytes: ByteArray): Envelope = when (val k = NativeSignal.envelopeKind(bytes)) {
        1 -> Envelope.SIGNAL
        2 -> Envelope.PREKEY
        else -> throw CryptoException.fromNative(k)
    }
}
