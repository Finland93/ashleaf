package app.ashleaf.crypto.signal

/**
 * JNI declarations (Rust crate `core-crypto/signal`, libsignal-protocol v0.108.8).
 * Output: sections `len(u32 BE) ‖ data`; return value = length or a negative error code.
 * Use through the [Signal] wrapper, not directly.
 */
internal object NativeSignal {
    init {
        System.loadLibrary("ashleaf_signal")
    }

    /** Result buffer too small; the wrapper repeats the call with a larger buffer. */
    const val SPACE = -16

    @JvmStatic external fun identityGenerate(out: ByteArray): Int

    @JvmStatic external fun identityPublic(out: ByteArray, pair: ByteArray): Int

    @JvmStatic external fun prekeysGenerate(out: ByteArray, pair: ByteArray, nowMs: Long): Int

    @JvmStatic external fun initiate(out: ByteArray, pair: ByteArray, peer: ByteArray, bundle: ByteArray, nowMs: Long, plaintext: ByteArray): Int

    @JvmStatic external fun accept(
        out: ByteArray,
        pair: ByteArray,
        peer: ByteArray,
        signed: ByteArray,
        kyber: ByteArray,
        oneTime: ByteArray,
        ciphertext: ByteArray,
    ): Int

    @JvmStatic external fun encrypt(out: ByteArray, pair: ByteArray, peer: ByteArray, session: ByteArray, plaintext: ByteArray, nowMs: Long): Int

    @JvmStatic external fun decrypt(out: ByteArray, pair: ByteArray, peer: ByteArray, session: ByteArray, ciphertext: ByteArray): Int

    @JvmStatic external fun fingerprint(out: ByteArray, localId: ByteArray, localKey: ByteArray, remoteId: ByteArray, remoteKey: ByteArray): Int

    @JvmStatic external fun envelopeKind(bytes: ByteArray): Int
}
