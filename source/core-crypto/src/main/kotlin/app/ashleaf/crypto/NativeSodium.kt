package app.ashleaf.crypto

/**
 * JNI declarations (Rust crate `core-crypto/rust`, libsodium 1.0.22). Every buffer, also the output,
 * is given from Kotlin. Return value 0 = success, negative = error code.
 * Use through the [Sodium] wrapper, not directly.
 */
internal object NativeSodium {
    init {
        System.loadLibrary("ashleaf_sodium")
    }

    @JvmStatic external fun argon2id(out: ByteArray, passwd: ByteArray, salt: ByteArray, opslimit: Long, memlimit: Long): Int

    @JvmStatic external fun hkdfExtract(prk: ByteArray, salt: ByteArray, ikm: ByteArray): Int

    @JvmStatic external fun hkdfExpand(out: ByteArray, prk: ByteArray, info: ByteArray): Int

    @JvmStatic external fun aeadEncrypt(out: ByteArray, key: ByteArray, ad: ByteArray, plaintext: ByteArray): Int

    @JvmStatic external fun aeadDecrypt(out: ByteArray, key: ByteArray, ad: ByteArray, sealed: ByteArray): Int

    @JvmStatic external fun sha256(out: ByteArray, input: ByteArray): Int

    @JvmStatic external fun hmacSha256(out: ByteArray, key: ByteArray, input: ByteArray): Int

    @JvmStatic external fun hmacSha256Verify(tag: ByteArray, key: ByteArray, input: ByteArray): Int

    @JvmStatic external fun ed25519Public(out: ByteArray, seed: ByteArray): Int

    @JvmStatic external fun ed25519Sign(out: ByteArray, seed: ByteArray, msg: ByteArray): Int

    @JvmStatic external fun ed25519Verify(sig: ByteArray, msg: ByteArray, pk: ByteArray): Int

    @JvmStatic external fun ed25519Expand(out: ByteArray, seed: ByteArray): Int

    @JvmStatic external fun x25519Public(out: ByteArray, secret: ByteArray): Int
}
