package app.ashleaf.crypto

/**
 * libsodium wrapper. No cryptography of its own (rule 1). Secret results are returned in a [SecretBuffer];
 * error = [CryptoException], the result buffer is wiped.
 */
object Sodium {
    const val AEAD_KEY_BYTES = 32
    const val AEAD_NONCE_BYTES = 24
    const val AEAD_TAG_BYTES = 16
    const val AEAD_OVERHEAD = AEAD_NONCE_BYTES + AEAD_TAG_BYTES
    const val HKDF_PRK_BYTES = 32
    const val ARGON2ID_SALT_BYTES = 16

    private fun check(code: Int, onError: () -> Unit) {
        if (code != 0) {
            onError()
            throw CryptoException.fromNative(code)
        }
    }

    /** SECURITY-REVIEW: [CRYPTO] P = Argon2id(passcode, salt). */
    fun argon2id(passwd: SecretBuffer, salt: ByteArray, opslimit: Long, memlimit: Long, outLen: Int): SecretBuffer {
        val out = SecretBuffer.allocate(outLen)
        val code = out.withBytes { o -> passwd.withBytes { p -> NativeSodium.argon2id(o, p, salt, opslimit, memlimit) } }
        check(code) { out.wipe() }
        return out
    }

    /** SECURITY-REVIEW: [CRYPTO] HKDF-SHA256-Extract, review 01 K1. */
    fun hkdfExtract(salt: ByteArray, ikm: SecretBuffer): SecretBuffer {
        val prk = SecretBuffer.allocate(HKDF_PRK_BYTES)
        val code = prk.withBytes { o -> ikm.withBytes { k -> NativeSodium.hkdfExtract(o, salt, k) } }
        check(code) { prk.wipe() }
        return prk
    }

    /** SECURITY-REVIEW: [CRYPTO] HKDF-SHA256-Expand, review 01 K1. */
    fun hkdfExpand(prk: SecretBuffer, info: ByteArray, outLen: Int): SecretBuffer {
        val out = SecretBuffer.allocate(outLen)
        val code = out.withBytes { o -> prk.withBytes { p -> NativeSodium.hkdfExpand(o, p, info) } }
        check(code) { out.wipe() }
        return out
    }

    /**
     * XChaCha20-Poly1305, the nonce is drawn natively. Result: nonce ‖ ciphertext ‖ tag.
     * SECURITY-REVIEW: [CRYPTO] review 01 K3.
     */
    fun aeadEncrypt(key: SecretBuffer, ad: ByteArray, plaintext: ByteArray): ByteArray {
        val out = ByteArray(plaintext.size + AEAD_OVERHEAD)
        val code = key.withBytes { k -> NativeSodium.aeadEncrypt(out, k, ad, plaintext) }
        check(code) { out.fill(0) }
        return out
    }

    const val SHA256_BYTES = 32
    const val HMAC_BYTES = 32
    const val HMAC_KEY_BYTES = 32
    const val ED25519_SEED_BYTES = 32
    const val ED25519_PUBLIC_BYTES = 32
    const val ED25519_SIG_BYTES = 64

    /** SHA-256. SECURITY-REVIEW: [CRYPTO] transcript and BIP39 checksum, review 02. */
    fun sha256(input: ByteArray): ByteArray {
        val out = ByteArray(SHA256_BYTES)
        check(NativeSodium.sha256(out, input)) {}
        return out
    }

    /** HMAC-SHA256 with a 32-byte key. SECURITY-REVIEW: [CRYPTO] review 02 section 5. */
    fun hmacSha256(key: SecretBuffer, input: ByteArray): ByteArray {
        val out = ByteArray(HMAC_BYTES)
        val code = key.withBytes { k -> NativeSodium.hmacSha256(out, k, input) }
        check(code) { out.fill(0) }
        return out
    }

    /** Constant-time check (rule 13). A wrong tag = [CryptoException.Reason.AUTH]. */
    fun hmacSha256Verify(tag: ByteArray, key: SecretBuffer, input: ByteArray) {
        val code = key.withBytes { k -> NativeSodium.hmacSha256Verify(tag, k, input) }
        check(code) {}
    }

    /** Ed25519 public key from a seed. SECURITY-REVIEW: [CRYPTO] review 02 section 2. */
    fun ed25519Public(seed: SecretBuffer): ByteArray {
        val out = ByteArray(ED25519_PUBLIC_BYTES)
        check(seed.withBytes { s -> NativeSodium.ed25519Public(out, s) }) {}
        return out
    }

    /** Ed25519 signature; the secret key is computed natively and wiped. */
    fun ed25519Sign(seed: SecretBuffer, msg: ByteArray): ByteArray {
        val out = ByteArray(ED25519_SIG_BYTES)
        check(seed.withBytes { s -> NativeSodium.ed25519Sign(out, s, msg) }) { out.fill(0) }
        return out
    }

    /** An invalid signature = [CryptoException.Reason.AUTH]. */
    fun ed25519Verify(sig: ByteArray, msg: ByteArray, publicKey: ByteArray) {
        check(NativeSodium.ed25519Verify(sig, msg, publicKey)) {}
    }

    const val ED25519_EXPANDED_BYTES = 64
    const val X25519_BYTES = 32

    /**
     * Ed25519 seed expansion (RFC 8032 5.1.5): clamped scalar ‖ PRF secret, Tor's
     * `ED25519-V3` key format. SECURITY-REVIEW: [CRYPTO] review 06 section 4, I1.
     */
    fun ed25519Expand(seed: SecretBuffer): SecretBuffer {
        val out = SecretBuffer.allocate(ED25519_EXPANDED_BYTES)
        val code = out.withBytes { o -> seed.withBytes { s -> NativeSodium.ed25519Expand(o, s) } }
        check(code) { out.wipe() }
        return out
    }

    /** X25519 public key (RFC 7748). SECURITY-REVIEW: [CRYPTO] client auth, review 06 section 4. */
    fun x25519Public(secret: SecretBuffer): ByteArray {
        val out = ByteArray(X25519_BYTES)
        check(secret.withBytes { s -> NativeSodium.x25519Public(out, s) }) { out.fill(0) }
        return out
    }

    /** Decryption. A wrong key, AAD or modified data = [CryptoException.Reason.AUTH]. */
    fun aeadDecrypt(key: SecretBuffer, ad: ByteArray, sealed: ByteArray): SecretBuffer {
        if (sealed.size < AEAD_OVERHEAD) throw CryptoException(CryptoException.Reason.LENGTH)
        val out = SecretBuffer.allocate(sealed.size - AEAD_OVERHEAD)
        val code = out.withBytes { o -> key.withBytes { k -> NativeSodium.aeadDecrypt(o, k, ad, sealed) } }
        check(code) { out.wipe() }
        return out
    }
}
