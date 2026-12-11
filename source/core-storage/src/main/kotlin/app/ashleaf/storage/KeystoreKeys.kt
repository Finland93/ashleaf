package app.ashleaf.storage

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import app.ashleaf.crypto.SecretBuffer
import java.security.KeyStore
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Keystore keys.
 * - K_wrap: StrongBox, AES-256-GCM, every use needs the device PIN (timeout 0),
 *   only on an unlocked device. Encrypts R.
 * - K_aux: StrongBox, AES-256-GCM, only on an unlocked device, no authentication.
 * - K_dev: StrongBox, EC P-256, signing only (SHA-256), works also when locked.
 *   Device binding: the identity is bound to this key (rule 6).
 *
 * SECURITY-REVIEW: key parameters; StrongBox mandatory in release ([StrongBoxPolicy]).
 */
object KeystoreKeys {
    const val PROVIDER = "AndroidKeyStore"
    const val K_WRAP = "ashleaf.k_wrap"
    const val K_AUX = "ashleaf.k_aux"
    const val K_DEV = "ashleaf.k_dev"

    /** Fixed challenge: attestation proves the key properties, not freshness (review 02). */
    /** Fixed creation challenge of K_dev; core-identity `AttestationVerifier.KDEV_CHALLENGE` is the same (a test compares). */
    const val K_DEV_CHALLENGE_TEXT = "ashleaf/v1/kdev"
    private val K_DEV_CHALLENGE = K_DEV_CHALLENGE_TEXT.encodeToByteArray()
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val TAG_BITS = 128

    class StrongBoxRequiredException : Exception("StrongBox missing")

    private fun spec(alias: String, authBound: Boolean, strongBox: Boolean): KeyGenParameterSpec =
        KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true)
            .setUnlockedDeviceRequired(true)
            .setIsStrongBoxBacked(strongBox)
            .apply {
                if (authBound) {
                    setUserAuthenticationRequired(true)
                    setUserAuthenticationParameters(0, KeyProperties.AUTH_DEVICE_CREDENTIAL)
                }
            }
            .build()

    private fun generate(alias: String, authBound: Boolean) {
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER)
        try {
            gen.init(spec(alias, authBound, strongBox = true))
            gen.generateKey()
        } catch (e: StrongBoxUnavailableException) {
            if (StrongBoxPolicy.REQUIRED) throw StrongBoxRequiredException().apply { initCause(e) }
            gen.init(spec(alias, authBound, strongBox = false))
            gen.generateKey()
        }
    }

    /** First start. An existing key is never replaced. */
    fun generateAll() {
        val ks = keyStore()
        check(!ks.containsAlias(K_WRAP) && !ks.containsAlias(K_AUX) && !ks.containsAlias(K_DEV)) { "keys already exist" }
        generate(K_WRAP, authBound = true)
        generate(K_AUX, authBound = false)
        generateDevice()
    }

    // SECURITY-REVIEW: [CRYPTO] K_dev parameters: P-256, SIGN only, SHA-256, not exportable,
    // UnlockedDeviceRequired=false (handshakes while locked), StrongBox mandatory in release.
    private fun deviceSpec(strongBox: Boolean): KeyGenParameterSpec =
        KeyGenParameterSpec.Builder(K_DEV, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUnlockedDeviceRequired(false)
            .setAttestationChallenge(K_DEV_CHALLENGE)
            .setIsStrongBoxBacked(strongBox)
            .build()

    private fun generateDevice() {
        val gen = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER)
        try {
            gen.initialize(deviceSpec(strongBox = true))
            gen.generateKeyPair()
        } catch (e: StrongBoxUnavailableException) {
            if (StrongBoxPolicy.REQUIRED) throw StrongBoxRequiredException().apply { initCause(e) }
            gen.initialize(deviceSpec(strongBox = false))
            gen.generateKeyPair()
        }
    }

    fun hasDeviceKey(): Boolean = keyStore().containsAlias(K_DEV)

    /**
     * Only when creating the identity: installs from early versions lack K_dev. An existing one is
     * never replaced. Returns true if the key was created.
     */
    // SECURITY-REVIEW: called only when no identity exists yet (AccessController.ensureIdentity).
    fun generateDeviceKeyIfMissing(): Boolean {
        if (hasDeviceKey()) return false
        generateDevice()
        return true
    }

    /** Public key of K_dev (X.509 SubjectPublicKeyInfo). */
    fun devicePublicKey(): ByteArray =
        checkNotNull(keyStore().getCertificate(K_DEV)) { "K_dev missing" }.publicKey.encoded

    /** The K_dev attestation chain, [DeviceChain]-encoded. */
    fun deviceChain(): ByteArray {
        val chain = checkNotNull(keyStore().getCertificateChain(K_DEV)) { "K_dev missing" }
        return DeviceChain.encode(chain.map { it.encoded })
    }

    /** ECDSA-P256-SHA256 signature with K_dev (DER). Used by handshakes. */
    fun deviceSign(msg: ByteArray): ByteArray {
        val key = checkNotNull(keyStore().getKey(K_DEV, null) as PrivateKey?) { "K_dev missing" }
        val s = Signature.getInstance("SHA256withECDSA")
        s.initSign(key)
        s.update(msg)
        return s.sign()
    }

    /** A36: fresh attestation key of the handshake (only for creating the chain; deleted at once). */
    const val K_HANDSHAKE = "ashleaf.k_hs"

    private fun handshakeSpec(challenge: ByteArray, strongBox: Boolean): KeyGenParameterSpec =
        KeyGenParameterSpec.Builder(K_HANDSHAKE, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setAttestationChallenge(challenge)
            .setIsStrongBoxBacked(strongBox)
            .build()

    /**
     * A36 (review 08 section 2): creates a fresh StrongBox key with the challenge [challenge]
     * (= SHA-256(T)), returns its attestation chain [DeviceChain]-encoded and deletes the key.
     * The key is not used for anything: the chain proves the current state of the device (patch level, lock).
     */
    // SECURITY-REVIEW: [CRYPTO] StrongBox mandatory in release; the key is always deleted, also on error.
    fun handshakeChain(challenge: ByteArray): ByteArray {
        require(challenge.size == 32)
        val ks = keyStore()
        try {
            val gen = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER)
            try {
                gen.initialize(handshakeSpec(challenge, strongBox = true))
                gen.generateKeyPair()
            } catch (e: StrongBoxUnavailableException) {
                if (StrongBoxPolicy.REQUIRED) throw StrongBoxRequiredException().apply { initCause(e) }
                gen.initialize(handshakeSpec(challenge, strongBox = false))
                gen.generateKeyPair()
            }
            val chain = checkNotNull(ks.getCertificateChain(K_HANDSHAKE)) { "chain missing" }
            return DeviceChain.encode(chain.map { it.encoded })
        } finally {
            if (ks.containsAlias(K_HANDSHAKE)) ks.deleteEntry(K_HANDSHAKE)
        }
    }

    fun keyStore(): KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }

    private fun key(alias: String): SecretKey =
        checkNotNull(keyStore().getKey(alias, null) as SecretKey?) { "key missing" }

    /** K_aux as a [WrapKey] (vault files). */
    fun aux(): WrapKey = object : WrapKey {
        override fun encrypt(aad: ByteArray, plaintext: SecretBuffer): Sealed {
            val c = Cipher.getInstance(TRANSFORMATION)
            c.init(Cipher.ENCRYPT_MODE, key(K_AUX))
            return finishEncrypt(c, aad, plaintext)
        }

        override fun decrypt(aad: ByteArray, sealed: Sealed): SecretBuffer {
            val c = Cipher.getInstance(TRANSFORMATION)
            c.init(Cipher.DECRYPT_MODE, key(K_AUX), GCMParameterSpec(TAG_BITS, sealed.iv))
            return finishDecrypt(c, aad, sealed)
        }
    }

    /**
     * K_wrap needs the device PIN for every use: prepare the Cipher, give it to
     * BiometricPrompt (CryptoObject, DEVICE_CREDENTIAL) and use it only after successful
     * authentication through the [authenticated] wrapper.
     */
    fun prepareWrapEncrypt(): Cipher =
        Cipher.getInstance(TRANSFORMATION).apply { init(Cipher.ENCRYPT_MODE, key(K_WRAP)) }

    fun prepareWrapDecrypt(sealed: Sealed): Cipher =
        Cipher.getInstance(TRANSFORMATION).apply {
            init(Cipher.DECRYPT_MODE, key(K_WRAP), GCMParameterSpec(TAG_BITS, sealed.iv))
        }

    /** After authentication: a single-use [WrapKey] for the prepared Cipher. */
    fun authenticated(cipher: Cipher): WrapKey = object : WrapKey {
        override fun encrypt(aad: ByteArray, plaintext: SecretBuffer): Sealed = finishEncrypt(cipher, aad, plaintext)
        override fun decrypt(aad: ByteArray, sealed: Sealed): SecretBuffer = finishDecrypt(cipher, aad, sealed)
    }

    private fun finishEncrypt(c: Cipher, aad: ByteArray, plaintext: SecretBuffer): Sealed {
        c.updateAAD(aad)
        val ct = plaintext.withBytes { c.doFinal(it) }
        return Sealed(c.iv, ct)
    }

    private fun finishDecrypt(c: Cipher, aad: ByteArray, sealed: Sealed): SecretBuffer {
        c.updateAAD(aad)
        return SecretBuffer.takeOwnership(c.doFinal(sealed.ciphertext))
    }
}
