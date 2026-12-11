package app.ashleaf.identity

import app.ashleaf.crypto.SecretBuffer
import app.ashleaf.crypto.Sodium
import java.security.SecureRandom

/**
 * The app's identity keys (review 02 section 2): Ed25519 and
 * ML-DSA-87, both as 32-byte seeds. Stored in SQLCipher; destroyed with the database.
 */
class IdentityKeys(val edSeed: SecretBuffer, val mlSeed: SecretBuffer) {
    init {
        require(edSeed.size == Sodium.ED25519_SEED_BYTES && mlSeed.size == MlDsa87.SEED_BYTES)
    }

    val edPublic: ByteArray by lazy { Sodium.ed25519Public(edSeed) }
    val mlPublic: ByteArray by lazy { MlDsa87.publicKey(mlSeed) }

    fun wipe() {
        edSeed.wipe()
        mlSeed.wipe()
    }

    companion object {
        fun generate(random: SecureRandom): IdentityKeys = IdentityKeys(
            SecretBuffer.takeOwnership(ByteArray(Sodium.ED25519_SEED_BYTES).also(random::nextBytes)),
            SecretBuffer.takeOwnership(ByteArray(MlDsa87.SEED_BYTES).also(random::nextBytes)),
        )
    }
}

/**
 * Device binding K_dev: public key (X.509 SubjectPublicKeyInfo) and
 * attestation chain (certificates `length(2) ‖ DER`). The private part exists only in the Keystore.
 */
class DeviceBinding(val publicKey: ByteArray, val chain: ByteArray)
