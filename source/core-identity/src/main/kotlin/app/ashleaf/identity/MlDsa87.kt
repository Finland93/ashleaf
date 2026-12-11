package app.ashleaf.identity

import app.ashleaf.crypto.CryptoException
import app.ashleaf.crypto.SecretBuffer
import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters
import org.bouncycastle.crypto.params.ParametersWithRandom
import org.bouncycastle.crypto.signers.MLDSASigner
import java.security.SecureRandom

/**
 * ML-DSA-87 (FIPS 204) through the Bouncy Castle lightweight API (no JCA provider).
 * Only the 32-byte seed is stored; the key is computed for the duration of use and discarded.
 *
 * SECURITY-REVIEW: [CRYPTO] review 02 section 2 and I1: not all of BC's internal arrays can
 * be zeroed (`destroy()` zeroes its own); randomised signing.
 */
object MlDsa87 {
    const val SEED_BYTES = 32
    const val PUBLIC_BYTES = 2592
    const val SIG_BYTES = 4627
    private val PARAMS: MLDSAParameters = MLDSAParameters.ml_dsa_87

    private inline fun <T> withKey(seed: SecretBuffer, block: (MLDSAPrivateKeyParameters) -> T): T {
        require(seed.size == SEED_BYTES)
        val key = seed.withBytes { s -> MLDSAPrivateKeyParameters(PARAMS, s.copyOf()) }
        try {
            return block(key)
        } finally {
            key.destroy()
        }
    }

    fun publicKey(seed: SecretBuffer): ByteArray = withKey(seed) { it.publicKey }

    fun sign(seed: SecretBuffer, msg: ByteArray, random: SecureRandom): ByteArray = withKey(seed) { key ->
        val s = MLDSASigner()
        s.init(true, ParametersWithRandom(key, random))
        s.update(msg, 0, msg.size)
        s.generateSignature()
    }

    /** An invalid signature, key or length = [CryptoException.Reason.AUTH]. */
    fun verify(publicKey: ByteArray, msg: ByteArray, sig: ByteArray) {
        if (publicKey.size != PUBLIC_BYTES || sig.size != SIG_BYTES) throw CryptoException(CryptoException.Reason.AUTH)
        val s = MLDSASigner()
        s.init(false, MLDSAPublicKeyParameters(PARAMS, publicKey))
        s.update(msg, 0, msg.size)
        if (!s.verifySignature(sig)) throw CryptoException(CryptoException.Reason.AUTH)
    }
}
