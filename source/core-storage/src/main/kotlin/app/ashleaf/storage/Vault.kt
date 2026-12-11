package app.ashleaf.storage

import app.ashleaf.crypto.SecretBuffer
import java.security.GeneralSecurityException

/** Result encrypted with a Keystore key (K_wrap / K_aux). The Keystore draws the IV. */
class Sealed(val iv: ByteArray, val ciphertext: ByteArray)

/**
 * Keystore key for AES-256-GCM encryption. In production Android Keystore / StrongBox
 * ([KeystoreWrapKey]); a fake in tests.
 * [decrypt] throws [GeneralSecurityException] if the tag or AAD does not match.
 */
interface WrapKey {
    fun encrypt(aad: ByteArray, plaintext: SecretBuffer): Sealed

    @Throws(GeneralSecurityException::class)
    fun decrypt(aad: ByteArray, sealed: Sealed): SecretBuffer
}

/**
 * Files of the vault/ directory. The AAD names the file (review 01 K2), so an encrypted
 * file cannot be swapped in place of another. [maxPlaintext] bounds the size to parse (rule 14).
 */
enum class VaultName(label: String, val maxPlaintext: Int) {
    R("r", 32),
    ATTEMPTS("attempts", 16),
    DURESS("duress", 48),
    PANIC_DIGIT("panic-digit", 1),
    DMS("dms", 1),
    TRANSPORT("transport", 64 * 1024),
    ;

    val fileName: String = "$label.bin"
    val aad: ByteArray = "ashleaf/v1/$label".toByteArray(Charsets.US_ASCII)
}

class VaultException(val kind: Kind) : Exception(kind.name) {
    enum class Kind { FORMAT, AUTH }
}

/**
 * File format: `version (1) ‖ IV length (12) ‖ IV ‖ ciphertext+tag`.
 * The version and lengths are checked before decryption (rule 14).
 *
 * SECURITY-REVIEW: [CRYPTO] review 01 K2 (AAD, IV from the Keystore, format version).
 */
object Vault {
    private const val VERSION: Byte = 1
    private const val IV_BYTES = 12
    private const val TAG_BYTES = 16
    private const val HEADER = 2 + IV_BYTES

    fun seal(key: WrapKey, name: VaultName, plaintext: SecretBuffer): ByteArray {
        require(plaintext.size <= name.maxPlaintext)
        val s = key.encrypt(name.aad, plaintext)
        check(s.iv.size == IV_BYTES && s.ciphertext.size == plaintext.size + TAG_BYTES)
        val out = ByteArray(HEADER + s.ciphertext.size)
        out[0] = VERSION
        out[1] = IV_BYTES.toByte()
        s.iv.copyInto(out, 2)
        s.ciphertext.copyInto(out, HEADER)
        return out
    }

    /** Parses and checks the format without decrypting (needed when the IV is given to the Keystore before authentication). */
    fun parse(name: VaultName, blob: ByteArray): Sealed {
        if (blob.size < HEADER + TAG_BYTES) throw VaultException(VaultException.Kind.FORMAT)
        if (blob[0] != VERSION || blob[1].toInt() != IV_BYTES) throw VaultException(VaultException.Kind.FORMAT)
        val ctLen = blob.size - HEADER
        if (ctLen - TAG_BYTES > name.maxPlaintext) throw VaultException(VaultException.Kind.FORMAT)
        return Sealed(blob.copyOfRange(2, HEADER), blob.copyOfRange(HEADER, blob.size))
    }

    fun open(key: WrapKey, name: VaultName, blob: ByteArray): SecretBuffer {
        val sealed = parse(name, blob)
        try {
            return key.decrypt(name.aad, sealed)
        } catch (e: GeneralSecurityException) {
            // Rule 19: not swallowed. The caller handles the AUTH error.
            throw VaultException(VaultException.Kind.AUTH).apply { initCause(e) }
        }
    }
}
