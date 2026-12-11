package app.ashleaf.storage

import app.ashleaf.crypto.SecretBuffer
import app.ashleaf.crypto.Sodium

/** Keys derived for unlocking. Wiped on lock and when going to the background. */
class DerivedKeys(val kDb: SecretBuffer, val checkValue: SecretBuffer) {
    fun wipe() {
        kDb.wipe()
        checkValue.wipe()
    }
}

/**
 * Key hierarchy, review 01 K1:
 * `MK = HKDF-SHA256-Extract(salt = "ashleaf/v1/mk-salt", IKM = P ‖ R)`
 * `K_db = Expand(MK, "ashleaf/v1/db", 32)`
 * `V = Expand(MK, "ashleaf/v1/check", 32)` is stored in `check.bin` and compared in constant time.
 *
 * SECURITY-REVIEW: [CRYPTO] labels, IKM order, MK wiped right after derivation.
 */
object KeyHierarchy {
    const val KEY_BYTES = 32
    private val MK_SALT = "ashleaf/v1/mk-salt".toByteArray(Charsets.US_ASCII)
    private val INFO_DB = "ashleaf/v1/db".toByteArray(Charsets.US_ASCII)
    private val INFO_CHECK = "ashleaf/v1/check".toByteArray(Charsets.US_ASCII)

    fun derive(p: SecretBuffer, r: SecretBuffer): DerivedKeys {
        require(p.size == KEY_BYTES) { "P:n pituus" }
        require(r.size == KEY_BYTES) { "R:n pituus" }
        val ikm = SecretBuffer.concat(p, r)
        val mk = try {
            Sodium.hkdfExtract(MK_SALT, ikm)
        } finally {
            ikm.wipe()
        }
        try {
            val kDb = Sodium.hkdfExpand(mk, INFO_DB, KEY_BYTES)
            val check = try {
                Sodium.hkdfExpand(mk, INFO_CHECK, KEY_BYTES)
            } catch (e: app.ashleaf.crypto.CryptoException) {
                kDb.wipe()
                throw e
            }
            return DerivedKeys(kDb, check)
        } finally {
            mk.wipe()
        }
    }
}

/**
 * P = Argon2id(passcode, salt). Parameters: 256 MiB. The iterations are measured on a real
 * device (OPEN); until then libsodium's MODERATE level (3), which is the specification's lower bound.
 */
object PasscodeKdf {
    const val SALT_BYTES = 16
    const val OPSLIMIT = 3L
    const val MEMLIMIT_BYTES = 256L * 1024 * 1024

    /** SECURITY-REVIEW: [CRYPTO] Argon2id parameters; the passcode only in a SecretBuffer. */
    fun deriveP(passcode: SecretBuffer, salt: ByteArray): SecretBuffer {
        require(salt.size == SALT_BYTES)
        return Sodium.argon2id(passcode, salt, OPSLIMIT, MEMLIMIT_BYTES, KeyHierarchy.KEY_BYTES)
    }
}
