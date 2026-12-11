package app.ashleaf.storage

import app.ashleaf.crypto.CodeGenerator
import app.ashleaf.crypto.CodeKind
import app.ashleaf.crypto.SecretBuffer
import java.io.File
import java.io.FileOutputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher

/**
 * K_wrap through the device PIN confirmation. The Cipher is prepared,
 * handed to the system PIN prompt and used only after confirmation.
 */
interface DeviceAuthKey {
    fun prepareEncrypt(): Cipher
    fun prepareDecrypt(sealed: Sealed): Cipher
    fun authenticated(cipher: Cipher): WrapKey
}

object KeystoreDeviceAuthKey : DeviceAuthKey {
    override fun prepareEncrypt(): Cipher = KeystoreKeys.prepareWrapEncrypt()
    override fun prepareDecrypt(sealed: Sealed): Cipher = KeystoreKeys.prepareWrapDecrypt(sealed)
    override fun authenticated(cipher: Cipher): WrapKey = KeystoreKeys.authenticated(cipher)
}

/**
 * Shared dependencies of setup and unlock. [kdf] is [PasscodeKdf.deriveP] in production;
 * tests use the same Argon2id with smaller parameters.
 */
class AccessConfig(
    val vaultDir: File,
    val aux: () -> WrapKey,
    val device: DeviceAuthKey,
    val random: SecureRandom,
    val kdf: (SecretBuffer, ByteArray) -> SecretBuffer = PasscodeKdf::deriveP,
)

/**
 * The cleartext files of the vault/ directory and file writing.
 * `check.bin` is written last during setup: its existence = setup finished.
 */
object AccessFiles {
    const val SALT = "salt.bin"
    const val CHECK = "check.bin"

    fun isEnrolled(vaultDir: File): Boolean = File(vaultDir, CHECK).isFile

    /** Atomic write: temporary file in the same directory, fsync, rename. */
    internal fun write(file: File, bytes: ByteArray) {
        file.parentFile?.mkdirs()
        val tmp = File(file.parentFile, file.name + ".tmp")
        FileOutputStream(tmp).use { out ->
            out.write(bytes)
            out.fd.sync()
        }
        Files.move(tmp.toPath(), file.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
    }

    internal fun readLimited(file: File, max: Int): ByteArray? {
        if (!file.isFile || file.length() > max) return null
        return file.readBytes()
    }
}

/**
 * Duress code (8 digits): `salt (16) ‖ Argon2id(code, salt) (32)`, encrypted with K_aux.
 * SECURITY-REVIEW: [CRYPTO] the same Argon2id as for the passcode; constant-time comparison.
 */
internal object ShortCodes {
    const val HASH_BYTES = 32

    fun seal(cfg: AccessConfig, name: VaultName, code: SecretBuffer): ByteArray {
        val salt = ByteArray(PasscodeKdf.SALT_BYTES).also { cfg.random.nextBytes(it) }
        val hash = cfg.kdf(code, salt)
        val record = SecretBuffer.allocate(PasscodeKdf.SALT_BYTES + HASH_BYTES)
        try {
            record.withBytes { out ->
                salt.copyInto(out, 0)
                hash.withBytes { it.copyInto(out, PasscodeKdf.SALT_BYTES) }
            }
            return Vault.seal(cfg.aux(), name, record)
        } finally {
            hash.wipe()
            record.wipe()
        }
    }

    /** A missing file = no match, but Argon2id is computed anyway. */
    fun matches(cfg: AccessConfig, name: VaultName, input: SecretBuffer): Boolean {
        val blob = AccessFiles.readLimited(File(cfg.vaultDir, name.fileName), 128)
        val record = if (blob != null) Vault.open(cfg.aux(), name, blob) else null
        val salt = ByteArray(PasscodeKdf.SALT_BYTES)
        val expected = ByteArray(HASH_BYTES)
        try {
            if (record != null) {
                if (record.size != salt.size + HASH_BYTES) throw VaultException(VaultException.Kind.FORMAT)
                record.withBytes {
                    it.copyInto(salt, 0, 0, salt.size)
                    it.copyInto(expected, 0, salt.size, it.size)
                }
            }
            val got = cfg.kdf(input, salt)
            try {
                val equal = got.withBytes { MessageDigest.isEqual(it, expected) }
                return record != null && equal
            } finally {
                got.wipe()
            }
        } finally {
            record?.wipe()
            expected.fill(0)
        }
    }
}

/** Codes shown during setup. Wiped as soon as the user has written them on paper. */
class EnrollmentCodes(
    val passcode: SecretBuffer,
    val duress: SecretBuffer,
    val panicDigit: Int,
) {
    fun wipe() {
        passcode.wipe()
        duress.wipe()
    }
}

/**
 * Setup.
 * 1. [generateCodes] 2. the user enters the passcode twice ([matchesPasscode])
 * 3. [beginSeal] creates the Keystore keys and prepares K_wrap 4. system PIN prompt
 * 5. [complete] writes the vault and returns K_db.
 *
 * SECURITY-REVIEW: file order (check.bin last), wiping, no cleartext to disk.
 */
class Enrollment(private val cfg: AccessConfig, private val generateKeys: () -> Unit) {
    private var codes: EnrollmentCodes? = null

    fun generateCodes(panicDigit: Int): EnrollmentCodes {
        require(panicDigit in 0..9)
        codes?.wipe()
        val c = EnrollmentCodes(
            passcode = CodeGenerator.generate(cfg.random, CodeKind.PASSCODE, panicDigit),
            duress = CodeGenerator.generate(cfg.random, CodeKind.DURESS, panicDigit),
            panicDigit = panicDigit,
        )
        codes = c
        return c
    }

    /** Constant-time comparison (rule 13). The input is wiped. */
    fun matchesPasscode(entry: SecretBuffer): Boolean {
        val c = checkNotNull(codes)
        return try {
            entry.size == c.passcode.size && entry.contentEqualsConstantTime(c.passcode)
        } finally {
            entry.wipe()
        }
    }

    fun beginSeal(): Cipher {
        checkNotNull(codes)
        generateKeys()
        return cfg.device.prepareEncrypt()
    }

    fun complete(authenticated: Cipher): SecretBuffer {
        val c = checkNotNull(codes)
        val dir = cfg.vaultDir
        dir.mkdirs()
        val salt = ByteArray(PasscodeKdf.SALT_BYTES).also { cfg.random.nextBytes(it) }
        val r = SecretBuffer.allocate(KeyHierarchy.KEY_BYTES).also { b -> b.withBytes { cfg.random.nextBytes(it) } }
        val p = cfg.kdf(c.passcode, salt)
        val keys = try {
            KeyHierarchy.derive(p, r)
        } finally {
            p.wipe()
        }
        var done = false
        try {
            val aux = cfg.aux()
            AccessFiles.write(File(dir, VaultName.R.fileName), Vault.seal(cfg.device.authenticated(authenticated), VaultName.R, r))
            AccessFiles.write(File(dir, AccessFiles.SALT), salt)
            AccessFiles.write(File(dir, VaultName.ATTEMPTS.fileName), Attempts.seal(aux, 0))
            AccessFiles.write(File(dir, VaultName.DURESS.fileName), ShortCodes.seal(cfg, VaultName.DURESS, c.duress))
            val digit = SecretBuffer.takeOwnership(byteArrayOf(c.panicDigit.toByte()))
            AccessFiles.write(File(dir, VaultName.PANIC_DIGIT.fileName), Vault.seal(aux, VaultName.PANIC_DIGIT, digit))
            digit.wipe()
            // Last: setup is finished only when everything else is on disk.
            AccessFiles.write(File(dir, AccessFiles.CHECK), keys.checkValue.withBytes { it.copyOf() })
            keys.checkValue.wipe()
            done = true
            return keys.kDb
        } finally {
            if (!done) keys.wipe()
            r.wipe()
            abort()
        }
    }

    fun abort() {
        codes?.wipe()
        codes = null
    }
}

/** Wrong-attempt counter `attempts.bin`: `count (4, big-endian) ‖ zeros (12)`, encrypted with K_aux. */
internal object Attempts {
    private const val SIZE = 16

    fun seal(aux: WrapKey, count: Int): ByteArray {
        val b = SecretBuffer.allocate(SIZE)
        b.withBytes {
            it[0] = (count ushr 24).toByte(); it[1] = (count ushr 16).toByte()
            it[2] = (count ushr 8).toByte(); it[3] = count.toByte()
        }
        return try { Vault.seal(aux, VaultName.ATTEMPTS, b) } finally { b.wipe() }
    }

    /**
     * A missing, wrongly sized or tampered counter = only one attempt left.
     * SECURITY-REVIEW: fail-safe default; the counter is still not the real protection (threat model U3.3).
     */
    fun read(cfg: AccessConfig, max: Int): Int {
        val blob = AccessFiles.readLimited(File(cfg.vaultDir, VaultName.ATTEMPTS.fileName), 64) ?: return max - 1
        val b = try {
            Vault.open(cfg.aux(), VaultName.ATTEMPTS, blob)
        } catch (_: VaultException) {
            return max - 1
        }
        return try {
            if (b.size != SIZE) return max - 1
            b.withBytes {
                ((it[0].toInt() and 0xff) shl 24) or ((it[1].toInt() and 0xff) shl 16) or
                    ((it[2].toInt() and 0xff) shl 8) or (it[3].toInt() and 0xff)
            }.coerceIn(0, max)
        } finally {
            b.wipe()
        }
    }

    fun write(cfg: AccessConfig, count: Int) =
        AccessFiles.write(File(cfg.vaultDir, VaultName.ATTEMPTS.fileName), seal(cfg.aux(), count))
}

sealed interface UnlockStep {
    /** Wrong input. The remaining attempts are not told. */
    data object Wrong : UnlockStep

    /** Hand [cipher] to the system PIN prompt and then call [Unlocker.complete] or [Unlocker.cancel]. */
    class NeedsDeviceAuth(val cipher: Cipher) : UnlockStep

    class Unlocked(val kDb: SecretBuffer) : UnlockStep

    data class Wiped(val reason: WipeReason) : UnlockStep
}

/**
 * Unlock order. The panic digit is checked in the UI.
 *
 * SECURITY-REVIEW: the counter is written and fsynced before comparing the check value; P is wiped
 * on cancel; R, P and MK are wiped right after derivation; constant-time comparison.
 */
class Unlocker(private val cfg: AccessConfig, private val wipe: (WipeReason) -> Unit) {
    private var pendingP: SecretBuffer? = null
    private var pendingR: ByteArray? = null

    internal val hasPending: Boolean get() = pendingP != null

    /** The lock screen panic digit; null if the file is missing or tampered with. */
    fun panicDigit(): Int? {
        val blob = AccessFiles.readLimited(File(cfg.vaultDir, VaultName.PANIC_DIGIT.fileName), 64) ?: return null
        val b = try { Vault.open(cfg.aux(), VaultName.PANIC_DIGIT, blob) } catch (_: VaultException) { return null }
        return try {
            if (b.size != 1) null else b.withBytes { it[0].toInt() }.takeIf { it in 0..9 }
        } finally {
            b.wipe()
        }
    }

    /** [input] = ASCII digits. The caller owns and wipes it. */
    fun submit(input: SecretBuffer): UnlockStep {
        cancel()
        return when (input.size) {
            CodeKind.PASSCODE.length -> beginPasscode(input)
            CodeKind.DURESS.length ->
                if (ShortCodes.matches(cfg, VaultName.DURESS, input)) wiped(WipeReason.DURESS) else wrong()
            else -> wrong()
        }
    }

    private fun beginPasscode(input: SecretBuffer): UnlockStep {
        val salt = AccessFiles.readLimited(File(cfg.vaultDir, AccessFiles.SALT), PasscodeKdf.SALT_BYTES)
            ?.takeIf { it.size == PasscodeKdf.SALT_BYTES } ?: throw VaultException(VaultException.Kind.FORMAT)
        val rBlob = AccessFiles.readLimited(File(cfg.vaultDir, VaultName.R.fileName), 128)
            ?: throw VaultException(VaultException.Kind.FORMAT)
        val sealed = Vault.parse(VaultName.R, rBlob)
        val p = cfg.kdf(input, salt)
        var prepared = false
        val cipher = try {
            cfg.device.prepareDecrypt(sealed).also { prepared = true }
        } finally {
            if (!prepared) p.wipe()
        }
        pendingP = p
        pendingR = rBlob
        return UnlockStep.NeedsDeviceAuth(cipher)
    }

    /** After the system PIN confirmation. */
    fun complete(authenticated: Cipher): UnlockStep {
        val p = checkNotNull(pendingP)
        val rBlob = checkNotNull(pendingR)
        pendingP = null
        pendingR = null
        val keys = try {
            val r = Vault.open(cfg.device.authenticated(authenticated), VaultName.R, rBlob)
            try { KeyHierarchy.derive(p, r) } finally { r.wipe() }
        } finally {
            p.wipe()
        }
        var handedOver = false
        try {
            val used = Attempts.read(cfg, MAX_ATTEMPTS) + 1
            Attempts.write(cfg, used) // before the comparison
            val stored = AccessFiles.readLimited(File(cfg.vaultDir, AccessFiles.CHECK), KeyHierarchy.KEY_BYTES)
            val ok = stored != null && stored.size == KeyHierarchy.KEY_BYTES &&
                keys.checkValue.withBytes { MessageDigest.isEqual(it, stored) }
            if (!ok) {
                return if (used >= MAX_ATTEMPTS) wiped(WipeReason.WRONG_PASSCODE) else UnlockStep.Wrong
            }
            Attempts.write(cfg, 0)
            keys.checkValue.wipe()
            handedOver = true
            return UnlockStep.Unlocked(keys.kDb)
        } finally {
            if (!handedOver) keys.wipe()
        }
    }

    /** Cancelled PIN prompt, lock or background: P is wiped, the attempt is not counted. */
    fun cancel() {
        pendingP?.wipe()
        pendingP = null
        pendingR = null
    }

    private fun wrong(): UnlockStep {
        val used = Attempts.read(cfg, MAX_ATTEMPTS) + 1
        Attempts.write(cfg, used)
        return if (used >= MAX_ATTEMPTS) wiped(WipeReason.WRONG_PASSCODE) else UnlockStep.Wrong
    }

    private fun wiped(reason: WipeReason): UnlockStep {
        cancel()
        wipe(reason)
        return UnlockStep.Wiped(reason)
    }

    companion object {
        const val MAX_ATTEMPTS = 3
    }
}
