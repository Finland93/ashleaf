package app.ashleaf.storage

import app.ashleaf.crypto.SecretBuffer
import app.ashleaf.crypto.Sodium
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Setup, unlock order, counter and duress.
 * The Keystore is replaced with JCA AES-GCM and Argon2id runs with small parameters (test only);
 * the files, AADs, key hierarchy and comparisons are the same as in production.
 */
class AccessTest {

    @get:Rule val tmp = TemporaryFolder()

    private class JcaKey : WrapKey {
        val key = SecretKeySpec(ByteArray(32).also { SecureRandom().nextBytes(it) }, "AES")

        override fun encrypt(aad: ByteArray, plaintext: SecretBuffer): Sealed {
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.ENCRYPT_MODE, key)
            c.updateAAD(aad)
            return Sealed(c.iv, plaintext.withBytes { c.doFinal(it) })
        }

        override fun decrypt(aad: ByteArray, sealed: Sealed): SecretBuffer {
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, sealed.iv))
            c.updateAAD(aad)
            return SecretBuffer.takeOwnership(c.doFinal(sealed.ciphertext))
        }
    }

    /** K_wrap fake: the Cipher is prepared as in the Keystore, the "authentication" is skipped. */
    private class FakeDeviceKey : DeviceAuthKey {
        val key = JcaKey()
        var prepared = 0

        override fun prepareEncrypt(): Cipher {
            prepared++
            return Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key.key) }
        }

        override fun prepareDecrypt(sealed: Sealed): Cipher {
            prepared++
            return Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.DECRYPT_MODE, key.key, GCMParameterSpec(128, sealed.iv))
            }
        }

        override fun authenticated(cipher: Cipher): WrapKey = KeystoreKeys.authenticated(cipher)
    }

    private val random = SecureRandom()
    private val aux = JcaKey()
    private val device = FakeDeviceKey()
    private val wipes = mutableListOf<WipeReason>()
    private lateinit var vault: File

    /** Real Argon2id, small parameters (libsodium minimums), so the tests are fast. */
    private val fastKdf: (SecretBuffer, ByteArray) -> SecretBuffer = { pass, salt ->
        Sodium.argon2id(pass, salt, 1, 8 * 1024, KeyHierarchy.KEY_BYTES)
    }

    private fun config(): AccessConfig {
        vault = File(tmp.root, "vault")
        return AccessConfig(vault, { aux }, device, random, fastKdf)
    }

    private fun unlocker(cfg: AccessConfig) = Unlocker(cfg) { reason ->
        wipes += reason
        vault.deleteRecursively()
    }

    private class Enrolled(val passcode: ByteArray, val duress: ByteArray, val kDb: ByteArray)

    private fun enroll(cfg: AccessConfig, panicDigit: Int = 7): Enrolled {
        var generated = false
        val e = Enrollment(cfg) { generated = true }
        val codes = e.generateCodes(panicDigit)
        val passcode = codes.passcode.withBytes { it.copyOf() }
        val duress = codes.duress.withBytes { it.copyOf() }
        assertTrue(e.matchesPasscode(SecretBuffer.takeOwnership(passcode.copyOf())))
        val cipher = e.beginSeal()
        assertTrue(generated)
        val kDb = e.complete(cipher)
        return Enrolled(passcode, duress, kDb.withBytes { it.copyOf() }.also { kDb.wipe() })
    }

    private fun buf(b: ByteArray) = SecretBuffer.takeOwnership(b.copyOf())

    private fun digits(s: String) = SecretBuffer.takeOwnership(s.toByteArray(Charsets.US_ASCII))

    /** A passcode of the right length but wrong. */
    private fun wrongPasscode(right: ByteArray) =
        buf(right.copyOf().also { it[0] = if (it[0] == '1'.code.toByte()) '2'.code.toByte() else '1'.code.toByte() })

    private fun unlockFully(u: Unlocker, input: SecretBuffer): UnlockStep {
        val first = u.submit(input)
        input.wipe()
        return if (first is UnlockStep.NeedsDeviceAuth) u.complete(first.cipher) else first
    }

    @Test
    fun enrollThenUnlockGivesSameDbKey() {
        val cfg = config()
        val en = enroll(cfg)
        assertTrue(AccessFiles.isEnrolled(vault))
        val step = unlockFully(unlocker(cfg), buf(en.passcode))
        assertTrue(step is UnlockStep.Unlocked)
        (step as UnlockStep.Unlocked).kDb.withBytes { assertArrayEquals(en.kDb, it) }
        step.kDb.wipe()
        assertTrue(wipes.isEmpty())
    }

    @Test
    fun enrollmentWritesNoPlainCodes() {
        val cfg = config()
        val en = enroll(cfg)
        val all = vault.listFiles()!!.map { it.readBytes() }
        for (bytes in all) {
            for (code in listOf(en.passcode, en.duress)) {
                assertFalse(String(bytes, Charsets.ISO_8859_1).contains(String(code, Charsets.US_ASCII)))
            }
        }
        assertEquals(16, File(vault, AccessFiles.SALT).length())
        assertEquals(32, File(vault, AccessFiles.CHECK).length())
    }

    @Test
    fun passcodeConfirmationIsExact() {
        val cfg = config()
        val e = Enrollment(cfg) {}
        val codes = e.generateCodes(3)
        val copy = codes.passcode.withBytes { it.copyOf() }
        assertTrue(e.matchesPasscode(buf(copy)))
        copy[23] = if (copy[23] == '0'.code.toByte()) '1'.code.toByte() else '0'.code.toByte()
        assertFalse(e.matchesPasscode(buf(copy)))
        assertFalse(e.matchesPasscode(digits("1234")))
        e.abort()
        assertTrue(codes.passcode.isWiped && codes.duress.isWiped)
    }

    @Test
    fun threeWrongAttemptsWipe() {
        val cfg = config()
        val en = enroll(cfg)
        val u = unlocker(cfg)
        assertEquals(UnlockStep.Wrong, unlockFully(u, wrongPasscode(en.passcode)))
        assertEquals(UnlockStep.Wrong, unlockFully(u, digits("12345")))
        val third = unlockFully(u, wrongPasscode(en.passcode))
        assertTrue(third is UnlockStep.Wiped)
        assertEquals(listOf(WipeReason.WRONG_PASSCODE), wipes)
    }

    @Test
    fun counterSurvivesNewUnlockerInstance() {
        val cfg = config()
        val en = enroll(cfg)
        assertEquals(UnlockStep.Wrong, unlockFully(unlocker(cfg), digits("1")))
        assertEquals(UnlockStep.Wrong, unlockFully(unlocker(cfg), digits("1")))
        assertTrue(unlockFully(unlocker(cfg), digits("1")) is UnlockStep.Wiped)
        assertEquals(1, wipes.size)
        assertFalse(en.passcode.isEmpty())
    }

    @Test
    fun correctPasscodeResetsCounter() {
        val cfg = config()
        val en = enroll(cfg)
        val u = unlocker(cfg)
        unlockFully(u, digits("1"))
        unlockFully(u, digits("1"))
        (unlockFully(u, buf(en.passcode)) as UnlockStep.Unlocked).kDb.wipe()
        assertEquals(UnlockStep.Wrong, unlockFully(u, digits("1")))
        assertEquals(UnlockStep.Wrong, unlockFully(u, digits("1")))
        assertTrue(wipes.isEmpty())
    }

    @Test
    fun duressCodeWipesSilently() {
        val cfg = config()
        val en = enroll(cfg)
        val step = unlockFully(unlocker(cfg), buf(en.duress))
        assertEquals(UnlockStep.Wiped(WipeReason.DURESS), step)
        assertEquals(listOf(WipeReason.DURESS), wipes)
    }

    @Test
    fun wrongShortCodesCountAsWrongAttempts() {
        val cfg = config()
        val en = enroll(cfg)
        val u = unlocker(cfg)
        val notDuress = en.duress.copyOf().also { it[0] = if (it[0] == '1'.code.toByte()) '2'.code.toByte() else '1'.code.toByte() }
        assertEquals(UnlockStep.Wrong, unlockFully(u, buf(notDuress)))
        assertEquals(UnlockStep.Wrong, unlockFully(u, digits("123456")))
        assertTrue(unlockFully(u, digits("123456")) is UnlockStep.Wiped)
    }

    @Test
    fun cancelledDeviceAuthWipesPendingAndCountsNothing() {
        val cfg = config()
        val en = enroll(cfg)
        val u = unlocker(cfg)
        repeat(5) {
            val step = u.submit(buf(en.passcode))
            assertTrue(step is UnlockStep.NeedsDeviceAuth)
            assertTrue(u.hasPending)
            u.cancel()
            assertFalse(u.hasPending)
        }
        assertTrue(wipes.isEmpty())
    }

    @Test
    fun tamperedCounterLeavesOneAttempt() {
        val cfg = config()
        val en = enroll(cfg)
        File(vault, VaultName.ATTEMPTS.fileName).writeBytes(ByteArray(40) { 1 })
        assertTrue(unlockFully(unlocker(cfg), wrongPasscode(en.passcode)) is UnlockStep.Wiped)
    }

    @Test
    fun deletedCounterLeavesOneAttempt() {
        val cfg = config()
        val en = enroll(cfg)
        File(vault, VaultName.ATTEMPTS.fileName).delete()
        assertTrue(unlockFully(unlocker(cfg), wrongPasscode(en.passcode)) is UnlockStep.Wiped)
    }

    @Test
    fun panicDigitIsStoredEncrypted() {
        val cfg = config()
        enroll(cfg, panicDigit = 4)
        assertEquals(4, unlocker(cfg).panicDigit())
        val raw = File(vault, VaultName.PANIC_DIGIT.fileName).readBytes()
        assertEquals(1 + 1 + 12 + 1 + 16, raw.size)
    }

    @Test
    fun generatedPasscodeNeverHasPanicDigitThrice() {
        val cfg = config()
        repeat(50) {
            val e = Enrollment(cfg) {}
            val codes = e.generateCodes(5)
            codes.passcode.withBytes { p ->
                for (i in 0..p.size - 3) assertFalse(p[i] == '5'.code.toByte() && p[i + 1] == p[i] && p[i + 2] == p[i])
            }
            e.abort()
        }
    }

    // --- Dead man's switch setting ---

    @Test
    fun dmsSettingDefaultsOffAndRoundTrips() {
        val cfg = config()
        vault.mkdirs()
        assertEquals(DmsPeriod.OFF, DmsSetting.read(cfg))
        for (p in DmsPeriod.entries) {
            DmsSetting.write(cfg, p)
            assertEquals(p, DmsSetting.read(cfg))
        }
    }

    @Test
    fun dmsSettingTamperedFallsBackToShortest() {
        val cfg = config()
        vault.mkdirs()
        DmsSetting.write(cfg, DmsPeriod.OFF)
        val f = File(vault, VaultName.DMS.fileName)
        val b = f.readBytes()
        b[b.size - 1] = (b[b.size - 1].toInt() xor 1).toByte()
        f.writeBytes(b)
        assertEquals(DmsPeriod.H24, DmsSetting.read(cfg))
        f.writeBytes(ByteArray(3))
        assertEquals(DmsPeriod.H24, DmsSetting.read(cfg))
    }
}
