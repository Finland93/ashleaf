package app.ashleaf.storage

import app.ashleaf.crypto.SecretBuffer
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Review 01 K1. The expected values are computed independently in the test with JCA HmacSHA256
 * (RFC 5869 directly), so the libsodium path is checked against another implementation.
 */
class KeyHierarchyTest {

    private fun hmac(key: ByteArray, data: ByteArray): ByteArray =
        Mac.getInstance("HmacSHA256").run { init(SecretKeySpec(key, "HmacSHA256")); doFinal(data) }

    private fun oracle(p: ByteArray, r: ByteArray, info: String): ByteArray {
        val prk = hmac("ashleaf/v1/mk-salt".encodeToByteArray(), p + r)
        return hmac(prk, info.encodeToByteArray() + byteArrayOf(1)) // L = 32 = one block
    }

    private fun buf(seed: Int) = SecretBuffer.takeOwnership(ByteArray(32) { (it * 7 + seed).toByte() })

    @Test
    fun matchesIndependentRfc5869Computation() {
        val p = buf(1)
        val r = buf(2)
        val keys = KeyHierarchy.derive(p, r)
        val pRaw = ByteArray(32) { (it * 7 + 1).toByte() }
        val rRaw = ByteArray(32) { (it * 7 + 2).toByte() }
        keys.kDb.withBytes { assertArrayEquals(oracle(pRaw, rRaw, "ashleaf/v1/db"), it) }
        keys.checkValue.withBytes { assertArrayEquals(oracle(pRaw, rRaw, "ashleaf/v1/check"), it) }
        keys.wipe(); p.wipe(); r.wipe()
    }

    @Test
    fun dependsOnBothPasscodeKeyAndR() {
        val base = KeyHierarchy.derive(buf(1), buf(2))
        val otherP = KeyHierarchy.derive(buf(3), buf(2))
        val otherR = KeyHierarchy.derive(buf(1), buf(4))
        assertFalse(base.kDb.contentEqualsConstantTime(otherP.kDb))
        assertFalse(base.kDb.contentEqualsConstantTime(otherR.kDb))
        assertFalse(base.kDb.contentEqualsConstantTime(base.checkValue))
        listOf(base, otherP, otherR).forEach { it.wipe() }
    }

    @Test
    fun deterministic() {
        val a = KeyHierarchy.derive(buf(5), buf(6))
        val b = KeyHierarchy.derive(buf(5), buf(6))
        assertTrue(a.kDb.contentEqualsConstantTime(b.kDb))
        assertTrue(a.checkValue.contentEqualsConstantTime(b.checkValue))
        a.wipe(); b.wipe()
    }

    @Test
    fun rejectsWrongInputLengths() {
        val short = SecretBuffer.allocate(31)
        assertThrows(IllegalArgumentException::class.java) { KeyHierarchy.derive(short, buf(1)) }
        assertThrows(IllegalArgumentException::class.java) { KeyHierarchy.derive(buf(1), short) }
    }

    @Test
    fun wipeClearsDerivedKeys() {
        val keys = KeyHierarchy.derive(buf(1), buf(2))
        keys.wipe()
        assertTrue(keys.kDb.isWiped)
        assertTrue(keys.checkValue.isWiped)
    }

    @Test
    fun passcodeKdfIsDeterministicAndSaltSensitive() {
        val code = SecretBuffer.takeOwnership("123456789012345678901234".encodeToByteArray())
        val salt1 = ByteArray(16) { 1 }
        val salt2 = ByteArray(16) { 2 }
        val a = PasscodeKdf.deriveP(code, salt1)
        val b = PasscodeKdf.deriveP(code, salt1)
        val c = PasscodeKdf.deriveP(code, salt2)
        assertEquals(32, a.size)
        assertTrue(a.contentEqualsConstantTime(b))
        assertFalse(a.contentEqualsConstantTime(c))
        assertThrows(IllegalArgumentException::class.java) { PasscodeKdf.deriveP(code, ByteArray(15)) }
        listOf(code, a, b, c).forEach { it.wipe() }
    }

    @Test
    fun passcodeKdfUsesSpecParameters() {
        assertEquals(256L * 1024 * 1024, PasscodeKdf.MEMLIMIT_BYTES)
        assertTrue(PasscodeKdf.OPSLIMIT >= 3)
        assertEquals(16, PasscodeKdf.SALT_BYTES)
    }
}
