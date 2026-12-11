package app.ashleaf.storage

import app.ashleaf.crypto.SecretBuffer
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Review 01 K2. The Keystore is replaced in the test with JCA AES-GCM (test code only);
 * the file format, AADs and length checks are the same as in production.
 */
class VaultCodecTest {

    private class JcaGcmKey : WrapKey {
        private val key = SecretKeySpec(ByteArray(32).also { SecureRandom().nextBytes(it) }, "AES")

        override fun encrypt(aad: ByteArray, plaintext: SecretBuffer): Sealed {
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.ENCRYPT_MODE, key)
            c.updateAAD(aad)
            val ct = plaintext.withBytes { c.doFinal(it) }
            return Sealed(c.iv, ct)
        }

        override fun decrypt(aad: ByteArray, sealed: Sealed): SecretBuffer {
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, sealed.iv))
            c.updateAAD(aad)
            return SecretBuffer.takeOwnership(c.doFinal(sealed.ciphertext))
        }
    }

    private val key = JcaGcmKey()

    private fun secret(n: Int) = SecretBuffer.takeOwnership(ByteArray(n) { (it + 1).toByte() })

    @Test
    fun roundTrip() {
        val blob = Vault.seal(key, VaultName.R, secret(32))
        val back = Vault.open(key, VaultName.R, blob)
        back.withBytes { assertArrayEquals(ByteArray(32) { (it + 1).toByte() }, it) }
        back.wipe()
    }

    @Test
    fun layoutIsVersionIvLengthIvCiphertext() {
        val blob = Vault.seal(key, VaultName.ATTEMPTS, secret(4))
        assertEquals(1, blob[0].toInt())
        assertEquals(12, blob[1].toInt())
        assertEquals(1 + 1 + 12 + 4 + 16, blob.size)
    }

    @Test
    fun swappedFileDoesNotOpen() {
        // K2: duress.bin must not open as another file.
        val duress = Vault.seal(key, VaultName.DURESS, secret(32))
        assertThrows(VaultException::class.java) { Vault.open(key, VaultName.R, duress) }
    }

    @Test
    fun tamperingDetected() {
        val blob = Vault.seal(key, VaultName.R, secret(32))
        blob[blob.size - 1] = (blob[blob.size - 1].toInt() xor 1).toByte()
        assertThrows(VaultException::class.java) { Vault.open(key, VaultName.R, blob) }
    }

    @Test
    fun unknownVersionRejectedBeforeDecrypt() {
        val blob = Vault.seal(key, VaultName.R, secret(32))
        blob[0] = 2
        val e = assertThrows(VaultException::class.java) { Vault.open(key, VaultName.R, blob) }
        assertEquals(VaultException.Kind.FORMAT, e.kind)
    }

    @Test
    fun truncatedAndOversizedRejected() {
        assertThrows(VaultException::class.java) { Vault.open(key, VaultName.R, ByteArray(0)) }
        assertThrows(VaultException::class.java) { Vault.open(key, VaultName.R, byteArrayOf(1, 12, 0)) }
        val blob = Vault.seal(key, VaultName.R, secret(32))
        assertThrows(VaultException::class.java) { Vault.open(key, VaultName.R, blob.copyOf(blob.size - 1)) }
        val huge = ByteArray(VaultName.R.maxPlaintext + 1 + 2 + 12 + 16).also { it[0] = 1; it[1] = 12 }
        assertThrows(VaultException::class.java) { Vault.open(key, VaultName.R, huge) }
    }

    @Test
    fun wrongIvLengthRejected() {
        val blob = Vault.seal(key, VaultName.R, secret(32))
        blob[1] = 16
        val e = assertThrows(VaultException::class.java) { Vault.open(key, VaultName.R, blob) }
        assertEquals(VaultException.Kind.FORMAT, e.kind)
    }

    @Test
    fun aadLabelsAreVersionedAndDistinct() {
        val labels = VaultName.entries.map { String(it.aad, Charsets.US_ASCII) }
        assertEquals(labels.size, labels.toSet().size)
        labels.forEach { assert(it.startsWith("ashleaf/v1/")) }
        assertEquals("ashleaf/v1/r", String(VaultName.R.aad, Charsets.US_ASCII))
    }

    @Test
    fun jcaFakeReallyChecksTag() {
        // Make sure the test fake does not accept just anything.
        val s = key.encrypt(byteArrayOf(1), secret(1))
        assertThrows(AEADBadTagException::class.java) { key.decrypt(byteArrayOf(2), s) }
    }
}
