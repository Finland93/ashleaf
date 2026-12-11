package app.ashleaf.identity

import app.ashleaf.crypto.CryptoException
import app.ashleaf.crypto.SecretBuffer
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Test
import java.security.SecureRandom

/**
 * ML-DSA-87 (Bouncy Castle 1.87). Review 02 section 2.
 * Tests the sizes (FIPS 204 table 2), seed determinism and rejections. BC's own
 * implementation is tested with NIST ACVP vectors; this tests the wrapper.
 */
class MlDsa87Test {

    private val random = SecureRandom()
    private fun seed(b: Byte) = SecretBuffer.takeOwnership(ByteArray(32) { b })

    @Test
    fun sizesAndDeterministicPublicKey() {
        val s = seed(1)
        val pk1 = MlDsa87.publicKey(s)
        val pk2 = MlDsa87.publicKey(s)
        assertEquals(MlDsa87.PUBLIC_BYTES, pk1.size)
        assertEquals(2592, MlDsa87.PUBLIC_BYTES)
        assertArrayEquals(pk1, pk2)
        assertFalse(pk1.contentEquals(MlDsa87.publicKey(seed(2))))
        s.wipe()
    }

    @Test
    fun signVerify() {
        val s = seed(3)
        val pk = MlDsa87.publicKey(s)
        val msg = "ashleaf/v1/test".encodeToByteArray()
        val sig = MlDsa87.sign(s, msg, random)
        assertEquals(MlDsa87.SIG_BYTES, sig.size)
        assertEquals(4627, MlDsa87.SIG_BYTES)
        MlDsa87.verify(pk, msg, sig)
        s.wipe()
    }

    @Test
    fun rejectsTamperingWrongKeyAndBadLengths() {
        val s = seed(4)
        val pk = MlDsa87.publicKey(s)
        val msg = byteArrayOf(1, 2, 3)
        val sig = MlDsa87.sign(s, msg, random)
        fun rejected(block: () -> Unit) =
            assertEquals(CryptoException.Reason.AUTH, assertThrows(CryptoException::class.java) { block() }.reason)
        rejected { MlDsa87.verify(pk, byteArrayOf(1, 2, 4), sig) }
        rejected { MlDsa87.verify(pk, msg, sig.copyOf().also { it[100] = (it[100].toInt() xor 1).toByte() }) }
        rejected { MlDsa87.verify(MlDsa87.publicKey(seed(5)), msg, sig) }
        rejected { MlDsa87.verify(pk, msg, sig.copyOf(sig.size - 1)) }
        rejected { MlDsa87.verify(pk.copyOf(100), msg, sig) }
        s.wipe()
    }
}
