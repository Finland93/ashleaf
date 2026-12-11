package app.ashleaf.identity

import app.ashleaf.crypto.CryptoException
import app.ashleaf.crypto.SecretBuffer
import app.ashleaf.parser.RecordParser
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** A37/J2 (review 07): encryption of wipe notices. */
class NotifyTest {
    private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
    private fun prk() = SecretBuffer.takeOwnership(ByteArray(32) { 0x11 })
    private fun bytes(b: SecretBuffer) = b.withBytes { it.copyOf() }

    @Test
    fun keyVectorsPerDirection() {
        // HKDF-Expand(PRK = 32 × 0x11, info, 32) = HMAC-SHA256(PRK, info ‖ 0x01); computed with OpenSSL.
        assertArrayEquals(hex("7942785e9dd9e8cfe0429fb04d3db4ef02706132c0922a8773224743bd3bcdc6"), bytes(Notify.key(prk(), 'A')))
        assertArrayEquals(hex("28e4e4f38d927fbb1ab8a1e4e040beda937cb8f11e18df94b5c60db1ae0dde1f"), bytes(Notify.key(prk(), 'B')))
        assertThrows(IllegalArgumentException::class.java) { Notify.key(prk(), 'C') }
    }

    @Test
    fun sealOpenRoundTripAndFitsNotifyRecord() {
        val frame = ByteArray(1024) { (it % 253).toByte() }
        val k = Notify.key(prk(), 'A')
        val sealed = Notify.seal(k, 'A', frame)
        assertEquals(RecordParser.NOTIFY_LEN, sealed.size)
        assertArrayEquals(frame, bytes(Notify.open(k, 'A', sealed)))
        // Random nonce: the same frame encrypts differently.
        assertFalse(sealed.contentEquals(Notify.seal(k, 'A', frame)))
        assertThrows(IllegalArgumentException::class.java) { Notify.seal(k, 'A', ByteArray(1023)) }
    }

    @Test
    fun wrongDirectionKeyOrTamperRejected() {
        val frame = ByteArray(1024) { 7 }
        val ka = Notify.key(prk(), 'A')
        val kb = Notify.key(prk(), 'B')
        val sealed = Notify.seal(ka, 'A', frame)
        assertThrows(CryptoException::class.java) { Notify.open(kb, 'A', sealed) } // wrong key
        assertThrows(CryptoException::class.java) { Notify.open(ka, 'B', sealed) } // wrong AD (direction)
        for (i in listOf(0, 23, 24, 500, sealed.size - 1)) {
            val t = sealed.copyOf().also { it[i] = (it[i].toInt() xor 1).toByte() }
            assertThrows(CryptoException::class.java) { Notify.open(ka, 'A', t) }
        }
        val other = SecretBuffer.takeOwnership(ByteArray(32) { 0x12 })
        assertThrows(CryptoException::class.java) { Notify.open(Notify.key(other, 'A'), 'A', sealed) }
    }

    @Test
    fun msgIdRangeAboveOrdinary() {
        val id = Notify.msgId(1_765_000_000_000)
        assertTrue(Notify.isNotifyMsgId(id))
        assertFalse(Notify.isNotifyMsgId(Long.MAX_VALUE))
        assertTrue(java.lang.Long.compareUnsigned(id, Long.MAX_VALUE) > 0)
        assertTrue(java.lang.Long.compareUnsigned(Notify.msgId(1_765_000_000_001), id) > 0)
        assertThrows(IllegalArgumentException::class.java) { Notify.msgId(0) }
    }
}
