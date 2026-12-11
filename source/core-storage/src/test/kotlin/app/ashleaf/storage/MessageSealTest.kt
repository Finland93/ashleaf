package app.ashleaf.storage

import app.ashleaf.crypto.CryptoException
import app.ashleaf.crypto.SecretBuffer
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.SecureRandom

class MessageSealTest {

    private val random = SecureRandom()

    private fun body(seed: Int) = SecretBuffer.takeOwnership(ByteArray(PadBody.DIGITS) { ((it + seed) % 10).toByte() })

    private fun meta(id: Long = 42, conv: Long = 7, exp: Long = 1_000_000, dir: Direction = Direction.RECEIVED) =
        MessageMeta(id, conv, dir, exp)

    @Test
    fun padBodyIs23GroupsOf5Digits() {
        // A29/E3 (A11): page number, 2 check groups, 20 content groups.
        assertEquals(23, PadBody.GROUPS)
        assertEquals(115, PadBody.DIGITS)
    }

    @Test
    fun padBodyValidation() {
        PadBody.requireValid(body(0))
        assertThrows(IllegalArgumentException::class.java) {
            PadBody.requireValid(SecretBuffer.takeOwnership(ByteArray(104)))
        }
        assertThrows(IllegalArgumentException::class.java) {
            PadBody.requireValid(SecretBuffer.takeOwnership(ByteArray(115).also { it[3] = 10 }))
        }
        assertThrows(IllegalArgumentException::class.java) {
            PadBody.requireValid(SecretBuffer.takeOwnership(ByteArray(115).also { it[0] = '1'.code.toByte() }))
        }
    }

    @Test
    fun sealOpenRoundTrip() {
        val sealed = MessageSeal.seal(random, meta(), body(3))
        val back = MessageSeal.open(sealed.key, meta(), sealed.ciphertext)
        back.withBytes { b -> assertArrayEquals(ByteArray(115) { ((it + 3) % 10).toByte() }, b) }
        assertEquals(32, sealed.key.size)
        back.wipe(); sealed.key.wipe()
    }

    @Test
    fun rowCannotMoveToAnotherConversationOrChangeExpiry() {
        // Review 01 K3: the AAD binds the message to its id, conversation, direction and expiry.
        val sealed = MessageSeal.seal(random, meta(), body(1))
        for (other in listOf(meta(id = 43), meta(conv = 8), meta(exp = 2_000_000), meta(dir = Direction.SENT))) {
            val e = assertThrows(CryptoException::class.java) { MessageSeal.open(sealed.key, other, sealed.ciphertext) }
            assertEquals(CryptoException.Reason.AUTH, e.reason)
        }
        sealed.key.wipe()
    }

    @Test
    fun eachMessageGetsItsOwnKey() {
        val a = MessageSeal.seal(random, meta(), body(1))
        val b = MessageSeal.seal(random, meta(), body(1))
        assertTrue(!a.key.contentEqualsConstantTime(b.key))
        a.key.wipe(); b.key.wipe()
    }

    @Test
    fun aadIsVersionedAndFixedLength() {
        val ad = MessageSeal.associatedData(meta())
        assertTrue(String(ad, 0, 15, Charsets.US_ASCII) == "ashleaf/v1/msg|")
        assertEquals(15 + 8 + 8 + 1 + 8, ad.size)
    }
}
