package app.ashleaf.identity

import app.ashleaf.crypto.CryptoException
import app.ashleaf.parser.FrameParser
import app.ashleaf.parser.InProcessParsing
import app.ashleaf.parser.InProcessParser
import app.ashleaf.parser.PairingParser
import app.ashleaf.parser.SignedParser
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.BeforeClass
import org.junit.Test
import java.nio.ByteBuffer
import java.security.SecureRandom

/**
 * A23/P2 (review 05 section 5.3): a signed message is bound to the type, the sender,
 * the receiver and msg_id; both signatures are required.
 */
class SignedMessagesTest {

    companion object {
        @OptIn(InProcessParsing::class)
        @JvmStatic
        @BeforeClass
        fun installParser() {
            PairingParser.backend = InProcessParser
        }
    }

    private val random = SecureRandom()
    private val alice = IdentityKeys.generate(random)
    private val bob = IdentityKeys.generate(random)
    private val fpA = ByteArray(32) { 1 }
    private val fpB = ByteArray(32) { 2 }
    private val fpC = ByteArray(32) { 3 }

    private fun send(code: Int = 0x05, msgId: Long = 11, from: IdentityKeys = alice, s: ByteArray = fpA, r: ByteArray = fpB) =
        SignedMessages.status(code, msgId, from, s, r, random)

    private fun open(parts: List<ByteArray>, s: ByteArray = fpA, r: ByteArray = fpB, key: IdentityKeys = alice): ByteArray {
        val m = SignedParser.assemble(parts)
        try {
            return SignedMessages.verify(m, key.edPublic, key.mlPublic, s, r)
        } finally {
            m.wipe()
        }
    }

    @Test
    fun statusRoundTrip() {
        val parts = send()
        assertEquals(5, parts.size) // 4 695 bytes (review 05)
        parts.forEach { assert(it.size <= FrameParser.PART_HEADER + FrameParser.PART_DATA_MAX) }
        assertArrayEquals(byteArrayOf(5), open(parts))
    }

    @Test
    fun signedBytesAreUnambiguous() {
        val m = SignedMessages.signedBytes(0x05, fpA, fpB, 0x0102030405060708, byteArrayOf(9))
        val expected = "ashleaf/v1/signed-".toByteArray(Charsets.US_ASCII) + byteArrayOf(5) + fpA + fpB +
            byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8) + byteArrayOf(9)
        assertArrayEquals(expected, m)
        assertThrows(IllegalArgumentException::class.java) { SignedMessages.signedBytes(5, ByteArray(31), fpB, 1, byteArrayOf(1)) }
    }

    @Test
    fun cannotBeMovedToAnotherConversationOrDirection() {
        val parts = send()
        // Forwarded to another receiver (same sender): rejected.
        assertAuth { open(parts, r = fpC) }
        // Reflected back to the sender: rejected.
        assertAuth { open(parts, s = fpB, r = fpA) }
        // With the wrong sender's keys: rejected.
        assertAuth { open(parts, key = bob) }
    }

    @Test
    fun tamperedMessageRejected() {
        val parts = send(code = 0x05)
        // Code changed 0x05 → 0x03 (valid structure, wrong signature).
        val p0 = parts[0].copyOf().also { it[FrameParser.PART_HEADER + 3] = 3 }
        assertAuth { open(listOf(p0) + parts.drop(1)) }
        // msg_id changed in all chunks: the signature binds msg_id.
        val moved = parts.map { p -> ByteBuffer.wrap(p.copyOf()).putLong(0, 12).array() }
        assertAuth { open(moved) }
        // Ed25519 alone or ML-DSA-87 alone is not enough.
        val badMl = parts.mapIndexed { i, p -> if (i == 4) p.copyOf().also { it[it.size - 1] = (it[it.size - 1] + 1).toByte() } else p }
        assertAuth { open(badMl) }
        val badEd = parts.mapIndexed { i, p -> if (i == 0) p.copyOf().also { it[FrameParser.PART_HEADER + 10] = (it[FrameParser.PART_HEADER + 10] + 1).toByte() } else p }
        assertAuth { open(badEd) }
    }

    @Test
    fun senderRefusesUndefinedInput() {
        assertThrows(IllegalArgumentException::class.java) { send(code = 0) }
        assertThrows(IllegalArgumentException::class.java) { send(code = 0x0A) }
        assertThrows(IllegalArgumentException::class.java) { send(msgId = 0) }
    }

    private fun assertAuth(block: () -> Unit) {
        assertEquals(CryptoException.Reason.AUTH, assertThrows(CryptoException::class.java) { block() }.reason)
    }

    /** A32/E5: DELETE_CONVERSATION, empty payload, 5 chunks, bound to the direction and the conversation. */
    @Test
    fun deleteConversationRoundTripAndBinding() {
        val parts = SignedMessages.deleteConversation(21, alice, fpA, fpB, random)
        assertEquals(5, parts.size)
        val m = SignedParser.assemble(parts)
        assertEquals(SignedParser.DELETE_CONVERSATION, m.innerType)
        assertEquals(0, SignedMessages.verify(m, alice.edPublic, alice.mlPublic, fpA, fpB).size)
        // Wrong direction or conversation, wrong key.
        for ((s, r, k) in listOf(Triple(fpB, fpA, alice), Triple(fpA, fpC, alice), Triple(fpA, fpB, bob))) {
            val e = org.junit.Assert.assertThrows(app.ashleaf.crypto.CryptoException::class.java) {
                SignedMessages.verify(m, k.edPublic, k.mlPublic, s, r)
            }
            assertEquals(app.ashleaf.crypto.CryptoException.Reason.AUTH, e.reason)
        }
        m.wipe()
        org.junit.Assert.assertThrows(IllegalArgumentException::class.java) {
            SignedMessages.deleteConversation(0, alice, fpA, fpB, random)
        }
    }

    @Test
    fun a39PadCompromisedRoundTripAndRange() {
        val parts = SignedMessages.padCompromised(54_321, 22, alice, fpA, fpB, random)
        val m = SignedParser.assemble(parts)
        assertEquals(SignedParser.PAD_COMPROMISED, m.innerType)
        val payload = SignedMessages.verify(m, alice.edPublic, alice.mlPublic, fpA, fpB)
        assertEquals(54_321, SignedParser.padId(payload))
        m.wipe()
        // A wrong direction is rejected as with the other signed messages.
        val again = SignedParser.assemble(SignedMessages.padCompromised(7, 23, alice, fpA, fpB, random))
        val e = org.junit.Assert.assertThrows(app.ashleaf.crypto.CryptoException::class.java) {
            SignedMessages.verify(again, alice.edPublic, alice.mlPublic, fpB, fpA)
        }
        assertEquals(app.ashleaf.crypto.CryptoException.Reason.AUTH, e.reason)
        again.wipe()
        for (bad in listOf(-1, 100_000)) {
            org.junit.Assert.assertThrows(IllegalArgumentException::class.java) {
                SignedMessages.padCompromised(bad, 24, alice, fpA, fpB, random)
            }
        }
    }

    @Test
    fun a40DeleteMessageRoundTripAndRange() {
        val m = SignedParser.assemble(SignedMessages.deleteMessage(77, 25, alice, fpA, fpB, random))
        assertEquals(SignedParser.DELETE_MESSAGE, m.innerType)
        val payload = SignedMessages.verify(m, alice.edPublic, alice.mlPublic, fpA, fpB)
        assertEquals(77L, SignedParser.messageCounter(payload))
        m.wipe()
        val e = org.junit.Assert.assertThrows(app.ashleaf.crypto.CryptoException::class.java) {
            val again = SignedParser.assemble(SignedMessages.deleteMessage(78, 26, alice, fpA, fpB, random))
            try {
                SignedMessages.verify(again, alice.edPublic, alice.mlPublic, fpB, fpA)
            } finally {
                again.wipe()
            }
        }
        assertEquals(app.ashleaf.crypto.CryptoException.Reason.AUTH, e.reason)
        for (bad in listOf(0L, -1L)) {
            org.junit.Assert.assertThrows(IllegalArgumentException::class.java) {
                SignedMessages.deleteMessage(bad, 27, alice, fpA, fpB, random)
            }
        }
    }
}
