package app.ashleaf.storage

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** A40: checking the text body and binding the type to the AAD. */
class TextBodyTest {
    private fun body(n: Int, fill: Int = 0) = ByteArray(TextBody.STORED) { i -> if (i == 0) (n ushr 8).toByte() else if (i == 1) n.toByte() else fill.toByte() }

    @Test
    fun validBodies() {
        assertTrue(TextBody.isValid(body(1)))
        assertTrue(TextBody.isValid(body(600, 86)))
    }

    @Test
    fun invalidBodies() {
        assertFalse(TextBody.isValid(body(0)))
        assertFalse(TextBody.isValid(body(601)))
        assertFalse(TextBody.isValid(body(5, 87)))
        assertFalse(TextBody.isValid(body(5, 0xFF)))
        assertFalse(TextBody.isValid(body(5).copyOf(TextBody.STORED - 1)))
        assertFalse(TextBody.isValid(ByteArray(PadBody.DIGITS)))
    }

    @Test
    fun kindIsBoundToAssociatedData() {
        val meta = MessageMeta(1, 2, Direction.SENT, 3)
        assertFalse(MessageSeal.associatedData(meta, MessageKind.PAD).contentEquals(MessageSeal.associatedData(meta, MessageKind.TEXT)))
        assertTrue(MessageSeal.associatedData(meta).contentEquals(MessageSeal.associatedData(meta, MessageKind.PAD)))
    }
}
