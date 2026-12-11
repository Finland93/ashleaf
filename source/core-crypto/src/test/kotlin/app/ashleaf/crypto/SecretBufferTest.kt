package app.ashleaf.crypto

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class SecretBufferTest {

    @Test
    fun wipeZeroesTheBackingArray() {
        val raw = byteArrayOf(1, 2, 3, 4)
        val buf = SecretBuffer.takeOwnership(raw)
        buf.wipe()
        assertArrayEquals(ByteArray(4), raw)
        assertTrue(buf.isWiped)
    }

    @Test
    fun accessAfterWipeFails() {
        val buf = SecretBuffer.allocate(8)
        buf.wipe()
        assertThrows(IllegalStateException::class.java) { buf.withBytes { it.fill(1) } }
    }

    @Test
    fun closeWipes() {
        val raw = byteArrayOf(9, 9)
        SecretBuffer.takeOwnership(raw).use { }
        assertArrayEquals(ByteArray(2), raw)
    }

    @Test
    fun toStringRevealsNothing() {
        val buf = SecretBuffer.takeOwnership("123456789012".encodeToByteArray())
        assertFalse(buf.toString().contains("1"))
        buf.wipe()
    }

    @Test
    fun constantTimeEquality() {
        val a = SecretBuffer.takeOwnership(byteArrayOf(1, 2, 3))
        val b = SecretBuffer.takeOwnership(byteArrayOf(1, 2, 3))
        val c = SecretBuffer.takeOwnership(byteArrayOf(1, 2, 4))
        assertTrue(a.contentEqualsConstantTime(b))
        assertFalse(a.contentEqualsConstantTime(c))
        listOf(a, b, c).forEach { it.wipe() }
    }

    @Test
    fun concatCopiesAndLeavesSourcesIntact() {
        val a = SecretBuffer.takeOwnership(byteArrayOf(1, 2))
        val b = SecretBuffer.takeOwnership(byteArrayOf(3))
        val ab = SecretBuffer.concat(a, b)
        assertEquals(3, ab.size)
        ab.withBytes { assertArrayEquals(byteArrayOf(1, 2, 3), it) }
        a.withBytes { assertArrayEquals(byteArrayOf(1, 2), it) }
        listOf(a, b, ab).forEach { it.wipe() }
    }

    @Test
    fun wipeIsIdempotent() {
        val buf = SecretBuffer.allocate(4)
        buf.wipe()
        buf.wipe()
        assertTrue(buf.isWiped)
    }
}
