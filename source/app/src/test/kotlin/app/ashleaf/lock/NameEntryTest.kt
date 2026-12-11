package app.ashleaf.lock

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.SecureRandom

/** E6: pseudonym with the app's own keyboard (rule 5), characters only as bytes (rule 10). */
class NameEntryTest {

    @Test
    fun appendsLettersAndDigitsUpToSixteen() {
        val e = NameEntry()
        assertTrue(e.append(17)) // R
        assertTrue(e.append(26 + 7)) // 7
        assertFalse(e.append(36))
        assertFalse(e.append(-1))
        assertEquals(2, e.length)
        assertEquals('R'.code.toByte(), e.charAt(0))
        repeat(20) { e.append(0) }
        assertEquals(16, e.length)
        val t = e.take()!!
        t.withBytes { assertEquals(16, it.size); assertEquals('7'.code.toByte(), it[1]) }
        t.wipe()
        assertTrue(e.isInternalBufferZero())
        assertEquals(0, e.length)
    }

    @Test
    fun emptyCannotBeTakenAndBackspaceWipes() {
        val e = NameEntry()
        assertNull(e.take())
        e.append(1)
        e.backspace()
        assertEquals(0, e.length)
        assertTrue(e.isInternalBufferZero())
        e.append(2)
        e.clear()
        assertTrue(e.isInternalBufferZero())
        assertEquals("NameEntry(***)", e.toString())
    }

    @Test
    fun takenNameMatchesStorageRule() {
        val e = NameEntry()
        "RAVEN7".forEach { c -> e.append(if (c.isDigit()) 26 + (c - '0') else c - 'A') }
        e.take()!!.let { b -> b.withBytes { assertArrayEquals("RAVEN7".toByteArray(), it) }; b.wipe() }
    }

    @Test
    fun layoutIsPermutationOfAllKeys() {
        val l = NameEntry.shuffledKeys(SecureRandom())
        assertEquals((0 until 36).toList(), l.sorted())
    }
}
