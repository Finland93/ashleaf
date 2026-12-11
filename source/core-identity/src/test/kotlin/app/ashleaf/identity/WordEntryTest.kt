package app.ashleaf.identity

import app.ashleaf.crypto.SecretBuffer
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.SecureRandom

/** Word entry with the app's own letter keyboard; four letters are enough. */
class WordEntryTest {

    private fun type(e: WordEntry, word: String) {
        for (ch in word.take(Bip39.PREFIX)) assertTrue(e.letter(ch - 'a'))
    }

    private fun enterAll(e: WordEntry, entropy: ByteArray) {
        val idx = Bip39.encode(SecretBuffer.takeOwnership(entropy.copyOf()))
        idx.withBytes { b ->
            for (i in 0 until Bip39.WORDS) {
                type(e, Bip39.word(Bip39.indexAt(b, i)))
                assertTrue(e.accept())
            }
        }
        idx.wipe()
    }

    @Test
    fun fullEntryDecodesToEntropy() {
        val entropy = ByteArray(32).also(SecureRandom()::nextBytes)
        val e = WordEntry()
        enterAll(e, entropy)
        assertTrue(e.complete)
        val out = e.finish()
        out.withBytes { assertArrayEquals(entropy, it) }
        out.wipe()
        e.wipe()
    }

    @Test
    fun shortWordNeedsOnlyItsLettersAndLongerNeedsFour() {
        val e = WordEntry()
        type(e, "act") // "act" and "action": three letters = "act"
        assertEquals("act", Bip39.word(e.candidate()))
        assertTrue(e.letter('i' - 'a'))
        assertEquals("action", Bip39.word(e.candidate()))
        // A fifth letter is not taken.
        assertFalse(e.letter('o' - 'a'))
        assertEquals(4, e.letterCount)
        e.wipe()
    }

    @Test
    fun unknownPrefixIsNotAccepted() {
        val e = WordEntry()
        for (ch in "zzzz") e.letter(ch - 'a')
        assertEquals(-1, e.candidate())
        assertFalse(e.accept())
        assertEquals(0, e.position)
        e.wipe()
    }

    @Test
    fun backspaceRemovesLetterThenReturnsToPreviousWord() {
        val e = WordEntry()
        type(e, "abandon")
        assertTrue(e.accept())
        e.letter(0)
        e.backspace()
        assertEquals(0, e.letterCount)
        assertEquals(1, e.position)
        e.backspace()
        assertEquals(0, e.position)
        e.wipe()
    }

    @Test
    fun wrongChecksumRejected() {
        val e = WordEntry()
        repeat(Bip39.WORDS) {
            type(e, "abandon")
            e.accept()
        }
        assertThrows(Bip39.InvalidWordsException::class.java) { e.finish() }
        e.wipe()
    }

    @Test
    fun finishBeforeCompleteFailsAndWipeClears() {
        val e = WordEntry()
        assertThrows(IllegalStateException::class.java) { e.finish() }
        e.wipe()
        assertTrue(e.isWiped)
        assertFalse(e.letter(0))
    }

    @Test
    fun shuffledLettersArePermutation() {
        val r = SecureRandom()
        val layouts = List(20) { WordEntry.shuffledLetters(r) }
        for (l in layouts) assertEquals((0 until 26).toList(), l.sorted())
        // 20 shuffles are in practice not all the same.
        assertTrue(layouts.map { it.toList() }.toSet().size > 1)
    }
}
