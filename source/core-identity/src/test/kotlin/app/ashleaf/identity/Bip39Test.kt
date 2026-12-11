package app.ashleaf.identity

import app.ashleaf.crypto.SecretBuffer
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.security.SecureRandom

/**
 * Pairing words, review 02 section 3.
 * Vectors: the official BIP39 256-bit vectors (trezor/python-mnemonic vectors.json).
 */
class Bip39Test {

    private fun words(entropy: ByteArray): String {
        val idx = Bip39.encode(SecretBuffer.takeOwnership(entropy.copyOf()))
        return try {
            idx.withBytes { b -> (0 until Bip39.WORDS).joinToString(" ") { Bip39.word(Bip39.indexAt(b, it)) } }
        } finally {
            idx.wipe()
        }
    }

    @Test
    fun listIsVerifiedAndPrefixesUnique() {
        assertEquals(2048, Bip39.size)
        assertEquals("abandon", Bip39.word(0))
        assertEquals("zoo", Bip39.word(2047))
        val prefixes = (0 until Bip39.size).map { Bip39.word(it).take(4) }.toSet()
        assertEquals(2048, prefixes.size)
    }

    @Test
    fun officialVectorZeros() {
        assertEquals(List(23) { "abandon" }.joinToString(" ") + " art", words(ByteArray(32)))
    }

    @Test
    fun officialVectorOnes() {
        assertEquals(List(23) { "zoo" }.joinToString(" ") + " vote", words(ByteArray(32) { 0xff.toByte() }))
    }

    @Test
    fun officialVector7f() {
        val expected = "legal winner thank year wave sausage worth useful legal winner thank year wave " +
            "sausage worth useful legal winner thank year wave sausage worth title"
        assertEquals(expected, words(ByteArray(32) { 0x7f }))
    }

    @Test
    fun roundTripRandom() {
        val r = SecureRandom()
        repeat(200) {
            val e = ByteArray(32).also(r::nextBytes)
            val idx = Bip39.encode(SecretBuffer.takeOwnership(e.copyOf()))
            val back = Bip39.decode(idx)
            back.withBytes { assertArrayEquals(e, it) }
            back.wipe()
            idx.wipe()
        }
    }

    @Test
    fun wrongWordFailsChecksum() {
        val idx = Bip39.encode(SecretBuffer.takeOwnership(ByteArray(32) { 3 }))
        idx.withBytes { b ->
            val i = Bip39.indexAt(b, 5)
            Bip39.setIndex(b, 5, (i + 1) % Bip39.size)
        }
        assertThrows(Bip39.InvalidWordsException::class.java) { Bip39.decode(idx) }
        idx.wipe()
    }

    @Test
    fun wrongLengthRejected() {
        assertThrows(Bip39.InvalidWordsException::class.java) { Bip39.decode(SecretBuffer.allocate(47)) }
        assertThrows(IllegalArgumentException::class.java) { Bip39.encode(SecretBuffer.allocate(31)) }
    }

    @Test
    fun fourLettersFindTheWord() {
        fun find(s: String) = Bip39.indexOfPrefix(s.toByteArray(Charsets.US_ASCII), s.length)
        assertEquals(0, find("aban"))
        assertEquals(2047, find("zoo"))
        assertEquals(Bip39.word(1000).let { w -> (0 until Bip39.size).first { Bip39.word(it) == w } }, find(Bip39.word(1000).take(4)))
        assertEquals(-1, find("qqqq"))
        assertEquals(-1, find("ab")) // too short and ambiguous
        assertEquals(-1, find(""))
    }
}
