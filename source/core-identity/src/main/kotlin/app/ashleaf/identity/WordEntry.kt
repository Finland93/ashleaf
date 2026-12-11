package app.ashleaf.identity

import app.ashleaf.crypto.SecretBuffer
import java.security.SecureRandom

/**
 * Pairing word entry: the app's own letter keyboard, the first four letters
 * of every word (the whole word if shorter) and confirmation with OK.
 *
 * The letters and the chosen words are secrets (rule 10): they live only in [SecretBuffer]s.
 * The view gets only the position and the number of letters from the state.
 *
 * SECURITY-REVIEW: no Strings from input, wiping in [wipe], the finished entropy through [finish].
 */
class WordEntry {
    private val indices = SecretBuffer.allocate(Bip39.INDEX_BYTES)
    private val letters = SecretBuffer.allocate(Bip39.PREFIX)

    var position = 0
        private set
    var letterCount = 0
        private set

    val complete: Boolean get() = position == Bip39.WORDS
    val isWiped: Boolean get() = indices.isWiped

    /** Adds a letter (0 = a … 25 = z). false if the word already has four letters or entry is finished. */
    fun letter(l: Int): Boolean {
        require(l in 0 until 26)
        if (isWiped || complete || letterCount == Bip39.PREFIX) return false
        letters.withBytes { it[letterCount] = ('a'.code + l).toByte() }
        letterCount++
        return true
    }

    /** Removes a letter; from an empty word we go back to the previous word (it is entered again). */
    fun backspace() {
        if (isWiped) return
        if (letterCount > 0) {
            letterCount--
            letters.withBytes { it[letterCount] = 0 }
        } else if (position > 0) {
            position--
            indices.withBytes { Bip39.setIndex(it, position, 0) }
        }
    }

    /** The word matching the letters, or -1. The view shows the word as a constant string from the list. */
    fun candidate(): Int =
        if (isWiped || letterCount == 0) -1 else letters.withBytes { Bip39.indexOfPrefix(it, letterCount) }

    /** Accepts the word. false if the letters do not match exactly one word. */
    fun accept(): Boolean {
        if (complete) return false
        val i = candidate()
        if (i < 0) return false
        indices.withBytes { Bip39.setIndex(it, position, i) }
        position++
        clearLetters()
        return true
    }

    /**
     * 24 words to entropy. A wrong checksum = [Bip39.InvalidWordsException]; the input
     * is wiped in any case, and the user starts over.
     */
    fun finish(): SecretBuffer {
        check(complete && !isWiped) { "entry not finished" }
        try {
            return Bip39.decode(indices)
        } finally {
            wipe()
        }
    }

    private fun clearLetters() {
        letters.withBytes { it.fill(0) }
        letterCount = 0
    }

    fun wipe() {
        indices.wipe()
        letters.wipe()
        position = 0
        letterCount = 0
    }

    companion object {
        /**
         * Random order of the letter keyboard (Fisher–Yates). A new order for every word,
         * so tap positions or fingerprints on the screen do not reveal letters.
         */
        fun shuffledLetters(random: SecureRandom): IntArray {
            val a = IntArray(26) { it }
            for (i in a.size - 1 downTo 1) {
                val j = random.nextInt(i + 1)
                val t = a[i]
                a[i] = a[j]
                a[j] = t
            }
            return a
        }
    }
}
