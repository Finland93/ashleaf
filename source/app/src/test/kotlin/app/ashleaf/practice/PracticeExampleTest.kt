package app.ashleaf.practice

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * A41 / T-37. Conversion and computation exist ONLY in this test source: the app shows ready constants.
 */
class PracticeExampleTest {
    private val table = PracticeExample.TABLE.associate { it.second to it.first }

    private fun digits(s: String) = s.map { it.digitToInt() }

    /** On paper 0 = 10. */
    private fun check(s: String) = s.map { if (it == '0') 10 else it.digitToInt() }

    @Test
    fun tableHasA41Structure() {
        val codes = PracticeExample.TABLE.map { it.first }
        assertEquals(28, codes.size)
        assertEquals((0..7).map { "$it" }, codes.filter { it.length == 1 })
        assertEquals((80..99).map { "$it" }, codes.filter { it.length == 2 })
        // Prefix-free: one-digit codes 0–7, two-digit codes start with 8 or 9.
        for (x in codes) for (y in codes) if (x != y) assertTrue("$x/$y", !y.startsWith(x))
        val symbols = PracticeExample.TABLE.map { it.second }
        assertEquals((('A'..'Z').map { "$it" } + "space" + "END").toSet(), symbols.toSet())
        // The one-digit codes always hold A E I N O S T and space (A41/M1).
        assertEquals(setOf("A", "E", "I", "N", "O", "S", "T", "space"), PracticeExample.TABLE.take(8).map { it.second }.toSet())
    }

    @Test
    fun exampleRecomputesFromTableAndPad() {
        val symbols = PracticeExample.PLAINTEXT.map { if (it == ' ') "space" else "$it" } + "END"
        assertEquals(symbols, PracticeExample.CODES.map { it.first })
        val codes = symbols.map { table.getValue(it) }
        assertEquals(codes, PracticeExample.CODES.map { it.second })
        val plain = codes.joinToString("")
        assertEquals(plain, PracticeExample.PLAIN_DIGITS)

        val m = digits(plain) + List(100 - plain.length) { 0 }
        val k = digits(PracticeExample.KEY)
        val a = check(PracticeExample.CHECK_A)
        val b = check(PracticeExample.CHECK_B)
        val c = check(PracticeExample.CHECK_C)
        val s = PracticeExample.MASKS.split(" ").map { it.toInt() }
        assertTrue(s.all { it in 0..10 })
        val n = plain.length
        val t = listOf(a, b, c).map { key -> (0 until n).sumOf { key[it] * m[it] } % 11 }
        assertEquals(PracticeExample.T_VALUES, t.joinToString(" "))
        val v = t.indices.map { (t[it] + s[it]) % 11 }
        assertEquals(PracticeExample.V_VALUES, v.joinToString(" ") { "%02d".format(it) })
        val groups = v.joinToString("") { "%02d".format(it) } + "0000"
        assertEquals(PracticeExample.CHECK_GROUPS, groups.chunked(5).joinToString(" "))
        assertEquals(PracticeExample.CIPHER, (0 until 100).joinToString("") { "${(m[it] + k[it]) % 10}" })

        // Receiver's decryption: (c − k) mod 10, codes up to the end code, check (V − s) mod 11 = T.
        val back = (0 until 100).map { (PracticeExample.CIPHER[it].digitToInt() - k[it] + 10) % 10 }
        val decoded = mutableListOf<String>()
        var i = 0
        val byCode = PracticeExample.TABLE.associate { it.first to it.second }
        while (true) {
            val one = "${back[i]}"
            val sym = byCode[one] ?: byCode.getValue("$one${back[i + 1]}").also { i++ }
            i++
            if (sym == "END") break
            decoded += sym
        }
        assertEquals(PracticeExample.PLAINTEXT, decoded.joinToString("") { if (it == "space") " " else it })
        assertEquals(n, i)
        for (j in 0..2) assertEquals(t[j], (v[j] - s[j] + 11) % 11)
    }

    @Test
    fun keysAreInRange() {
        for (key in listOf(PracticeExample.KEY, PracticeExample.CHECK_A, PracticeExample.CHECK_B, PracticeExample.CHECK_C, PracticeExample.CIPHER)) {
            assertEquals(100, key.length)
            assertTrue(key.all { it.isDigit() })
        }
        assertEquals(5, PracticeExample.PAGE.length)
    }
}
