package app.ashleaf.crypto

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.SecureRandom

class CodeGeneratorTest {

    private val random = SecureRandom()

    private fun digitsOf(buf: SecretBuffer): IntArray =
        buf.withBytes { b -> IntArray(b.size) { b[it] - '0'.code.toByte() } }

    @Test
    fun passcodeIs24DecimalDigits() {
        repeat(200) {
            val code = CodeGenerator.generate(random, CodeKind.PASSCODE, panicDigit = 7)
            assertEquals(24, code.size)
            assertTrue(digitsOf(code).all { it in 0..9 })
            code.wipe()
        }
    }

    @Test
    fun duressCodeLength() {
        val d = CodeGenerator.generate(random, CodeKind.DURESS, panicDigit = 3)
        assertEquals(8, d.size)
        d.wipe()
    }

    @Test
    fun neverThreePanicDigitsInARow() {
        // The passcode never contains the panic digit three times in a row.
        repeat(5_000) {
            val code = CodeGenerator.generate(random, CodeKind.PASSCODE, panicDigit = 0)
            val d = digitsOf(code)
            for (i in 0..d.size - 3) {
                assertFalse(d[i] == 0 && d[i + 1] == 0 && d[i + 2] == 0)
            }
            code.wipe()
        }
    }

    @Test
    fun digitsAreUniform() {
        // Chi-square with 9 degrees of freedom; 0.999 quantile ≈ 27.9. A bias (e.g. modulo) would show here.
        val counts = IntArray(10)
        repeat(4_000) {
            val code = CodeGenerator.generate(random, CodeKind.PASSCODE, panicDigit = 5)
            digitsOf(code).forEach { counts[it]++ }
            code.wipe()
        }
        val total = counts.sum().toDouble()
        val expected = total / 10
        val chi = counts.sumOf { (it - expected) * (it - expected) / expected }
        // The panic digit 5 is slightly rarer (runs of three are rejected): allowed.
        assertTrue("chi=$chi counts=${counts.toList()}", chi < 40.0)
    }

    @Test
    fun rejectsInvalidPanicDigit() {
        assertThrows(IllegalArgumentException::class.java) {
            CodeGenerator.generate(random, CodeKind.PASSCODE, panicDigit = 10)
        }
    }
}
