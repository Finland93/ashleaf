package app.ashleaf.crypto

import java.security.SecureRandom

/** Numeric codes drawn by the app. The user never chooses them. */
enum class CodeKind(val length: Int) {
    PASSCODE(24),
    DURESS(8),
}

object CodeGenerator {

    private const val REJECT_FROM = 250 // 250 = 25 × 10: bytes 250..255 are rejected, no modulo bias.
    private const val MAX_RUN = 3

    /**
     * Draws a code from a uniform distribution. The result is ASCII digits ('0'..'9') in a [SecretBuffer].
     * A code in which the panic digit appears three times in a row is drawn again from scratch
     * (rejection sampling keeps the distribution uniform over the allowed codes).
     *
     * SECURITY-REVIEW: [CRYPTO] review 01, A17: passcode entropy ≈ 79.7 bits requires this.
     */
    fun generate(random: SecureRandom, kind: CodeKind, panicDigit: Int): SecretBuffer {
        require(panicDigit in 0..9) { "paniikkinumero 0–9" }
        val panicChar = ('0'.code + panicDigit).toByte()
        while (true) {
            val code = SecretBuffer.allocate(kind.length)
            val one = ByteArray(1)
            code.withBytes { out ->
                var i = 0
                while (i < out.size) {
                    random.nextBytes(one)
                    val v = one[0].toInt() and 0xff
                    if (v < REJECT_FROM) {
                        out[i] = ('0'.code + v % 10).toByte()
                        i++
                    }
                }
            }
            one.fill(0)
            val ok = code.withBytes { out -> !hasRun(out, panicChar) }
            if (ok) return code
            code.wipe()
        }
    }

    private fun hasRun(digits: ByteArray, c: Byte): Boolean {
        var run = 0
        for (d in digits) {
            run = if (d == c) run + 1 else 0
            if (run >= MAX_RUN) return true
        }
        return false
    }
}
