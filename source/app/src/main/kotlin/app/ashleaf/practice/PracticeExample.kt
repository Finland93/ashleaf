package app.ashleaf.practice

/**
 * A41: the fixed, public example of practice mode. CONSTANTS ONLY: not a single function and no
 * conversion (rule 20, T-37). The values are precomputed; the test (`PracticeExampleTest`) recomputes them
 * from the example table and pad. The example is never used for messages.
 *
 * SECURITY-REVIEW: T-37 checks that this file has no functions and that only the practice view refers to it.
 */
object PracticeExample {
    const val WARNING = "PRACTICE – EXAMPLE TABLE AND PAD. NEVER USE FOR MESSAGES."

    /** Example table (A41): 8 one-digit codes and the prefixes 8 and 9. A pair's own table is shuffled. */
    val TABLE: List<Pair<String, String>> = listOf(
        "0" to "A", "1" to "E", "2" to "I", "3" to "N", "4" to "O", "5" to "S", "6" to "T", "7" to "space",
        "80" to "B", "81" to "C", "82" to "D", "83" to "F", "84" to "G", "85" to "H", "86" to "J", "87" to "K",
        "88" to "L", "89" to "M", "90" to "P", "91" to "Q", "92" to "R", "93" to "U", "94" to "V", "95" to "W",
        "96" to "X", "97" to "Y", "98" to "Z", "99" to "END",
    )

    const val PLAINTEXT = "HELLO WORLD"

    /** Letters to codes: H E L L O space W O R L D END. */
    val CODES: List<Pair<String, String>> = listOf(
        "H" to "85", "E" to "1", "L" to "88", "L" to "88", "O" to "4", "space" to "7", "W" to "95", "O" to "4",
        "R" to "92", "L" to "88", "D" to "82", "END" to "99",
    )

    /** Plaintext digits m_i up to the end code (20); the remaining 80 are filler (0 here). */
    const val PLAIN_DIGITS = "85188884795492888299"

    const val PAGE = "00042"

    /** Keys of the example page: content k_i, checks a_i, b_i, c_i (0 = 10) and masks s_1–s_3. */
    const val KEY = "3074185296307418529630741852963074185296307418529630741852963074185296307418529630741852963074185296"
    const val CHECK_A = "1470369258147036925814703692581470369258147036925814703692581470369258147036925814703692581470369258"
    const val CHECK_B = "6307418529630741852963074185296307418529630741852963074185296307418529630741852963074185296307418529"
    const val CHECK_C = "3210987654321098765432109876543210987654321098765432109876543210987654321098765432109876543210987654"
    const val MASKS = "04 09 02"

    /** T = Σ a_i·m_i (mod 11) etc.; V = (T + s) mod 11. */
    const val T_VALUES = "6 3 2"
    const val V_VALUES = "10 01 04"

    /** Check groups 1–2 = V_1 V_2 V_3 0000. */
    const val CHECK_GROUPS = "10010 40000"

    /** Encrypted content: (m_i + k_i) mod 10, 20 groups. */
    const val CIPHER = "1582963665846696348530741852963074185296307418529630741852963074185296307418529630741852963074185296"
}
