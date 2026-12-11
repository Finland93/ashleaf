package app.ashleaf.practice

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * T-37 (rule 20): the phone has no letter–digit conversion and no pad computation.
 * A static check of the `src/main` sources of all modules.
 */
class T37StaticTest {
    private val root: File = generateSequence(File("").absoluteFile) { it.parentFile }.first { File(it, "settings.gradle.kts").exists() }

    private val mainSources: List<File> = root.listFiles()!!.filter { File(it, "src/main").isDirectory }
        .flatMap { m -> File(m, "src/main").walkTopDown().filter { it.isFile && (it.extension == "kt" || it.extension == "rs") }.toList() }

    @Test
    fun practiceExampleHasNoFunctions() {
        val f = mainSources.single { it.name == "PracticeExample.kt" }
        val code = f.readLines().filterNot { it.trimStart().startsWith("*") || it.trimStart().startsWith("/") }
        assertTrue("function in the example", code.none { Regex("""\bfun\b""").containsMatchIn(it) })
        assertTrue("get() computation in the example", code.none { it.contains("get()") })
    }

    @Test
    fun onlyPracticeScreenUsesExample() {
        val users = mainSources.filter { it.name != "PracticeExample.kt" && it.readText().contains("PracticeExample") }.map { it.name }
        assertEquals(listOf("PracticeScreen.kt"), users)
    }

    @Test
    fun exampleTableAppearsOnlyInExample() {
        // The characteristic pairs of the table ("85" to "H" etc.) must not appear anywhere else.
        val pattern = Regex(""""8\d" to "[A-Z]"""")
        val hits = mainSources.filter { it.name != "PracticeExample.kt" && pattern.containsMatchIn(it.readText()) }.map { it.name }
        assertEquals(emptyList<String>(), hits)
    }

    @Test
    fun noLetterDigitConversionOrPadArithmetic() {
        // No code that converts letters to digits or computes pad mod 10 / mod 11 values.
        val forbidden = listOf(
            Regex("""%\s*11\b"""),
            Regex("""\.mod\(\s*11\s*\)"""),
            Regex("""'A'\s*\+\s*\w+\s*-\s*80"""),
        )
        val hits = mainSources.flatMap { f -> f.readLines().filter { l -> forbidden.any { it.containsMatchIn(l) } }.map { "${f.name}: ${it.trim()}" } }
        assertEquals(emptyList<String>(), hits)
    }
}
