package app.ashleaf.ui

import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.BasicText
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.ashleaf.lock.AccessController
import app.ashleaf.practice.PracticeExample

/**
 * A41: practice mode. Shows only the ready values of a fixed, public example step by step.
 * No input, no keyboard, no conversion and no computation (rule 20, T-37).
 */
// SECURITY-REVIEW: only PracticeExample constants; no function that would take the user's letters or digits.
@Composable
internal fun PracticeScreen(c: AccessController) {
    val mono = TextStyle(color = Fg, fontSize = 15.sp, fontFamily = FontFamily.Monospace)
    Column(Modifier.fillMaxSize().padding(12.dp).verticalScroll(rememberScrollState())) {
        BasicText(
            PracticeExample.WARNING,
            modifier = Modifier.fillMaxWidth().border(2.dp, Warn).padding(8.dp),
            style = TextStyle(color = Warn, fontSize = 16.sp),
        )
        Spacer(Modifier.height(12.dp))
        Title("Practice")
        Step("1. The table (example)")
        for (row in PracticeExample.TABLE.chunked(4)) BasicText(row.joinToString("   ") { "${it.second} ${it.first}" }, style = mono)
        Step("2. Letters to digits: ${PracticeExample.PLAINTEXT}")
        BasicText(PracticeExample.CODES.joinToString("  ") { "${it.first} ${it.second}" }, style = mono)
        BasicText("m = ${PracticeExample.PLAIN_DIGITS}", style = mono)
        Body("The END code always comes last. The rest of the 100 digits is filler.")
        Step("3. Check values (mod 11, from the check keys of the page)")
        BasicText("a = ${PracticeExample.CHECK_A.take(17)}…", style = mono)
        BasicText("b = ${PracticeExample.CHECK_B.take(17)}…", style = mono)
        BasicText("c = ${PracticeExample.CHECK_C.take(17)}…", style = mono)
        Body("A 0 in the check keys counts as 10. Multiply each digit of m by its key, add up, take mod 11.")
        BasicText("T = ${PracticeExample.T_VALUES}   masks s = ${PracticeExample.MASKS}", style = mono)
        BasicText("V = (T + s) mod 11 = ${PracticeExample.V_VALUES}", style = mono)
        BasicText("check groups = ${PracticeExample.CHECK_GROUPS}", style = mono)
        Step("4. Encrypt: (m + key) mod 10, digit by digit")
        BasicText("key = ${PracticeExample.KEY.take(25)}…", style = mono)
        BasicText("out = ${PracticeExample.CIPHER.take(25)}…", style = mono)
        Step("5. The message you enter")
        BasicText("page ${PracticeExample.PAGE}", style = mono)
        BasicText("check ${PracticeExample.CHECK_GROUPS}", style = mono)
        for (line in PracticeExample.CIPHER.chunked(5).chunked(4)) BasicText(line.joinToString(" "), style = mono)
        Step("6. The receiver")
        Body(
            "Subtracts the key digit by digit (mod 10), reads codes until END, then computes T again. " +
                "If (V − s) mod 11 differs from T for any value, compute again. Only if it still differs, choose \"Check failed\".",
        )
        Spacer(Modifier.height(12.dp))
        Button("Back") { c.closePractice() }
    }
}

private val Warn = Color(0xFFFFB000)

@Composable
private fun Step(text: String) {
    Spacer(Modifier.height(10.dp))
    BasicText(text, style = TextStyle(color = Fg, fontSize = 17.sp))
}
