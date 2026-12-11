package app.ashleaf.ui

import android.view.HapticFeedbackConstants
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.BasicText
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

val Fg = Color(0xFFE6E6E6)
val Dim = Color(0xFF8A8A8A)

/** Constant strings for digits: the secret digit sequence never forms a single String (rule 10). */
internal val DIGIT_TEXT = Array(10) { ('0' + it).toString() }

/**
 * Fixed 12-key digit keyboard (A14).
 * No visual feedback from presses, vibration confirms. No system keyboard (rule 5).
 *
 * SECURITY-REVIEW: fixed layout (decided), no press effect, accessibility tree cleared
 * (an accessibility service does not get key names from presses).
 */
@Composable
fun Keypad(onDigit: (Int) -> Unit, onBackspace: () -> Unit, onOk: () -> Unit) {
    val rows = listOf(listOf(1, 2, 3), listOf(4, 5, 6), listOf(7, 8, 9), listOf(BACK, 0, OK))
    Column(
        modifier = Modifier.fillMaxWidth().clearAndSetSemantics {},
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        for (row in rows) {
            Row(horizontalArrangement = Arrangement.Center) {
                for (key in row) {
                    Key(
                        label = when (key) {
                            BACK -> "⌫"
                            OK -> "OK"
                            else -> DIGIT_TEXT[key]
                        },
                        onPress = {
                            when (key) {
                                BACK -> onBackspace()
                                OK -> onOk()
                                else -> onDigit(key)
                            }
                        },
                    )
                }
            }
        }
    }
}

private const val BACK = -1
private const val OK = -2

/** Constant strings for letters (rule 10, as [DIGIT_TEXT]). */
private val LETTER_TEXT = Array(26) { ('a' + it).toString() }

/** E6: pseudonym keys A–Z, 0–9 (indices as in [app.ashleaf.storage.Pseudonym]). */
val NAME_TEXT = Array(36) { if (it < 26) ('A' + it).toString() else ('0' + it - 26).toString() }

/**
 * Letter keyboard for pairing words: 26 letters in random order
 * ([layout], new for every word), delete and OK. No system keyboard (rule 5).
 *
 * SECURITY-REVIEW: shuffled order, no press effect, accessibility tree cleared.
 */
@Composable
fun LetterKeypad(
    layout: IntArray,
    onLetter: (Int) -> Unit,
    onBackspace: () -> Unit,
    onOk: () -> Unit,
    labels: Array<String> = LETTER_TEXT,
) {
    val keys = layout.toList() + listOf(BACK, OK)
    Column(
        modifier = Modifier.fillMaxWidth().clearAndSetSemantics {},
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        for (row in keys.chunked(7)) {
            Row(horizontalArrangement = Arrangement.Center) {
                for (key in row) {
                    Key(
                        label = when (key) {
                            BACK -> "⌫"
                            OK -> "OK"
                            else -> labels[key]
                        },
                        size = 46,
                        fontSize = 22,
                        onPress = {
                            when (key) {
                                BACK -> onBackspace()
                                OK -> onOk()
                                else -> onLetter(key)
                            }
                        },
                    )
                }
            }
        }
    }
}

@Composable
private fun Key(label: String, size: Int = 84, fontSize: Int = 30, onPress: () -> Unit) {
    val view = LocalView.current
    val source = remember { MutableInteractionSource() }
    Box(
        modifier = Modifier
            .padding(if (size < 84) 3.dp else 8.dp)
            .size(size.dp)
            .clickable(interactionSource = source, indication = null) {
                view.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP)
                onPress()
            },
        contentAlignment = Alignment.Center,
    ) {
        BasicText(label, style = TextStyle(color = Fg, fontSize = fontSize.sp))
    }
}

/** Input length as dots, in groups of four. */
@Composable
fun Dots(count: Int, max: Int) {
    Row(
        modifier = Modifier.height(24.dp).clearAndSetSemantics {},
        verticalAlignment = Alignment.CenterVertically,
    ) {
        for (i in 0 until minOf(count, max)) {
            if (i > 0 && i % 4 == 0) Spacer(Modifier.width(10.dp))
            Box(Modifier.padding(2.dp).size(9.dp).background(Fg, CircleShape))
        }
    }
}

/**
 * Display of the setup code in groups of four digits. Digits are drawn from constant strings,
 * and the code is not stored in any state.
 * SECURITY-REVIEW: no String from the code, accessibility tree cleared, FLAG_SECURE blocks capture.
 */
@Composable
fun CodeDigits(digits: ByteArray) {
    Column(Modifier.clearAndSetSemantics {}, horizontalAlignment = Alignment.CenterHorizontally) {
        for (start in digits.indices step 8) {
            Row {
                for (i in start until minOf(start + 8, digits.size)) {
                    if (i > start && (i - start) % 4 == 0) Spacer(Modifier.width(18.dp))
                    BasicText(
                        DIGIT_TEXT[digits[i] - '0'.code.toByte()],
                        style = TextStyle(color = Fg, fontSize = 34.sp, fontFamily = FontFamily.Monospace),
                    )
                }
            }
        }
    }
}
