package app.ashleaf.ui

import android.graphics.Paint
import android.graphics.Typeface
import android.view.HapticFeedbackConstants
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.BasicText
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.drawscope.drawIntoCanvas
import androidx.compose.ui.graphics.nativeCanvas
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.ashleaf.lock.TextGlyphs

/**
 * A40: drawing text from character indices. Every character is drawn separately from the constant table
 * ([TextGlyphs.CHARS]); the message is never assembled into a String or a text field. Accessibility tree cleared.
 *
 * SECURITY-REVIEW: no String from the message, no selection/clipboard (Canvas), FLAG_SECURE blocks capture.
 */
@Composable
internal fun GlyphText(count: Int, glyphAt: (Int) -> Int, fontSizeSp: Int = 18) {
    val density = LocalDensity.current
    val paint = remember(fontSizeSp, density) {
        Paint(Paint.ANTI_ALIAS_FLAG).apply {
            typeface = Typeface.MONOSPACE
            textSize = with(density) { fontSizeSp.sp.toPx() }
            color = Fg.toArgb()
        }
    }
    val cw = paint.measureText("M")
    val lh = paint.fontSpacing
    BoxWithConstraints(Modifier.fillMaxWidth().clearAndSetSemantics {}) {
        val cols = maxOf(1, (constraints.maxWidth / cw).toInt())
        val lines = layoutGlyphs(count, glyphAt, cols) { _, _, _ -> }
        val heightDp = with(density) { (lines * lh).toDp() }
        Canvas(Modifier.fillMaxWidth().height(heightDp)) {
            drawIntoCanvas { canvas ->
                layoutGlyphs(count, glyphAt, cols) { g, line, col ->
                    if (g != TextGlyphs.SPACE && g != TextGlyphs.NEWLINE) {
                        canvas.nativeCanvas.drawText(TextGlyphs.CHARS[g], col * cw, line * lh - paint.ascent(), paint)
                    }
                }
            }
        }
    }
}

/** Wrapping with a fixed column count; returns the number of rows (at least 1). */
private inline fun layoutGlyphs(count: Int, glyphAt: (Int) -> Int, cols: Int, draw: (g: Int, line: Int, col: Int) -> Unit): Int {
    var line = 0
    var col = 0
    for (i in 0 until count) {
        val g = glyphAt(i)
        if (g == TextGlyphs.NEWLINE) {
            line++
            col = 0
            continue
        }
        if (col == cols) {
            line++
            col = 0
        }
        draw(g, line, col)
        col++
    }
    return line + 1
}

/**
 * A40: the app's own fixed QWERTY keyboard (not shuffled, user decision 2026-12-10). No system
 * keyboard, suggestions, clipboard or autofill (rule 5). The shift key applies to one character.
 *
 * SECURITY-REVIEW: no press effect (only vibration), accessibility tree cleared; key names are constants.
 */
@Composable
internal fun TextKeyboard(onGlyph: (Int) -> Unit, onBackspace: () -> Unit, onSend: () -> Unit) {
    var shift by remember { mutableStateOf(false) }
    var symbols by remember { mutableStateOf(false) }
    val rows: List<List<Int>> = if (symbols) SYMBOL_ROWS else LETTER_ROWS
    Column(Modifier.fillMaxWidth().clearAndSetSemantics {}, horizontalAlignment = Alignment.CenterHorizontally) {
        for ((r, row) in rows.withIndex()) {
            Row(Modifier.fillMaxWidth()) {
                if (r == 2) {
                    if (symbols) {
                        TextKey("", 1.5f) {}
                    } else {
                        TextKey(if (shift) "⇪" else "⇧", 1.5f) { shift = !shift }
                    }
                }
                for (g in row) {
                    val shown = if (shift && !symbols) TextGlyphs.upper(g) else g
                    TextKey(TextGlyphs.CHARS[shown], 1f) {
                        onGlyph(shown)
                        shift = false
                    }
                }
                if (r == 2) TextKey("⌫", 1.5f, onBackspace)
            }
        }
        Row(Modifier.fillMaxWidth()) {
            TextKey(if (symbols) "ABC" else "123", 1.5f) {
                symbols = !symbols
                shift = false
            }
            TextKey(",", 1f) { onGlyph(TextGlyphs.of(",")) }
            TextKey("space", 4f) { onGlyph(TextGlyphs.SPACE) }
            TextKey(".", 1f) { onGlyph(TextGlyphs.of(".")) }
            TextKey("↵", 1.5f) { onGlyph(TextGlyphs.NEWLINE) }
            TextKey("Send", 2f, onSend)
        }
    }
}

@Composable
private fun androidx.compose.foundation.layout.RowScope.TextKey(label: String, weight: Float, onPress: () -> Unit) {
    val view = LocalView.current
    val source = remember { MutableInteractionSource() }
    Box(
        Modifier
            .weight(weight)
            .height(46.dp)
            .padding(2.dp)
            .clickable(interactionSource = source, indication = null) {
                view.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP)
                onPress()
            },
        contentAlignment = Alignment.Center,
    ) {
        BasicText(label, style = TextStyle(color = Fg, fontSize = 19.sp))
    }
}

private fun lower(s: String): List<Int> = s.map { c ->
    when (c) {
        'å' -> 57
        'ä' -> 58
        'ö' -> 59
        else -> 28 + (c - 'a')
    }
}

private val LETTER_ROWS = listOf(lower("qwertyuiopå"), lower("asdfghjklöä"), lower("zxcvbnm"))

private val SYMBOL_ROWS = listOf(
    (60..69).toList(),
    listOf("?", "!", "-", ":", ";", "'", "\"", "(", ")", "/").map { TextGlyphs.of(it) },
    listOf("@", "+", "&", "%", "#").map { TextGlyphs.of(it) },
)

/**
 * A40/V3: [onHold] when the finger presses the area, [onRelease] as soon as the finger lifts, another finger touches, the gesture is cancelled
 * or the area leaves the view. The content ([content]) shows only what the controller gives during the hold.
 */
// SECURITY-REVIEW: onRelease in a finally block: every way a gesture ends wipes.
@Composable
internal fun HoldToView(key: Any, onHold: () -> Unit, onRelease: () -> Unit, content: @Composable () -> Unit) {
    Box(
        Modifier
            .fillMaxWidth()
            .heightIn(min = 56.dp)
            .border(1.dp, Dim.copy(alpha = 0.2f))
            .padding(8.dp)
            .testTag(HOLD_TAG)
            .pointerInput(key) {
                awaitEachGesture {
                    awaitFirstDown(requireUnconsumed = false)
                    onHold()
                    try {
                        while (true) {
                            val ev = awaitPointerEvent()
                            if (ev.changes.size > 1 || ev.changes.none { it.pressed }) break
                        }
                    } finally {
                        onRelease()
                    }
                }
            },
        contentAlignment = Alignment.Center,
    ) {
        content()
    }
}

internal const val HOLD_TAG = "hold"
