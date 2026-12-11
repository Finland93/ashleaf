package app.ashleaf.ui

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.text.BasicText
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.click
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.unit.dp
import androidx.test.ext.junit.runners.AndroidJUnit4
import app.ashleaf.lock.TextEntry
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * A40/V3: the UI on the emulator. The keyboard enters the right character indices, the text does not show
 * in the accessibility tree, and the hold area releases the content on lift, on a second finger and when the view leaves.
 */
@RunWith(AndroidJUnit4::class)
class TextUiTest {
    @get:Rule
    val rule = createComposeRule()

    /** Coordinates at 440 dp, scaled to 400 dp (the emulator screen is narrower than 440 dp): rows 46 dp; rows 1–2 = 11 keys of 40 dp; row 3 = 1.5 + 7 + 1.5 (44 dp). */
    private fun key(row: Int, x: Float) = rule.onRoot().performTouchInput { click(Offset((x * 400f / 440f).dp.toPx(), (row * 46 + 23).dp.toPx())) }

    private fun top(i: Int) = (i + 0.5f) * 40f

    @Test
    fun keyboardTypesGlyphIndicesShiftOnceSymbolsAndBackspace() {
        val e = TextEntry()
        var sent = 0
        rule.setContent {
            Box(Modifier.width(400.dp)) { TextKeyboard(e::glyph, e::backspace) { sent++ } }
        }
        key(2, 33f) // ⇧
        key(1, top(5)) // h → H
        key(0, top(2)) // e (the shift applied to one character only)
        key(3, 180f) // space
        key(3, 30f) // 123
        key(0, 66f) // 1 (digit row: 10 keys of 44 dp)
        key(2, 110f) // @ (symbol row: 1.5 + 5 + 1.5 = 8 of 55 dp)
        key(2, 440f - 41f) // ⌫
        key(3, 30f) // ABC
        key(1, top(9)) // ö
        key(3, 330f) // ↵
        key(3, 400f) // Send
        rule.waitForIdle()
        assertEquals(1, sent)
        val b = e.take()!!
        b.withBytes { assertArrayEquals(byteArrayOf(9, 32, 0, 61, 59, 1), it) }
        b.wipe()
        // SECURITY: key names do not show in the accessibility tree.
        rule.onAllNodesWithText("q").assertCountEquals(0)
        rule.onAllNodesWithText("Send").assertCountEquals(0)
    }

    @Test
    fun glyphTextIsNotInSemanticsTree() {
        val g = intArrayOf(9, 36) // H, i
        rule.setContent { GlyphText(g.size, { g[it] }) }
        rule.waitForIdle()
        for (t in listOf("Hi", "H", "i")) rule.onAllNodesWithText(t, substring = true).assertCountEquals(0)
    }

    @Test
    fun holdReleasesOnLift() {
        var holds = 0
        var releases = 0
        rule.setContent { HoldToView(1L, { holds++ }, { releases++ }) { BasicText("x") } }
        val area = rule.onNodeWithTag(HOLD_TAG)
        area.performTouchInput { down(center) }
        rule.waitForIdle()
        assertEquals(1 to 0, holds to releases)
        area.performTouchInput { up() }
        rule.waitForIdle()
        assertEquals(1 to 1, holds to releases)
    }

    @Test
    fun secondFingerReleases() {
        var holds = 0
        var releases = 0
        rule.setContent { HoldToView(1L, { holds++ }, { releases++ }) { BasicText("x") } }
        val area = rule.onNodeWithTag(HOLD_TAG)
        area.performTouchInput { down(0, center) }
        area.performTouchInput { down(1, center + Offset(20f, 0f)) }
        rule.waitForIdle()
        assertEquals(1 to 1, holds to releases)
        area.performTouchInput {
            up(1)
            up(0)
        }
    }

    @Test
    fun leavingScreenWhileHeldReleases() {
        var holds = 0
        var releases = 0
        var shown by mutableStateOf(true)
        rule.setContent { if (shown) HoldToView(1L, { holds++ }, { releases++ }) { BasicText("x") } }
        rule.onNodeWithTag(HOLD_TAG).performTouchInput { down(center) }
        rule.waitForIdle()
        shown = false // lock / background removes the view
        rule.waitForIdle()
        assertEquals(1 to 1, holds to releases)
    }
}
