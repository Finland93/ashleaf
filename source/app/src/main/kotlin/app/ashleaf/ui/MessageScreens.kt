package app.ashleaf.ui

import androidx.compose.foundation.border
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.BasicText
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.ashleaf.lock.AccessController
import app.ashleaf.lock.ComposeError
import app.ashleaf.lock.Screen
import app.ashleaf.lock.TextEntry
import app.ashleaf.storage.MessageKind
import app.ashleaf.net.Silence
import app.ashleaf.storage.PadBody
import app.ashleaf.storage.PadLock
import app.ashleaf.storage.Ttl

/**
 * Contact list and conversation. Pseudonyms and digit groups are drawn from constant strings
 * directly from buffers; the accessibility tree cleared (rule 10, FLAG_SECURE).
 * SECURITY-REVIEW: no String from a pseudonym or digit groups.
 */
@Composable
internal fun ContactList(c: AccessController, modifier: Modifier) {
    c.contentVersion // redrawn when the list changes
    val rows = c.contactRows()
    Column(modifier.fillMaxWidth().verticalScroll(rememberScrollState())) {
        if (rows.isEmpty()) Body("No contacts. Pair in person to add one.")
        for (r in rows) {
            Column(
                Modifier
                    .fillMaxWidth()
                    .padding(vertical = 4.dp)
                    .border(1.dp, Dim.copy(alpha = 0.4f))
                    .clickable { c.openConversation(r.contactId) }
                    .padding(12.dp),
            ) {
                val name = r.name
                if (name == null || name.isWiped) {
                    BasicText("Unnamed", style = TextStyle(color = Fg, fontSize = 18.sp))
                } else {
                    name.withBytes { PseudonymText(it) }
                }
                r.silentHours?.let { Body(Silence.text(it)) }
                if (r.revoked) Body("Contact's identity has been revoked")
                if (r.reported) Body("A contact reported this contact as compromised")
                when (r.padLock) {
                    PadLock.OWN_COMPROMISED -> Body("You reported the pad compromised. Messaging is locked.")
                    PadLock.PEER_COMPROMISED -> Body("Contact's pad is compromised. Messaging is locked.")
                    PadLock.CHECK_FAILED -> Body("Two messages failed the check. Messaging is locked.")
                    null -> if (r.padsExhausted) Body("Pads used up.") else if (r.padsDue) Body("Pads are 30 days old. Make new pads and a new table in person.")
                }
                Row {
                    if (r.revoked || r.reported) Button("Delete contact") { c.askRemoveContact(r.contactId) }
                    if (r.reported) Button("Dismiss warning") { c.dismissReport(r.contactId) }
                    if (r.name == null && !r.revoked) Button("Name") { c.nameContact(r.contactId) }
                    if (!r.padsReady && !r.revoked) Button("Pads") { c.enterPads(r.contactId) }
                    if ((r.padLock != null || r.padsExhausted || r.padsDue) && !r.revoked) Button("New pads") { c.enterNewPads(r.contactId) }
                }
            }
        }
    }
}

@Composable
internal fun ConversationScreen(c: AccessController) {
    c.contentVersion
    val list = c.shownMessages()
    val s = c.screen as? Screen.Conversation ?: return
    Column(Modifier.fillMaxSize().padding(12.dp)) {
        Column(Modifier.weight(1f).fillMaxWidth().verticalScroll(rememberScrollState())) {
            if (list.isEmpty()) Body("No messages.")
            for (m in list) {
                Column(
                    Modifier
                        .fillMaxWidth()
                        .padding(vertical = 6.dp)
                        .border(1.dp, Dim.copy(alpha = 0.4f))
                        .padding(10.dp),
                    horizontalAlignment = if (m.sent) Alignment.End else Alignment.Start,
                ) {
                    BasicText(
                        when {
                            !m.sent -> if (m.kind == MessageKind.PAD) "Received · Pad" else "Received"
                            m.delivered -> "Sent · Delivered"
                            else -> "Sent · Sending"
                        },
                        style = TextStyle(color = Dim, fontSize = 13.sp),
                    )
                    if (m.pageWarning) Body("Warning: page already used or outside the pad.")
                    if (m.deleteOnRead && !m.sent) Body(if (m.viewed) "Deleted within 60 s." else "Deleted 60 s after first view.")
                    if (m.deleteOnRead && m.sent) Body("Read once.")
                    if (m.checkFailed) Body("Failed the check.")
                    Spacer(Modifier.height(6.dp))
                    HoldArea(c, m.id, m.kind)
                    Row {
                        if (!m.sent && !m.checkFailed && !m.deleteOnRead && m.kind == MessageKind.PAD) {
                            Button("Check failed") { c.askCheckFailed(s.contactId, m.id) }
                        }
                        Button(
                            when {
                                m.sent -> "Delete for both"
                                m.deleteOnRead -> "Delete now"
                                else -> "Delete"
                            },
                        ) { c.askDeleteMessage(s.contactId, m.id) }
                    }
                }
            }
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.Center) {
            Button("Text") { c.startTextCompose(s.contactId) }
            if (c.conversationPadsReady && !c.conversationLocked) Button("Pad") { c.startCompose(s.contactId) }
        }
        if (c.conversationLocked) Body("Pad messaging is locked.")
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.Center) {
            Button("Back") { c.closeConversation() }
            if (c.conversationPadsReady && !c.conversationLocked) Button("Pad compromised") { c.askPadCompromised(s.contactId) }
            Button("Delete all") { c.askDeleteConversation(s.contactId) }
        }
    }
}

/**
 * A40/V3: the content shows only while the finger is on this area. Lifting or another touch hides and wipes at once;
 * leaving the view (lock, background) too.
 */
// SECURITY-REVIEW: releaseMessage is called in a finally block (also a cancelled gesture and view teardown).
// SECURITY-REVIEW: release in HoldToView's finally block (also a cancelled gesture and view teardown).
@Composable
private fun HoldArea(c: AccessController, id: Long, kind: MessageKind) {
    HoldToView(id, onHold = { c.holdMessage(id) }, onRelease = c::releaseMessage) {
        val v = c.viewedMessage()
        if (c.viewingId == id && v != null && !v.body.isWiped) {
            v.body.withBytes { b ->
                if (kind == MessageKind.TEXT) {
                    val n = ((b[0].toInt() and 0xFF) shl 8) or (b[1].toInt() and 0xFF)
                    GlyphText(minOf(n, b.size - 2), { b[2 + it].toInt() and 0xFF })
                } else {
                    Groups(b)
                }
            }
        } else {
            BasicText("Hold to read", style = TextStyle(color = Dim, fontSize = 15.sp))
        }
    }
}

/** 23 groups × 5 digits, four groups per row. */
@Composable
private fun Groups(d: ByteArray) {
    val style = TextStyle(color = Fg, fontSize = 17.sp, fontFamily = FontFamily.Monospace)
    val groups = PadBody.DIGITS / PadBody.GROUP_DIGITS
    Column(Modifier.clearAndSetSemantics {}) {
        for (row in 0 until (groups + 3) / 4) {
            Row {
                for (g in row * 4 until minOf(groups, row * 4 + 4)) {
                    Row(Modifier.padding(end = 10.dp)) {
                        for (i in 0 until PadBody.GROUP_DIGITS) BasicText(DIGIT_TEXT[d[g * PadBody.GROUP_DIGITS + i].toInt()], style = style)
                    }
                }
            }
        }
    }
}

@Composable
private fun PseudonymText(n: ByteArray) {
    val style = TextStyle(color = Fg, fontSize = 18.sp, fontFamily = FontFamily.Monospace)
    Row(Modifier.clearAndSetSemantics {}) {
        for (b in n) {
            val i = b.toInt()
            BasicText(NAME_TEXT[if (i >= 'A'.code) i - 'A'.code else 26 + i - '0'.code], style = style)
        }
    }
}

/**
 * Writing. The user encrypts the message on paper and enters the digit groups; the first group is
 * the page number. The rest of the groups are filled with random digits. The digit keyboard is not shuffled.
 */
@Composable
internal fun ComposeScreen(c: AccessController, s: Screen.Compose) {
    if (s.text) return TextComposeScreen(c, s)
    Column(Modifier.fillMaxSize().padding(12.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        Title("Write pad message")
        Body("First group is the page number. Unused groups are filled with random digits.")
        s.error?.let {
            Body(
                when (it) {
                    ComposeError.PAGE_USED -> "Page already used. Use a new page."
                    ComposeError.PAGE_OUTSIDE -> "Page is outside your sending pad, or no pad is recorded."
                    ComposeError.NOT_SENT -> "Not sent."
                    ComposeError.PADS_LOCKED -> "Messaging is locked. Record new pads in person."
                },
            )
        }
        Spacer(Modifier.height(8.dp))
        Column(Modifier.weight(1f).verticalScroll(rememberScrollState())) {
            EnteredGroups(s.length, c::composeDigitAt)
        }
        for (line in TTL_ORDER.chunked(3)) {
            Row(horizontalArrangement = Arrangement.Center, modifier = Modifier.fillMaxWidth()) {
                for (t in line) Choice(TTL_TEXT.getValue(t), selected = s.ttl == t) { c.setComposeTtl(t) }
            }
        }
        Keypad(c::onComposeDigit, c::onComposeBackspace, c::sendCompose)
        Row {
            Button("Cancel") { c.cancelCompose() }
        }
    }
}

/** A40: writing a text message with the app's own keyboard. The text is drawn from character indices (no String). */
@Composable
private fun TextComposeScreen(c: AccessController, s: Screen.Compose) {
    Column(Modifier.fillMaxSize().padding(8.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Button("Cancel") { c.cancelCompose() }
            Spacer(Modifier.weight(1f))
            BasicText("${s.length} / ${TextEntry.MAX}", style = TextStyle(color = Dim, fontSize = 13.sp))
        }
        Column(Modifier.weight(1f).fillMaxWidth().verticalScroll(rememberScrollState()).padding(4.dp)) {
            if (s.length == 0) BasicText("–", style = TextStyle(color = Dim, fontSize = 18.sp))
            GlyphText(s.length, c::textGlyphAt)
        }
        for (line in TTL_ORDER.chunked(4)) {
            Row(horizontalArrangement = Arrangement.Center, modifier = Modifier.fillMaxWidth()) {
                for (t in line) Choice(TTL_TEXT.getValue(t), selected = s.ttl == t) { c.setComposeTtl(t) }
            }
        }
        TextKeyboard(c::onTextGlyph, c::onTextBackspace, c::sendCompose)
    }
}

private val TTL_ORDER = listOf(Ttl.ON_READ, Ttl.MIN_5, Ttl.MIN_30, Ttl.HOUR_1, Ttl.HOUR_6, Ttl.DAY_1, Ttl.DAY_7)

private val TTL_TEXT = mapOf(
    Ttl.ON_READ to "Read",
    Ttl.MIN_5 to "5 min",
    Ttl.HOUR_1 to "1 h",
    Ttl.DAY_1 to "1 d",
    Ttl.DAY_7 to "7 d",
    Ttl.MIN_30 to "30 min",
    Ttl.HOUR_6 to "6 h",
)

@Composable
private fun EnteredGroups(length: Int, digitAt: (Int) -> Int) {
    val style = TextStyle(color = Fg, fontSize = 17.sp, fontFamily = FontFamily.Monospace)
    val g = PadBody.GROUP_DIGITS
    val groups = (length + g - 1) / g
    Column(Modifier.clearAndSetSemantics {}) {
        if (length == 0) BasicText("–", style = style)
        for (row in 0 until (groups + 3) / 4) {
            Row {
                for (k in row * 4 until minOf(groups, row * 4 + 4)) {
                    Row(Modifier.padding(end = 10.dp)) {
                        for (i in 0 until g) {
                            val at = k * g + i
                            BasicText(if (at < length) DIGIT_TEXT[digitAt(at)] else "·", style = style)
                        }
                    }
                }
            }
        }
    }
}
