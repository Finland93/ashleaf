package app.ashleaf.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.text.BasicText
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.ashleaf.crypto.CodeKind
import app.ashleaf.identity.Bip39
import app.ashleaf.lock.AccessController
import app.ashleaf.lock.ErrorCode
import app.ashleaf.lock.Notice
import app.ashleaf.lock.Screen
import app.ashleaf.net.PairingState
import app.ashleaf.storage.DmsPeriod

/** All views. The texts are fixed English (product shape). */
@Composable
fun AshleafRoot(c: AccessController) {
    Box(Modifier.fillMaxSize().background(Color.Black).safeDrawingPadding()) {
        if (c.obscured) return@Box // rule 11
        when (val s = c.screen) {
            Screen.Blank -> Unit
            Screen.Busy -> Message("Please wait.")
            Screen.NeedsDeviceLock -> Message("Set a device PIN in system settings, then open Ashleaf again.")
            is Screen.ChoosePanicDigit -> KeypadScreen(
                title = "Choose your panic digit",
                subtitle = "Pressing it 5 times within 3 seconds on the lock screen erases everything.",
                center = { BasicText(s.selected?.toString() ?: "–", style = big) },
                c = c,
            )
            is Screen.ShowCode -> Column(
                Modifier.fillMaxSize().padding(24.dp),
                verticalArrangement = Arrangement.Center,
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Title(
                    when (s.kind) {
                        CodeKind.PASSCODE -> "Your passcode"
                        CodeKind.DURESS -> "Your duress code"
                    },
                )
                Body(
                    when (s.kind) {
                        CodeKind.PASSCODE -> "Write it on paper. Learn it, then burn the paper. It is shown only now."
                        CodeKind.DURESS -> "Entering it erases everything silently and looks like a normal unlock."
                    },
                )
                Spacer(Modifier.height(32.dp))
                c.codeBuffer(s.kind)?.withBytes { CodeDigits(it) }
                Spacer(Modifier.height(32.dp))
                Button("Written down") { c.codeShown() }
            }
            is Screen.ConfirmPasscode -> KeypadScreen(
                title = if (s.round == 1) "Enter your passcode" else "Enter your passcode again",
                subtitle = if (s.mismatch) "Does not match." else "",
                center = { Dots(c.entryLength, 24) },
                c = c,
                footer = { Button("Show codes again") { c.showCodesAgain() } },
            )
            is Screen.Locked -> KeypadScreen(
                title = "Ashleaf",
                subtitle = if (s.wrong) "Wrong." else "",
                center = { Dots(c.entryLength, 24) },
                c = c,
            )
            Screen.Blocked -> Message(c.blockText)
            Screen.Home -> Home(c)
            Screen.Practice -> PracticeScreen(c)
            Screen.PairMenu -> Centered {
                Title("Pair with a contact")
                Body("Meet in person. One of you shows words, the other enters them.")
                Spacer(Modifier.height(32.dp))
                Button("Show words") { c.showWords() }
                Button("Enter words") { c.enterWords() }
                Spacer(Modifier.height(24.dp))
                Button("Cancel") { c.closePairing() }
            }
            Screen.PairShowWords -> Centered {
                Title("Pairing words")
                Body("Let your contact enter these words. Do not write them down.")
                Spacer(Modifier.height(24.dp))
                c.pairWordIndices()?.withBytes { PairWords(it) }
                Spacer(Modifier.height(24.dp))
                Button("Entered") { c.wordsShown() }
                Button("Cancel") { c.closePairing() }
            }
            is Screen.PairEnterWords -> Column(
                Modifier.fillMaxSize().padding(12.dp),
                verticalArrangement = Arrangement.SpaceBetween,
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Spacer(Modifier.height(16.dp))
                    Title("Word " + NUMBER_TEXT[s.position + 1] + " of 24")
                    Body(if (s.invalid) "The words do not match. Check them and start again." else "Type the first 4 letters, then OK.")
                    Spacer(Modifier.height(20.dp))
                    Dots(s.letters, 4)
                    Spacer(Modifier.height(12.dp))
                    val w = c.wordCandidate()
                    BasicText(if (w >= 0) Bip39.word(w) else " ", modifier = Modifier.clearAndSetSemantics {}, style = big)
                }
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    LetterKeypad(c.letterLayout, c::onLetter, c::onWordBackspace, c::onWordOk)
                    Button("Cancel") { c.closePairing() }
                }
            }
            Screen.PairConnecting -> Centered {
                Title("Connecting")
                Body("Keep Ashleaf open. This can take a few minutes.")
                Spacer(Modifier.height(24.dp))
                Button("Cancel") { c.closePairing() }
            }
            Screen.PairCompare -> Centered {
                Title("Safety number")
                Body("Read the numbers aloud to each other. They must match exactly.")
                Spacer(Modifier.height(24.dp))
                c.pairSafetyDigits()?.withBytes { SafetyNumber(it) }
                Spacer(Modifier.height(24.dp))
                Row {
                    Button("They match") { c.confirmSafety() }
                    Button("Different") { c.rejectSafety() }
                }
            }
            Screen.PairWaitingPeer -> Centered {
                Title("Waiting for contact")
                Body("Your contact must also confirm the safety number.")
                Spacer(Modifier.height(24.dp))
                Button("Cancel") { c.closePairing() }
            }
            is Screen.PairFailed -> Centered {
                Title("Pairing failed")
                Body(
                    when (s.reason) {
                        PairingState.Reason.REJECTED -> "Safety numbers did not match. Nothing was saved."
                        PairingState.Reason.AUTH -> "Security check failed. Check the words and pair again."
                        PairingState.Reason.MALFORMED -> "Invalid data received. Nothing was saved."
                        PairingState.Reason.UNREACHABLE -> "Contact could not be reached. Pair again with new words."
                        PairingState.Reason.CLOSED -> "Connection closed. Nothing was saved."
                        PairingState.Reason.STORAGE -> "Contact could not be saved."
                        PairingState.Reason.NETWORK -> "Network not available."
                        PairingState.Reason.DEVICE -> "Contact's device failed the security check. Nothing was saved."
                    },
                )
                Spacer(Modifier.height(24.dp))
                Button("OK") { c.closePairing() }
            }
            is Screen.PairName -> Column(
                Modifier.fillMaxSize().padding(12.dp),
                verticalArrangement = Arrangement.SpaceBetween,
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Spacer(Modifier.height(16.dp))
                    Title("Paired")
                    Body("Give the contact a pseudonym, not a real name. OK without letters: Unnamed.")
                    Spacer(Modifier.height(20.dp))
                    PseudonymChars(s.length, c::nameCharAt)
                }
                LetterKeypad(c.letterLayout, c::onNameKey, c::onNameBackspace, c::onNameOk, NAME_TEXT)
            }
            is Screen.PairPad -> Column(
                Modifier.fillMaxSize().padding(16.dp),
                verticalArrangement = Arrangement.SpaceBetween,
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Spacer(Modifier.height(16.dp))
                    if (c.padsReplacing) Body("New pads: record them together in person. The phone cannot check this.")
                    Title(if (s.field < 3) "Your sending pad" else "Your receiving pad")
                    Body(
                        when (s.field % 3) {
                            0 -> "Pad number (5 digits)"
                            1 -> "First page"
                            else -> "Last page"
                        },
                    )
                    if (s.invalid) Body("First page must be 00001 or more and not after the last page.")
                    if (s.idUsed) Body("Pad number already used with this contact, or both pads have the same number. Start again.")
                    Spacer(Modifier.height(20.dp))
                    PadDigits(s.length, c::padDigitAt)
                }
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Keypad(c::onPadDigit, c::onPadBackspace, c::onPadOk)
                    Button("Later") { c.closePairing() }
                }
            }
            is Screen.Conversation -> ConversationScreen(c)
            is Screen.Compose -> ComposeScreen(c, s)
            is Screen.ConfirmRemoveContact -> Centered {
                Title("Delete contact?")
                Body("The contact and all its messages are deleted from this device. This cannot be undone.")
                Spacer(Modifier.height(24.dp))
                Button("Delete") { c.confirmRemoveContact() }
                Button("Cancel") { c.cancelRemoveContact() }
            }
            is Screen.ConfirmPadCompromised -> Centered {
                Title("Pad compromised?")
                Body("Messaging with this contact is locked on both devices until you both record new pads in person.")
                Spacer(Modifier.height(24.dp))
                Button("Pad compromised") { c.confirmPadCompromised() }
                Button("Cancel") { c.cancelPadCompromised() }
            }
            is Screen.ConfirmCheckFailed -> Centered {
                Title("Check failed?")
                Body("The contact is told. A second failure with the same pad locks messaging on both devices.")
                Spacer(Modifier.height(24.dp))
                Button("Check failed") { c.confirmCheckFailed() }
                Button("Cancel") { c.cancelCheckFailed() }
            }
            is Screen.ConfirmDeleteMessage -> Centered {
                Title(if (s.sent) "Delete for both?" else "Delete message?")
                Body(if (s.sent) "The message is deleted here now and on the contact's device when it is reached. The contact sees \"Message deleted by sender\"." else "The message is deleted from this device now. It cannot be recovered.")
                Spacer(Modifier.height(24.dp))
                Button("Delete") { c.confirmDeleteMessage() }
                Button("Cancel") { c.cancelDeleteMessage() }
            }
            is Screen.ConfirmDelete -> Centered {
                Title("Delete conversation?")
                Body("All messages are deleted on both devices. The contact is kept.")
                Spacer(Modifier.height(24.dp))
                Button("Delete") { c.confirmDeleteConversation() }
                Button("Cancel") { c.cancelDeleteConversation() }
            }
            is Screen.Error -> Column(
                Modifier.fillMaxSize().padding(24.dp),
                verticalArrangement = Arrangement.Center,
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Body(
                    when (s.code) {
                        ErrorCode.STORAGE -> "Security error: stored data could not be opened."
                        ErrorCode.DEVICE_AUTH -> "Security error: device key check failed."
                    },
                )
                Spacer(Modifier.height(24.dp))
                Button("Try again") { c.retryAfterError() }
            }
        }
    }
}

private val big = TextStyle(color = Fg, fontSize = 44.sp)

/**
 * The unlocked app.
 * The logo (title) 5 times in 3 seconds = panic. No visual feedback.
 */
@Composable
private fun Home(c: AccessController) {
    Column(Modifier.fillMaxSize().padding(16.dp)) {
        BasicText(
            "Ashleaf",
            modifier = Modifier
                .clickable(interactionSource = null, indication = null) { c.onLogoTap() }
                .padding(vertical = 12.dp, horizontal = 8.dp),
            style = TextStyle(color = Fg, fontSize = 24.sp),
        )
        Spacer(Modifier.height(32.dp))
        Body("Dead man's switch: erase everything if not unlocked within")
        Spacer(Modifier.height(8.dp))
        Row(horizontalArrangement = Arrangement.Center, modifier = Modifier.fillMaxWidth()) {
            for (p in DmsPeriod.entries) {
                val label = when (p) {
                    DmsPeriod.OFF -> "Off"
                    DmsPeriod.H24 -> "24 h"
                    DmsPeriod.D3 -> "3 days"
                    DmsPeriod.D7 -> "7 days"
                }
                Choice(label, selected = c.dmsPeriod == p) { c.setDeadManSwitch(p) }
            }
        }
        c.notice?.let { n ->
            Body(
                when (n) {
                    Notice.CONVERSATION_DELETED -> "Contact deleted the conversation"
                    Notice.REJECTED -> "Security error: a received message was rejected."
                    Notice.NOT_SENT -> "Not sent."
                    // Fixed texts.
                    Notice.REMOVED_CLONE -> "Contact removed: identity used on another device"
                    Notice.REMOVED_DEVICE -> "Contact removed: device compromised"
                    Notice.IDENTITY_CLONED -> "Your identity was used on another device. Wipe the app with your panic digit."
                    // STATUS 0x02–0x06 (fixed texts, A37/J5).
                    Notice.PEER_WIPED_PASSCODE -> "Contact wiped the app: wrong passcode"
                    Notice.PEER_WIPED_PANIC -> "Contact wiped the app: panic"
                    Notice.PEER_WIPED_TIMER -> "Contact wiped the app: timer"
                    Notice.PEER_DANGER -> "Contact may be in danger"
                    Notice.PEER_REVOKED -> "Contact's identity has been revoked"
                    Notice.REPORTED -> "A contact reported this contact as compromised"
                    Notice.PAD_MESSAGE_REJECTED -> "A message was rejected: messaging is locked."
                    Notice.PEER_PAD_COMPROMISED -> "Contact's pad is compromised"
                    Notice.MESSAGE_DELETED_BY_SENDER -> "Message deleted by sender"
                    Notice.PEER_CHECK_FAILED -> "Your message failed the check"
                    Notice.CHECK_FAILED_LOCKED -> "Two messages failed the check. Messaging is locked."
                },
            )
            Button("OK") { c.dismissNotice() }
        }
        Spacer(Modifier.height(24.dp))
        ContactList(c, Modifier.weight(1f))
        Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
            Row {
                Button("Pair") { c.openPairing() }
                Button("Practice") { c.openPractice() }
                Button("Lock") { c.lock() }
            }
        }
    }
}

@Composable
internal fun Choice(text: String, selected: Boolean, onClick: () -> Unit) = Box(
    Modifier
        .padding(4.dp)
        .border(1.dp, if (selected) Fg else Dim.copy(alpha = 0.4f))
        .clickable(interactionSource = null, indication = null, onClick = onClick)
        .padding(horizontal = 12.dp, vertical = 10.dp),
) {
    BasicText(text, style = TextStyle(color = if (selected) Fg else Dim, fontSize = 15.sp))
}

@Composable
private fun KeypadScreen(
    title: String,
    subtitle: String,
    center: @Composable () -> Unit,
    c: AccessController,
    footer: @Composable () -> Unit = {},
) {
    Column(
        Modifier.fillMaxSize().padding(16.dp),
        verticalArrangement = Arrangement.SpaceBetween,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Spacer(Modifier.height(24.dp))
            Title(title)
            Body(subtitle)
            Spacer(Modifier.height(24.dp))
            center()
        }
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Keypad(c::onDigit, c::onBackspace, c::onOk)
            footer()
        }
    }
}

@Composable
internal fun Title(text: String) = BasicText(text, style = TextStyle(color = Fg, fontSize = 24.sp))

@Composable
internal fun Body(text: String) = BasicText(
    text,
    modifier = Modifier.padding(top = 8.dp),
    style = TextStyle(color = Dim, fontSize = 15.sp, textAlign = TextAlign.Center),
)

/** Numbers 1–24 as constant strings. */
private val NUMBER_TEXT = Array(25) { it.toString() }

/**
 * 24 words in two columns. The words are drawn from the word list's constant strings; the indices are read
 * from the [app.ashleaf.crypto.SecretBuffer] only while drawing (rule 10).
 * SECURITY-REVIEW: no new Strings from words, accessibility tree cleared, FLAG_SECURE.
 */
@Composable
private fun PairWords(indices: ByteArray) {
    val style = TextStyle(color = Fg, fontSize = 18.sp, fontFamily = FontFamily.Monospace)
    val numStyle = TextStyle(color = Dim, fontSize = 14.sp, fontFamily = FontFamily.Monospace)
    Row(Modifier.clearAndSetSemantics {}) {
        for (col in 0 until 2) {
            Column(Modifier.padding(horizontal = 12.dp)) {
                for (i in col * 12 until col * 12 + 12) {
                    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(vertical = 2.dp)) {
                        BasicText(NUMBER_TEXT[i + 1], modifier = Modifier.width(28.dp), style = numStyle)
                        BasicText(Bip39.word(Bip39.indexAt(indices, i)), style = style)
                    }
                }
            }
        }
    }
}

@Composable
internal fun Centered(content: @Composable () -> Unit) = Column(
    Modifier.fillMaxSize().padding(24.dp),
    verticalArrangement = Arrangement.Center,
    horizontalAlignment = Alignment.CenterHorizontally,
) { content() }

@Composable
private fun Message(text: String) = Box(Modifier.fillMaxSize().padding(24.dp), contentAlignment = Alignment.Center) {
    Body(text)
}

@Composable
internal fun Button(text: String, onClick: () -> Unit) = Box(
    Modifier
        .padding(6.dp)
        .border(1.dp, Dim)
        .clickable(onClick = onClick)
        .padding(horizontal = 20.dp, vertical = 12.dp),
) {
    BasicText(text, style = TextStyle(color = Fg, fontSize = 16.sp))
}

/**
 * Safety number 12 × 5 digits, 3 columns. Digits from constant strings, accessibility tree
 * cleared. SECURITY-REVIEW: no String from the digits; the buffer is read only while drawing.
 */
@Composable
private fun SafetyNumber(d: ByteArray) {
    val style = TextStyle(color = Fg, fontSize = 22.sp, fontFamily = FontFamily.Monospace)
    Column(Modifier.clearAndSetSemantics {}) {
        for (row in 0 until 4) {
            Row(Modifier.padding(vertical = 4.dp)) {
                for (col in 0 until 3) {
                    Row(Modifier.padding(horizontal = 10.dp)) {
                        for (i in 0 until 5) BasicText(DIGIT_TEXT[d[(row * 3 + col) * 5 + i].toInt()], style = style)
                    }
                }
            }
        }
    }
}

/** Pseudonym one character at a time from constant strings (E6, rule 10). */
@Composable
private fun PseudonymChars(length: Int, charAt: (Int) -> Byte) {
    val style = TextStyle(color = Fg, fontSize = 28.sp, fontFamily = FontFamily.Monospace)
    Row(Modifier.clearAndSetSemantics {}) {
        if (length == 0) BasicText("–", style = style)
        for (i in 0 until length) {
            val b = charAt(i).toInt()
            BasicText(NAME_TEXT[if (b >= 'A'.code) b - 'A'.code else 26 + b - '0'.code], style = style)
        }
    }
}

/** F5: the field's digits (at most 5) from constant strings; empty places as dashes. */
@Composable
private fun PadDigits(length: Int, digitAt: (Int) -> Int) {
    val style = TextStyle(color = Fg, fontSize = 32.sp, fontFamily = FontFamily.Monospace)
    Row(Modifier.clearAndSetSemantics {}) {
        for (i in 0 until 5) BasicText(if (i < length) DIGIT_TEXT[digitAt(i)] else "–", style = style)
    }
}
