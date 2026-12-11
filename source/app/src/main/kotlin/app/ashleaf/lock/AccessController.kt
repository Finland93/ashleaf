package app.ashleaf.lock

import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import app.ashleaf.crypto.CodeKind
import app.ashleaf.crypto.CryptoException
import app.ashleaf.crypto.SecretBuffer
import app.ashleaf.crypto.signal.Signal
import app.ashleaf.identity.Bip39
import app.ashleaf.identity.DeviceBinding
import app.ashleaf.identity.IdentityKeys
import app.ashleaf.identity.WordEntry
import app.ashleaf.net.Conversations
import app.ashleaf.net.Inbound
import app.ashleaf.net.Messenger
import app.ashleaf.net.PairingFlow
import app.ashleaf.net.PairingState
import app.ashleaf.net.TorCoordinator
import app.ashleaf.storage.AccessConfig
import app.ashleaf.storage.AccessFiles
import app.ashleaf.storage.CryptoWipe
import app.ashleaf.storage.DeadManSwitch
import app.ashleaf.storage.DmsPeriod
import app.ashleaf.storage.DmsSetting
import app.ashleaf.storage.Direction
import app.ashleaf.storage.Enrollment
import app.ashleaf.storage.EnrollmentCodes
import app.ashleaf.storage.IdentitySeeds
import app.ashleaf.storage.KeystoreDeviceAuthKey
import app.ashleaf.storage.KeystoreKeys
import app.ashleaf.storage.MessageDatabase
import app.ashleaf.storage.MessageHeader
import app.ashleaf.storage.MessageKind
import app.ashleaf.storage.StoredMessage
import app.ashleaf.storage.PadBody
import app.ashleaf.storage.Role
import app.ashleaf.storage.Ttl
import app.ashleaf.storage.UnlockStep
import app.ashleaf.storage.Unlocker
import app.ashleaf.storage.VaultException
import app.ashleaf.storage.WipeReason
import java.io.File
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.SecureRandom
import java.util.concurrent.Executors
import javax.crypto.Cipher

/** Views. The state holds no secrets (rule 10): only the view type and the input length. */
sealed interface Screen {
    data object Blank : Screen
    data object NeedsDeviceLock : Screen
    data object Blocked : Screen
    data class ChoosePanicDigit(val selected: Int?) : Screen
    data class ShowCode(val kind: CodeKind) : Screen
    data class ConfirmPasscode(val round: Int, val mismatch: Boolean) : Screen
    data object Busy : Screen
    data class Locked(val wrong: Boolean) : Screen
    data object Home : Screen
    data object PairMenu : Screen

    /** A41: practice mode, only the fixed example (no input). */
    data object Practice : Screen
    data object PairShowWords : Screen
    data class PairEnterWords(val position: Int, val letters: Int, val invalid: Boolean) : Screen
    /** A: the service is being added or waiting for B; B: connecting (F2). */
    data object PairConnecting : Screen
    data object PairCompare : Screen
    data object PairWaitingPeer : Screen
    data class PairFailed(val reason: PairingState.Reason) : Screen
    data class PairName(val length: Int) : Screen

    /** F5: recording pads; [field] 0–2 outgoing, 3–5 incoming. */
    data class PairPad(val field: Int, val length: Int, val invalid: Boolean, val idUsed: Boolean = false) : Screen

    /** The conversation of one contact. */
    data class Conversation(val contactId: Long) : Screen

    /** Conversation deletion confirmation. */
    data class ConfirmDelete(val contactId: Long) : Screen

    /** A37/J5: deleting a revoked contact (the user's decision). */
    data class ConfirmRemoveContact(val contactId: Long) : Screen

    /** A39/L1: "Pad compromised" confirmation. */
    data class ConfirmPadCompromised(val contactId: Long) : Screen

    /** A39/L2: "Check failed" confirmation for a received message. */
    data class ConfirmCheckFailed(val contactId: Long, val messageId: Long) : Screen

    /** Writing; [length] the digits entered (no content in the state). */
    data class Compose(val contactId: Long, val length: Int, val ttl: Ttl, val error: ComposeError?, val text: Boolean = false) : Screen

    /** A40/V5: message deletion confirmation; [sent] = deleted from the receiver too. */
    data class ConfirmDeleteMessage(val contactId: Long, val messageId: Long, val sent: Boolean) : Screen
    data class Error(val code: ErrorCode) : Screen
}

/** Fixed error states (rule 19: a crypto error is shown to the user). */
enum class ErrorCode { STORAGE, DEVICE_AUTH }

/** The interval of deleting expired ones while unlocked. */
private const val SWEEP_MS = 60_000L

/** Sending blocked (F5) or failed. */
enum class ComposeError { PAGE_USED, PAGE_OUTSIDE, NOT_SENT, PADS_LOCKED }

/** Fixed notices. */
/** A36: REMOVED_CLONE / REMOVED_DEVICE = own 5.2 finding; IDENTITY_CLONED = the peer's STATUS 0x08. */
enum class Notice {
    CONVERSATION_DELETED, REJECTED, NOT_SENT, REMOVED_CLONE, REMOVED_DEVICE, IDENTITY_CLONED,

    // A37/J5: the peer's wipe notices (STATUS 0x02–0x05) and revocation.
    PEER_WIPED_PASSCODE, PEER_WIPED_PANIC, PEER_WIPED_TIMER, PEER_DANGER, PEER_REVOKED,

    // A25/G9: third-party report.
    REPORTED,

    // A39: pad mode (L1–L3).
    PAD_MESSAGE_REJECTED, PEER_PAD_COMPROMISED, PEER_CHECK_FAILED, CHECK_FAILED_LOCKED, MESSAGE_DELETED_BY_SENDER,
}

/** The system PIN prompt. [cipher] null = confirmation without a key (duress continuation). */
fun interface DeviceAuthenticator {
    fun authenticate(cipher: Cipher?, onResult: (Cipher?) -> Unit)
}

/** Dead man's switch wake-up. null = cancel. */
fun interface WakeScheduler {
    fun schedule(atWallMillis: Long?)
}

/** The app folders: CE (key-protected data) and DE (timer, available before unlock). */
class AppDirs(ceFiles: File, val deFiles: File) {
    val vault = File(ceFiles, "vault")
    val db = File(ceFiles, "db")
    val all: List<File> get() = listOf(vault, db, deFiles)

    /** Tor's disk state (`:tor`, TorHostService). A37/J4: destroyed here only if no trigger was made. */
    val tor = File(ceFiles, "t")
}

/**
 * Setup, lock screen, emergency actions and auto-lock.
 * Heavy work runs on its own thread. Every lock increases the [epoch] value; the result of stale
 * background work is rejected and its secrets wiped (fix for a race condition).
 *
 * SECURITY-REVIEW: state transitions, wiping on lock and in the background, panic without confirmation,
 * duress looks the same as an ordinary unlock, handling of stale results.
 */
class AccessController(
    private val dirs: AppDirs,
    private val deviceSecure: () -> Boolean,
    private val auth: DeviceAuthenticator,
    private val wake: WakeScheduler,
    /** `:tor` keys, network and arrivals. */
    private val tor: TorCoordinator,
    private val wallClock: () -> Long = System::currentTimeMillis,
) {
    private val worker = Executors.newSingleThreadExecutor()
    private val main = Handler(Looper.getMainLooper())
    private val random = SecureRandom()
    private val config = AccessConfig(dirs.vault, KeystoreKeys::aux, KeystoreDeviceAuthKey, random)
    private val unlocker = Unlocker(config, ::wipeFiles)
    private val dms = DeadManSwitch(dirs.deFiles)

    var screen: Screen by mutableStateOf(Screen.Blank)
        private set
    var entryLength: Int by mutableIntStateOf(0)
        private set
    var obscured: Boolean by mutableStateOf(false)
    var dmsPeriod: DmsPeriod by mutableStateOf(DmsPeriod.OFF)
        private set

    private val entry = DigitEntry(CodeKind.PASSCODE.length)
    private var enrollment: Enrollment? = null
    private var codes: EnrollmentCodes? = null
    private var panic: PanicDetector? = null
    private val logoPanic = PanicDetector(0)
    private var db: MessageDatabase? = null
    private var awaitingDeviceAuth = false
    /** T-02, T-08: active blocks; any one blocks use. */
    private val blockers = mutableSetOf<InputGuard.Blocker>()

    /** The fixed text of the block view (Screen.Blocked). */
    val blockText: String get() = InputGuard.blockText(blockers) ?: ""

    /** Grows on every lock and wipe. Main thread only. */
    private var epoch = 0

    fun start() {
        epoch++
        if (!deviceSecure()) {
            screen = Screen.NeedsDeviceLock
            return
        }
        if (blockers.isNotEmpty()) {
            screen = Screen.Blocked
            return
        }
        screen = Screen.Busy
        background { e ->
            if (dms.wipePending() || (AccessFiles.isEnrolled(dirs.vault) && dms.check(wallClock()) == DeadManSwitch.Check.EXPIRED)) {
                wipeFiles(WipeReason.TIMER)
                ui(e) { beginSetup() }
            } else if (AccessFiles.isEnrolled(dirs.vault)) {
                val digit = unlocker.panicDigit()
                ui(e) { showLocked(digit, wrong = false) }
            } else {
                // An interrupted setup or leftovers: always a clean slate.
                wipeFiles(null)
                ui(e) { beginSetup() }
            }
        }
    }

    /** On returning to the foreground: if the timer or something else destroyed the data in the background, the view must not stay open. */
    fun onForeground() {
        if (awaitingDeviceAuth) return
        if (isOpen(screen) || screen is Screen.Locked) start()
    }

    // --- Keyboard ---

    fun onDigit(d: Int) {
        when (val s = screen) {
            is Screen.ChoosePanicDigit -> screen = s.copy(selected = d)
            is Screen.Locked -> {
                if (panic?.onKey(d, SystemClock.elapsedRealtime()) == true) {
                    panicNow(WipeReason.PANIC)
                    return
                }
                entry.append(d)
                entryLength = entry.length
                if (s.wrong) screen = s.copy(wrong = false)
            }
            is Screen.ConfirmPasscode -> {
                entry.append(d)
                entryLength = entry.length
            }
            else -> Unit
        }
    }

    fun onBackspace() {
        panic?.onKey(PanicDetector.NON_DIGIT, SystemClock.elapsedRealtime())
        entry.backspace()
        entryLength = entry.length
    }

    fun onOk() {
        panic?.onKey(PanicDetector.NON_DIGIT, SystemClock.elapsedRealtime())
        when (val s = screen) {
            is Screen.ChoosePanicDigit -> if (s.selected != null) {
                codes = checkNotNull(enrollment).generateCodes(s.selected)
                screen = Screen.ShowCode(CodeKind.PASSCODE)
            }
            is Screen.Locked -> submitUnlock()
            is Screen.ConfirmPasscode -> confirmPasscode(s)
            else -> Unit
        }
    }

    /** Five quick taps on the title bar logo in the open app. */
    fun onLogoTap() {
        if (screen == Screen.Home && logoPanic.onKey(0, SystemClock.elapsedRealtime())) panicNow(WipeReason.PANIC)
    }

    // --- Setup ---

    private fun beginSetup() {
        clearEntry()
        panic = null
        codes?.wipe()
        codes = null
        enrollment?.abort()
        enrollment = Enrollment(config, KeystoreKeys::generateAll)
        dmsPeriod = DmsPeriod.OFF
        screen = Screen.ChoosePanicDigit(null)
    }

    /** The view reads the code digits while drawing; no reference is kept. */
    fun codeBuffer(kind: CodeKind): SecretBuffer? {
        val c = codes ?: return null
        val b = when (kind) {
            CodeKind.PASSCODE -> c.passcode
            CodeKind.DURESS -> c.duress
        }
        return b.takeUnless { it.isWiped }
    }

    fun codeShown() {
        val s = screen as? Screen.ShowCode ?: return
        screen = if (s.kind == CodeKind.PASSCODE) Screen.ShowCode(CodeKind.DURESS) else Screen.ConfirmPasscode(1, false)
    }

    fun showCodesAgain() {
        clearEntry()
        screen = Screen.ShowCode(CodeKind.PASSCODE)
    }

    private fun confirmPasscode(s: Screen.ConfirmPasscode) {
        val e = checkNotNull(enrollment)
        val ok = e.matchesPasscode(entry.take())
        entryLength = 0
        when {
            !ok -> screen = s.copy(mismatch = true)
            s.round == 1 -> screen = Screen.ConfirmPasscode(round = 2, mismatch = false)
            else -> sealEnrollment(e)
        }
    }

    private fun sealEnrollment(e: Enrollment) {
        screen = Screen.Busy
        background { ep ->
            val cipher = e.beginSeal()
            ui(ep) {
                awaitingDeviceAuth = true
                auth.authenticate(cipher) { authed ->
                    awaitingDeviceAuth = false
                    if (authed == null || ep != epoch) {
                        // Cancelled or locked in between: start over, the codes are drawn again.
                        background { e2 ->
                            wipeFiles(null)
                            ui(e2) { beginSetup() }
                        }
                    } else {
                        background { e2 ->
                            val kDb = e.complete(authed)
                            val opened = openDb(kDb)
                            uiOr(e2, onStale = { opened.close() }) {
                                db = opened
                                enterHome(DmsPeriod.OFF)
                            }
                        }
                    }
                }
            }
        }
    }

    // --- Unlock ---

    private fun showLocked(panicDigit: Int?, wrong: Boolean) {
        clearEntry()
        panic = panicDigit?.let { PanicDetector(it) }
        screen = Screen.Locked(wrong)
    }

    private fun submitUnlock() {
        val input = entry.take()
        entryLength = 0
        screen = Screen.Busy
        background { e ->
            val step = try { unlocker.submit(input) } finally { input.wipe() }
            uiOr(e, onStale = { discard(step) }) { handle(step) }
        }
    }

    private fun handle(step: UnlockStep) {
        when (step) {
            UnlockStep.Wrong -> screen = Screen.Locked(wrong = true)
            is UnlockStep.NeedsDeviceAuth -> {
                val ep = epoch
                awaitingDeviceAuth = true
                auth.authenticate(step.cipher) { authed ->
                    awaitingDeviceAuth = false
                    if (authed == null || ep != epoch) {
                        cancelPending()
                        // Stale (the timer destroyed or a block came in between): the state is read from disk again.
                        if (ep == epoch) screen = Screen.Locked(wrong = false) else start()
                    } else {
                        screen = Screen.Busy
                        background { e ->
                            val next = unlocker.complete(authed)
                            uiOr(e, onStale = { discard(next) }) { handle(next) }
                        }
                    }
                }
            }
            is UnlockStep.Unlocked -> {
                screen = Screen.Busy
                background { e ->
                    val opened = openDb(step.kDb)
                    // A successful unlock moves the dead man's switch deadline.
                    val period = DmsSetting.read(config)
                    dms.arm(period, wallClock())
                    wake.schedule(dms.deadline())
                    uiOr(e, onStale = { opened.close() }) {
                        db = opened
                        enterHome(period)
                    }
                }
            }
            is UnlockStep.Wiped -> afterWipe(step.reason)
        }
    }

    /** A stale result: the keys are wiped, the PIN prompt is not shown. */
    private fun discard(step: UnlockStep) {
        when (step) {
            is UnlockStep.Unlocked -> step.kDb.wipe()
            is UnlockStep.NeedsDeviceAuth -> unlocker.cancel() // on the background thread
            else -> Unit
        }
    }

    /** The Unlocker is not thread-safe: cancel on the same thread as unlock. */
    private fun cancelPending() = worker.execute { unlocker.cancel() }

    /**
     * Unlocked. `:tor` gets the keys and the network is opened on the background thread; the lock runs on the same
     * thread later, so the database is closed only once the `:tor` control has let go of it.
     */
    // SECURITY-REVIEW: the network is opened only after a successful unlock (A27); when locked it stays on (C5).
    private fun enterHome(period: DmsPeriod) {
        panic = null
        dmsPeriod = period
        screen = Screen.Home
        val d = db ?: return
        background { tor.open(d) }
        goHome() // same thread: the list is read only once the coordinator is open
        main.removeCallbacks(refreshTask)
        main.removeCallbacks(sweepTask)
        main.postDelayed(refreshTask, TorCoordinator.REFRESH_MS)
        main.postDelayed(sweepTask, SWEEP_MS)
    }

    /** Expired ones are deleted every minute while unlocked; the visible list or conversation is refreshed. */
    private val sweepTask: Runnable = object : Runnable {
        override fun run() {
            if (db == null) return
            main.postDelayed(this, SWEEP_MS)
            background { e ->
                tor.handshakes() // A36/G6: due handshakes
                if (tor.sweep() == 0) return@background
                ui(e) { refreshVisible() }
            }
        }
    }

    private fun refreshVisible() {
        when (val s = screen) {
            Screen.Home -> goHome()
            is Screen.Conversation -> background { e ->
                val list = conversations.open(s.contactId) ?: emptyList()
                ui(e) {
                    if (screen != s) return@ui
                    shown = list
                    if (list.none { it.id == viewingId }) releaseMessage() // deleted or expired
                    contentVersion++
                }
            }
            else -> Unit
        }
    }

    /** While unlocked: new epoch keys and recovery from a `:tor` restart (TorCoordinator.refresh). */
    private val refreshTask: Runnable = object : Runnable {
        override fun run() {
            if (db == null || !isOpen(screen)) return
            background { tor.refresh() }
            main.postDelayed(this, TorCoordinator.REFRESH_MS)
        }
    }

    /** The activity is destroyed: `:tor` stays in the locked state without binding (the dead man's switch can stop it). */
    fun detachTor() {
        main.removeCallbacks(refreshTask)
        main.removeCallbacks(sweepTask)
        worker.execute { tor.detach() }
    }

    private fun openDb(kDb: SecretBuffer): MessageDatabase {
        val opened = try {
            dirs.db.mkdirs()
            MessageDatabase.open(File(dirs.db, MessageDatabase.FILE_NAME), kDb, random)
        } finally {
            kDb.wipe()
        }
        var ok = false
        try {
            ensureIdentity(opened)
            ok = true
        } finally {
            if (!ok) opened.close()
        }
        return opened
    }

    /**
     * Review 02 section 2: the identity is created when the database is opened for the first time
     * after setup. It never leaves the database except in a crypto wipe.
     */
    // SECURITY-REVIEW: the identity is born only on this device, no import and no restore (rule 6).
    private fun ensureIdentity(d: MessageDatabase) {
        ensureSignalIdentity(d)
        val existing = d.loadIdentity()
        if (existing != null) {
            existing.wipe()
            // An identity without device binding is not accepted (rule 6): the error is shown, no new key.
            if (!KeystoreKeys.hasDeviceKey()) throw java.security.KeyStoreException("K_dev missing")
            return
        }
        // Install of the earliest builds: K_dev is created with the identity if it is missing.
        KeystoreKeys.generateDeviceKeyIfMissing()
        val k = IdentityKeys.generate(random)
        d.saveIdentity(IdentitySeeds(k.edSeed, k.mlSeed)) // wipes the seeds
    }

    /** libsignal identity (used by pairing, A30): created once on this device. */
    // SECURITY-REVIEW: the key is born on the device and stored only in the SQLCipher database; the loaded copy is wiped.
    private fun ensureSignalIdentity(d: MessageDatabase) {
        val s = d.loadSignalIdentity()
        if (s != null) {
            s.wipe()
            return
        }
        d.saveSignalIdentity(Signal.identityGenerate())
    }

    // --- Pairing (over the network A30/F1–F6) ---

    private var pairWords: SecretBuffer? = null
    private var wordEntry: WordEntry? = null
    private var pairFlow: PairingFlow? = null
    private var pairSafety: SecretBuffer? = null
    private var nameEntry: NameEntry? = null
    private var pairedContact: Long = 0

    /** A39/L4: the pad form replaces the current pads ("New pads"). */
    private var replacingPads = false

    /** The letter keyboard order (a permutation, not a secret); new for every word. */
    var letterLayout: IntArray by mutableStateOf(IntArray(26) { it })
        private set

    private fun isOpen(s: Screen) = s == Screen.Home || s == Screen.PairMenu || s == Screen.PairShowWords ||
        s is Screen.PairEnterWords || s == Screen.PairConnecting || s == Screen.PairCompare ||
        s == Screen.Practice || s == Screen.PairWaitingPeer || s is Screen.PairFailed || s is Screen.PairName || s is Screen.PairPad || s is Screen.Conversation ||
        s is Screen.Compose || s is Screen.ConfirmDelete || s is Screen.ConfirmRemoveContact ||
        s is Screen.ConfirmPadCompromised || s is Screen.ConfirmCheckFailed || s is Screen.ConfirmDeleteMessage

    /** A41: practice mode from the home screen. No input, no database, no sending. */
    fun openPractice() {
        if (screen != Screen.Home) return
        screen = Screen.Practice
    }

    fun closePractice() {
        if (screen != Screen.Practice) return
        goHome()
    }

    fun openPairing() {
        if (screen != Screen.Home) return
        screen = Screen.PairMenu
    }

    /**
     * Role A: the app draws 256 bits of entropy. F2: the words are shown only once the temporary
     * service has been added to Tor.
     */
    // SECURITY-REVIEW: [CRYPTO] entropy from SecureRandom; only the word indices stay while shown,
    // the session's copy moves to the pairing (wiped at its end).
    fun showWords() {
        if (screen != Screen.PairMenu) return
        clearPairing()
        val raw = ByteArray(Bip39.ENTROPY_BYTES).also(random::nextBytes)
        val forSession = SecretBuffer.takeOwnership(raw.copyOf())
        val e = SecretBuffer.takeOwnership(raw)
        try {
            pairWords = Bip39.encode(e)
        } finally {
            e.wipe()
        }
        screen = Screen.PairConnecting
        startPairing(Role.A, forSession) { screen = Screen.PairShowWords }
    }

    /** The view draws the words while reading; no reference is kept. */
    fun pairWordIndices(): SecretBuffer? = pairWords?.takeUnless { it.isWiped }

    /** Role B: the words are entered with the app's own letter keyboard. */
    fun enterWords() {
        if (screen != Screen.PairMenu) return
        clearPairing()
        wordEntry = WordEntry()
        letterLayout = WordEntry.shuffledLetters(random)
        screen = Screen.PairEnterWords(0, 0, invalid = false)
    }

    fun onLetter(l: Int) {
        val s = screen as? Screen.PairEnterWords ?: return
        val w = wordEntry ?: return
        if (w.letter(l)) screen = s.copy(letters = w.letterCount, invalid = false)
    }

    fun onWordBackspace() {
        val s = screen as? Screen.PairEnterWords ?: return
        val w = wordEntry ?: return
        w.backspace()
        screen = s.copy(position = w.position, letters = w.letterCount, invalid = false)
    }

    /** F2: B connects only once all 24 words are entered and the checksum matches. */
    fun onWordOk() {
        if (screen !is Screen.PairEnterWords) return
        val w = wordEntry ?: return
        if (!w.accept()) return
        letterLayout = WordEntry.shuffledLetters(random)
        if (!w.complete) {
            screen = Screen.PairEnterWords(w.position, 0, invalid = false)
            return
        }
        wordEntry = null
        val entropy = try {
            w.finish()
        } catch (_: Bip39.InvalidWordsException) {
            wordEntry = WordEntry()
            screen = Screen.PairEnterWords(0, 0, invalid = true)
            return
        }
        screen = Screen.PairConnecting
        startPairing(Role.B, entropy) {}
    }

    /** Role A: the peer has entered the words. They are wiped at once; pairing continues over the network. */
    fun wordsShown() {
        if (screen != Screen.PairShowWords) return
        wipeWords()
        screen = Screen.PairConnecting
    }

    /** Candidate word for the entered letters (list index) or -1. */
    fun wordCandidate(): Int = wordEntry?.candidate() ?: -1

    /** The 60 digits (0–9) of the safety number for drawing; no reference is kept. */
    fun pairSafetyDigits(): SecretBuffer? = pairSafety?.takeUnless { it.isWiped }

    /** The safety numbers match. */
    fun confirmSafety() {
        if (screen != Screen.PairCompare) return
        val f = pairFlow ?: return
        screen = Screen.PairWaitingPeer
        worker.execute { f.confirm() }
    }

    /** The safety numbers do not match: pairing is rejected and everything wiped. */
    fun rejectSafety() {
        if (screen != Screen.PairCompare) return
        val f = pairFlow ?: return
        worker.execute { f.reject() }
    }

    /**
     * A new pairing on the background thread. [onStarted] on the main thread when the service is added (A) or
     * connecting has started (B). States come from the `:tor` thread and are moved to the main thread;
     * after a lock they are rejected ([epoch]).
     */
    // SECURITY-REVIEW: the entropy is taken into ownership and wiped on all paths.
    private fun startPairing(role: Role, entropy: SecretBuffer, onStarted: () -> Unit) {
        background { e ->
            val flow = try {
                tor.beginPairing(role, entropy, DeviceBinding(KeystoreKeys.devicePublicKey(), KeystoreKeys.deviceChain()), random) { s ->
                    ui(e) { onPairState(s) }
                }
            } catch (_: IllegalStateException) {
                entropy.wipe() // locked in between or identity missing
                ui(e) { onPairState(PairingState.Failed(PairingState.Reason.STORAGE)) }
                return@background
            }
            ui(e) { if (screen == Screen.PairConnecting) pairFlow = flow else worker.execute { tor.abortPairing() } }
            if (flow.start()) ui(e) { if (screen == Screen.PairConnecting && pairFlow === flow) onStarted() }
        }
    }

    private fun onPairState(s: PairingState) {
        if (!isOpen(screen) || screen == Screen.Home || screen == Screen.PairMenu) return
        when (s) {
            PairingState.Waiting -> Unit
            PairingState.Compare -> {
                wipeWords()
                val f = pairFlow ?: return
                pairSafety?.wipe()
                pairSafety = f.safetyNumber()?.let { SecretBuffer.takeOwnership(it) }
                screen = Screen.PairCompare
            }
            PairingState.WaitingPeer -> if (screen == Screen.PairCompare) screen = Screen.PairWaitingPeer
            is PairingState.Done -> {
                endFlow()
                onPaired?.invoke() // E7: notification permission after the first successful pairing
                pairedContact = s.contactId
                nameEntry = NameEntry()
                letterLayout = NameEntry.shuffledKeys(random)
                screen = Screen.PairName(0)
            }
            is PairingState.Failed -> {
                endFlow()
                screen = Screen.PairFailed(s.reason)
            }
        }
    }

    // --- Pseudonym (E6/F6) ---

    fun onNameKey(k: Int) {
        val s = screen as? Screen.PairName ?: return
        val n = nameEntry ?: return
        if (n.append(k)) {
            letterLayout = NameEntry.shuffledKeys(random)
            screen = s.copy(length = n.length)
        }
    }

    fun onNameBackspace() {
        val s = screen as? Screen.PairName ?: return
        val n = nameEntry ?: return
        n.backspace()
        screen = s.copy(length = n.length)
    }

    /** The view draws one character at a time (ASCII byte), no String in the state. */
    fun nameCharAt(i: Int): Byte = nameEntry?.takeIf { i < it.length }?.charAt(i) ?: 0

    /** Pseudonym to the database. Empty = skip ("Unnamed", asked again later). */
    fun onNameOk() {
        if (screen !is Screen.PairName) return
        val name = nameEntry?.take()
        nameEntry = null
        val id = pairedContact
        screen = Screen.Busy
        background { e ->
            try {
                if (name != null) tor.setPseudonym(id, name)
            } catch (_: IllegalStateException) {
                // the contact was deleted in between; the name was wiped (setPseudonym)
            }
            val padsReady = conversations.contacts()?.let { l -> l.forEach { it.wipe() }; l.any { it.contactId == id && it.padsReady } } ?: false
            ui(e) {
                if (padsReady) {
                    pairedContact = 0
                    goHome()
                } else {
                    padForm = PadForm()
                    screen = Screen.PairPad(0, 0, invalid = false)
                }
            }
        }
    }

    // --- Pads (A30/F5) ---

    private var padForm: PadForm? = null

    /** E7: the activity requests the POST_NOTIFICATIONS permission (refusing does not block use). */
    var onPaired: (() -> Unit)? = null

    fun onPadDigit(d: Int) {
        val f = padForm ?: return
        if (screen !is Screen.PairPad) return
        f.digit(d)
        screen = Screen.PairPad(f.field, f.length, f.invalid)
    }

    fun onPadBackspace() {
        val f = padForm ?: return
        if (screen !is Screen.PairPad) return
        f.backspace()
        screen = Screen.PairPad(f.field, f.length, f.invalid)
    }

    /** The view draws the field's digits from constant strings. */
    fun padDigitAt(i: Int): Int = padForm?.digitAt(i) ?: 0

    /** Group finished; after six the pads go to the database. Sending is blocked until then (F5). */
    fun onPadOk() {
        val f = padForm ?: return
        if (screen !is Screen.PairPad || !f.ok()) return
        val r = f.result()
        if (r == null) {
            screen = Screen.PairPad(f.field, f.length, f.invalid)
            return
        }
        val id = pairedContact
        val replace = replacingPads
        padForm = null
        pairedContact = 0
        replacingPads = false
        screen = Screen.Busy
        background { e ->
            // SECURITY-REVIEW: A39/L4: "New pads" is the only path that removes the lock (replacePads).
            val ok = if (replace) {
                tor.replacePads(id, r.first, r.second)
            } else {
                try {
                    tor.setPads(id, r.first, r.second)
                    true
                } catch (_: IllegalStateException) {
                    false // identifier used before or the contact was deleted in between
                }
            }
            ui(e) {
                if (ok || screen != Screen.Busy) {
                    goHome()
                    return@ui
                }
                pairedContact = id
                replacingPads = replace
                padForm = PadForm()
                screen = Screen.PairPad(0, 0, invalid = false, idUsed = true)
            }
        }
    }

    /** A39/L4: "New pads", when the pad mode is locked or the pad is used up. */
    fun enterNewPads(contactId: Long) {
        if (screen != Screen.Home || rows.none { it.contactId == contactId && !it.revoked && (it.padLock != null || it.padsExhausted || it.padsDue) }) return
        clearPairing()
        pairedContact = contactId
        replacingPads = true
        padForm = PadForm()
        screen = Screen.PairPad(0, 0, invalid = false)
    }

    /** A39/L4: view title ("New pads" recording). */
    val padsReplacing: Boolean get() = replacingPads

    // --- Message views ---

    private val conversations = Conversations(tor)
    private var rows: List<Conversations.Row> = emptyList()
    private var shown: List<MessageHeader> = emptyList()

    /** A40/V3: the pressed message (decrypted body); null = nothing on screen. */
    private var viewing: StoredMessage? = null
    private var holdToken = 0

    /** The id of the pressed message (0 = none); no content in the state. */
    var viewingId: Long by mutableLongStateOf(0L)
        private set

    /** In a conversation: pads recorded in both directions (F5). */
    var conversationPadsReady: Boolean by mutableStateOf(false)
        private set

    /** Grows when the list or conversation changes (Compose redraws; no content in the state). */
    var contentVersion: Int by mutableIntStateOf(0)
        private set

    /** Contact list for the view; no references are kept. */
    fun contactRows(): List<Conversations.Row> = rows

    /** Conversation messages for the view; no references are kept. */
    fun shownMessages(): List<MessageHeader> = shown

    /** A40/V3: the body of the pressed message for drawing; no reference is kept. */
    fun viewedMessage(): StoredMessage? = viewing

    /**
     * A40/V3: finger on a message → the message is decrypted and shown. E4/T4: the timer (or 60 s of a "Read" message) starts here.
     */
    // SECURITY-REVIEW: a late result (release before decryption, lock, another view) is wiped without showing.
    fun holdMessage(messageId: Long) {
        val s = screen as? Screen.Conversation ?: return
        if (shown.none { it.id == messageId }) return
        releaseMessage()
        val token = holdToken
        background { e ->
            val m = conversations.view(s.contactId, messageId)
            uiOr(e, onStale = { m?.body?.wipe() }) {
                if (m == null) {
                    refreshVisible()
                    return@uiOr
                }
                if (token != holdToken || screen != s) {
                    m.body.wipe()
                    return@uiOr
                }
                viewing = m
                viewingId = messageId
                contentVersion++
            }
        }
    }

    /** A40/V3: release, another touch, lock or background → the text off the screen and the buffer wiped at once. */
    fun releaseMessage() {
        holdToken++
        viewing?.body?.wipe()
        viewing = null
        if (viewingId != 0L) {
            viewingId = 0L
            contentVersion++
        }
    }

    /** Home screen and a fresh contact list. */
    private fun goHome() {
        screen = Screen.Home
        background { e ->
            val fresh = conversations.contacts() ?: return@background
            uiOr(e, onStale = { fresh.forEach { it.wipe() } }) {
                if (screen == Screen.Home) {
                    rows.forEach { it.wipe() }
                    rows = fresh
                    contentVersion++
                } else {
                    fresh.forEach { it.wipe() }
                }
            }
        }
    }

    /** Conversation open: only the headers (A40/V3); the content is decrypted only when pressed. */
    fun openConversation(contactId: Long) {
        if (screen != Screen.Home) return
        screen = Screen.Busy
        background { e ->
            val list = conversations.open(contactId) ?: emptyList()
            val locked = tor.withDb { it.padLock(contactId) != null } ?: true
            val pads = tor.withDb { it.loadPad(contactId, Direction.SENT) != null && it.loadPad(contactId, Direction.RECEIVED) != null } ?: false
            ui(e) {
                if (screen != Screen.Busy) return@ui
                clearMessages()
                shown = list
                conversationLocked = locked
                conversationPadsReady = pads
                contentVersion++
                screen = Screen.Conversation(contactId)
            }
        }
    }

    fun closeConversation() {
        if (screen !is Screen.Conversation) return
        clearMessages()
        goHome()
    }

    /** F6: a name afterwards for an "Unnamed" contact (the same keyboard as in pairing). */
    fun nameContact(contactId: Long) {
        if (screen != Screen.Home) return
        clearPairing()
        pairedContact = contactId
        nameEntry = NameEntry()
        letterLayout = NameEntry.shuffledKeys(random)
        screen = Screen.PairName(0)
    }

    /** F5: pads afterwards (sending blocked until then). */
    fun enterPads(contactId: Long) {
        if (screen != Screen.Home) return
        clearPairing()
        pairedContact = contactId
        padForm = PadForm()
        screen = Screen.PairPad(0, 0, invalid = false)
    }

    // SECURITY-REVIEW: pseudonyms and digit groups are wiped on leaving, on lock and on error.
    private fun clearMessages() {
        compose?.clear()
        compose = null
        textEntry?.clear()
        textEntry = null
        releaseMessage()
        shown = emptyList()
        rows.forEach { it.wipe() }
        rows = emptyList()
        contentVersion++
    }

    // --- Conversation deletion (A32/E5) ---

    /** Fixed notice on the home screen (E5; rule 19: a crypto error is shown). */
    var notice: Notice? by mutableStateOf(null)
        private set

    fun dismissNotice() {
        notice = null
    }

    /** A25: acknowledging the warning (the user's own action). */
    fun dismissReport(contactId: Long) {
        if (screen != Screen.Home || rows.none { it.contactId == contactId && it.reported }) return
        background { e ->
            tor.dismissReport(contactId)
            ui(e) { goHome() }
        }
    }

    /** A37/J5, A25: a revoked or reported contact is deleted only with the user's confirmation. */
    fun askRemoveContact(contactId: Long) {
        if (screen != Screen.Home || rows.none { it.contactId == contactId && (it.revoked || it.reported) }) return
        screen = Screen.ConfirmRemoveContact(contactId)
    }

    fun confirmRemoveContact() {
        val s = screen as? Screen.ConfirmRemoveContact ?: return
        screen = Screen.Busy
        background { e ->
            tor.removeFlaggedContact(s.contactId)
            ui(e) { goHome() }
        }
    }

    fun cancelRemoveContact() {
        if (screen !is Screen.ConfirmRemoveContact) return
        goHome()
    }

    fun askDeleteConversation(contactId: Long) {
        if ((screen as? Screen.Conversation)?.contactId != contactId) return
        clearMessages()
        screen = Screen.ConfirmDelete(contactId)
    }

    /** Own ones are deleted at once; the signed deletion goes to the peer through the outgoing queue (A32). */
    fun confirmDeleteConversation() {
        val s = screen as? Screen.ConfirmDelete ?: return
        screen = Screen.Busy
        background { e ->
            try {
                tor.withMessenger { it.deleteConversation(s.contactId) }
            } catch (_: IllegalStateException) {
                ui(e) { notice = Notice.NOT_SENT }
            }
            ui(e) { goHome() }
        }
    }

    fun cancelDeleteConversation() {
        if (screen !is Screen.ConfirmDelete) return
        goHome()
    }

    // --- Pad mode (A39) ---

    /** A39/L3: the open conversation's pad mode is locked ("Write" and "Pad compromised" hidden). */
    var conversationLocked: Boolean by mutableStateOf(false)
        private set

    fun askPadCompromised(contactId: Long) {
        if ((screen as? Screen.Conversation)?.contactId != contactId || conversationLocked) return
        clearMessages()
        screen = Screen.ConfirmPadCompromised(contactId)
    }

    /** L1: lock first, then the signed notice to the outgoing queue. */
    fun confirmPadCompromised() {
        val s = screen as? Screen.ConfirmPadCompromised ?: return
        screen = Screen.Busy
        background { e ->
            try {
                tor.withMessenger { it.padCompromised(s.contactId) }
            } catch (_: IllegalStateException) {
                ui(e) { notice = Notice.NOT_SENT }
            }
            ui(e) { goHome() }
        }
    }

    fun cancelPadCompromised() {
        val s = screen as? Screen.ConfirmPadCompromised ?: return
        screen = Screen.Home
        openConversation(s.contactId)
    }

    fun askCheckFailed(contactId: Long, messageId: Long) {
        if ((screen as? Screen.Conversation)?.contactId != contactId) return
        if (shown.none { it.id == messageId && !it.sent && !it.checkFailed && !it.deleteOnRead && it.kind == MessageKind.PAD }) return
        clearMessages()
        screen = Screen.ConfirmCheckFailed(contactId, messageId)
    }

    /** A40/V5: message deletion (also "Delete now" of a "Read" message). An own sent one is deleted from the receiver too. */
    fun askDeleteMessage(contactId: Long, messageId: Long) {
        if ((screen as? Screen.Conversation)?.contactId != contactId) return
        val m = shown.firstOrNull { it.id == messageId } ?: return
        clearMessages()
        screen = Screen.ConfirmDeleteMessage(contactId, messageId, m.sent)
    }

    // SECURITY-REVIEW: crypto wipe in Messenger; the deletion request of a sent one only for an active contact.
    fun confirmDeleteMessage() {
        val s = screen as? Screen.ConfirmDeleteMessage ?: return
        screen = Screen.Busy
        background { e ->
            tor.withMessenger { it.deleteMessage(s.contactId, s.messageId) }
            ui(e) {
                screen = Screen.Home
                openConversation(s.contactId)
            }
        }
    }

    fun cancelDeleteMessage() {
        val s = screen as? Screen.ConfirmDeleteMessage ?: return
        screen = Screen.Home
        openConversation(s.contactId)
    }

    /** L2: the mark and STATUS 0x09; a second rejection in the same pad locks. */
    fun confirmCheckFailed() {
        val s = screen as? Screen.ConfirmCheckFailed ?: return
        screen = Screen.Busy
        background { e ->
            val n = try {
                tor.withMessenger { it.checkFailed(s.contactId, s.messageId) }
            } catch (_: IllegalStateException) {
                ui(e) { notice = Notice.NOT_SENT }
                null
            }
            ui(e) {
                if (n != null && n >= MessageDatabase.CHECK_FAILED_LOCK) notice = Notice.CHECK_FAILED_LOCKED
                screen = Screen.Home
                openConversation(s.contactId)
            }
        }
    }

    fun cancelCheckFailed() {
        val s = screen as? Screen.ConfirmCheckFailed ?: return
        screen = Screen.Home
        openConversation(s.contactId)
    }

    init {
        tor.onInbound = { _, r ->
            main.post {
                when {
                    db == null -> Unit
                    r == Inbound.ConversationDeleted -> {
                        notice = Notice.CONVERSATION_DELETED
                        refreshVisible()
                    }
                    r == Inbound.Rejected(Inbound.Reason.CRYPTO) -> notice = Notice.REJECTED
                    r is Inbound.ContactRemoved -> {
                        notice = if (r.clone) Notice.REMOVED_CLONE else Notice.REMOVED_DEVICE
                        goHome() // the contact and conversation are already gone
                    }
                    r == Inbound.IdentityCloned -> notice = Notice.IDENTITY_CLONED
                    // A37/J5: no automatic deletion (user decision 2026-12-07).
                    r is Inbound.PeerNotice -> notice = when (r.code) {
                        Messenger.STATUS_WIPED_PASSCODE -> Notice.PEER_WIPED_PASSCODE
                        Messenger.STATUS_WIPED_PANIC -> Notice.PEER_WIPED_PANIC
                        Messenger.STATUS_WIPED_TIMER -> Notice.PEER_WIPED_TIMER
                        else -> Notice.PEER_DANGER
                    }
                    r is Inbound.Reported -> {
                        notice = Notice.REPORTED
                        refreshVisible()
                    }
                    r == Inbound.PadMessageRejected -> notice = Notice.PAD_MESSAGE_REJECTED
                    r == Inbound.MessageDeletedBySender -> {
                        notice = Notice.MESSAGE_DELETED_BY_SENDER
                        refreshVisible()
                    }
                    r == Inbound.PadCompromised -> {
                        notice = Notice.PEER_PAD_COMPROMISED
                        refreshVisible()
                    }
                    r is Inbound.PeerCheckFailed -> {
                        notice = if (r.locked) Notice.CHECK_FAILED_LOCKED else Notice.PEER_CHECK_FAILED
                        refreshVisible()
                    }
                    r == Inbound.Revoked -> {
                        notice = Notice.PEER_REVOKED
                        refreshVisible()
                    }
                }
            }
        }
    }

    // --- Writing ---

    private var compose: ComposeEntry? = null

    /** A pad message to a contact: page number + groups with the digit keyboard (not shuffled). */
    fun startCompose(contactId: Long) {
        if ((screen as? Screen.Conversation)?.contactId != contactId) return
        clearMessages() // the conversation does not stay in memory while writing
        compose = ComposeEntry()
        screen = Screen.Compose(contactId, 0, Ttl.DAY_1, null)
    }

    fun onComposeDigit(d: Int) {
        val s = screen as? Screen.Compose ?: return
        val e = compose ?: return
        e.digit(d)
        screen = s.copy(length = e.length, error = null)
    }

    fun onComposeBackspace() {
        val s = screen as? Screen.Compose ?: return
        val e = compose ?: return
        e.backspace()
        screen = s.copy(length = e.length, error = null)
    }

    fun composeDigitAt(i: Int): Int = compose?.digitAt(i) ?: 0

    fun setComposeTtl(t: Ttl) {
        val s = screen as? Screen.Compose ?: return
        screen = s.copy(ttl = t)
    }

    fun cancelCompose() {
        val s = screen as? Screen.Compose ?: return
        compose?.clear()
        compose = null
        textEntry?.clear()
        textEntry = null
        screen = Screen.Home
        openConversation(s.contactId)
    }

    // --- Text message (A40) ---

    private var textEntry: TextEntry? = null

    /** A text message with the app's own fixed QWERTY keyboard (not shuffled, no system keyboard). */
    fun startTextCompose(contactId: Long) {
        if ((screen as? Screen.Conversation)?.contactId != contactId) return
        clearMessages()
        textEntry = TextEntry()
        screen = Screen.Compose(contactId, 0, Ttl.DAY_1, null, text = true)
    }

    fun onTextGlyph(g: Int) {
        val s = screen as? Screen.Compose ?: return
        val e = textEntry ?: return
        e.glyph(g)
        screen = s.copy(length = e.length, error = null)
    }

    fun onTextBackspace() {
        val s = screen as? Screen.Compose ?: return
        val e = textEntry ?: return
        e.backspace()
        screen = s.copy(length = e.length, error = null)
    }

    fun textGlyphAt(i: Int): Int = textEntry?.glyphAt(i) ?: 0

    // SECURITY-REVIEW: the character indices are wiped on all paths (Messenger.sendText or here).
    private fun sendText(s: Screen.Compose) {
        val e = textEntry ?: return
        val body = e.take() ?: return
        textEntry = null
        screen = Screen.Busy
        background { ep ->
            val sent = try {
                tor.withMessenger { it.sendText(s.contactId, body, s.ttl) } != null
            } catch (_: IllegalStateException) {
                false // not active; body wiped
            }
            if (!sent) body.wipe()
            ui(ep) {
                if (!sent) notice = Notice.NOT_SENT
                screen = Screen.Home
                openConversation(s.contactId)
            }
        }
    }

    /**
     * Sending. The page is checked first (F5), so the input stays on error; the actual
     * check is done again when sending, before encryption.
     */
    // SECURITY-REVIEW: the message body is wiped on all paths (Messenger.send or here when locked).
    fun sendCompose() {
        val s = screen as? Screen.Compose ?: return
        if (s.text) return sendText(s)
        val e = compose ?: return
        if (e.length < PadBody.GROUP_DIGITS) return
        var page = 0
        for (i in 0 until PadBody.GROUP_DIGITS) page = page * 10 + e.digitAt(i)
        screen = Screen.Busy
        background { ep ->
            val problem = tor.withDb { db ->
                when {
                    db.padLock(s.contactId) != null -> ComposeError.PADS_LOCKED
                    !db.isPageAllowed(s.contactId, page) -> ComposeError.PAGE_OUTSIDE
                    db.isPageUsed(s.contactId, Direction.SENT, page) -> ComposeError.PAGE_USED
                    else -> null
                }
            }
            ui(ep) {
                if (problem != null || compose !== e) {
                    screen = s.copy(error = problem ?: ComposeError.NOT_SENT)
                    return@ui
                }
                val body = e.take(random) ?: return@ui
                compose = null
                background { ep2 ->
                    val sent = try {
                        tor.withMessenger { it.send(s.contactId, body, s.ttl) } != null
                    } catch (_: IllegalStateException) {
                        false // page used / outside the pad / not active; body wiped
                    }
                    if (!sent) body.wipe()
                    ui(ep2) {
                        screen = Screen.Home
                        openConversation(s.contactId)
                    }
                }
            }
        }
    }

    fun closePairing() {
        if (!isOpen(screen) || screen == Screen.Home) return
        clearPairing()
        goHome()
    }

    private fun wipeWords() {
        pairWords?.wipe()
        pairWords = null
    }

    private fun endFlow() {
        pairFlow = null
        pairSafety?.wipe()
        pairSafety = null
    }

    // SECURITY-REVIEW: F3: close, error and lock interrupt the pairing and wipe everything.
    private fun clearPairing() {
        wipeWords()
        wordEntry?.wipe()
        wordEntry = null
        nameEntry?.clear()
        nameEntry = null
        padForm = null
        pairedContact = 0
        replacingPads = false
        if (pairFlow != null) worker.execute { tor.abortPairing() }
        endFlow()
    }

    // --- Settings ---

    fun setDeadManSwitch(period: DmsPeriod) {
        if (screen != Screen.Home) return
        background { e ->
            DmsSetting.write(config, period)
            dms.arm(period, wallClock())
            wake.schedule(dms.deadline())
            ui(e) { dmsPeriod = period }
        }
    }

    // --- Emergency actions and lock ---

    private fun panicNow(reason: WipeReason) {
        epoch++
        clearEntry()
        val d = db
        db = null
        screen = Screen.Blank
        background { e ->
            tor.wipe(reason.notice) // A37: notices before closing the database
            d?.close()
            wipeFiles(reason)
            ui(e) { afterWipe(reason) }
        }
    }

    /**
     * Crypto wipe: keys, vault, database and the DE timer. On the background thread.
     * Step 1: wipe notices to `:tor` by reason (A37); null = no notices (interrupted setup).
     */
    // SECURITY-REVIEW: `:tor` is emptied and stopped in every wipe (the locked-state keys e…e+7),
    // except after a trigger: then `:tor` sends only the notices and ends by itself (J4, ≤ 24 h).
    private fun wipeFiles(reason: WipeReason?) {
        // Wipe step 1 (A37/J1): the armed notices go out without keys; steps 2–4 do not wait.
        val fired = tor.wipe(reason?.notice)
        // J4: a triggered `:tor` destroys its own disk state after sending or 24 h.
        CryptoWipe.wipeAll(if (fired) dirs.all else dirs.all + dirs.tor, emptyList())
        wake.schedule(null)
    }

    /** The dead man's switch destroyed the data in another component (receiver). Main thread only. */
    fun onExternalWipe() {
        clearEntry()
        if (blockers.isNotEmpty()) {
            epoch++ // the block view stays; start() sees the destroyed state once the service is gone
            return
        }
        if (awaitingDeviceAuth) {
            // The PIN prompt result is rejected by the epoch check; after that start() sees the destroyed state.
            epoch++
            return
        }
        afterWipe(WipeReason.TIMER)
    }

    private fun afterWipe(reason: WipeReason) {
        epoch++
        val d = db
        db = null
        main.removeCallbacks(refreshTask)
        main.removeCallbacks(sweepTask)
        background {
            tor.wipe()
            d?.close()
        }
        if (reason == WipeReason.DURESS) {
            // The coercer sees the same as in an ordinary unlock: the device PIN prompt.
            awaitingDeviceAuth = true
            auth.authenticate(null) {
                awaitingDeviceAuth = false
                beginSetup()
            }
        } else {
            beginSetup()
        }
    }

    /**
     * Lock: background, inactivity, screen face down, screen recording.
     * The keys and input are wiped, the database is closed, stale background results are rejected.
     */
    fun lock() {
        if (awaitingDeviceAuth) return // the system PIN prompt covers the view
        epoch++
        clearEntry()
        cancelPending()
        when (screen) {
            Screen.Home, Screen.Busy, Screen.PairMenu, Screen.Practice, Screen.PairShowWords, is Screen.PairEnterWords,
            Screen.PairConnecting, Screen.PairCompare, Screen.PairWaitingPeer, is Screen.PairFailed, is Screen.PairName, is Screen.PairPad,
            is Screen.Conversation, is Screen.Compose, is Screen.ConfirmDelete, is Screen.ConfirmRemoveContact,
            is Screen.ConfirmPadCompromised, is Screen.ConfirmCheckFailed, is Screen.ConfirmDeleteMessage,
            -> {
                val d = db
                db = null
                screen = Screen.Busy
                main.removeCallbacks(refreshTask)
                main.removeCallbacks(sweepTask)
                background { e ->
                    tor.lock() // C6: e−1 … e+7 before the database is closed
                    d?.close()
                    if (AccessFiles.isEnrolled(dirs.vault)) {
                        val digit = unlocker.panicDigit()
                        ui(e) { showLocked(digit, wrong = false) }
                    } else {
                        ui(e) { start() }
                    }
                }
            }
            is Screen.Locked -> screen = Screen.Locked(wrong = false)
            is Screen.ChoosePanicDigit, is Screen.ShowCode, is Screen.ConfirmPasscode -> {
                // An unfinished setup: the codes are wiped and it starts over.
                beginSetup()
            }
            else -> Unit
        }
    }

    /** T-02: an active accessibility service blocks use. */
    fun setAccessibilityActive(active: Boolean) = setBlocker(InputGuard.Blocker.ACCESSIBILITY, active)

    /** T-08: "Show taps" or "Pointer location" on blocks use. */
    fun setPointerOverlayActive(active: Boolean) = setBlocker(InputGuard.Blocker.POINTER_OVERLAY, active)

    // SECURITY-REVIEW: T-02/T-08. The first block locks and shows the block view; after the last one is gone
    // it starts over (lock screen). A change of the block text opens nothing.
    private fun setBlocker(kind: InputGuard.Blocker, active: Boolean) {
        val before = blockers.isNotEmpty()
        val changed = if (active) blockers.add(kind) else blockers.remove(kind)
        if (!changed) return
        if (blockers.isNotEmpty()) {
            if (!before) {
                awaitingDeviceAuth = false
                lock()
            }
            epoch++ // the lock's background result must not replace the block view
            screen = Screen.Blocked
        } else {
            start()
        }
    }

    /** T-04: an external keyboard was connected → lock. */
    fun onExternalKeyboard() {
        if (blockers.isEmpty()) lock()
    }

    private fun clearEntry() {
        entry.clear()
        entryLength = 0
        clearPairing()
        clearMessages()
    }

    private fun background(block: (Int) -> Unit) {
        val e = epoch
        worker.execute {
            try {
                block(e)
            } catch (_: GeneralSecurityException) {
                ui(e) { fail(ErrorCode.DEVICE_AUTH) }
            } catch (_: VaultException) {
                ui(e) { fail(ErrorCode.STORAGE) }
            } catch (_: CryptoException) {
                ui(e) { fail(ErrorCode.STORAGE) }
            } catch (_: IOException) {
                ui(e) { fail(ErrorCode.STORAGE) }
            }
        }
    }

    private fun fail(code: ErrorCode) {
        epoch++
        cancelPending()
        clearEntry()
        screen = Screen.Error(code)
    }

    fun retryAfterError() = start()

    private fun ui(e: Int, block: () -> Unit) = uiOr(e, onStale = {}, block)

    /** Runs only if no lock happened in between; otherwise [onStale] on the background thread. */
    private fun uiOr(e: Int, onStale: () -> Unit, block: () -> Unit) {
        main.post {
            if (e == epoch) block() else worker.execute(onStale)
        }
    }
}

/** A37/J5: wipe reason → STATUS code to the peer. A 5.2 clone sends nothing (state already reported). */
internal val WipeReason.notice: Int?
    get() = when (this) {
        WipeReason.WRONG_PASSCODE -> app.ashleaf.net.Messenger.STATUS_WIPED_PASSCODE
        WipeReason.PANIC -> app.ashleaf.net.Messenger.STATUS_WIPED_PANIC
        WipeReason.TIMER -> app.ashleaf.net.Messenger.STATUS_WIPED_TIMER
        WipeReason.DURESS -> app.ashleaf.net.Messenger.STATUS_DANGER
        WipeReason.CLONE_DETECTED -> null
    }
