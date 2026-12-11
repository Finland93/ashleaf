package app.ashleaf.net

import app.ashleaf.crypto.CryptoException
import app.ashleaf.identity.PairingException
import app.ashleaf.identity.PairingInitiator
import app.ashleaf.identity.PairingResponder
import app.ashleaf.identity.PairingSession
import app.ashleaf.identity.PendingPairing
import app.ashleaf.storage.ContactLimitException
import app.ashleaf.storage.Role
import app.ashleaf.tor.PairChannel
import app.ashleaf.tor.PairEvent

/** Pairing view state. No secrets and no safety number (read separately with [PairingFlow.safetyNumber]). */
sealed interface PairingState {
    /** A: words shown, waiting for B. B: connecting (A30/F2). */
    data object Waiting : PairingState

    /** The safety numbers are compared aloud face to face. */
    data object Compare : PairingState

    /** Own confirmation done, waiting for the peer. */
    data object WaitingPeer : PairingState

    data class Done(val contactId: Long) : PairingState

    data class Failed(val reason: Reason) : PairingState

    /** Fixed reasons (rule 19: shown to the user). */
    /** DEVICE = the peer's device failed attestation (A34). */
    enum class Reason { REJECTED, CLOSED, UNREACHABLE, AUTH, MALFORMED, STORAGE, NETWORK, DEVICE }
}

/**
 * One pairing in the main process (A30/F1–F4, review 04 sections 3–4).
 *
 * A ([Role.A]): temporary service → M1 in → M2 → M3 in → safety number → confirmation → M4 →
 * M5 in → store → channel closed. B: connection → M1 → M2 in → M3 → safety number → confirmation
 * and M4 (either first) → store → M5.
 *
 * SECURITY-REVIEW:
 * - The contact is stored only when [PendingPairing.isComplete] (no partial contact), and
 *   B stores the session before sending M5 (review 04, 2.6). Loss of M5: A30/F4.
 * - Every error, rejection, close or lock ([abort]) wipes the keys derived from the words, the prekeys,
 *   the session, the seeds, the safety number, the identity keys and the libsignal key from this object.
 * - Only [PairingException] and [CryptoException] are handled (rule 19), no general Exception.
 * - Events after a finished pairing are skipped and the messages wiped.
 */
class PairingFlow internal constructor(
    private val role: Role,
    private val session: PairingSession,
    private val port: TorPort,
    private val store: (PendingPairing, Role) -> Long,
    private val listener: (PairingState) -> Unit,
    /** Keys loaded for the duration of the pairing (identity, libsignal); wiped at the end. */
    private val wipeKeys: () -> Unit,
) {
    private var pending: PendingPairing? = null
    private var finished = false
    private var started = false

    /** A: service to Tor (the words are shown only after this, F2). B: connecting. false = failed. */
    @Synchronized
    fun start(): Boolean {
        if (finished || started) return false
        started = true
        val rc = try {
            if (role == Role.A) {
                val h = session.onionHost()
                port.pairHost(h.address, h.serviceKey, h.clientAuthPublic)
            } else {
                val c = session.onionClient()
                port.pairConnect(c.address, c.authPrivate)
            }
        } catch (e: PairingException) {
            fail(reason(e))
            return false
        } catch (_: CryptoException) {
            fail(PairingState.Reason.AUTH)
            return false
        }
        if (rc != 0) {
            fail(PairingState.Reason.NETWORK)
            return false
        }
        emit(PairingState.Waiting)
        return true
    }

    @Synchronized
    fun onEvent(e: PairEvent) {
        if (finished) {
            if (e is PairEvent.Message) e.bytes.fill(0)
            return
        }
        when (e) {
            PairEvent.Connected -> if (role == Role.B) step { send((session as PairingResponder).start()) }
            is PairEvent.Message -> try {
                step { onMessage(e.bytes) }
            } finally {
                e.bytes.fill(0)
            }
            is PairEvent.Closed -> fail(
                if (e.end == PairChannel.End.UNREACHABLE) PairingState.Reason.UNREACHABLE else PairingState.Reason.CLOSED,
                close = false,
            )
        }
    }

    private fun onMessage(m: ByteArray) {
        val p = pending
        if (role == Role.A) {
            val a = session as PairingInitiator
            when {
                p != null -> {
                    p.onPeerConfirm(m) // M5
                    if (p.isComplete) complete(p, null)
                }
                a.isWiped -> throw PairingException(PairingException.Reason.STATE)
                aStep == 0 -> {
                    send(a.onM1(m))
                    aStep = 1
                }
                else -> {
                    pending = a.onM3(m)
                    emit(PairingState.Compare)
                }
            }
        } else {
            val b = session as PairingResponder
            if (p == null) {
                val (m3, next) = b.onM2(m)
                pending = next
                send(m3)
                emit(PairingState.Compare)
            } else {
                val m5 = p.onPeerConfirm(m) // M4
                if (m5 != null) complete(p, m5)
            }
        }
    }

    private var aStep = 0

    /** The user confirmed that the safety numbers match. */
    @Synchronized
    fun confirm() {
        val p = pending ?: return
        if (finished) return
        step {
            val out = p.confirmLocal()
            when {
                role == Role.A -> {
                    send(checkNotNull(out)) // M4
                    emit(PairingState.WaitingPeer)
                }
                out != null -> complete(p, out) // B: M4 already received
                else -> emit(PairingState.WaitingPeer)
            }
        }
    }

    /** The user rejected (the safety numbers do not match). */
    @Synchronized
    fun reject() {
        if (!finished) fail(PairingState.Reason.REJECTED)
    }

    /** Lock, activity destruction or wipe: everything is wiped, no state for the view. */
    @Synchronized
    fun abort() {
        if (finished) return
        finished = true
        cleanup()
        port.pairClose()
    }

    /** The 60 digits of the safety number (a copy; the caller wipes) or null. */
    @Synchronized
    fun safetyNumber(): ByteArray? {
        val p = pending ?: return null
        if (finished || p.isWiped) return null
        return p.safetyNumber.copyOf()
    }

    /** Finished: store ([store] gives the keys to `:tor`), then B's M5. A closes the channel. */
    private fun complete(p: PendingPairing, m5: ByteArray?) {
        val id = try {
            store(p, role)
        } catch (_: app.ashleaf.storage.BlockedContactException) {
            fail(PairingState.Reason.DEVICE) // A36/5.2: blocked device or identity
            return
        } catch (_: ContactLimitException) {
            fail(PairingState.Reason.STORAGE)
            return
        }
        finished = true
        if (m5 != null) send(m5)
        cleanup()
        if (role == Role.A) port.pairClose() // B sees a clean end; later events are skipped
        listener(PairingState.Done(id))
    }

    private inline fun step(block: () -> Unit) {
        try {
            block()
        } catch (e: PairingException) {
            fail(reason(e))
        } catch (_: CryptoException) {
            fail(PairingState.Reason.AUTH)
        }
    }

    private fun send(m: ByteArray) {
        val rc = port.pairSend(m)
        if (rc != 0) throw PairingException(PairingException.Reason.STATE)
    }

    private fun reason(e: PairingException) = when (e.reason) {
        PairingException.Reason.AUTH -> PairingState.Reason.AUTH
        PairingException.Reason.ATTESTATION -> PairingState.Reason.DEVICE
        PairingException.Reason.MALFORMED, PairingException.Reason.STATE -> PairingState.Reason.MALFORMED
    }

    private fun fail(r: PairingState.Reason, close: Boolean = true) {
        if (finished) return
        finished = true
        cleanup()
        if (close) port.pairClose()
        listener(PairingState.Failed(r))
    }

    private fun emit(s: PairingState) {
        if (!finished) listener(s)
    }

    private fun cleanup() {
        pending?.abort()
        pending = null
        session.abort()
        wipeKeys()
    }
}
