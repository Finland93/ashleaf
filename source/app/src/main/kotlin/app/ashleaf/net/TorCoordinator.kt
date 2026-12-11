package app.ashleaf.net

import android.content.Context
import android.content.Intent
import app.ashleaf.crypto.SecretBuffer
import app.ashleaf.crypto.Sodium
import app.ashleaf.storage.BlockedContactException
import app.ashleaf.identity.AttestationCheck
import app.ashleaf.identity.AttestationException
import app.ashleaf.identity.AttestationFailure
import app.ashleaf.identity.DeviceBinding
import app.ashleaf.identity.IdentityKeys
import app.ashleaf.identity.PairingInitiator
import app.ashleaf.identity.PairingResponder
import app.ashleaf.identity.PendingPairing
import app.ashleaf.storage.ContactRecord
import app.ashleaf.storage.ContactState
import app.ashleaf.storage.Direction
import app.ashleaf.storage.MessageDatabase
import app.ashleaf.storage.MonotonicClock
import app.ashleaf.storage.Pad
import app.ashleaf.storage.Role
import java.security.SecureRandom
import app.ashleaf.tor.ClientKey
import app.ashleaf.tor.HostKey
import app.ashleaf.tor.PairEvent
import app.ashleaf.tor.TorHostClient
import app.ashleaf.parser.RecordParser
import app.ashleaf.tor.TorHostService

/** Control of the `:tor` process from the main process (faked in tests). Synchronous: not on the main thread. */
interface TorPort {
    /** Foreground service (A27/C5). false = the system prevented it (app not in the foreground). */
    fun start(): Boolean

    /** Identifier (pid) of the `:tor` process to detect restarts; null = not available. */
    fun instance(): Int?

    /** The keys move into ownership and are always wiped. 0 = ok. */
    fun setKeys(handle: Int, hosts: List<HostKey>, clients: List<ClientKey>): Int
    fun setNetwork(enabled: Boolean): Int
    fun register(onInbound: ((Int, ByteArray) -> Unit)?, onPair: ((PairEvent) -> Unit)? = null): Int

    // A30: pairing connection. The keys move into ownership and are always wiped.
    fun pairHost(address: String, serviceKey: SecretBuffer, clientAuthPublic: ByteArray): Int
    fun pairConnect(address: String, authPrivate: SecretBuffer): Int
    fun pairSend(message: ByteArray): Int
    fun pairClose(): Int
    fun enqueue(handle: Int, ciphertext: ByteArray): Int
    fun removeContact(handle: Int): Int

    /** Handle → ms since the last valid record (E9); null = not available. */
    fun silence(): Map<Int, Long>?

    /** A37/J1: a contact's wipe notices to `:tor` RAM (reason, NOTIFY ciphertext); an empty list disarms. */
    fun arm(handle: Int, notices: List<Pair<Int, ByteArray>>): Int

    /**
     * A37: wipe step 1. The reason's notices go out; `:tor` ends by itself after sending or
     * after 24 h and destroys Tor's disk state (J4). >= 0 = accepted; < 0 = `:tor` not running or error.
     */
    fun fire(reason: Int): Int

    /** Crypto wipe: all keys out, network closed, the service is stopped. */
    fun shutdown()

    /** The activity ends: binding released, `:tor` continues as a foreground service with the locked keys. */
    fun release()
}

/** The real `:tor` ([TorHostService]) through Binder. */
class TorHostPort(context: Context) : TorPort {
    private val app = context.applicationContext
    private val client = TorHostClient(app)

    // Binding creates the service (and starts Tor): a wipe does not bind if it has not been done already.
    @Volatile
    private var used = false

    private inline fun <T> use(block: TorHostClient.() -> T): T {
        used = true
        return client.block()
    }

    override fun start() = use { fired = false; startForeground() }
    override fun instance() = use { processInfo()?.pid }
    override fun setKeys(handle: Int, hosts: List<HostKey>, clients: List<ClientKey>) = use { setKeys(handle, hosts, clients) }
    override fun setNetwork(enabled: Boolean) = use { setNetwork(enabled) }
    override fun register(onInbound: ((Int, ByteArray) -> Unit)?, onPair: ((PairEvent) -> Unit)?) = use { register(onInbound, onPair) }
    override fun pairHost(address: String, serviceKey: SecretBuffer, clientAuthPublic: ByteArray) =
        use { pairHost(address, serviceKey, clientAuthPublic) }
    override fun pairConnect(address: String, authPrivate: SecretBuffer) = use { pairConnect(address, authPrivate) }
    override fun pairSend(message: ByteArray) = use { pairSend(message) }
    override fun pairClose() = use { pairClose() }
    override fun enqueue(handle: Int, ciphertext: ByteArray) = use { enqueue(handle, ciphertext) }
    override fun removeContact(handle: Int) = use { removeContact(handle) }
    override fun silence() = use { silence() }
    override fun arm(handle: Int, notices: List<Pair<Int, ByteArray>>) =
        use { arm(handle, notices.map { TorHostClient.Armed(it.first, it.second) }) }

    // SECURITY-REVIEW: a wipe does not start a new `:tor` (it would start Tor); only for a running one.
    override fun fire(reason: Int): Int {
        if (fired) return 0
        if (!used && !torRunning(app)) return -1
        return use { fire(reason) }.also { if (it >= 0) fired = true }
    }

    // SECURITY-REVIEW: after a wipe `:tor` must hold no contact keys and no network;
    // stopping destroys the service, whose onDestroy wipes everything also if the previous calls failed.
    override fun shutdown() {
        // A37/J4: a triggered `:tor` ends by itself (sending or 24 h); stopping would discard the notices.
        if (fired) {
            release()
            return
        }
        if (used) {
            client.register(null)
            client.wipeAll()
            client.setNetwork(false)
            client.close()
            used = false
        }
        stop(app)
    }

    override fun release() {
        client.close()
        used = false
    }

    companion object {
        /** A37: triggered in this process (shared by the activity and the dead man's switch receiver). */
        @Volatile
        var fired = false
            private set

        /** The `:tor` process is running (the app sees its own processes). */
        fun torRunning(context: Context): Boolean {
            val am = context.getSystemService(android.app.ActivityManager::class.java) ?: return false
            return am.runningAppProcesses.orEmpty().any { it.processName == context.packageName + ":tor" }
        }

        /** Stops `:tor` without binding to it (dead man's switch receiver). */
        fun stop(context: Context) {
            context.stopService(Intent(context, TorHostService::class.java))
        }
    }
}

/**
 * Lock, unlock and network (A27/C5–C6, A29/E2, E8, E9).
 *
 * Unlock ([open]): `:tor` foreground → keys e−1 … e+1 for every contact → network on →
 * arrivals registration (empties the `:tor` RAM buffer) → unacknowledged ones go out again.
 * While unlocked [refresh] every 30 min: keys again; if `:tor` restarted, everything from the start.
 * Lock ([lock]): keys e−1 … e+7 (C6), registration off, the database is forgotten; the network stays on,
 * so cover traffic continues and messages arrive in `:tor` RAM.
 *
 * SECURITY-REVIEW:
 * - All database use under one lock, and the order is always coordinator → [Messenger]
 *   (no lock cross-waiting). An arrival coming late after locking is wiped without touching the database.
 * - The database is closed only after [lock] or [wipe] (AccessController, same thread).
 * - The handle is a local number; the contact id never goes to `:tor`.
 * - [wipe]: `:tor` is emptied and stopped (earlier, the 8-day keys given when locked
 *   kept serving after the crypto wipe).
 */
class TorCoordinator(
    private val port: TorPort,
    private val clock: () -> Long,
    /** Result of receiving (hand to the views; a rejection is shown to the user, rule 19). On a Binder thread. */
    onInbound: (Long, Inbound) -> Unit = { _, _ -> },
    /** The public key of the own K_dev (A32: fpid of signed messages). */
    private val ownDevice: () -> ByteArray = { throw IllegalStateException("device binding missing") },
    /**
     * Verification of the peer's K_dev chain in pairing (A34). The default always rejects
     * (fail-closed): the app gives `AttestationChecks.create`.
     */
    // SECURITY-REVIEW: the default never accepts; there is no bypass.
    private val attestation: AttestationCheck = AttestationCheck { _, _, _, _ -> throw AttestationException(AttestationFailure.PARSE) },
    /** A36: the own K_dev and the handshake attestation key (Keystore). The default does not work (fail-closed). */
    private val deviceKeys: DeviceKeys = DeviceKeys.None,
) {
    /** Set by the views (AccessController); on a Binder thread. */
    @Volatile
    var onInbound: (Long, Inbound) -> Unit = onInbound
    companion object {
        const val REFRESH_MS = 30 * 60_000L
        /** A36: after a 5.2 deletion the handle stays in `:tor` at most 24 h, so STATUS 0x08 has time to go out. */
        const val RETIRE_MS = 24L * 60 * 60 * 1000
    }

    private val lock = Any()
    private var db: MessageDatabase? = null
    private var messenger: Messenger? = null
    private var mono: MonotonicClock? = null
    private var instance: Int? = null

    /** A36: handles of 5.2-deleted ones → deletion time (wall clock). Only in memory; a restart deletes at once. */
    private val retired = HashMap<Int, Long>()

    /** Outgoing to the `:tor` queue with the contact's handle. Called only from [Messenger] (lock already held). */
    val outbound = Outbound { contactId, ct -> enqueue(contactId, ct) }

    /** Unlock: [db] stays in the coordinator's use until [lock] or [wipe]. */
    fun open(db: MessageDatabase): Boolean = synchronized(lock) {
        this.db = db
        // SECURITY-REVIEW: retention times with the monotonic clock (E4): moving the clock backwards does not extend them.
        val m = MonotonicClock(db, clock)
        mono = m
        messenger = Messenger(db, outbound, m::now, ownDevice = ownDevice, attestation = attestation, deviceKeys = deviceKeys)
        fired = false
        instance = null
        db.deleteExpired(m.now()) // unlock
        refreshLocked(db)
    }

    /** Regularly while unlocked: new epochs and recovery from a `:tor` restart. */
    fun refresh(): Boolean = synchronized(lock) {
        val d = db ?: return false
        refreshLocked(d)
    }

    /** Message pipeline for the views; null = locked. The lock is held for the duration of [block]. */
    fun <T> withMessenger(block: (Messenger) -> T): T? = synchronized(lock) { messenger?.let(block) }

    /** Database reads of the views; null when locked. The block must not keep a reference to the database. */
    fun <T> withDb(block: (MessageDatabase) -> T): T? = synchronized(lock) { db?.let(block) }

    /** Like [withDb], and the message time from the monotonic clock (E4). */
    fun <T> withDbAt(block: (MessageDatabase, Long) -> T): T? = synchronized(lock) {
        val d = db ?: return null
        val m = mono ?: return null
        block(d, m.now())
    }

    /** A36/G6: due handshakes (every minute while unlocked). 0 when locked. */
    fun handshakes(): Int = try {
        withMessenger { it.runDueHandshakes() } ?: 0
    } catch (_: IllegalStateException) {
        0 // session or identity missing: retried on the next round
    } catch (_: app.ashleaf.crypto.CryptoException) {
        0
    }

    /** Deleting expired ones (on unlock and every minute while unlocked). 0 when locked. */
    fun sweep(): Int = withDbAt { d, now -> d.deleteExpired(now) } ?: 0

    private fun refreshLocked(d: MessageDatabase): Boolean {
        val handles = d.torHandles()
        val restarted = instance == null || port.instance() != instance
        if (restarted) port.start()
        var ok = giveKeys(d, handles, locked = false)
        // Ones deleted from the database (e.g. the previous session crashed before deletion) out of `:tor` too.
        // A36: retired ones (5.2) stay until STATUS 0x08 has had time to go out (≤ 24 h).
        val now = clock()
        retired.entries.removeAll { (h, until) -> (now >= until || now < until - RETIRE_MS).also { if (it) port.removeContact(h) } }
        port.silence()?.keys?.filter { it !in handles.values && it !in retired }?.forEach { port.removeContact(it) }
        if (restarted) {
            ok = port.setNetwork(true) == 0 && ok
            ok = port.register(::inbound, ::pairEvent) == 0 && ok
            instance = if (ok) port.instance() else null
            val m = checkNotNull(messenger)
            for (id in handles.keys) m.resendPending(id)
            ok = armNotices(handles) && ok
        }
        return ok
    }

    private fun giveKeys(d: MessageDatabase, handles: Map<Long, Int>, locked: Boolean): Boolean {
        var ok = true
        for ((id, handle) in handles) {
            val c = d.loadContact(id) ?: continue
            val keys = try {
                KeySchedule.build(c.ownConnSeed, c.peerConnSeed, c.role, clock(), locked)
            } finally {
                c.wipe()
            }
            if (port.setKeys(handle, keys.hosts, keys.clients) != 0) ok = false
        }
        return ok
    }

    /** Lock (C6). Interrupts pairing (A30/F3). Called before the database is closed. */
    fun lock() {
        abortPairing()
        synchronized(lock) {
            val d = db ?: return
            giveKeys(d, d.torHandles(), locked = true)
            port.register(null)
            db = null
            messenger = null
            mono = null
        }
    }

    // A37: triggered in this coordinator; later wipe calls do not touch `:tor`.
    private var fired = false

    /**
     * Crypto wipe, panic, duress, dead man's switch. Called before the database is closed.
     * [reason] = STATUS code 0x02–0x05 (A37): the armed notices go out, and `:tor` ends by itself
     * (J4). Returns true if `:tor` accepted the trigger: then Tor's disk state is not destroyed here.
     */
    // SECURITY-REVIEW: the trigger needs no keys; without a trigger `:tor` is emptied and stopped.
    fun wipe(reason: Int? = null): Boolean {
        abortPairing()
        synchronized(lock) {
            db = null
            messenger = null
            mono = null
            instance = null
            if (fired) return true
            if (reason != null && port.fire(reason) >= 0) {
                fired = true
                port.release()
                return true
            }
            port.register(null)
            port.shutdown()
            return false
        }
    }
    /** A25: the user acknowledged the warning. */
    fun dismissReport(id: Long): Boolean = synchronized(lock) {
        val d = db ?: return false
        d.setReported(id, false)
        true
    }


    /** A37/J5, A25: the user deleted a revoked or reported contact; keys and notices out of `:tor` too. */
    fun removeFlaggedContact(id: Long): Boolean = synchronized(lock) {
        val d = db ?: return false
        val c = d.loadContact(id) ?: return false
        c.wipe()
        if (c.state != ContactState.REVOKED && !d.isReported(id)) return false
        val handle = d.torHandle(id)
        d.deleteContact(id)
        handle?.let { port.removeContact(it) }
        true
    }

    /** A37/J1: the contacts' notices to `:tor` (unlock, `:tor` restart, new contact). */
    private fun armNotices(handles: Map<Long, Int>): Boolean {
        val m = messenger ?: return false
        var ok = true
        for ((id, handle) in handles) {
            val n = try {
                m.notices(id) ?: emptyList()
            } catch (_: IllegalStateException) {
                ok = false
                continue
            } catch (_: app.ashleaf.crypto.CryptoException) {
                ok = false
                continue
            }
            if (port.arm(handle, n) != 0) ok = false
        }
        return ok
    }

    // --- A30: pairing ---

    private var pairing: PairingFlow? = null

    /**
     * A new pairing (replaces and interrupts the previous one). [entropy] = the 256 bits of 24 words, taken into ownership.
     * The identity and libsignal key are loaded from the database for the pairing and wiped at its end.
     * SECURITY-REVIEW: the lock order is always coordinator → pairing, never the other way under a lock.
     */
    fun beginPairing(
        role: Role,
        entropy: SecretBuffer,
        binding: DeviceBinding,
        random: SecureRandom,
        listener: (PairingState) -> Unit,
    ): PairingFlow {
        abortPairing()
        synchronized(lock) {
            val d = db
            if (d == null) {
                entropy.wipe()
                throw IllegalStateException("locked")
            }
            val seeds = d.loadIdentity()
            val signal = d.loadSignalIdentity()
            if (seeds == null || signal == null) {
                entropy.wipe()
                seeds?.wipe()
                signal?.wipe()
                throw IllegalStateException("identity missing")
            }
            val identity = IdentityKeys(seeds.ed, seeds.ml)
            val session = if (role == Role.A) {
                PairingInitiator(identity, binding, signal, entropy, random, clock, attestation)
            } else {
                PairingResponder(identity, binding, signal, entropy, random, clock, attestation)
            }
            val flow = PairingFlow(role, session, port, ::savePaired, listener) {
                identity.wipe()
                signal.wipe()
            }
            pairing = flow
            return flow
        }
    }

    /** E6/F6: the pseudonym of a paired contact. [name] is always wiped. Not stored when locked. */
    fun setPseudonym(contactId: Long, name: SecretBuffer): Unit = synchronized(lock) {
        val d = db
        if (d == null) name.wipe() else d.setPseudonym(contactId, name)
    }

    /** F5: outgoing and incoming pad. Not stored when locked. */
    fun setPads(contactId: Long, outgoing: Pad, incoming: Pad): Unit = synchronized(lock) {
        val d = db ?: return
        val now = mono?.now() ?: return
        d.setPad(contactId, Direction.SENT, outgoing, now)
        d.setPad(contactId, Direction.RECEIVED, incoming, now)
    }

    /** A39/L4: new pads recorded face to face; false = identifier used before or contact gone. */
    fun replacePads(contactId: Long, outgoing: Pad, incoming: Pad): Boolean = synchronized(lock) {
        val d = db ?: return false
        d.loadContact(contactId)?.wipe() ?: return false
        d.replacePads(contactId, outgoing, incoming, mono?.now() ?: return false)
    }

    /** Lock or view closing: the pairing is interrupted and wiped. */
    fun abortPairing() {
        val f = synchronized(lock) { pairing.also { pairing = null } }
        f?.abort()
    }

    /** A finished pairing to the database and the new contact's keys to `:tor` at once (A30/F1). */
    private fun savePaired(p: PendingPairing, role: Role): Long = synchronized(lock) {
        val d = checkNotNull(db) { "locked" }
        val peer = p.peer
        // A36: a blocked K_dev or identity does not get back in (new device = new identity).
        val blocked = listOf(Sodium.sha256(peer.kdevPublic), Sodium.sha256(peer.edPublic + peer.mlPublic))
        if (d.isBlocked(blocked)) throw BlockedContactException()
        val id = d.insertPairedContact(
            ContactRecord(ContactState.ACTIVE, peer.edPublic, peer.mlPublic, peer.kdevPublic, peer.chain, p.ownConnSeed, peer.connSeed, role),
            peer.signalIdentity, p.session,
            sendCounter = if (role == Role.A) 1 else 2,
            recvCounter = if (role == Role.A) 2 else 1,
        )
        d.torHandle(id)?.let { h ->
            // A new contact with the same handle: the retired one's queue and keys out first.
            if (retired.remove(h) != null) port.removeContact(h)
            giveKeys(d, mapOf(id to h), locked = false)
            armNotices(mapOf(id to h))
        }
        id
    }

    private fun pairEvent(e: PairEvent) {
        val f = synchronized(lock) { pairing }
        if (f == null) {
            if (e is PairEvent.Message) e.bytes.fill(0)
            return
        }
        f.onEvent(e)
    }

    /** The activity is destroyed: the locked state stays in `:tor`, binding released. */
    fun detach() {
        lock() // also interrupts pairing; not under the coordinator lock (lock order)
        synchronized(lock) {
            instance = null
            port.release()
        }
    }

    /** E9: contact → hours, when the silence ≥ [thresholdMs]. Only when unlocked. */
    fun silence(thresholdMs: Long = Silence.DEFAULT_THRESHOLD_MS): Map<Long, Int> = synchronized(lock) {
        val d = db ?: return emptyMap()
        val ages = port.silence() ?: return emptyMap()
        buildMap {
            for ((id, handle) in d.torHandles()) {
                val age = ages[handle] ?: continue
                Silence.hours(age, thresholdMs)?.let { put(id, it) }
            }
        }
    }

    private fun enqueue(contactId: Long, ct: ByteArray): Boolean = synchronized(lock) {
        val handle = db?.torHandle(contactId) ?: return false
        port.enqueue(handle, ct) == 0
    }

    /** From `:tor` (Binder thread). The ciphertext is always wiped. */
    private fun inbound(handle: Int, ct: ByteArray) {
        try {
            val result = synchronized(lock) {
                val d = db ?: return
                val m = messenger ?: return
                val id = d.contactForHandle(handle) ?: return
                // A37/J2: NOTIFY comes as a whole record (1 156 B); a SIGNAL ciphertext is always shorter.
                val r = if (ct.size == RecordParser.SIZE) m.receiveNotify(id, ct) else m.receive(id, ct)
                // Revoked or deleted: no more notices for this contact.
                if (r is Inbound.Revoked || r is Inbound.ContactRemoved) port.arm(handle, emptyList())
                // A36/5.2: the database is already emptied; the handle stays in `:tor` only for the queue to go out.
                if (r is Inbound.ContactRemoved) retired[handle] = clock() + RETIRE_MS
                id to r
            }
            onInbound(result.first, result.second)
        } finally {
            ct.fill(0)
        }
    }
}
