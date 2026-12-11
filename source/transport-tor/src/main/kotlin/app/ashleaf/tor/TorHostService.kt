package app.ashleaf.tor

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Binder
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.Parcel
import android.os.ParcelFileDescriptor
import android.os.Process
import android.os.RemoteException
import android.os.SystemClock
import app.ashleaf.crypto.SecretBuffer
import app.ashleaf.parser.IsolatedParser
import app.ashleaf.parser.PairingParser
import app.ashleaf.parser.RecordParser
import java.io.File
import java.io.IOException
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

/** Binder protocol between the main process and the `:tor` process (same app, not exported). */
internal object TorHostProtocol {
    const val DESCRIPTOR = "app.ashleaf.tor.host.v1"
    const val TX_INFO = IBinder.FIRST_CALL_TRANSACTION
    const val TX_SET_KEYS = IBinder.FIRST_CALL_TRANSACTION + 1
    const val TX_REMOVE = IBinder.FIRST_CALL_TRANSACTION + 2
    const val TX_WIPE = IBinder.FIRST_CALL_TRANSACTION + 3
    const val TX_STATUS = IBinder.FIRST_CALL_TRANSACTION + 4
    const val TX_ENQUEUE = IBinder.FIRST_CALL_TRANSACTION + 5
    const val TX_REGISTER = IBinder.FIRST_CALL_TRANSACTION + 6
    const val TX_NETWORK = IBinder.FIRST_CALL_TRANSACTION + 7

    /** A29/E9: milliseconds since the last valid record, per handle. */
    const val TX_SILENCE = IBinder.FIRST_CALL_TRANSACTION + 8

    // A30: temporary pairing address (A) and the connection to it (B); one pairing at a time.
    const val TX_PAIR_HOST = IBinder.FIRST_CALL_TRANSACTION + 9
    const val TX_PAIR_CONNECT = IBinder.FIRST_CALL_TRANSACTION + 10
    const val TX_PAIR_SEND = IBinder.FIRST_CALL_TRANSACTION + 11
    const val TX_PAIR_CLOSE = IBinder.FIRST_CALL_TRANSACTION + 12

    // A37/J1: wipe notifications are armed in RAM on unlock and triggered in a wipe by reason.
    const val TX_ARM = IBinder.FIRST_CALL_TRANSACTION + 13
    const val TX_FIRE = IBinder.FIRST_CALL_TRANSACTION + 14

    const val OK = 0
    const val ERR_INPUT = -1
    const val ERR_TOR = -2
    const val ERR_FULL = -3
    const val ERR_BUSY = -4

    /** Callback for arrivals to the main process (oneway). */
    const val INBOUND_DESCRIPTOR = "app.ashleaf.tor.inbound.v1"
    const val TX_INBOUND = IBinder.FIRST_CALL_TRANSACTION

    /** Pairing event (oneway): kind, then the message or the end reason. */
    const val TX_PAIR_EVENT = IBinder.FIRST_CALL_TRANSACTION + 1
    const val PAIR_CONNECTED = 1
    const val PAIR_MESSAGE = 2
    const val PAIR_CLOSED = 3
}

/**
 * The Tor service in its own `:tor` process (A1, A27). Holds only Tor, the control connection,
 * epoch keys and libsignal-encrypted records; no identity, session or storage keys.
 *
 * SECURITY-REVIEW:
 * - `exported=false` and every call checks that the caller is the same app (UID); the
 *   registered callback also checks the caller UID on its own side.
 * - If Tor stops, the whole `:tor` process is ended: the main process restarts it and
 *   gives the keys again (Tor can run only once per process).
 * - The Parcel's own buffer holds a key for a moment; it cannot be wiped (residual).
 * - Arrivals are parsed in the isolated process (rule 14) and kept only in RAM
 *   ([InboundBuffer]) while the main process is not registered.
 * - Foreground service (specialUse) and the notification "Running": [onStartCommand].
 */
class TorHostService : Service() {

    companion object {
        private const val POOL = 8
        private const val NOTIFICATION_ID = 1
        private const val CHANNEL = "status"
        private const val MESSAGE_CHANNEL = "messages"

        /** E7: "New message" (same id, replaces the previous one). */
        const val MESSAGE_NOTIFICATION_ID = 2

        /** A37/J4: notifications are kept at most 24 h. */
        const val FIRE_TTL_MS = 24L * 60 * 60 * 1000
        private const val FIRE_CHECK_MS = 30_000L
        private const val FINISH_FALLBACK_MS = 60_000L
        private const val FIRED_MARKER = "fired"
        private const val ARM_MAX = 32

        /** STATUS 0x02 wrong attempts, 0x03 panic, 0x04 timer, 0x05 duress (A37/J5). */
        val WIPE_REASONS = 0x02..0x05
    }

    private lateinit var base: String
    private lateinit var control: ControlClient
    private lateinit var core: TorHostCore
    private lateinit var links: LinkManager
    private lateinit var network: TorNetwork
    private lateinit var thread: HandlerThread
    private lateinit var handler: Handler
    private lateinit var pool: ThreadPoolExecutor
    private val listeners = HashMap<Int, InboundListener>()
    private val buffer = InboundBuffer(clock = SystemClock::elapsedRealtime)

    // A29/E9: time of the last valid record (elapsedRealtime) per handle. Only in RAM, never on disk;
    // a new contact or a restarted `:tor` counts the silence from the time it was added.
    private val lastSeen = HashMap<Int, Long>()
    private var callback: IBinder? = null
    private val callbackDeath = IBinder.DeathRecipient { setCallback(null) }

    private val syncTask = Runnable { syncAndReschedule() }
    private val linkTask = Runnable { tickLinks() }

    override fun onCreate() {
        super.onCreate()
        if (PairingParser.backend == null) PairingParser.backend = IsolatedParser(applicationContext)
        base = File(noBackupFilesDir, "t").apply { mkdirs() }.absolutePath
        // A33/D7: in the debug build extra test network arguments, if a test gave them; always empty in release.
        // A37/J4: the previous trigger was left unfinished (the process died): Tor's disk state is destroyed before start.
        if (File(base, FIRED_MARKER).exists()) {
            TorDir.shred(File(base))
            File(base).mkdirs()
        }
        val pfd = TorRuntime.start(TorArgs.build(base) + TestnetHook.torArgs(this)) {
            if (finishing) TorDir.shred(File(base))
            Process.killProcess(Process.myPid())
        }
        control = ControlClient(
            ParcelFileDescriptor.AutoCloseInputStream(pfd.dup()),
            ParcelFileDescriptor.AutoCloseOutputStream(pfd),
        )
        core = TorHostCore(control, { TorArgs.serviceSocket(base, it) }, System::currentTimeMillis)
        pool = ThreadPoolExecutor(POOL, POOL, 30, TimeUnit.SECONDS, LinkedBlockingQueue()).apply { allowCoreThreadTimeOut(true) }
        network = TorNetwork(control, IptTransports(File(base, "p").apply { mkdirs() }.absolutePath), TestnetHook.bridges(this) ?: Bridges.ALL)
        links = LinkManager(CoverScheduler(clock = SystemClock::elapsedRealtime), SocksConnector("$base/s"), pool, SystemClock::elapsedRealtime)
        thread = HandlerThread("torhost").apply { start() }
        handler = Handler(thread.looper)
    }

    /** Schedule to the next key change; at least once a minute (clock changes). */
    private fun syncAndReschedule() {
        core.sync()
        for (h in core.handles()) links.setAddresses(h, core.activeClientAddresses(h))
        handler.removeCallbacks(syncTask)
        val wait = (core.nextChange() - System.currentTimeMillis()).coerceIn(1_000L, 60_000L)
        handler.postDelayed(syncTask, wait)
        handler.post(linkTask)
    }

    /** Cover traffic slots and connection attempts. Wake-up at the latest in a minute. */
    private fun tickLinks() {
        links.tick()
        handler.removeCallbacks(linkTask)
        val wait = (links.nextWake() - SystemClock.elapsedRealtime()).coerceIn(50L, 60_000L)
        handler.postDelayed(linkTask, wait)
    }

    private val binder = object : Binder() {
        override fun onTransact(code: Int, data: Parcel, reply: Parcel?, flags: Int): Boolean {
            if (code !in TorHostProtocol.TX_INFO..TorHostProtocol.TX_FIRE) {
                return super.onTransact(code, data, reply, flags)
            }
            if (Binder.getCallingUid() != applicationInfo.uid || reply == null) return false
            data.enforceInterface(TorHostProtocol.DESCRIPTOR)
            // A37/J4: after a trigger only the state; everything else is rejected until the service has ended.
            if (firedUntil != 0L && code != TorHostProtocol.TX_INFO && code != TorHostProtocol.TX_STATUS) {
                reply.writeInt(TorHostProtocol.ERR_BUSY)
                return true
            }
            when (code) {
                TorHostProtocol.TX_INFO -> {
                    reply.writeInt(if (Process.isIsolated()) 1 else 0)
                    reply.writeInt(Process.myPid())
                    reply.writeInt(Process.myUid())
                }
                TorHostProtocol.TX_SET_KEYS -> reply.writeInt(setKeys(data))
                TorHostProtocol.TX_REMOVE -> {
                    removeContact(data.readInt())
                    reply.writeInt(TorHostProtocol.OK)
                }
                TorHostProtocol.TX_WIPE -> {
                    wipeAll()
                    reply.writeInt(TorHostProtocol.OK)
                }
                TorHostProtocol.TX_ENQUEUE -> reply.writeInt(enqueue(data))
                TorHostProtocol.TX_ARM -> reply.writeInt(arm(data))
                TorHostProtocol.TX_FIRE -> reply.writeInt(fire(data.readInt()))
                TorHostProtocol.TX_NETWORK -> reply.writeInt(setNetwork(data.readInt() == 1))
                TorHostProtocol.TX_SILENCE -> writeSilence(reply)
                TorHostProtocol.TX_PAIR_HOST -> reply.writeInt(pairHost(data))
                TorHostProtocol.TX_PAIR_CONNECT -> reply.writeInt(pairConnect(data))
                TorHostProtocol.TX_PAIR_SEND -> reply.writeInt(pairSend(data))
                TorHostProtocol.TX_PAIR_CLOSE -> {
                    pairClose()
                    reply.writeInt(TorHostProtocol.OK)
                }
                TorHostProtocol.TX_REGISTER -> {
                    setCallback(data.readStrongBinder())
                    reply.writeInt(TorHostProtocol.OK)
                }
                else -> {
                    reply.writeInt(core.contacts)
                    reply.writeInt(core.activeServices)
                    reply.writeInt(core.activeClientAuths)
                    reply.writeInt(core.lastFailures)
                }
            }
            return true
        }
    }

    private fun setKeys(data: Parcel): Int {
        val hosts = mutableListOf<HostKey>()
        val clients = mutableListOf<ClientKey>()
        var transferred = false
        val handle: Int
        try {
            handle = data.readInt()
            val nh = data.readInt()
            if (nh !in 0..TorHostCore.MAX_KEYS) return TorHostProtocol.ERR_INPUT
            repeat(nh) {
                val address = data.readString() ?: return TorHostProtocol.ERR_INPUT
                val key = SecretBuffer.takeOwnership(data.createByteArray() ?: return TorHostProtocol.ERR_INPUT)
                val pub = data.createByteArray()
                if (pub == null) {
                    key.wipe()
                    return TorHostProtocol.ERR_INPUT
                }
                hosts += HostKey(address, key, pub, data.readLong(), data.readLong())
            }
            val nc = data.readInt()
            if (nc !in 0..TorHostCore.MAX_KEYS) return TorHostProtocol.ERR_INPUT
            repeat(nc) {
                val address = data.readString() ?: return TorHostProtocol.ERR_INPUT
                val key = SecretBuffer.takeOwnership(data.createByteArray() ?: return TorHostProtocol.ERR_INPUT)
                clients += ClientKey(address, key, data.readLong(), data.readLong())
            }
            // setKeys takes ownership of the keys also on error (and wipes them itself then).
            transferred = true
            core.setKeys(handle, hosts.toList(), clients.toList())
        } catch (_: IllegalArgumentException) {
            // TorHostCore has already wiped the keys.
            return TorHostProtocol.ERR_INPUT
        } finally {
            // SECURITY-REVIEW: on error paths (return before setKeys) the keys did not move to the core.
            if (!transferred) hosts.forEach { it.serviceKey.wipe() }
            if (!transferred) clients.forEach { it.authPrivate.wipe() }
        }
        val failures = core.lastFailures
        if (!openListener(handle)) return TorHostProtocol.ERR_TOR
        links.add(handle)
        handler.post(syncTask)
        return if (failures == 0) TorHostProtocol.OK else TorHostProtocol.ERR_TOR
    }

    /**
     * Network on (only with bridges) or off. SECURITY-REVIEW: an error leaves the network closed (TorNetwork).
     * The caller is the main process, which decides when the network is opened.
     */
    private fun setNetwork(enable: Boolean): Int = try {
        if (enable) network.enable() else network.disable()
        TorHostProtocol.OK
    } catch (_: ControlException) {
        TorHostProtocol.ERR_TOR
    } catch (_: TransportException) {
        TorHostProtocol.ERR_TOR
    }

    @Synchronized
    private fun openListener(handle: Int): Boolean {
        if (handle in listeners) return true
        return try {
            listeners[handle] = InboundListener(TorArgs.serviceSocket(base, handle), handle, ::markSeen, ::deliver)
            lastSeen[handle] = SystemClock.elapsedRealtime()
            true
        } catch (_: IOException) {
            false
        }
    }

    /** From the listener thread: only for an existing handle (a deleted one does not come back to life). */
    @Synchronized
    private fun markSeen(handle: Int) {
        if (handle in listeners) lastSeen[handle] = SystemClock.elapsedRealtime()
    }

    /**
     * A29/E9: count, then (handle, ms since the last record). The main process shows "No contact for X hours".
     * SECURITY-REVIEW: only callers from the same app (onTransact); no timestamps, only the age.
     */
    @Synchronized
    private fun writeSilence(reply: Parcel) {
        val now = SystemClock.elapsedRealtime()
        reply.writeInt(lastSeen.size)
        for ((h, at) in lastSeen) {
            reply.writeInt(h)
            reply.writeLong((now - at).coerceAtLeast(0))
        }
    }

    /** The main process's SIGNAL ciphertext to the queue (the record is built here; the caller's formatting is not trusted). */
    // --- A37: wipe notices (review 07) ---

    // Handle → (reason STATUS 0x02–0x05, finished NOTIFY record). Only in RAM (J1, E9).
    private val armed = HashMap<Int, List<Pair<Int, ByteArray>>>()

    // 0 = not triggered; otherwise the elapsedRealtime deadline (J4).
    @Volatile
    private var firedUntil = 0L

    @Volatile
    private var finishing = false

    private val fireCheck = Runnable { checkFired() }

    /**
     * Replaces the armed notifications of one contact: handle, `n`, then n × (reason, NOTIFY ciphertext 1 064 bytes).
     * One contact at a time, so the Binder transaction stays small (at most [ARM_MAX] × 1 064 bytes).
     * SECURITY-REVIEW: the length is checked ([RecordParser.notify]); old ones are wiped; never to disk.
     */
    @Synchronized
    private fun arm(data: Parcel): Int {
        val handle = data.readInt()
        val n = data.readInt()
        if (handle !in core.handles() || n !in 0..ARM_MAX) return TorHostProtocol.ERR_INPUT
        val next = ArrayList<Pair<Int, ByteArray>>(n)
        var ok = true
        repeat(n) {
            val reason = data.readInt()
            val ct = data.createByteArray()
            if (!ok || ct == null || reason !in WIPE_REASONS || ct.size != RecordParser.NOTIFY_LEN) {
                ok = false
            } else {
                next += reason to RecordParser.notify(ct)
            }
            ct?.fill(0)
        }
        if (!ok) {
            next.forEach { it.second.fill(0) }
            return TorHostProtocol.ERR_INPUT
        }
        armed.remove(handle)?.forEach { it.second.fill(0) }
        armed[handle] = next
        return TorHostProtocol.OK
    }

    private fun clearArmed() {
        armed.values.forEach { l -> l.forEach { it.second.fill(0) } }
        armed.clear()
    }

    /**
     * Wipe in the main process (crypto wipe step 1): the reason's notifications to the queue, everything else out.
     * Returns the number queued. A repeated call does nothing (ERR_BUSY in the binder).
     *
     * SECURITY-REVIEW: arrivals and pairing are closed, the buffer and the callback are cleared; the ordinary queues
     * are emptied; the marker [FIRED_MARKER] ensures the disk state is destroyed if the process dies midway.
     */
    @Synchronized
    private fun fire(reason: Int): Int {
        if (reason !in WIPE_REASONS) return TorHostProtocol.ERR_INPUT
        firedUntil = SystemClock.elapsedRealtime() + FIRE_TTL_MS
        try {
            File(base, FIRED_MARKER).writeBytes(ByteArray(0))
        } catch (_: IOException) {
            // The marker is a safeguard; ending destroys the folder anyway.
        }
        pairClose()
        listeners.values.forEach { it.close() }
        listeners.clear()
        lastSeen.clear()
        buffer.wipe()
        setCallback(null)
        links.clearQueues()
        var queued = 0
        for ((handle, list) in armed) for ((r, record) in list) {
            // Records of the other reasons are wiped; queued ones are wiped by sending or expiry.
            if (r != reason || !links.enqueue(handle, record)) record.fill(0) else queued++
        }
        armed.clear()
        handler.post(fireCheck)
        return queued
    }

    /** J4: ending when everything is sent or 24 h has passed. Handler thread. */
    private fun checkFired() {
        if (finishing) return
        if (links.drained() || SystemClock.elapsedRealtime() >= firedUntil) {
            finish()
        } else {
            handler.postDelayed(fireCheck, FIRE_CHECK_MS)
        }
    }

    // SECURITY-REVIEW: Tor is stopped before destroying the disk state (Tor writes its state when exiting);
    // onExit destroys the folder and ends the process; as a fallback the same in a minute.
    private fun finish() {
        finishing = true
        handler.removeCallbacks(syncTask)
        handler.removeCallbacks(linkTask)
        synchronized(this) { wipeAll() }
        setNetwork(false)
        stopForeground(STOP_FOREGROUND_REMOVE)
        handler.postDelayed({
            TorDir.shred(File(base))
            Process.killProcess(Process.myPid())
        }, FINISH_FALLBACK_MS)
        try {
            control.shutdown()
        } catch (_: java.io.IOException) {
            TorDir.shred(File(base))
            Process.killProcess(Process.myPid())
        }
    }

    private fun enqueue(data: Parcel): Int {
        val handle = data.readInt()
        val ct = data.createByteArray() ?: return TorHostProtocol.ERR_INPUT
        try {
            if (ct.size !in 1..RecordParser.CIPHERTEXT_MAX) return TorHostProtocol.ERR_INPUT
            val record = RecordParser.signal(ct)
            if (links.enqueue(handle, record)) return TorHostProtocol.OK
            record.fill(0)
            return if (handle in core.handles()) TorHostProtocol.ERR_FULL else TorHostProtocol.ERR_INPUT
        } finally {
            ct.fill(0)
        }
    }

    @Synchronized
    private fun setCallback(b: IBinder?) {
        callback?.let {
            try {
                it.unlinkToDeath(callbackDeath, 0)
            } catch (_: NoSuchElementException) {
                // Not linked.
            }
        }
        callback = null
        if (b == null) return
        try {
            b.linkToDeath(callbackDeath, 0)
        } catch (_: RemoteException) {
            return
        }
        callback = b
        for ((h, ct) in buffer.drain()) deliver(h, ct)
    }

    /** An arrived ciphertext to the main process or the RAM buffer. The copy is wiped after sending. */
    @Synchronized
    private fun deliver(handle: Int, ct: ByteArray) {
        if (handle !in listeners) {
            ct.fill(0)
            return
        }
        notifyNewMessage()
        val cb = callback
        if (cb != null && send(cb, handle, ct)) {
            ct.fill(0)
            return
        }
        if (!buffer.add(handle, ct)) ct.fill(0)
    }

    private fun send(cb: IBinder, handle: Int, ct: ByteArray): Boolean {
        val p = Parcel.obtain()
        return try {
            p.writeInterfaceToken(TorHostProtocol.INBOUND_DESCRIPTOR)
            p.writeInt(handle)
            p.writeByteArray(ct)
            cb.transact(TorHostProtocol.TX_INBOUND, p, null, IBinder.FLAG_ONEWAY)
        } catch (_: RemoteException) {
            false
        } finally {
            p.recycle()
        }
    }

    @Synchronized
    private fun removeContact(handle: Int) {
        armed.remove(handle)?.forEach { it.second.fill(0) }
        core.removeContact(handle)
        links.remove(handle)
        listeners.remove(handle)?.close()
        lastSeen.remove(handle)
        buffer.remove(handle)
    }

    // --- A30: pairing ---

    private var pair: PairChannel? = null
    private var pairListener: PairHostListener? = null
    private var pairOnion: String? = null
    private var pairAuth: String? = null
    private val pairTimeout = Runnable { pairClose() }

    /**
     * A: temporary service from `PairingKeys` (review 06 section 5). The listener first, then
     * ADD_ONION; the key is always wiped. SECURITY-REVIEW: one pairing at a time, at most 30 min.
     */
    @Synchronized
    private fun pairHost(data: Parcel): Int {
        val address = data.readString()
        val key = data.createByteArray()?.let { SecretBuffer.takeOwnership(it) }
        val pub = data.createByteArray()
        try {
            if (address == null || key == null || pub == null) return TorHostProtocol.ERR_INPUT
            if (key.size != ControlClient.EXPANDED_KEY_BYTES || pub.size != ControlClient.X25519_BYTES) return TorHostProtocol.ERR_INPUT
            if (pair != null) return TorHostProtocol.ERR_BUSY
            val ch = newPair()
            val listener = try {
                PairHostListener(TorArgs.pairSocket(base)) { s -> pool.execute { ch.runHost(s) } }
            } catch (_: IOException) {
                pairCleanup(ch)
                return TorHostProtocol.ERR_TOR
            }
            pairListener = listener
            try {
                control.addOnion(key, pub, TorArgs.pairSocket(base), address)
            } catch (_: ControlException) {
                ch.close()
                return TorHostProtocol.ERR_TOR
            } catch (_: IllegalArgumentException) {
                ch.close()
                return TorHostProtocol.ERR_INPUT
            }
            pairOnion = address
            return TorHostProtocol.OK
        } finally {
            key?.wipe()
        }
    }

    /** B: client auth to Tor and connecting on its own thread (A30/F2: retry). */
    @Synchronized
    private fun pairConnect(data: Parcel): Int {
        val address = data.readString()
        val key = data.createByteArray()?.let { SecretBuffer.takeOwnership(it) }
        try {
            if (address == null || key == null || key.size != ControlClient.X25519_BYTES) return TorHostProtocol.ERR_INPUT
            if (pair != null) return TorHostProtocol.ERR_BUSY
            try {
                control.clientAuthAdd(address, key)
            } catch (_: ControlException) {
                return TorHostProtocol.ERR_TOR
            } catch (_: IllegalArgumentException) {
                return TorHostProtocol.ERR_INPUT
            }
            val ch = newPair()
            pairAuth = address
            pool.execute { ch.runClient { c -> pairSocksConnect("$base/s", address, c) } }
            return TorHostProtocol.OK
        } finally {
            key?.wipe()
        }
    }

    private fun newPair(): PairChannel {
        lateinit var ch: PairChannel
        ch = PairChannel(object : PairChannel.Events {
            override fun connected() = pairEvent(ch, TorHostProtocol.PAIR_CONNECTED, null, 0)
            override fun message(bytes: ByteArray) = pairEvent(ch, TorHostProtocol.PAIR_MESSAGE, bytes, 0)
            override fun closed(end: PairChannel.End) {
                pairCleanup(ch)
                pairEvent(ch, TorHostProtocol.PAIR_CLOSED, null, end.ordinal)
            }
        }, System::currentTimeMillis, Thread::sleep)
        pair = ch
        handler.postDelayed(pairTimeout, PairChannel.LIFETIME_MS)
        return ch
    }

    private fun pairSend(data: Parcel): Int {
        val msg = data.createByteArray() ?: return TorHostProtocol.ERR_INPUT
        try {
            if (msg.size !in 1..PairFrame.MAX) return TorHostProtocol.ERR_INPUT
            val ch = synchronized(this) { pair } ?: return TorHostProtocol.ERR_INPUT
            return if (ch.send(msg)) TorHostProtocol.OK else TorHostProtocol.ERR_TOR
        } finally {
            msg.fill(0)
        }
    }

    @Synchronized
    private fun pairClose() {
        pair?.close() // reports CLOSED and cleans up (pairCleanup)
    }

    /** Service out of Tor and keys out of Tor's memory. Only if [ch] is still the current pairing. */
    @Synchronized
    private fun pairCleanup(ch: PairChannel) {
        if (pair !== ch) return
        pair = null
        handler.removeCallbacks(pairTimeout)
        pairListener?.close()
        pairListener = null
        pairOnion?.let { a -> runCatchingControl { control.delOnion(a) } }
        pairOnion = null
        pairAuth?.let { a -> runCatchingControl { control.clientAuthRemove(a) } }
        pairAuth = null
    }

    private inline fun runCatchingControl(block: () -> Unit) {
        try {
            block()
        } catch (_: ControlException) {
            // Tor stops on the error anyway (the process is ended).
        }
    }

    /** Event to the main process. Without a registered receiver the pairing is aborted. */
    private fun pairEvent(ch: PairChannel, kind: Int, bytes: ByteArray?, code: Int) {
        val cb = synchronized(this) { callback }
        val p = Parcel.obtain()
        val sent = try {
            if (cb == null) {
                false
            } else {
                p.writeInterfaceToken(TorHostProtocol.INBOUND_DESCRIPTOR)
                p.writeInt(kind)
                if (kind == TorHostProtocol.PAIR_MESSAGE) p.writeByteArray(bytes) else p.writeInt(code)
                cb.transact(TorHostProtocol.TX_PAIR_EVENT, p, null, IBinder.FLAG_ONEWAY)
            }
        } catch (_: RemoteException) {
            false
        } finally {
            p.recycle()
        }
        if (!sent && kind != TorHostProtocol.PAIR_CLOSED) ch.close()
    }

    @Synchronized
    private fun wipeAll() {
        pairClose()
        core.wipeAll()
        links.wipe()
        listeners.values.forEach { it.close() }
        listeners.clear()
        lastSeen.clear()
        buffer.wipe()
        clearArmed()
    }

    /**
     * A27/C5: foreground service (specialUse), so Tor keeps running also when locked.
     * SECURITY-REVIEW: the notification has only the fixed "Running" (rule 8): no sender, content,
     * count or state; hidden on the lock screen (VISIBILITY_SECRET); no sound and no badge.
     */
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        startForeground(NOTIFICATION_ID, notification(), ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        // When the Tor process dies, the main process starts the service and gives the keys again.
        return START_NOT_STICKY
    }

    /**
     * E7 (A29), rule 8: only "New message", no sender, content or time. `:tor` does not
     * tell a pad message from an acknowledgement, so the notification may also come from an acknowledgement.
     * SECURITY-REVIEW: VISIBILITY_SECRET (not on the lock screen), local, no sound and no vibration;
     * without the POST_NOTIFICATIONS permission the system shows nothing (no error).
     */
    private fun notifyNewMessage() {
        val nm = getSystemService(NotificationManager::class.java)
        val channel = NotificationChannel(MESSAGE_CHANNEL, "Messages", NotificationManager.IMPORTANCE_DEFAULT).apply {
            setShowBadge(false)
            enableVibration(false)
            enableLights(false)
            setSound(null, null)
            lockscreenVisibility = Notification.VISIBILITY_SECRET
        }
        nm.createNotificationChannel(channel)
        val open = packageManager.getLaunchIntentForPackage(packageName)?.let {
            android.app.PendingIntent.getActivity(this, 0, it, android.app.PendingIntent.FLAG_IMMUTABLE)
        }
        val n = Notification.Builder(this, MESSAGE_CHANNEL)
            .setSmallIcon(R.drawable.ashleaf_status)
            .setContentTitle("New message")
            .setVisibility(Notification.VISIBILITY_SECRET)
            .setShowWhen(false)
            .setLocalOnly(true)
            .setAutoCancel(true)
            .setCategory(Notification.CATEGORY_MESSAGE)
            .apply { if (open != null) setContentIntent(open) }
            .build()
        nm.notify(MESSAGE_NOTIFICATION_ID, n)
    }

    private fun notification(): Notification {
        val channel = NotificationChannel(CHANNEL, "Status", NotificationManager.IMPORTANCE_LOW).apply {
            setShowBadge(false)
            enableVibration(false)
            enableLights(false)
            setSound(null, null)
        }
        getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        return Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ashleaf_status)
            .setContentTitle("Running")
            .setVisibility(Notification.VISIBILITY_SECRET)
            .setOngoing(true)
            .setShowWhen(false)
            .setLocalOnly(true)
            .setCategory(Notification.CATEGORY_SERVICE)
            .setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
            .build()
    }

    override fun onBind(intent: Intent): IBinder = binder

    override fun onDestroy() {
        wipeAll()
        // The PT listeners are closed anyway (TorNetwork.disable: finally).
        setNetwork(false)
        control.close()
        thread.quitSafely()
        pool.shutdownNow()
        super.onDestroy()
        // SECURITY-REVIEW: the process exists only for Tor: it ends at once, and Tor does not stay
        // in memory waiting for its own end. Otherwise the very next bind would create the service in the same process,
        // where Tor is already running (TorRuntime ERR_ALREADY → crash). A triggered service (A37) does not come
        // here before its own end: it is a foreground service that nobody stops.
        Process.killProcess(Process.myPid())
    }
}
