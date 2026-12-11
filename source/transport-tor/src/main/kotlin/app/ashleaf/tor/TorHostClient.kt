package app.ashleaf.tor

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Binder
import android.os.IBinder
import android.os.Looper
import android.os.Parcel
import android.os.Process
import android.os.RemoteException
import android.os.SystemClock
import app.ashleaf.crypto.SecretBuffer
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock


/** A30: pairing event from `:tor` (on the Binder thread). */
sealed interface PairEvent {
    data object Connected : PairEvent

    /** M1–M5 as bytes; the receiver parses and wipes them. */
    class Message(val bytes: ByteArray) : PairEvent

    data class Closed(val end: PairChannel.End) : PairEvent
}
/**
 * Main-process client for [TorHostService]. A synchronous Binder call: not on the main thread.
 *
 * SECURITY-REVIEW: [setKeys] takes ownership of the keys and always wipes them after the call
 * (also on error). The Parcel buffer cannot be wiped (residual).
 */
class TorHostClient(context: Context) : AutoCloseable {

    companion object {
        const val ERR_UNAVAILABLE = -10
        const val ERR_DIED = -11
        private const val BIND_TIMEOUT_MS = 30_000L
    }

    class ProcessInfo(val isolated: Boolean, val pid: Int, val uid: Int)

    class Status(val contacts: Int, val activeServices: Int, val activeClientAuths: Int, val lastFailures: Int)

    private val context = context.applicationContext
    private val lock = ReentrantLock()
    private val connected = lock.newCondition()
    private var binder: IBinder? = null
    private var bound = false

    // Strong reference: the Binder object stays alive as long as the registration.
    private var inbound: Binder? = null

    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName, service: IBinder) = lock.withLock {
            binder = service
            connected.signalAll()
        }

        override fun onServiceDisconnected(name: ComponentName) = lock.withLock { binder = null }

        override fun onBindingDied(name: ComponentName) {
            lock.withLock {
                binder = null
                if (bound) {
                    bound = false
                    this@TorHostClient.context.unbindService(this)
                }
            }
        }
    }

    private fun service(): IBinder? {
        check(Looper.myLooper() != Looper.getMainLooper()) { "not on the main thread" }
        lock.withLock {
            if (!bound) {
                bound = context.bindService(Intent(context, TorHostService::class.java), connection, Context.BIND_AUTO_CREATE)
                if (!bound) return null
            }
            val deadline = SystemClock.elapsedRealtime() + BIND_TIMEOUT_MS
            while (binder == null) {
                val left = deadline - SystemClock.elapsedRealtime()
                if (left <= 0) return null
                connected.await(left, TimeUnit.MILLISECONDS)
            }
            return binder
        }
    }

    private inline fun <T> call(tx: Int, write: (Parcel) -> Unit, read: (Parcel) -> T, fail: (Int) -> T): T {
        val b = service() ?: return fail(ERR_UNAVAILABLE)
        val data = Parcel.obtain()
        val reply = Parcel.obtain()
        try {
            data.writeInterfaceToken(TorHostProtocol.DESCRIPTOR)
            write(data)
            if (!b.transact(tx, data, reply, 0)) return fail(ERR_DIED)
            return read(reply)
        } catch (_: RemoteException) {
            return fail(ERR_DIED)
        } finally {
            data.recycle()
            reply.recycle()
        }
    }

    /**
     * Starts the `:tor` service in the foreground (A27/C5). Allowed only when the app is
     * in the foreground or the system allows it (e.g. after boot). false = the system refused.
     */
    fun startForeground(): Boolean = try {
        context.startForegroundService(Intent(context, TorHostService::class.java)) != null
    } catch (_: IllegalStateException) {
        // ForegroundServiceStartNotAllowedException: the app is not in the foreground.
        false
    } catch (_: SecurityException) {
        false
    }

    fun processInfo(): ProcessInfo? = call(
        TorHostProtocol.TX_INFO, {},
        { ProcessInfo(it.readInt() == 1, it.readInt(), it.readInt()) },
        { null },
    )

    /** Replaces the keys of contact [handle] in `:tor`. 0 = ok. The keys are always wiped. */
    fun setKeys(handle: Int, hosts: List<HostKey>, clients: List<ClientKey>): Int {
        try {
            return call(TorHostProtocol.TX_SET_KEYS, { p ->
                p.writeInt(handle)
                p.writeInt(hosts.size)
                hosts.forEach { k ->
                    p.writeString(k.address)
                    k.serviceKey.withBytes { p.writeByteArray(it) }
                    p.writeByteArray(k.clientAuthPublic)
                    p.writeLong(k.from)
                    p.writeLong(k.until)
                }
                p.writeInt(clients.size)
                clients.forEach { k ->
                    p.writeString(k.address)
                    k.authPrivate.withBytes { p.writeByteArray(it) }
                    p.writeLong(k.from)
                    p.writeLong(k.until)
                }
            }, { it.readInt() }, { it })
        } finally {
            hosts.forEach { it.serviceKey.wipe() }
            clients.forEach { it.authPrivate.wipe() }
        }
    }

    /**
     * libsignal ciphertext to send to contact [handle]. `:tor` builds the SIGNAL record and
     * sends it in the next cover traffic slot. 0 = queued.
     */
    fun enqueue(handle: Int, ciphertext: ByteArray): Int = call(TorHostProtocol.TX_ENQUEUE, {
        it.writeInt(handle)
        it.writeByteArray(ciphertext)
    }, { it.readInt() }, { it })

    /**
     * Receiving arrivals ([onInbound] on the Binder thread: contact, ciphertext), or null
     * = stop. Registering empties the RAM buffer of `:tor`. Register again after `:tor` restarts.
     *
     * SECURITY-REVIEW: the callback accepts calls only from the same app (UID).
     */
    fun register(onInbound: ((Int, ByteArray) -> Unit)?, onPair: ((PairEvent) -> Unit)? = null): Int {
        val b = onInbound?.let { f ->
            object : Binder() {
                override fun onTransact(code: Int, data: Parcel, reply: Parcel?, flags: Int): Boolean {
                    if (code != TorHostProtocol.TX_INBOUND && code != TorHostProtocol.TX_PAIR_EVENT) {
                        return super.onTransact(code, data, reply, flags)
                    }
                    if (Binder.getCallingUid() != Process.myUid()) return false
                    data.enforceInterface(TorHostProtocol.INBOUND_DESCRIPTOR)
                    if (code == TorHostProtocol.TX_PAIR_EVENT) return pairEvent(data, onPair)
                    val handle = data.readInt()
                    val ct = data.createByteArray() ?: return false
                    f(handle, ct)
                    return true
                }
            }
        }
        inbound = b
        return call(TorHostProtocol.TX_REGISTER, { it.writeStrongBinder(b) }, { it.readInt() }, { it })
    }

    private fun pairEvent(data: Parcel, onPair: ((PairEvent) -> Unit)?): Boolean {
        val e = when (data.readInt()) {
            TorHostProtocol.PAIR_CONNECTED -> PairEvent.Connected
            TorHostProtocol.PAIR_MESSAGE -> PairEvent.Message(data.createByteArray() ?: return false)
            TorHostProtocol.PAIR_CLOSED -> PairEvent.Closed(PairChannel.End.entries.getOrNull(data.readInt()) ?: PairChannel.End.IO)
            else -> return false
        }
        if (onPair != null) onPair(e) else if (e is PairEvent.Message) e.bytes.fill(0)
        return true
    }

    /**
     * A30, A: temporary pairing address. [serviceKey] (expanded Ed25519) is always wiped.
     * ERR_BUSY = a pairing is already in progress.
     */
    fun pairHost(address: String, serviceKey: SecretBuffer, clientAuthPublic: ByteArray): Int = try {
        call(TorHostProtocol.TX_PAIR_HOST, { p ->
            p.writeString(address)
            serviceKey.withBytes { p.writeByteArray(it) }
            p.writeByteArray(clientAuthPublic)
        }, { it.readInt() }, { it })
    } finally {
        serviceKey.wipe()
    }

    /** A30, B: connection to A's pairing address. [authPrivate] is always wiped. */
    fun pairConnect(address: String, authPrivate: SecretBuffer): Int = try {
        call(TorHostProtocol.TX_PAIR_CONNECT, { p ->
            p.writeString(address)
            authPrivate.withBytes { p.writeByteArray(it) }
        }, { it.readInt() }, { it })
    } finally {
        authPrivate.wipe()
    }

    fun pairSend(message: ByteArray): Int =
        call(TorHostProtocol.TX_PAIR_SEND, { it.writeByteArray(message) }, { it.readInt() }, { it })

    /** Closes the pairing (service and client auth removed from Tor); event Closed(CLOSED). */
    fun pairClose(): Int = call(TorHostProtocol.TX_PAIR_CLOSE, {}, { it.readInt() }, { it })

    /**
     * Tor network on (only with the built-in bridges, C4) or off. 0 = ok.
     * Do not call with true in tests (the real network; tests only in a private Tor network, B4).
     */
    fun setNetwork(enabled: Boolean): Int =
        call(TorHostProtocol.TX_NETWORK, { it.writeInt(if (enabled) 1 else 0) }, { it.readInt() }, { it })

    /**
     * A29/E9: handle → milliseconds since the last valid record (also cover traffic).
     * null = `:tor` is not available. A new contact counts from the time it was added.
     */
    fun silence(): Map<Int, Long>? = call(TorHostProtocol.TX_SILENCE, {}, { p ->
        val n = p.readInt()
        if (n !in 0..TorHostCore.MAX_CONTACTS) null else buildMap { repeat(n) { put(p.readInt(), p.readLong()) } }
    }, { null })

    fun removeContact(handle: Int): Int = call(TorHostProtocol.TX_REMOVE, { it.writeInt(handle) }, { it.readInt() }, { it })

    fun wipeAll(): Int = call(TorHostProtocol.TX_WIPE, {}, { it.readInt() }, { it })

    /** A37/J1: armed notification: reason (STATUS 0x02–0x05) and NOTIFY ciphertext (1 064 bytes). */
    class Armed(val reason: Int, val sealed: ByteArray)

    /** Replaces the armed notifications of one contact. The ciphertexts are wiped after the call. */
    fun arm(handle: Int, entries: List<Armed>): Int = try {
        call(TorHostProtocol.TX_ARM, { p ->
            p.writeInt(handle)
            p.writeInt(entries.size)
            for (e in entries) {
                p.writeInt(e.reason)
                p.writeByteArray(e.sealed)
            }
        }, { it.readInt() }, { it })
    } finally {
        entries.forEach { it.sealed.fill(0) }
    }

    /** Triggers the notifications of a reason; returns the number queued or an error code (< 0). */
    fun fire(reason: Int): Int = call(TorHostProtocol.TX_FIRE, { it.writeInt(reason) }, { it.readInt() }, { it })

    fun status(): Status? = call(
        TorHostProtocol.TX_STATUS, {},
        { Status(it.readInt(), it.readInt(), it.readInt(), it.readInt()) },
        { null },
    )

    override fun close() {
        lock.withLock {
            if (bound) {
                bound = false
                binder = null
                context.unbindService(connection)
            }
        }
    }
}
