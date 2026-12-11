package app.ashleaf.parser

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.IBinder
import android.os.Looper
import android.os.Parcel
import android.os.RemoteException
import android.os.SystemClock
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * Client for [ParserService]. The call is a synchronous Binder call, so it must not be made
 * on the main thread (binding waits for a callback on the main thread).
 *
 * The service answer is hostile just like the input: an invalid answer = an error code, and
 * [PairingParser] checks the returned offsets again. A crashed service = the message is rejected;
 * the system restarts the service for the next call.
 */
class IsolatedParser(context: Context) : ParserBackend, AutoCloseable {

    companion object {
        /** The largest pairing message (M2) is about 25 KiB. */
        const val MAX_MESSAGE = 32 * 1024
        const val ERR_SIZE = -200
        const val ERR_UNAVAILABLE = -201
        const val ERR_DIED = -202
        const val ERR_REPLY = -203
        private const val BIND_TIMEOUT_MS = 10_000L
    }

    class ProcessInfo(val isolated: Boolean, val pid: Int, val uid: Int)

    private val context = context.applicationContext
    private val lock = ReentrantLock()
    private val connected = lock.newCondition()
    private var binder: IBinder? = null
    private var bound = false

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
                    this@IsolatedParser.context.unbindService(this)
                }
            }
        }
    }

    private fun service(): IBinder? {
        check(Looper.myLooper() != Looper.getMainLooper()) { "the parser is not called on the main thread" }
        lock.withLock {
            if (!bound) {
                bound = context.bindService(Intent(context, ParserService::class.java), connection, Context.BIND_AUTO_CREATE)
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

    private inline fun <T> call(tx: Int, write: (Parcel) -> Unit, read: (Parcel) -> T, fail: T): T {
        val b = service() ?: return fail
        val data = Parcel.obtain()
        val reply = Parcel.obtain()
        try {
            data.writeInterfaceToken(ParserProtocol.DESCRIPTOR)
            write(data)
            if (!b.transact(tx, data, reply, 0)) return fail
            return read(reply)
        } catch (_: RemoteException) {
            // The service crashed (e.g. hostile input): the message is rejected.
            lock.withLock { if (binder === b) binder = null }
            return fail
        } finally {
            data.recycle()
            reply.recycle()
        }
    }

    // SECURITY-REVIEW: size before sending, the answer format is checked, a crash = rejection.
    override fun parsePairing(msg: ByteArray, kind: Int, out: IntArray): Int {
        if (msg.size > MAX_MESSAGE) return ERR_SIZE
        require(out.size == ParserProtocol.FIELDS)
        return call(
            ParserProtocol.TX_PAIRING,
            write = { it.writeInt(kind); it.writeByteArray(msg) },
            read = { r ->
                val code = r.readInt()
                val fields = r.createIntArray()
                if (fields == null || fields.size != ParserProtocol.FIELDS) {
                    ERR_REPLY
                } else {
                    fields.copyInto(out)
                    code
                }
            },
            fail = ERR_DIED,
        )
    }

    override fun parseFrame(frame: ByteArray, out: LongArray): Int {
        if (frame.size > MAX_MESSAGE) return ERR_SIZE
        require(out.size == FrameParser.FIELDS)
        return call(
            ParserProtocol.TX_FRAME,
            write = { it.writeByteArray(frame) },
            read = { r ->
                val code = r.readInt()
                val fields = r.createLongArray()
                if (fields == null || fields.size != FrameParser.FIELDS) {
                    ERR_REPLY
                } else {
                    fields.copyInto(out)
                    code
                }
            },
            fail = ERR_DIED,
        )
    }

    override fun envelopeKind(bytes: ByteArray): Int {
        if (bytes.size > MAX_MESSAGE) return ERR_SIZE
        return call(ParserProtocol.TX_ENVELOPE, write = { it.writeByteArray(bytes) }, read = { it.readInt() }, fail = ERR_DIED)
    }

    override fun assembleSigned(input: ByteArray, out: LongArray): Int {
        if (input.size > MAX_MESSAGE) return ERR_SIZE
        require(out.size == SignedParser.FIELDS)
        return call(
            ParserProtocol.TX_SIGNED,
            write = { it.writeByteArray(input) },
            read = { r ->
                val code = r.readInt()
                val fields = r.createLongArray()
                if (fields == null || fields.size != SignedParser.FIELDS) {
                    ERR_REPLY
                } else {
                    fields.copyInto(out)
                    code
                }
            },
            fail = ERR_DIED,
        )
    }

    override fun parseRecord(record: ByteArray, out: LongArray): Int {
        if (record.size > MAX_MESSAGE) return ERR_SIZE
        require(out.size == RecordParser.FIELDS)
        return call(
            ParserProtocol.TX_RECORD,
            write = { it.writeByteArray(record) },
            read = { r ->
                val code = r.readInt()
                val fields = r.createLongArray()
                if (fields == null || fields.size != RecordParser.FIELDS) {
                    ERR_REPLY
                } else {
                    fields.copyInto(out)
                    code
                }
            },
            fail = ERR_DIED,
        )
    }

    override fun parseAttestation(input: ByteArray, out: LongArray): Int {
        if (input.size > MAX_MESSAGE) return ERR_SIZE
        require(out.size == AttestationParser.FIELDS)
        return call(
            ParserProtocol.TX_ATTEST,
            write = { it.writeByteArray(input) },
            read = { r ->
                val code = r.readInt()
                val fields = r.createLongArray()
                if (fields == null || fields.size != AttestationParser.FIELDS) {
                    ERR_REPLY
                } else {
                    fields.copyInto(out)
                    code
                }
            },
            fail = ERR_DIED,
        )
    }

    /** For tests and checks: does the service really run in an isolated process. */
    fun processInfo(): ProcessInfo = checkNotNull(
        call(
            ParserProtocol.TX_INFO,
            write = {},
            read = { r -> ProcessInfo(r.readInt() == 1, r.readInt(), r.readInt()) },
            fail = null,
        ),
    ) { "the parser service does not answer" }

    override fun close() {
        lock.withLock {
            if (bound) {
                bound = false
                context.unbindService(connection)
            }
            binder = null
        }
    }
}
