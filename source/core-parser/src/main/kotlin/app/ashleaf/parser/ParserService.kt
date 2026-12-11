package app.ashleaf.parser

import android.app.Service
import android.content.Intent
import android.os.Binder
import android.os.IBinder
import android.os.Parcel
import android.os.Process

/** Binder protocol between the service and the client (same app, not exported). */
internal object ParserProtocol {
    const val DESCRIPTOR = "app.ashleaf.parser.v1"
    const val TX_PAIRING = IBinder.FIRST_CALL_TRANSACTION
    const val TX_INFO = IBinder.FIRST_CALL_TRANSACTION + 1
    const val TX_FRAME = IBinder.FIRST_CALL_TRANSACTION + 2
    const val TX_ENVELOPE = IBinder.FIRST_CALL_TRANSACTION + 3
    const val TX_SIGNED = IBinder.FIRST_CALL_TRANSACTION + 4
    const val TX_RECORD = IBinder.FIRST_CALL_TRANSACTION + 5
    const val TX_ATTEST = IBinder.FIRST_CALL_TRANSACTION + 6
    const val FIELDS = PairingParser.FIELDS
}

/**
 * Parser service in an isolated process (rule 14, `android:isolatedProcess="true"`):
 * its own random uid, no permissions, no access to the app's files, the Keystore or the network.
 * If hostile input crashes the parser, only this process crashes.
 *
 * SECURITY-REVIEW: only the same app's uid may call; the size is checked before parsing;
 * the service returns no data, only field offsets and the kind (the client checks them again).
 * The pre-check of the libsignal wrapper (A22/P1) runs here without keys.
 */
class ParserService : Service() {

    @OptIn(InProcessParsing::class)
    private val binder = object : Binder() {
        override fun onTransact(code: Int, data: Parcel, reply: Parcel?, flags: Int): Boolean {
            if (code !in ParserProtocol.TX_PAIRING..ParserProtocol.TX_ATTEST) {
                return super.onTransact(code, data, reply, flags)
            }
            if (Binder.getCallingUid() != applicationInfo.uid || reply == null) return false
            data.enforceInterface(ParserProtocol.DESCRIPTOR)
            if (code == ParserProtocol.TX_INFO) {
                reply.writeInt(if (Process.isIsolated()) 1 else 0)
                reply.writeInt(Process.myPid())
                reply.writeInt(Process.myUid())
                return true
            }
            val kind = if (code == ParserProtocol.TX_PAIRING) data.readInt() else 0
            val msg = data.createByteArray()
            val ok = msg != null && msg.size <= IsolatedParser.MAX_MESSAGE
            when (code) {
                ParserProtocol.TX_PAIRING -> {
                    val out = IntArray(ParserProtocol.FIELDS)
                    reply.writeInt(if (ok) InProcessParser.parsePairing(msg, kind, out) else IsolatedParser.ERR_SIZE)
                    reply.writeIntArray(out)
                }
                ParserProtocol.TX_FRAME -> {
                    val out = LongArray(FrameParser.FIELDS)
                    reply.writeInt(if (ok) InProcessParser.parseFrame(msg, out) else IsolatedParser.ERR_SIZE)
                    reply.writeLongArray(out)
                }
                ParserProtocol.TX_RECORD -> {
                    val out = LongArray(RecordParser.FIELDS)
                    reply.writeInt(if (ok) InProcessParser.parseRecord(msg, out) else IsolatedParser.ERR_SIZE)
                    reply.writeLongArray(out)
                }
                ParserProtocol.TX_ATTEST -> {
                    val out = LongArray(AttestationParser.FIELDS)
                    reply.writeInt(if (ok) InProcessParser.parseAttestation(msg, out) else IsolatedParser.ERR_SIZE)
                    reply.writeLongArray(out)
                }
                ParserProtocol.TX_SIGNED -> {
                    val out = LongArray(SignedParser.FIELDS)
                    reply.writeInt(if (ok) InProcessParser.assembleSigned(msg, out) else IsolatedParser.ERR_SIZE)
                    reply.writeLongArray(out)
                }
                else -> reply.writeInt(if (ok) InProcessParser.envelopeKind(msg) else IsolatedParser.ERR_SIZE)
            }
            // A decrypted frame may contain digit groups: the copy is wiped at once. The Parcel's own
            // buffer cannot be wiped (residual risk).
            msg?.fill(0)
            return true
        }
    }

    override fun onBind(intent: Intent): IBinder = binder
}
