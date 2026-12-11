package app.ashleaf.parser

import app.ashleaf.crypto.CryptoException
import app.ashleaf.crypto.signal.Signal

/**
 * Structure of the pairing messages (review 02 section 5, review 04 section 3.1). The check
 * is done in Rust in the isolated process (rule 14): in the app [PairingParser.backend]
 * is [IsolatedParser].
 */
enum class PairingKind(val code: Int) { M1(1), M2(2), M3(3) }

/** Offsets of the variable fields. Fixed fields: the [PairingLayout] constants. */
class PairingLayout(
    val bodyLen: Int,
    val kdevOff: Int,
    val kdevLen: Int,
    val chainOff: Int,
    val chainLen: Int,
    val bundleOff: Int,
    val bundleLen: Int,
    val seedOff: Int,
    val authOff: Int,
    /** M3: PAIR_INIT (libsignal PreKeySignalMessage). */
    val tailOff: Int,
    val tailLen: Int,
) {
    companion object {
        const val VERSION: Byte = 2
        const val ROLE_A: Byte = 'A'.code.toByte()
        const val ROLE_B: Byte = 'B'.code.toByte()
        const val OFF_NONCE = 2
        const val NONCE = 32
        const val OFF_ED25519 = OFF_NONCE + NONCE
        const val ED25519_PUBLIC = 32
        const val OFF_MLDSA = OFF_ED25519 + ED25519_PUBLIC
        const val MLDSA87_PUBLIC = 2592
        const val OFF_SIGNAL_ID = OFF_MLDSA + MLDSA87_PUBLIC
        const val SIGNAL_IDENTITY = 33
        const val OFF_KDEV_LEN = OFF_SIGNAL_ID + SIGNAL_IDENTITY
        const val KDEV_MAX = 200
        const val CHAIN_MAX = 16 * 1024
        const val PREKEY_BUNDLE = 1775
        const val CONN_SEED = 32
        const val ED25519_SIG = 64
        const val MLDSA87_SIG = 4627
        const val MAC = 32
        const val AUTH = ED25519_SIG + MLDSA87_SIG + MAC
        const val PAIR_INIT_MAX = 4096
    }
}

/** Reason for rejecting a message. Carries no data. */
class ParseException(val code: Int) : Exception("parse $code")

/**
 * Parser implementation. Returns 0 or a negative error code; [out] is filled on success.
 * In the app the implementation is [IsolatedParser] (rule 14).
 */
interface ParserBackend {
    /** Pairing message; [out] = [PairingParser.FIELDS] fields. */
    fun parsePairing(msg: ByteArray, kind: Int, out: IntArray): Int

    /** Inner frame; [out] = [FrameParser.FIELDS] fields. */
    fun parseFrame(frame: ByteArray, out: LongArray): Int

    /** libsignal wrapper without keys (A22/P1): 1 = SignalMessage, 2 = PreKeySignalMessage, < 0 = rejection. */
    fun envelopeKind(bytes: ByteArray): Int

    /** Chunked signed message (A23); [out] = [SignedParser.FIELDS] fields. */
    fun assembleSigned(input: ByteArray, out: LongArray): Int

    /** Outer record (A26); [out] = [RecordParser.FIELDS] fields. */
    fun parseRecord(record: ByteArray, out: LongArray): Int

    /** Attestation chain (A34/G4); [out] = [AttestationParser.FIELDS] fields. Not used in test fakes. */
    fun parseAttestation(input: ByteArray, out: LongArray): Int = IsolatedParser.ERR_UNAVAILABLE
}

/**
 * In-process parser call. Allowed only in the isolated service ([ParserService]) and
 * in JVM tests: use requires an explicit `@OptIn`, otherwise compilation fails.
 */
@RequiresOptIn(level = RequiresOptIn.Level.ERROR, message = "The parser runs only in the isolated process (rule 14).")
@Retention(AnnotationRetention.BINARY)
@Target(AnnotationTarget.CLASS, AnnotationTarget.FUNCTION, AnnotationTarget.PROPERTY)
annotation class InProcessParsing

// SECURITY-REVIEW: the only route to the native parser; the opt-in limits use to the service and tests.
@InProcessParsing
object InProcessParser : ParserBackend {
    const val ERR_ENVELOPE = -20

    override fun parsePairing(msg: ByteArray, kind: Int, out: IntArray): Int = NativeParser.parsePairing(msg, kind, out)

    override fun parseFrame(frame: ByteArray, out: LongArray): Int = NativeParser.parseFrame(frame, out)

    override fun assembleSigned(input: ByteArray, out: LongArray): Int = NativeParser.assembleSigned(input, out)

    override fun parseRecord(record: ByteArray, out: LongArray): Int = NativeParser.parseRecord(record, out)

    override fun parseAttestation(input: ByteArray, out: LongArray): Int = NativeParser.parseAttestation(input, out)

    // The same libsignal deserialiser as in main-process decryption, but without keys.
    override fun envelopeKind(bytes: ByteArray): Int = try {
        when (Signal.envelopeKind(bytes)) {
            Signal.Envelope.SIGNAL -> 1
            Signal.Envelope.PREKEY -> 2
        }
    } catch (_: CryptoException) {
        ERR_ENVELOPE
    }
}

object PairingParser {
    const val ERR_NO_BACKEND = -300
    const val ERR_LAYOUT = -100
    const val FIELDS = 11

    /** The installed parser. null = every message is rejected (fail-safe default). */
    @Volatile
    var backend: ParserBackend? = null

    /** Checks the structure; error = [ParseException]. */
    fun parse(msg: ByteArray, kind: PairingKind): PairingLayout {
        val b = backend ?: throw ParseException(ERR_NO_BACKEND)
        val out = IntArray(FIELDS)
        val code = b.parsePairing(msg, kind.code, out)
        if (code != 0) throw ParseException(code)
        // SECURITY-REVIEW: the parser runs in the isolated process, so the offsets it returns
        // are not trusted blindly: the bounds are checked again here.
        val l = PairingLayout(out[0], out[1], out[2], out[3], out[4], out[5], out[6], out[7], out[8], out[9], out[10])
        if (!valid(msg, kind, l)) throw ParseException(ERR_LAYOUT)
        return l
    }

    private fun valid(msg: ByteArray, kind: PairingKind, l: PairingLayout): Boolean {
        if (kind == PairingKind.M3) {
            return l.bodyLen == 0 && l.authOff == 0 && l.tailOff == PairingLayout.AUTH &&
                l.tailLen in 1..PairingLayout.PAIR_INIT_MAX && msg.size == PairingLayout.AUTH + l.tailLen
        }
        val body = l.bodyLen
        val bundle = if (kind == PairingKind.M2) PairingLayout.PREKEY_BUNDLE else 0
        val sizeOk = when (kind) {
            PairingKind.M1 -> msg.size == body && l.authOff == 0
            else -> l.authOff == body && msg.size == body + PairingLayout.AUTH
        }
        return sizeOk && l.tailOff == 0 && l.tailLen == 0 &&
            msg.size >= 2 && msg[0] == PairingLayout.VERSION &&
            msg[1] == (if (kind == PairingKind.M2) PairingLayout.ROLE_A else PairingLayout.ROLE_B) &&
            l.kdevLen in 1..PairingLayout.KDEV_MAX && l.chainLen in 0..PairingLayout.CHAIN_MAX &&
            l.kdevOff == PairingLayout.OFF_KDEV_LEN + 2 &&
            l.chainOff == l.kdevOff + l.kdevLen + 4 &&
            l.bundleOff == l.chainOff + l.chainLen && l.bundleLen == bundle &&
            l.seedOff == l.bundleOff + l.bundleLen &&
            l.seedOff + PairingLayout.CONN_SEED == body
    }
}

internal object NativeParser {
    init {
        System.loadLibrary("ashleaf_parser")
    }

    @JvmStatic external fun parsePairing(msg: ByteArray, kind: Int, out: IntArray): Int

    @JvmStatic external fun parseFrame(frame: ByteArray, out: LongArray): Int

    @JvmStatic external fun assembleSigned(input: ByteArray, out: LongArray): Int

    @JvmStatic external fun parseRecord(record: ByteArray, out: LongArray): Int

    @JvmStatic external fun parseAttestation(input: ByteArray, out: LongArray): Int
}
