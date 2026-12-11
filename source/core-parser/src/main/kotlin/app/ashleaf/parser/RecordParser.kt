package app.ashleaf.parser

/** Kind of the outer record (A26). */
enum class RecordKind(val code: Int) { SIGNAL(0x01), DUMMY(0x02), NOTIFY(0x03) }

/** Parsed record: ciphertext = `record[ctOff, ctOff + ctLen)` (empty for DUMMY). */
class OuterRecord(val kind: RecordKind, val ctOff: Int, val ctLen: Int)

/**
 * Outer record in the Tor stream (A26, review 06 section 6). Parsed in the isolated
 * process; the answer is checked again from the same bytes. Building (sending) is
 * plain copying into the fixed size.
 */
object RecordParser {
    const val FIELDS = 3
    const val SIZE = 1156
    const val HEADER = 4
    const val CIPHERTEXT_MAX = SIZE - HEADER

    /** A37/J2: wipe notification = nonce(24) ‖ frame(1 024) ‖ tag(16). */
    const val NOTIFY_LEN = 24 + 1024 + 16
    const val ERR_RECORD_LAYOUT = -104

    fun parse(record: ByteArray): OuterRecord {
        val b = PairingParser.backend ?: throw ParseException(PairingParser.ERR_NO_BACKEND)
        val out = LongArray(FIELDS)
        val code = b.parseRecord(record, out)
        if (code != 0) throw ParseException(code)
        // SECURITY-REVIEW: the isolated process answer is not trusted: size, header and padding again.
        val kind = RecordKind.entries.firstOrNull { it.code.toLong() == out[0] } ?: throw ParseException(ERR_RECORD_LAYOUT)
        val len = out[2]
        val lenOk = when (kind) {
            RecordKind.SIGNAL -> len in 1..CIPHERTEXT_MAX.toLong()
            RecordKind.DUMMY -> len == 0L
            RecordKind.NOTIFY -> len == NOTIFY_LEN.toLong()
        }
        val ok = record.size == SIZE && lenOk && out[1] == HEADER.toLong() &&
            record[0] == 1.toByte() && (record[1].toInt() and 0xFF) == kind.code &&
            (((record[2].toInt() and 0xFF) shl 8) or (record[3].toInt() and 0xFF)).toLong() == len &&
            zeroFrom(record, HEADER + len.toInt())
        if (!ok) throw ParseException(ERR_RECORD_LAYOUT)
        return OuterRecord(kind, HEADER, len.toInt())
    }

    /** SIGNAL record from libsignal ciphertext. */
    fun signal(ciphertext: ByteArray): ByteArray = build(RecordKind.SIGNAL, ciphertext)

    /** NOTIFY record (A37/J2): exactly [NOTIFY_LEN] bytes of ciphertext. */
    fun notify(ciphertext: ByteArray): ByteArray {
        require(ciphertext.size == NOTIFY_LEN)
        return build(RecordKind.NOTIFY, ciphertext)
    }

    private fun build(kind: RecordKind, ciphertext: ByteArray): ByteArray {
        require(ciphertext.size in 1..CIPHERTEXT_MAX)
        val r = ByteArray(SIZE)
        r[0] = 1
        r[1] = kind.code.toByte()
        r[2] = (ciphertext.size ushr 8).toByte()
        r[3] = ciphertext.size.toByte()
        ciphertext.copyInto(r, HEADER)
        return r
    }

    /** DUMMY record: cover traffic that `:tor` produces without keys (A26/P3). */
    fun dummy(): ByteArray = ByteArray(SIZE).also {
        it[0] = 1
        it[1] = RecordKind.DUMMY.code.toByte()
    }

    private fun zeroFrom(b: ByteArray, from: Int): Boolean {
        var acc = 0
        for (i in from until b.size) acc = acc or b[i].toInt()
        return acc == 0
    }
}
