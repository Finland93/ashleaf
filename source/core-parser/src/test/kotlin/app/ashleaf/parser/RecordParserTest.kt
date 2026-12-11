package app.ashleaf.parser

import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Before
import org.junit.Test

/** A26 (review 06 section 6, test 7): outer record. */
@OptIn(InProcessParsing::class)
class RecordParserTest {

    @Before
    fun install() {
        PairingParser.backend = InProcessParser
    }

    @After
    fun uninstall() {
        PairingParser.backend = null
    }

    @Test
    fun signalAndDummyRoundTrip() {
        val ct = ByteArray(1100) { (it % 250 + 1).toByte() }
        val r = RecordParser.signal(ct)
        assertEquals(RecordParser.SIZE, r.size)
        val p = RecordParser.parse(r)
        assertEquals(RecordKind.SIGNAL, p.kind)
        assertArrayEquals(ct, r.copyOfRange(p.ctOff, p.ctOff + p.ctLen))
        val d = RecordParser.parse(RecordParser.dummy())
        assertEquals(RecordKind.DUMMY, d.kind)
        assertEquals(0, d.ctLen)
        // DUMMY and SIGNAL are the same size (the network cannot tell them apart, Tor encrypts).
        assertEquals(RecordParser.dummy().size, r.size)
    }

    @Test
    fun a37NotifyExactLength() {
        val ct = ByteArray(RecordParser.NOTIFY_LEN) { (it % 200 + 1).toByte() }
        val r = RecordParser.notify(ct)
        val p = RecordParser.parse(r)
        assertEquals(RecordKind.NOTIFY, p.kind)
        assertArrayEquals(ct, r.copyOfRange(p.ctOff, p.ctOff + p.ctLen))
        assertEquals(RecordParser.dummy().size, r.size)
        for (bad in listOf(1, RecordParser.NOTIFY_LEN - 1, RecordParser.NOTIFY_LEN + 1)) {
            assertThrows(IllegalArgumentException::class.java) { RecordParser.notify(ByteArray(bad)) }
        }
        // A wrong length field with NOTIFY is rejected.
        val shorter = r.copyOf().also { it[3] = (it[3] - 1).toByte(); it[4 + RecordParser.NOTIFY_LEN - 1] = 0 }
        assertThrows(ParseException::class.java) { RecordParser.parse(shorter) }
    }

    @Test
    fun invalidRecordsRejected() {
        fun code(b: ByteArray) = assertThrows(ParseException::class.java) { RecordParser.parse(b) }.code
        assertEquals(-1, code(ByteArray(1155)))
        assertEquals(-2, code(RecordParser.dummy().also { it[0] = 2 }))
        assertEquals(-5, code(RecordParser.dummy().also { it[1] = 4 }))
        assertEquals(-1, code(RecordParser.dummy().also { it[3] = 1 }))
        assertEquals(-6, code(RecordParser.dummy().also { it[500] = 1 }))
        assertThrows(IllegalArgumentException::class.java) { RecordParser.signal(ByteArray(0)) }
        assertThrows(IllegalArgumentException::class.java) { RecordParser.signal(ByteArray(1153)) }
    }

    @Test
    fun lyingBackendCannotSmuggleLayout() {
        val r = RecordParser.signal(ByteArray(1000) { 5 })
        val lies = listOf(
            longArrayOf(1, 4, 1153), // over the limit
            longArrayOf(1, 0, 1000), // ciphertext on top of the header
            longArrayOf(2, 4, 0), // claims DUMMY
            longArrayOf(1, 4, 900), // shortened: the rest is not zeros
            longArrayOf(4, 4, 1000), // unknown kind
            longArrayOf(3, 4, 1000), // claims NOTIFY (wrong kind in the bytes and wrong length)
        )
        for (l in lies) {
            PairingParser.backend = object : ParserBackend {
                override fun parsePairing(msg: ByteArray, kind: Int, out: IntArray) = -1
                override fun parseFrame(frame: ByteArray, out: LongArray) = -1
                override fun envelopeKind(bytes: ByteArray) = -1
                override fun assembleSigned(input: ByteArray, out: LongArray) = -1
                override fun parseRecord(record: ByteArray, out: LongArray): Int {
                    l.copyInto(out)
                    return 0
                }
            }
            assertEquals(RecordParser.ERR_RECORD_LAYOUT, assertThrows(ParseException::class.java) { RecordParser.parse(r) }.code)
        }
    }
}
