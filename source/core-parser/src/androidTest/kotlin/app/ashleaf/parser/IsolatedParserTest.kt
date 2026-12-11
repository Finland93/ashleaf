package app.ashleaf.parser

import android.os.Process
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Rule 14: the parser runs in an isolatedProcess service. The tests run on the emulator
 * (the test app's own process is the client, the service its own isolated process).
 */
@RunWith(AndroidJUnit4::class)
class IsolatedParserTest {

    private lateinit var client: IsolatedParser

    @Before
    fun setUp() {
        client = IsolatedParser(ApplicationProvider.getApplicationContext())
    }

    @After
    fun tearDown() = client.close()

    @Test
    fun serviceRunsInSeparateIsolatedProcess() {
        val info = client.processInfo()
        assertTrue("service is not isolated", info.isolated)
        assertNotEquals(Process.myPid(), info.pid)
        assertNotEquals(Process.myUid(), info.uid)
    }

    @Test
    fun validStructureParsesThroughService() {
        val out = IntArray(PairingParser.FIELDS)
        assertEquals(0, client.parsePairing(ByteArray(PairingLayout.AUTH + 2000), PairingKind.M3.code, out))
        assertEquals(PairingLayout.AUTH, out[9])
        assertEquals(2000, out[10])
    }

    @Test
    fun malformedRejectedThroughService() {
        val out = IntArray(PairingParser.FIELDS)
        assertNotEquals(0, client.parsePairing(ByteArray(10), PairingKind.M1.code, out))
        assertNotEquals(0, client.parsePairing(ByteArray(PairingLayout.AUTH), PairingKind.M3.code, out))
        assertNotEquals(0, client.parsePairing(ByteArray(PairingLayout.AUTH + 10), 99, out))
    }

    @Test
    fun oversizedMessageRejectedBeforeParsing() {
        assertNotEquals(0, client.parsePairing(ByteArray(IsolatedParser.MAX_MESSAGE + 1), PairingKind.M2.code, IntArray(PairingParser.FIELDS)))
    }

    @Test
    fun pairingParserUsesInstalledBackend() {
        PairingParser.backend = client
        try {
            PairingParser.parse(ByteArray(PairingLayout.AUTH + 100), PairingKind.M3)
            assertThrows(ParseException::class.java) { PairingParser.parse(ByteArray(3), PairingKind.M1) }
        } finally {
            PairingParser.backend = null
        }
    }

    @Test
    fun noBackendMeansRejection() {
        PairingParser.backend = null
        assertThrows(ParseException::class.java) { PairingParser.parse(ByteArray(PairingLayout.AUTH + 100), PairingKind.M3) }
    }

    @Test
    fun frameAndEnvelopeThroughIsolatedService() {
        PairingParser.backend = client
        try {
            val f = java.nio.ByteBuffer.allocate(FrameParser.CLASS_1K).put(1).put(0x0B).putLong(2).putShort(0).array()
            val p = FrameParser.parse(f)
            assertEquals(FrameType.PAIR_CONFIRM, p.type)
            assertEquals(2L, p.counter)
            assertThrows(ParseException::class.java) { FrameParser.parse(f.copyOf().also { it[1] = 0x09 }) }
            assertThrows(ParseException::class.java) { FrameParser.parse(f.copyOf().also { it[700] = 1 }) }
            // libsignal's deserialiser in the isolated process: garbage is rejected without keys.
            assertThrows(ParseException::class.java) { FrameParser.envelope(ByteArray(300) { 0x44 }) }
            assertTrue(client.envelopeKind(ByteArray(0)) < 0)
            // A real PreKeySignalMessage: libashleaf_signal loads and works in the isolated process.
            val a = app.ashleaf.crypto.signal.Signal.identityGenerate()
            val b = app.ashleaf.crypto.signal.Signal.identityGenerate()
            val now = 1_796_000_000_000L
            val pk = app.ashleaf.crypto.signal.Signal.prekeysGenerate(a, now)
            val m = app.ashleaf.crypto.signal.Signal.initiate(b, app.ashleaf.crypto.signal.Signal.identityPublic(a), pk.bundle, now, f)
            assertEquals(EnvelopeKind.PREKEY, FrameParser.envelope(m.ciphertext))
            pk.close()
            m.close()
            a.wipe()
            b.wipe()
            assertNotEquals(0, client.parseFrame(ByteArray(IsolatedParser.MAX_MESSAGE + 1), LongArray(FrameParser.FIELDS)))
        } finally {
            PairingParser.backend = null
        }
    }

    @Test
    fun outerRecordThroughIsolatedService() {
        // A26: outer record through the isolated service.
        PairingParser.backend = client
        try {
            val r = RecordParser.signal(ByteArray(1100) { 3 })
            assertEquals(RecordKind.SIGNAL, RecordParser.parse(r).kind)
            assertEquals(RecordKind.DUMMY, RecordParser.parse(RecordParser.dummy()).kind)
            assertThrows(ParseException::class.java) { RecordParser.parse(r.copyOf().also { it[1150] = 1 }) }
            assertTrue(client.parseRecord(ByteArray(IsolatedParser.MAX_MESSAGE + 1), LongArray(RecordParser.FIELDS)) < 0)
        } finally {
            PairingParser.backend = null
        }
    }

    @Test
    fun signedPartsAssembleThroughIsolatedService() {
        // A23/P2: STATUS as 5 chunks through the isolated service; the main process checks the answer.
        PairingParser.backend = client
        try {
            val a = ByteArray(3 + 1 + SignedParser.SIGS) { 1 }.also { it[0] = 5; it[1] = 0; it[2] = 1; it[3] = 2 }
            val chunks = a.toList().chunked(FrameParser.PART_DATA_MAX)
            val parts = chunks.mapIndexed { i, c ->
                java.nio.ByteBuffer.allocate(10 + c.size).putLong(31).put(i.toByte()).put(chunks.size.toByte()).put(c.toByteArray()).array()
            }
            val m = SignedParser.assemble(parts)
            assertEquals(31L, m.msgId)
            assertEquals(2.toByte(), m.payload().single())
            assertEquals(-9, assertThrows(ParseException::class.java) { SignedParser.assemble(parts.reversed()) }.code)
            assertTrue(client.assembleSigned(ByteArray(IsolatedParser.MAX_MESSAGE + 1), LongArray(SignedParser.FIELDS)) < 0)
        } finally {
            PairingParser.backend = null
        }
    }
}
