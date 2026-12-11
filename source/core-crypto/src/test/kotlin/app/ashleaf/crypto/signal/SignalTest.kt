package app.ashleaf.crypto.signal

import app.ashleaf.crypto.CryptoException
import app.ashleaf.crypto.SecretBuffer
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/**
 * Tests of the Kotlin wrapper against the real libsignal (ashleaf-signal built for the development machine).
 * Full Rust-side tests: core-crypto/signal/src/tests.rs (review 04, 6.6).
 */
class SignalTest {
    private val now = 1_796_000_000_000L

    private class Party {
        val pair: SecretBuffer = Signal.identityGenerate()
        val public: ByteArray = Signal.identityPublic(pair)
    }

    private fun bytes(s: String) = s.encodeToByteArray()

    private fun SecretBuffer.text() = withBytes { it.decodeToString() }

    /** Pairing M2–M5; returns (A's session, B's session). */
    private fun pair(a: Party, b: Party): Pair<SecretBuffer, SecretBuffer> {
        val pk = Signal.prekeysGenerate(a.pair, now)
        assertEquals(Signal.BUNDLE_BYTES, pk.bundle.size)
        val m3 = Signal.initiate(b.pair, a.public, pk.bundle, now, bytes("PAIR_INIT"))
        assertEquals(Signal.Envelope.PREKEY, Signal.envelopeKind(m3.ciphertext))
        val early = assertThrows(CryptoException::class.java) { Signal.encrypt(b.pair, a.public, m3.session, bytes("x"), now) }
        assertEquals(CryptoException.Reason.STATE, early.reason)
        val got = Signal.accept(a.pair, b.public, pk, m3.ciphertext)
        pk.wipe()
        assertEquals("PAIR_INIT", got.plaintext.text())
        val m4 = Signal.encrypt(a.pair, b.public, got.session, bytes("PAIR_CONFIRM"), now)
        val bGot = Signal.decrypt(b.pair, a.public, m3.session, m4.ciphertext)
        assertEquals("PAIR_CONFIRM", bGot.plaintext.text())
        val m5 = Signal.encrypt(b.pair, a.public, bGot.session, bytes("PAIR_CONFIRM"), now)
        assertEquals(Signal.Envelope.SIGNAL, Signal.envelopeKind(m5.ciphertext))
        val aGot = Signal.decrypt(a.pair, b.public, m4.session, m5.ciphertext)
        assertEquals("PAIR_CONFIRM", aGot.plaintext.text())
        return aGot.session to m5.session
    }

    @Test
    fun pairingAndConversation() {
        val a = Party()
        val b = Party()
        var (sa, sb) = pair(a, b)
        repeat(30) { i ->
            val s = Signal.encrypt(a.pair, b.public, sa, bytes("a$i"), now)
            sa.wipe()
            sa = s.session
            val o = Signal.decrypt(b.pair, a.public, sb, s.ciphertext)
            sb.wipe()
            sb = o.session
            assertEquals("a$i", o.plaintext.text())
            if (i % 4 == 0) {
                val r = Signal.encrypt(b.pair, a.public, sb, bytes("b$i"), now)
                sb.wipe()
                sb = r.session
                val ro = Signal.decrypt(a.pair, b.public, sa, r.ciphertext)
                sa.wipe()
                sa = ro.session
                assertEquals("b$i", ro.plaintext.text())
            }
        }
    }

    @Test
    fun replayTamperAndUntrusted() {
        val a = Party()
        val b = Party()
        val mallory = Party()
        val (sa, sb) = pair(a, b)
        val s = Signal.encrypt(a.pair, b.public, sa, bytes("once"), now)
        val o = Signal.decrypt(b.pair, a.public, sb, s.ciphertext)
        val dup = assertThrows(CryptoException::class.java) { Signal.decrypt(b.pair, a.public, o.session, s.ciphertext) }
        assertEquals(CryptoException.Reason.DUPLICATE, dup.reason)
        val t = s.ciphertext.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }
        assertThrows(CryptoException::class.java) { Signal.decrypt(b.pair, a.public, sb, t) }
        val wrong = assertThrows(CryptoException::class.java) { Signal.decrypt(b.pair, mallory.public, sb, s.ciphertext) }
        assertEquals(CryptoException.Reason.UNTRUSTED, wrong.reason)
    }

    @Test
    fun malformedInputsRejected() {
        val a = Party()
        val b = Party()
        val pk = Signal.prekeysGenerate(a.pair, now)
        val short = assertThrows(CryptoException::class.java) {
            Signal.initiate(b.pair, a.public, pk.bundle.copyOf(Signal.BUNDLE_BYTES - 1), now, bytes("x"))
        }
        assertEquals(CryptoException.Reason.LENGTH, short.reason)
        assertThrows(CryptoException::class.java) { Signal.envelopeKind(ByteArray(0)) }
        assertThrows(CryptoException::class.java) { Signal.identityPublic(SecretBuffer.takeOwnership(ByteArray(5))) }
    }

    /** The same independent vector as in the Rust test. */
    @Test
    fun fingerprintVector() {
        fun seq(first: Int, n: Int) = ByteArray(n) { ((first + it) and 0xFF).toByte() }
        val localKey = byteArrayOf(5) + seq(1, 32)
        val remoteKey = byteArrayOf(5) + seq(33, 32)
        val fp = Signal.fingerprint(seq(160, 32), localKey, seq(192, 32), remoteKey)
        assertEquals("101246199622139342366426583667650903919204476662744824775606", fp.joinToString("") { it.toString() })
        assertArrayEquals(fp, Signal.fingerprint(seq(192, 32), remoteKey, seq(160, 32), localKey))
    }

    @Test
    fun fingerprintIdBindsAllKeys() {
        val id = Signal.fingerprintId(ByteArray(32), ByteArray(2592), ByteArray(91))
        assertEquals(Signal.FINGERPRINT_ID_BYTES, id.size)
        val changed = Signal.fingerprintId(ByteArray(32), ByteArray(2592), ByteArray(91).also { it[0] = 1 })
        assert(!id.contentEquals(changed))
    }
}
