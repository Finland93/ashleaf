package app.ashleaf.crypto.signal

import androidx.test.ext.junit.runners.AndroidJUnit4
import app.ashleaf.crypto.CryptoException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.runner.RunWith

/**
 * NDK-built libashleaf_signal.so in the Android environment (emulator, no network):
 * pairing M3–M5, messages, replay and the independent safety number vector.
 */
@RunWith(AndroidJUnit4::class)
class SignalAndroidTest {
    private val now = 1_796_000_000_000L

    @Test
    fun pairingConversationAndReplayOnDevice() {
        val aPair = Signal.identityGenerate()
        val bPair = Signal.identityGenerate()
        val a = Signal.identityPublic(aPair)
        val b = Signal.identityPublic(bPair)
        val pk = Signal.prekeysGenerate(aPair, now)
        val m3 = Signal.initiate(bPair, a, pk.bundle, now, "PAIR_INIT".encodeToByteArray())
        val got = Signal.accept(aPair, b, pk, m3.ciphertext)
        pk.wipe()
        val m4 = Signal.encrypt(aPair, b, got.session, "PAIR_CONFIRM".encodeToByteArray(), now)
        val bGot = Signal.decrypt(bPair, a, m3.session, m4.ciphertext)
        val m5 = Signal.encrypt(bPair, a, bGot.session, "x".encodeToByteArray(), now)
        val aGot = Signal.decrypt(aPair, b, m4.session, m5.ciphertext)
        assertEquals("x", aGot.plaintext.withBytes { it.decodeToString() })
        val dup = assertThrows(CryptoException::class.java) { Signal.decrypt(aPair, b, aGot.session, m5.ciphertext) }
        assertEquals(CryptoException.Reason.DUPLICATE, dup.reason)
        aPair.wipe()
        bPair.wipe()
    }

    @Test
    fun fingerprintVectorOnDevice() {
        fun seq(first: Int, n: Int) = ByteArray(n) { ((first + it) and 0xFF).toByte() }
        val fp = Signal.fingerprint(seq(160, 32), byteArrayOf(5) + seq(1, 32), seq(192, 32), byteArrayOf(5) + seq(33, 32))
        assertEquals("101246199622139342366426583667650903919204476662744824775606", fp.joinToString("") { it.toString() })
    }
}
