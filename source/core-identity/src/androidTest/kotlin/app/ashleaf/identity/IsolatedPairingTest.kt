package app.ashleaf.identity

import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import app.ashleaf.crypto.SecretBuffer
import app.ashleaf.crypto.signal.Signal
import app.ashleaf.parser.IsolatedParser
import app.ashleaf.parser.PairingParser
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.security.SecureRandom

/**
 * The whole pairing M1–M5 on an Android device: libsodium, Bouncy Castle and NDK-built libsignal in ART,
 * and every M1–M3 is parsed in the isolated process (rule 14).
 */
@RunWith(AndroidJUnit4::class)
class IsolatedPairingTest {

    private val random = SecureRandom()
    private val clock = { 1_796_000_000_000L }
    private lateinit var parser: IsolatedParser

    @Before
    fun setUp() {
        parser = IsolatedParser(ApplicationProvider.getApplicationContext())
        PairingParser.backend = parser
    }

    @After
    fun tearDown() {
        PairingParser.backend = null
        parser.close()
    }

    private class Dev(random: SecureRandom, kdev: Byte) {
        val identity = IdentityKeys.generate(random)
        val binding = DeviceBinding(ByteArray(91) { kdev }, ByteArray(700) { kdev })
        val signal = Signal.identityGenerate()
    }

    // A34: the test devices' chain is filler; only the K_dev challenge and the peer's own filler are accepted.
    private val check = AttestationCheck { chain, challenge, _, kdev ->
        if (!challenge.contentEquals(AttestationVerifier.KDEV_CHALLENGE) || kdev == null || chain.any { it != kdev[0] }) {
            throw AttestationException(AttestationFailure.KEY)
        }
        kdev
    }

    private fun pair(e: ByteArray, a: Dev, b: Dev) =
        PairingInitiator(a.identity, a.binding, a.signal, SecretBuffer.takeOwnership(e.copyOf()), random, clock, check) to
            PairingResponder(b.identity, b.binding, b.signal, SecretBuffer.takeOwnership(e.copyOf()), random, clock, check)

    @Test
    fun fullPairingThroughIsolatedParser() {
        val e = ByteArray(32).also(random::nextBytes)
        val da = Dev(random, 1)
        val db = Dev(random, 2)
        val (a, b) = pair(e, da, db)
        val m2 = a.onM1(b.start())
        val (m3, pb) = b.onM2(m2)
        val pa = a.onM3(m3)
        assertArrayEquals(db.identity.edPublic, pa.peer.edPublic)
        assertArrayEquals(da.identity.mlPublic, pb.peer.mlPublic)
        assertArrayEquals(db.binding.chain, pa.peer.chain)
        assertArrayEquals(pa.safetyNumber, pb.safetyNumber)
        assertNull(pb.onPeerConfirm(checkNotNull(pa.confirmLocal())))
        val m5 = checkNotNull(pb.confirmLocal())
        assertNull(pa.onPeerConfirm(m5))
        assertTrue(pa.isComplete && pb.isComplete)
        pa.wipe()
        pb.wipe()
    }

    @Test
    fun tamperedAndMalformedRejectedOnDevice() {
        val e = ByteArray(32).also(random::nextBytes)
        val da = Dev(random, 1)
        val db = Dev(random, 2)
        val (a, b) = pair(e, da, db)
        val m2 = a.onM1(b.start()).copyOf()
        m2[100] = (m2[100].toInt() xor 1).toByte()
        val ex = assertThrows(PairingException::class.java) { b.onM2(m2) }
        assertEquals(PairingException.Reason.AUTH, ex.reason)

        val (a2, _) = pair(e, da, db)
        val ex2 = assertThrows(PairingException::class.java) { a2.onM1(ByteArray(5000)) }
        assertEquals(PairingException.Reason.MALFORMED, ex2.reason)
    }
}
