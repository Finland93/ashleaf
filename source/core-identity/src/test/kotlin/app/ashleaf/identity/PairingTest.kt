package app.ashleaf.identity

import app.ashleaf.crypto.SecretBuffer
import app.ashleaf.crypto.Sodium
import app.ashleaf.crypto.signal.Signal
import app.ashleaf.parser.FrameType
import app.ashleaf.parser.InProcessParser
import app.ashleaf.parser.InProcessParsing
import app.ashleaf.parser.PairingKind
import app.ashleaf.parser.PairingLayout
import app.ashleaf.parser.PairingParser
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import java.security.SecureRandom

/**
 * Pairing M1–M5 (reviews 02 section 5 and 04 section 3) between two simulated
 * devices in memory (decision A5), against the real libsignal. The attacker sits on the line and
 * can modify, replay and reflect messages.
 */
class PairingTest {

    companion object {
        // In JVM tests the parser runs in the same process; on the device in the isolated one (IsolatedPairingTest).
        @OptIn(InProcessParsing::class)
        @JvmStatic
        @BeforeClass
        fun installParser() {
            PairingParser.backend = InProcessParser
        }
    }

    private val random = SecureRandom()
    private val clock = { 1_796_000_000_000L }

    private class Device(random: SecureRandom, kdevByte: Byte) {
        val identity = IdentityKeys.generate(random)
        val binding = DeviceBinding(ByteArray(91) { kdevByte }, ByteArray(300) { (kdevByte + 1).toByte() })
        val signal = Signal.identityGenerate()
    }

    private fun entropy(e: ByteArray) = SecretBuffer.takeOwnership(e.copyOf())

    /**
     * Test verifier (A34): the test devices have no real attestation chain, so it accepts only
     * if the challenge is the K_dev creation challenge and the chain is the peer's test chain. Rejection is tested separately.
     */
    private val testCheck = AttestationCheck { chain, challenge, _, kdev ->
        if (!challenge.contentEquals(AttestationVerifier.KDEV_CHALLENGE) || kdev == null || chain.size != 300 || chain[0] != (kdev[0] + 1).toByte()) {
            throw AttestationException(AttestationFailure.KEY)
        }
        kdev
    }
    private val rejectAll = AttestationCheck { _, _, _, _ -> throw AttestationException(AttestationFailure.ROOT) }

    private inner class Run(e: ByteArray, eB: ByteArray, val da: Device, val db: Device, checkA: AttestationCheck = testCheck, checkB: AttestationCheck = testCheck) {
        val a = PairingInitiator(da.identity, da.binding, da.signal, entropy(e), random, clock, checkA)
        val b = PairingResponder(db.identity, db.binding, db.signal, entropy(eB), random, clock, checkB)
    }

    private fun run(e: ByteArray = ByteArray(32).also(random::nextBytes), eB: ByteArray = e, da: Device = Device(random, 7), db: Device = Device(random, 9)) =
        Run(e, eB, da, db)

    /** Runs M1–M3 and returns both states waiting for confirmation. */
    private fun toPending(r: Run): Pair<PendingPairing, PendingPairing> {
        val m2 = r.a.onM1(r.b.start())
        val (m3, pb) = r.b.onM2(m2)
        return r.a.onM3(m3) to pb
    }

    private fun flip(m: ByteArray, at: Int) = m.copyOf().also { it[at] = (it[at].toInt() xor 1).toByte() }

    private fun assertRejected(reason: PairingException.Reason, block: () -> Unit) {
        val ex = assertThrows(PairingException::class.java) { block() }
        assertEquals(reason, ex.reason)
    }

    /** Modification at libsignal level: the pre-check (MALFORMED) or decryption (AUTH) rejects; either is fine. */
    private fun assertRejectedSignal(block: () -> Unit) {
        val ex = assertThrows(PairingException::class.java) { block() }
        assertTrue(ex.reason.name, ex.reason == PairingException.Reason.AUTH || ex.reason == PairingException.Reason.MALFORMED)
    }

    @Test
    fun a34PeerDeviceAttestationRejectedOnEitherSide() {
        // A rejects B's device (M3): A's session is wiped, nothing is created.
        val e = ByteArray(32).also(random::nextBytes)
        val ra = Run(e, e, Device(random, 7), Device(random, 9), checkA = rejectAll)
        val m2 = ra.a.onM1(ra.b.start())
        val (m3, _) = ra.b.onM2(m2)
        assertRejected(PairingException.Reason.ATTESTATION) { ra.a.onM3(m3) }
        assertTrue(ra.a.isWiped)
        // B rejects A's device (M2).
        val rb = Run(e, e, Device(random, 7), Device(random, 9), checkB = rejectAll)
        val m2b = rb.a.onM1(rb.b.start())
        assertRejected(PairingException.Reason.ATTESTATION) { rb.b.onM2(m2b) }
        assertTrue(rb.b.isWiped)
    }

    @Test
    fun a34CheckReceivesPeerKdevAndFixedChallenge() {
        val seen = mutableListOf<ByteArray>()
        val record = AttestationCheck { chain, challenge, now, kdev ->
            assertArrayEquals(AttestationVerifier.KDEV_CHALLENGE, challenge)
            assertEquals(null, now) // patch level age is checked from the handshake (G6)
            seen += kdev!!
            testCheck.verify(chain, challenge, now, kdev)
        }
        val e = ByteArray(32).also(random::nextBytes)
        val da = Device(random, 7)
        val db = Device(random, 9)
        val r = Run(e, e, da, db, checkA = record, checkB = record)
        toPending(r)
        assertEquals(2, seen.size)
        assertArrayEquals(da.binding.publicKey, seen[0]) // B checks A's device in M2
        assertArrayEquals(db.binding.publicKey, seen[1]) // A checks B's device in M3
    }

    @Test
    fun fullPairingM1ToM5() {
        val r = run()
        val m1 = r.b.start()
        val m2 = r.a.onM1(m1)
        val (m3, pb) = r.b.onM2(m2)
        val pa = r.a.onM3(m3)

        assertArrayEquals(r.db.identity.edPublic, pa.peer.edPublic)
        assertArrayEquals(r.db.identity.mlPublic, pa.peer.mlPublic)
        assertArrayEquals(Signal.identityPublic(r.db.signal), pa.peer.signalIdentity)
        assertArrayEquals(r.db.binding.publicKey, pa.peer.kdevPublic)
        assertArrayEquals(r.db.binding.chain, pa.peer.chain)
        assertArrayEquals(Signal.identityPublic(r.da.signal), pb.peer.signalIdentity)
        assertArrayEquals(r.da.binding.publicKey, pb.peer.kdevPublic)
        // Each knows the other's connection seed.
        pa.peer.connSeed.withBytes { p -> pb.ownConnSeed.withBytes { o -> assertArrayEquals(o, p) } }
        pb.peer.connSeed.withBytes { p -> pa.ownConnSeed.withBytes { o -> assertArrayEquals(o, p) } }
        // Safety number: 60 digits, the same on both.
        assertEquals(Signal.FINGERPRINT_DIGITS, pa.safetyNumber.size)
        assertTrue(pa.safetyNumber.all { it in 0..9 })
        assertArrayEquals(pa.safetyNumber, pb.safetyNumber)
        // The keys derived from the words are wiped right after authentication.
        assertTrue(r.a.isWiped)
        assertTrue(r.b.isWiped)

        val m4 = checkNotNull(pa.confirmLocal())
        assertFalse(pa.isComplete)
        assertNull(pb.onPeerConfirm(m4)) // B's user has not confirmed yet
        assertFalse(pb.isComplete)
        val m5 = checkNotNull(pb.confirmLocal())
        assertTrue(pb.isComplete)
        assertNull(pa.onPeerConfirm(m5))
        assertTrue(pa.isComplete)

        // The session works in both directions after confirmation.
        val x = Signal.encrypt(r.da.signal, pa.peer.signalIdentity, pa.session, "x".encodeToByteArray(), clock())
        val got = Signal.decrypt(r.db.signal, pb.peer.signalIdentity, pb.session, x.ciphertext)
        assertEquals("x", got.plaintext.withBytes { it.decodeToString() })
        x.close()
        got.close()
        pa.wipe()
        pb.wipe()
        assertTrue(pa.isWiped && pb.isWiped)
    }

    @Test
    fun responderConfirmingFirstSendsM5AfterM4() {
        val (pa, pb) = toPending(run())
        assertNull(pb.confirmLocal()) // B cannot encrypt before M4
        val m5 = checkNotNull(pb.onPeerConfirm(checkNotNull(pa.confirmLocal())))
        assertTrue(pb.isComplete)
        assertNull(pa.onPeerConfirm(m5))
        assertTrue(pa.isComplete)
    }

    @Test
    fun confirmationOrderEnforced() {
        val (pa, pb) = toPending(run())
        // A does not accept the peer's confirmation before its own.
        assertRejected(PairingException.Reason.STATE) { pa.onPeerConfirm(ByteArray(200)) }
        assertTrue(pa.isWiped)
        val (pa2, pb2) = toPending(run())
        val m4 = checkNotNull(pa2.confirmLocal())
        assertRejected(PairingException.Reason.STATE) { pa2.confirmLocal() }
        pb2.onPeerConfirm(m4)
        // Replay: the same M4 again.
        assertRejected(PairingException.Reason.STATE) { pb2.onPeerConfirm(m4) }
        assertTrue(pb2.isWiped)
        pb.abort()
    }

    @Test
    fun tamperedConfirmationsRejected() {
        val (pa, pb) = toPending(run())
        val m4 = checkNotNull(pa.confirmLocal())
        assertRejectedSignal { pb.onPeerConfirm(flip(m4, m4.size - 3)) }
        assertTrue(pb.isWiped)

        val (pa2, pb2) = toPending(run())
        pb2.confirmLocal()
        val m5 = checkNotNull(pb2.onPeerConfirm(checkNotNull(pa2.confirmLocal())))
        assertRejectedSignal { pa2.onPeerConfirm(flip(m5, 10)) }
        assertTrue(pa2.isWiped)
    }

    @Test
    fun wrongEnvelopeKindRejectedBeforeLibsignal() {
        // A PreKeySignalMessage in place of M4 (e.g. a resent PAIR_INIT): the pre-check rejects.
        val r = run()
        val (m3, pb) = r.b.onM2(r.a.onM1(r.b.start()))
        val pa = r.a.onM3(m3)
        pa.confirmLocal()
        val init = m3.copyOfRange(PairingLayout.AUTH, m3.size)
        assertRejected(PairingException.Reason.MALFORMED) { pb.onPeerConfirm(init) }
        assertTrue(pb.isWiped)
        // Plain garbage as the wrapper.
        val (pa2, pb2) = toPending(run())
        pa2.confirmLocal()
        assertRejected(PairingException.Reason.MALFORMED) { pb2.onPeerConfirm(ByteArray(300) { 0x44 }) }
    }

    @Test
    fun confirmationFromOtherPairingRejected() {
        // Two parallel pairings: one's M4 is not accepted by the other (different session).
        val (pa1, pb1) = toPending(run())
        val (pa2, _) = toPending(run())
        pa1.confirmLocal()
        val m4other = checkNotNull(pa2.confirmLocal())
        assertRejected(PairingException.Reason.AUTH) { pb1.onPeerConfirm(m4other) }
    }

    @Test
    fun userRejectionWipesEverything() {
        val (pa, pb) = toPending(run())
        pa.abort()
        assertTrue(pa.isWiped && pa.ownConnSeed.isWiped && pa.peer.connSeed.isWiped)
        assertTrue(pa.safetyNumber.all { it == 0.toByte() })
        assertRejected(PairingException.Reason.STATE) { pa.confirmLocal() }
        pb.abort()
    }

    @Test
    fun differentWordsFail() {
        val r = run(ByteArray(32) { 1 }, eB = ByteArray(32) { 2 })
        val m2 = r.a.onM1(r.b.start())
        assertRejected(PairingException.Reason.AUTH) { r.b.onM2(m2) }
    }

    @Test
    fun tamperedM1DetectedByResponder() {
        val r = run()
        val m1 = r.b.start()
        // The attacker replaces B's Ed25519 key: A computes the MAC from a different transcript.
        val m2 = r.a.onM1(flip(m1, 40))
        assertRejected(PairingException.Reason.AUTH) { r.b.onM2(m2) }
    }

    @Test
    fun substitutedSignalIdentityInM1Detected() {
        // The attacker replaces B's libsignal identity with their own: the transcript changes, auth_A does not match at B.
        val r = run()
        val m1 = r.b.start()
        val attacker = Signal.identityPublic(Signal.identityGenerate())
        val forged = m1.copyOf().also { attacker.copyInto(it, PairingLayout.OFF_SIGNAL_ID) }
        val m2 = r.a.onM1(forged)
        assertRejected(PairingException.Reason.AUTH) { r.b.onM2(m2) }
    }

    @Test
    fun tamperedM2BodyBundleAndAuthRejected() {
        val probe = run()
        val m2p = probe.a.onM1(probe.b.start())
        val l = PairingParser.parse(m2p, PairingKind.M2)
        val positions = listOf(40, 100, PairingLayout.OFF_SIGNAL_ID + 5, l.bundleOff + 50, l.bundleOff + 1700, m2p.size - 1)
        for (at in positions) {
            val r = run()
            val m2 = r.a.onM1(r.b.start())
            assertRejected(PairingException.Reason.AUTH) { r.b.onM2(flip(m2, at)) }
        }
    }

    @Test
    fun tamperedM3Rejected() {
        for (at in listOf(10, PairingLayout.AUTH + 5, PairingLayout.AUTH + 600)) {
            val r = run()
            val m2 = r.a.onM1(r.b.start())
            val (m3, pb) = r.b.onM2(m2)
            pb.abort()
            if (at < PairingLayout.AUTH) {
                assertRejected(PairingException.Reason.AUTH) { r.a.onM3(flip(m3, at)) }
            } else {
                assertRejectedSignal { r.a.onM3(flip(m3, at)) }
            }
            assertTrue(r.a.isWiped)
        }
    }

    @Test
    fun pairInitFromOtherSessionRejected() {
        // The right auth_B, but PAIR_INIT from another pairing (different prekeys): libsignal rejects.
        val r = run()
        val (m3, _) = r.b.onM2(r.a.onM1(r.b.start()))
        val other = run()
        val (m3o, _) = other.b.onM2(other.a.onM1(other.b.start()))
        val spliced = m3.copyOfRange(0, PairingLayout.AUTH) + m3o.copyOfRange(PairingLayout.AUTH, m3o.size)
        assertRejected(PairingException.Reason.AUTH) { r.a.onM3(spliced) }
    }

    @Test
    fun reflectedAuthRejected() {
        // A's own auth (end of M2) is returned to A as M3: the role is in the MAC and the signatures.
        val r = run()
        val m2 = r.a.onM1(r.b.start())
        val authA = m2.copyOfRange(m2.size - PairingProtocol.AUTH_BYTES, m2.size)
        assertRejected(PairingException.Reason.AUTH) { r.a.onM3(authA + ByteArray(1000)) }
    }

    @Test
    fun replayedM2FromEarlierSessionRejected() {
        val e = ByteArray(32).also(random::nextBytes)
        val first = run(e)
        val oldM2 = first.a.onM1(first.b.start())
        // The same word sequence (should not happen), new B: different nonce → different transcript.
        val second = run(e)
        second.b.start()
        assertRejected(PairingException.Reason.AUTH) { second.b.onM2(oldM2) }
    }

    @Test
    fun malformedMessagesRejectedByParser() {
        val r = run()
        assertRejected(PairingException.Reason.MALFORMED) { r.a.onM1(ByteArray(10)) }
        val r1 = run()
        val m1 = r1.b.start()
        assertRejected(PairingException.Reason.MALFORMED) { r1.a.onM1(m1 + byteArrayOf(0)) }
        // Reflection at the structure level: B's body in A's place.
        val r2 = run()
        val m1b = r2.b.start()
        assertRejected(PairingException.Reason.MALFORMED) { r2.b.onM2(m1b + ByteArray(PairingProtocol.AUTH_BYTES)) }
        // M3 without PAIR_INIT.
        val r3 = run()
        val (m3, _) = r3.b.onM2(r3.a.onM1(r3.b.start()))
        assertRejected(PairingException.Reason.MALFORMED) { r3.a.onM3(m3.copyOfRange(0, PairingLayout.AUTH)) }
    }

    @Test
    fun possessionRequired() {
        // The attacker knows the words (e.g. saw the screen) but not A's private keys: they relay
        // A's public keys in their own body and compute the MAC correctly. The signatures do not match.
        val e = ByteArray(32).also(random::nextBytes)
        val victim = Device(random, 7)
        val attacker = Device(random, 8)
        val dB = Device(random, 9)
        val b = PairingResponder(dB.identity, dB.binding, dB.signal, entropy(e), random, clock, testCheck)
        val m1 = b.start()
        val keys = PairingKeys.derive(entropy(e))
        val seed = SecretBuffer.takeOwnership(ByteArray(32) { 1 })
        val pk = Signal.prekeysGenerate(attacker.signal, clock())
        val forgedBody = PairingProtocol.body(
            PairingProtocol.ROLE_A, ByteArray(32) { 2 },
            victim.identity.edPublic, victim.identity.mlPublic, Signal.identityPublic(attacker.signal),
            attacker.binding, pk.bundle, seed,
        )
        val h = PairingProtocol.transcript(m1, forgedBody)
        val auth = PairingProtocol.auth(PairingProtocol.ROLE_A, h, attacker.identity, keys.kPair, random)
        keys.wipe()
        seed.wipe()
        pk.wipe()
        assertRejected(PairingException.Reason.AUTH) { b.onM2(forgedBody + auth) }
    }

    @Test
    fun outOfOrderCallsRejected() {
        val r = run()
        assertRejected(PairingException.Reason.STATE) { r.b.onM2(ByteArray(10)) }
        assertRejected(PairingException.Reason.STATE) { r.a.onM3(ByteArray(10)) }
        val m1 = r.b.start()
        assertRejected(PairingException.Reason.STATE) { r.b.start() }
        r.a.onM1(m1)
        assertRejected(PairingException.Reason.STATE) { r.a.onM1(m1) }
    }

    @Test
    fun failureWipesSessionSecrets() {
        val r = run(ByteArray(32) { 1 }, eB = ByteArray(32) { 2 })
        val m2 = r.a.onM1(r.b.start())
        assertThrows(PairingException::class.java) { r.b.onM2(m2) }
        assertTrue(r.b.isWiped)
        // A failed session does not continue.
        assertRejected(PairingException.Reason.STATE) { r.b.onM2(m2) }
        // An abort by A also wipes the prekeys.
        r.a.abort()
        assertTrue(r.a.isWiped)
    }

    @Test
    fun innerFramesAreFixed() {
        val init = PairingFrames.pairInit()
        assertEquals(PairingFrames.FRAME_BYTES, init.size)
        assertArrayEquals(byteArrayOf(1, 0x0A, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0), init.copyOfRange(0, 12))
        assertTrue(init.copyOfRange(12, init.size).all { it == 0.toByte() })
        assertArrayEquals(byteArrayOf(1, 0x0B, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0), PairingFrames.confirmFromB().copyOfRange(0, 12))
        // The decrypted frame is parsed in :parser: a wrong type, counter, body or padding is rejected
        // and the decrypted buffer is always wiped.
        val wrong = SecretBuffer.takeOwnership(PairingFrames.confirmFromA())
        assertRejected(PairingException.Reason.MALFORMED) { PairingFrames.require(wrong, FrameType.PAIR_INIT, 1) }
        assertTrue(wrong.isWiped)
        val wrongCounter = SecretBuffer.takeOwnership(PairingFrames.confirmFromA())
        assertRejected(PairingException.Reason.MALFORMED) { PairingFrames.require(wrongCounter, FrameType.PAIR_CONFIRM, 2) }
        val dirty = SecretBuffer.takeOwnership(PairingFrames.pairInit().also { it[900] = 1 })
        assertRejected(PairingException.Reason.MALFORMED) { PairingFrames.require(dirty, FrameType.PAIR_INIT, 1) }
        assertTrue(dirty.isWiped)
        val right = SecretBuffer.takeOwnership(PairingFrames.pairInit())
        PairingFrames.require(right, FrameType.PAIR_INIT, 1)
        assertTrue(right.isWiped)
    }

    @Test
    fun pairInitFitsParserLimit() {
        val r = run()
        val (m3, pb) = r.b.onM2(r.a.onM1(r.b.start()))
        val tail = m3.size - PairingLayout.AUTH
        assertTrue("PAIR_INIT $tail", tail in PairingFrames.FRAME_BYTES..PairingLayout.PAIR_INIT_MAX)
        assertNotNull(r.a.onM3(m3))
        pb.abort()
    }

    @Test
    fun derivedKeysUseSeparateLabels() {
        val keys = PairingKeys.derive(SecretBuffer.takeOwnership(ByteArray(32) { 5 }))
        val all = listOf(keys.kPair, keys.onionSeed, keys.clientAuth).map { b -> b.withBytes { it.copyOf() } }
        assertEquals(3, all.map { it.toList() }.toSet().size)
        // Fixed vector: K_pair = Expand(Extract("ashleaf/v1/pair-salt", 0x05×32), "ashleaf/v1/pair/auth").
        val prk = Sodium.hkdfExtract("ashleaf/v1/pair-salt".encodeToByteArray(), SecretBuffer.takeOwnership(ByteArray(32) { 5 }))
        val expected = Sodium.hkdfExpand(prk, "ashleaf/v1/pair/auth".encodeToByteArray(), 32)
        expected.withBytes { assertArrayEquals(it, all[0]) }
        keys.wipe()
        prk.wipe()
        expected.wipe()
    }

    /** A30, review 06 section 5: A hosts the temporary address, B has the same address and client auth. */
    @Test
    fun temporaryOnionFromWordsMatchesOnBothSides() {
        val r = run()
        val host = r.a.onionHost()
        val client = r.b.onionClient()
        assertEquals(host.address, client.address)
        assertTrue(OnionKeys.isValidAddress(host.address))
        assertArrayEquals(host.clientAuthPublic, Sodium.x25519Public(client.authPrivate))
        assertEquals(64, host.serviceKey.size)
        // Different words = different address.
        assertFalse(run().a.onionHost().address == host.address)
        host.wipe()
        client.wipe()
        // The pairing keys are wiped (after M3 or on abort): the address can no longer be derived.
        r.a.abort()
        assertThrows(PairingException::class.java) { r.a.onionHost() }
    }
}
