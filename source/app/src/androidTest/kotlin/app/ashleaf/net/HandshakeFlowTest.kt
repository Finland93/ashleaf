package app.ashleaf.net

import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import app.ashleaf.crypto.SecretBuffer
import app.ashleaf.crypto.Sodium
import app.ashleaf.crypto.signal.Signal
import app.ashleaf.identity.AttestationCheck
import app.ashleaf.identity.AttestationException
import app.ashleaf.identity.AttestationFailure
import app.ashleaf.identity.AttestationVerifier
import app.ashleaf.identity.DeviceBinding
import app.ashleaf.identity.IdentityKeys
import app.ashleaf.parser.IsolatedParser
import app.ashleaf.parser.PairingParser
import app.ashleaf.storage.DeviceChain
import app.ashleaf.storage.IdentitySeeds
import app.ashleaf.storage.MessageDatabase
import app.ashleaf.storage.Role
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/**
 * A36 (review 08): a handshake between two devices with the real libsignal, ML-DSA and
 * the isolated parser; `:tor` faked. K_dev is a JDK P-256 key (StrongBox on a device) and the
 * attestation chain is test filler whose first "certificate" is the challenge. Runs offline.
 */
@RunWith(AndroidJUnit4::class)
class HandshakeFlowTest {

    private val ctx = ApplicationProvider.getApplicationContext<android.content.Context>()
    private val random = SecureRandom()
    private var now = 1_800_000_000_000L
    private lateinit var dir: File

    private fun p256(): KeyPair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

    /** The test's device keys: [signing] can be swapped for a clone's key, [deviceOk] = attestation fine. */
    private class TestKeys(var signing: KeyPair) : DeviceKeys {
        var deviceOk = true
        var chains = 0
        override fun sign(message: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSA").run {
            initSign(signing.private)
            update(message)
            sign()
        }
        override fun handshakeChain(challenge: ByteArray): ByteArray {
            chains++
            return DeviceChain.encode(listOf(challenge.copyOf(), byteArrayOf(0x30, if (deviceOk) 1 else 0)))
        }
    }

    /**
     * In pairing (K_dev challenge) the peer's filler chain is accepted; in the handshake the challenge is required
     * as the first "certificate", the largest seen time and device state 1.
     */
    private val check = AttestationCheck { chain, challenge, nowMs, kdev ->
        if (challenge.contentEquals(AttestationVerifier.KDEV_CHALLENGE)) {
            if (kdev == null || nowMs != null) throw AttestationException(AttestationFailure.KEY)
            return@AttestationCheck kdev
        }
        if (nowMs == null || kdev != null) throw AttestationException(AttestationFailure.PATCH)
        if (chain.size != 2 + 32 + 2 + 2 || !chain.copyOfRange(2, 34).contentEquals(challenge)) {
            throw AttestationException(AttestationFailure.CHALLENGE)
        }
        if (chain[chain.size - 1] != 1.toByte()) throw AttestationException(AttestationFailure.BOOT_KEY)
        ByteArray(0)
    }

    private inner class Device(name: String, seed: Byte) {
        val db: MessageDatabase = MessageDatabase.open(
            File(dir, "$name.db"), SecretBuffer.takeOwnership(ByteArray(32) { (it + seed).toByte() }), random,
        )
        val kdev = p256()
        val keys = TestKeys(kdev)
        val binding = DeviceBinding(kdev.public.encoded, ByteArray(300) { 0x30 })
        val tor = FakeTor()
        val coordinator = TorCoordinator(tor, { now }, ownDevice = { binding.publicKey }, attestation = check, deviceKeys = keys)
        val results = mutableListOf<Inbound>()
        val states = mutableListOf<app.ashleaf.net.PairingState>()
        var handle = -1
        var mark = 0

        init {
            val k = IdentityKeys.generate(random)
            db.saveIdentity(IdentitySeeds(k.edSeed, k.mlSeed))
            db.saveSignalIdentity(Signal.identityGenerate())
            coordinator.onInbound = { _, r -> results += r }
            coordinator.open(db)
        }

        fun flow(role: Role, words: ByteArray): PairingFlow =
            coordinator.beginPairing(role, SecretBuffer.takeOwnership(words.copyOf()), binding, random) { states += it }

        /** As `:tor` would deliver: through the coordinator (retirement included). */
        fun deliver(ct: ByteArray) = checkNotNull(tor.callback)(handle, ct.copyOf())

        fun newOut(): List<ByteArray> = tor.queued.drop(mark).map { it.second }.also { mark = tor.queued.size }
    }

    private lateinit var a: Device
    private lateinit var b: Device

    @Before
    fun setUp() {
        if (PairingParser.backend == null) PairingParser.backend = IsolatedParser(ctx)
        dir = File(ctx.noBackupFilesDir, "handshake").apply { deleteRecursively(); mkdirs() }
        a = Device("a", 7)
        b = Device("b", 9)
        a.tor.link(b.tor)
    }

    @After
    fun tearDown() {
        a.db.close()
        b.db.close()
        dir.deleteRecursively()
    }

    private fun pair(words: ByteArray = ByteArray(32).also(random::nextBytes)) {
        val fa = a.flow(Role.A, words)
        assertTrue(fa.start())
        val fb = b.flow(Role.B, words)
        assertTrue(fb.start())
        a.tor.wire.pump()
        fa.confirm()
        fb.confirm()
        a.tor.wire.pump()
        a.handle = checkNotNull(a.db.torHandle(a.db.contactIds().single()))
        b.handle = checkNotNull(b.db.torHandle(b.db.contactIds().single()))
        a.newOut()
        b.newOut()
    }

    /** Delivers the queues in both directions until neither sends anything more (pieces, ACKs, replies). */
    private fun exchange() {
        repeat(40) {
            val fromA = a.newOut()
            val fromB = b.newOut()
            if (fromA.isEmpty() && fromB.isEmpty()) return
            fromA.forEach(b::deliver)
            fromB.forEach(a::deliver)
        }
        error("handshake did not finish")
    }

    @Test
    fun handshakeAfterPairingAttestsBothAndReschedules() {
        pair()
        val idA = a.db.contactIds().single()
        assertEquals(1, a.coordinator.handshakes())
        exchange()
        // B attests (step 2) and A attests (step 3); both were accepted, nothing was deleted.
        assertEquals(1, b.keys.chains)
        assertEquals(1, a.keys.chains)
        assertTrue(a.results.none { it is Inbound.ContactRemoved || it is Inbound.Rejected })
        assertTrue(b.results.none { it is Inbound.ContactRemoved || it is Inbound.Rejected })
        assertEquals(1, a.db.contactIds().size)
        assertEquals(1, b.db.contactIds().size)
        assertNull(a.db.pendingInitChallenge(idA, now, Messenger.CHALLENGE_MAX_AGE_MS)) // single-use
        assertTrue(a.db.pendingOutbox(idA).isEmpty()) // all pieces acknowledged
        // The next one only in 20–28 h (G6).
        assertEquals(0, a.coordinator.handshakes())
        now += Messenger.HANDSHAKE_MIN_MS + Messenger.HANDSHAKE_SPREAD_MS + 1
        assertEquals(1, a.coordinator.handshakes())
        exchange()
        assertEquals(2, b.keys.chains)
        assertEquals(1, a.db.contactIds().size)
    }

    @Test
    fun cloneDetectedRemovesBlocksRetiresAndNotifiesOriginal() {
        pair()
        val idA = a.db.contactIds().single()
        val c = checkNotNull(a.db.loadContact(idA)).also { it.wipe() }
        // B's identity keys on another device: the same fpid, but a different K_dev.
        b.keys.signing = p256()
        a.coordinator.handshakes()
        exchange()
        assertTrue(a.results.contains(Inbound.ContactRemoved(clone = true)))
        assertTrue(a.db.contactIds().isEmpty())
        assertTrue(a.db.isBlocked(listOf(Sodium.sha256(c.kdevPublic))))
        assertTrue(a.db.isBlocked(listOf(Sodium.sha256(c.edPublic + c.mlPublic))))
        assertEquals(0, a.keys.chains) // A did not attest to the clone
        // The original got STATUS 0x08: a notice, no deletion (rule 7).
        assertTrue(b.results.contains(Inbound.IdentityCloned))
        assertEquals(1, b.db.contactIds().size)
        // The handle stayed in `:tor` for the queue to go out and goes away after 24 h.
        assertFalse(a.tor.calls.contains("remove${a.handle}"))
        now += TorCoordinator.RETIRE_MS + 1
        a.coordinator.refresh()
        assertTrue(a.tor.calls.contains("remove${a.handle}"))
    }

    @Test
    fun responderAttestationFailureRemovesContact() {
        pair()
        b.keys.deviceOk = false
        a.coordinator.handshakes()
        exchange()
        assertTrue(a.results.contains(Inbound.ContactRemoved(clone = false)))
        assertTrue(a.db.contactIds().isEmpty())
        assertTrue(b.results.contains(Inbound.IdentityCloned))
    }

    @Test
    fun initiatorAttestationFailureDetectedInFinalStep() {
        pair()
        a.keys.deviceOk = false
        a.coordinator.handshakes()
        exchange()
        // B checked A in step 3.
        assertTrue(b.results.contains(Inbound.ContactRemoved(clone = false)))
        assertTrue(b.db.contactIds().isEmpty())
        assertEquals(1, a.db.contactIds().size)
        assertTrue(a.results.contains(Inbound.IdentityCloned))
    }

    @Test
    fun blockedIdentityCannotPairAgain() {
        pair()
        b.keys.signing = p256()
        a.coordinator.handshakes()
        exchange()
        assertTrue(a.db.contactIds().isEmpty())
        // The same identity again face to face: A rejects (DEVICE), stores nothing.
        a.states.clear()
        val words = ByteArray(32).also(random::nextBytes)
        val fa = a.flow(Role.A, words)
        assertTrue(fa.start())
        val fb = b.flow(Role.B, words)
        assertTrue(fb.start())
        a.tor.wire.pump()
        fa.confirm()
        fb.confirm()
        a.tor.wire.pump()
        assertEquals(PairingState.Failed(PairingState.Reason.DEVICE), a.states.last())
        assertTrue(a.db.contactIds().isEmpty())
    }

    @Test
    fun repeatedRequestWithinAnHourNotAnswered() {
        pair()
        val idA = a.db.contactIds().single()
        assertEquals(1, a.coordinator.handshakes())
        // A second request before B answers: B answers only the first (StrongBox creation limit).
        a.db.beginHandshake(idA, ByteArray(32), now, 0)
        assertEquals(1, a.coordinator.handshakes())
        exchange()
        assertEquals(1, b.keys.chains)
        // A's challenge was replaced by another, so B's answer to the first is skipped: no deletion.
        assertTrue(a.results.none { it is Inbound.ContactRemoved })
        assertEquals(1, a.db.contactIds().size)
    }
}
