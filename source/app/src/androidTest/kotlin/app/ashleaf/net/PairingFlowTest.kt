package app.ashleaf.net

import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import app.ashleaf.crypto.SecretBuffer
import app.ashleaf.crypto.signal.Signal
import app.ashleaf.identity.AttestationCheck
import app.ashleaf.identity.AttestationException
import app.ashleaf.identity.AttestationFailure
import app.ashleaf.identity.AttestationVerifier
import app.ashleaf.identity.DeviceBinding
import app.ashleaf.identity.IdentityKeys
import app.ashleaf.parser.IsolatedParser
import app.ashleaf.parser.PairingParser
import app.ashleaf.storage.ContactState
import app.ashleaf.storage.Direction
import app.ashleaf.storage.Pad
import app.ashleaf.storage.IdentitySeeds
import app.ashleaf.storage.MessageDatabase
import app.ashleaf.storage.PadBody
import app.ashleaf.storage.Role
import app.ashleaf.storage.Ttl
import app.ashleaf.tor.PairChannel
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.SecureRandom

/**
 * A30: pairing between two devices under main process control (real libsignal, ML-DSA and
 * the isolated parser; `:tor` faked and connected). After a finished pairing messages flow.
 */
@RunWith(AndroidJUnit4::class)
class PairingFlowTest {

    private val ctx = ApplicationProvider.getApplicationContext<android.content.Context>()
    private val random = SecureRandom()
    private var now = 1_800_000_000_000L
    private lateinit var dir: File

    // A34: the test devices' chain is filler (kdev byte); only the K_dev challenge and the peer's filler are accepted.
    private val testAttestation = AttestationCheck { chain, challenge, _, kdev ->
        if (!challenge.contentEquals(AttestationVerifier.KDEV_CHALLENGE) || kdev == null || chain.any { it != kdev[0] }) {
            throw AttestationException(AttestationFailure.KEY)
        }
        kdev
    }

    private inner class Device(name: String, kdev: Byte, check: AttestationCheck = testAttestation) {
        val db: MessageDatabase = MessageDatabase.open(
            File(dir, "$name.db"), SecretBuffer.takeOwnership(ByteArray(32) { (it + kdev).toByte() }), random,
        )
        val tor = FakeTor()
        val coordinator = TorCoordinator(tor, { now }, ownDevice = { binding.publicKey }, attestation = check)
        val binding = DeviceBinding(ByteArray(91) { kdev }, ByteArray(300) { kdev })
        val states = mutableListOf<PairingState>()

        init {
            val k = IdentityKeys.generate(random)
            db.saveIdentity(IdentitySeeds(k.edSeed, k.mlSeed))
            db.saveSignalIdentity(Signal.identityGenerate())
            coordinator.open(db)
        }

        fun flow(role: Role, words: ByteArray): PairingFlow =
            coordinator.beginPairing(role, SecretBuffer.takeOwnership(words.copyOf()), binding, random) { states += it }

        val last: PairingState get() = states.last()
    }

    private lateinit var a: Device
    private lateinit var b: Device

    @Before
    fun setUp() {
        if (PairingParser.backend == null) PairingParser.backend = IsolatedParser(ctx)
        dir = File(ctx.noBackupFilesDir, "pairflow").apply { deleteRecursively(); mkdirs() }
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

    private val words = ByteArray(32).also { SecureRandom().nextBytes(it) }

    /** A hosts, B connects; M1–M3 automatically; both show the safety number. */
    private fun toCompare(): Pair<PairingFlow, PairingFlow> {
        val fa = a.flow(Role.A, words)
        assertTrue(fa.start())
        assertEquals(PairingState.Waiting, a.last)
        val fb = b.flow(Role.B, words)
        assertTrue(fb.start())
        a.tor.wire.pump()
        assertEquals(PairingState.Compare, a.last)
        assertEquals(PairingState.Compare, b.last)
        val sa = fa.safetyNumber()!!
        val sb = fb.safetyNumber()!!
        assertEquals(60, sa.size)
        assertArrayEquals(sa, sb)
        return fa to fb
    }

    private fun digits(page: Int) = SecretBuffer.takeOwnership(
        ByteArray(PadBody.DIGITS) { i -> if (i < 5) page.toString().padStart(5, '0')[i].digitToInt().toByte() else (i % 10).toByte() },
    )

    private fun assertMessagesFlow() {
        val idA = a.db.contactIds().single()
        val idB = b.db.contactIds().single()
        for (d in listOf(a.db to idA, b.db to idB)) {
            d.first.setPad(d.second, Direction.SENT, Pad(1, 1, Pad.MAX))
            d.first.setPad(d.second, Direction.RECEIVED, Pad(2, 1, Pad.MAX))
        }
        // A → B and the acknowledgement back with the right counters (A30/F1: A 1/2, B 2/1).
        a.coordinator.withMessenger { it.send(idA, digits(11), Ttl.DAY_1) }
        val ct = a.tor.queued.last().second
        assertTrue(b.coordinator.withMessenger { it.receive(idB, ct) } is Inbound.Message)
        val ack = b.tor.queued.last().second
        assertEquals(Inbound.Acked(true), a.coordinator.withMessenger { it.receive(idA, ack) })
        // B → A.
        b.coordinator.withMessenger { it.send(idB, digits(22), Ttl.DAY_1) }
        assertTrue(a.coordinator.withMessenger { it.receive(idA, b.tor.queued.last().second) } is Inbound.Message)
    }

    @Test
    fun fullPairingStoresActiveContactsWithRolesAndWorkingSession() {
        val (fa, fb) = toCompare()
        fa.confirm()
        a.tor.wire.pump()
        assertEquals(PairingState.WaitingPeer, a.last)
        fb.confirm()
        a.tor.wire.pump()
        assertTrue(a.last is PairingState.Done)
        assertTrue(b.last is PairingState.Done)
        // A closed the channel after storing; B's close arriving after does not change the finished state.
        assertTrue(a.tor.calls.contains("pairClose"))

        val ca = a.db.loadContact(a.db.contactIds().single())!!.also { it.wipe() }
        val cb = b.db.loadContact(b.db.contactIds().single())!!.also { it.wipe() }
        assertEquals(ContactState.ACTIVE, ca.state)
        assertEquals(Role.A, ca.role)
        assertEquals(Role.B, cb.role)
        // The new contact was given to `:tor` at once.
        assertTrue(a.tor.keys.isNotEmpty() && b.tor.keys.isNotEmpty())
        assertEquals(a.tor.keys.last().hosts, b.tor.keys.last().clients)
        assertNull(fa.safetyNumber())
        assertMessagesFlow()
    }

    @Test
    fun bConfirmsFirst() {
        val (fa, fb) = toCompare()
        fb.confirm()
        a.tor.wire.pump()
        assertEquals(PairingState.WaitingPeer, b.last)
        fa.confirm()
        a.tor.wire.pump()
        assertTrue(a.last is PairingState.Done && b.last is PairingState.Done)
        assertMessagesFlow()
    }

    @Test
    fun rejectionLeavesNothingOnEitherSide() {
        val (fa, fb) = toCompare()
        fa.confirm()
        fb.reject()
        a.tor.wire.pump()
        assertEquals(PairingState.Failed(PairingState.Reason.REJECTED), b.last)
        assertEquals(PairingState.Failed(PairingState.Reason.CLOSED), a.last)
        assertTrue(a.db.contactIds().isEmpty() && b.db.contactIds().isEmpty())
        assertNull(fb.safetyNumber())
    }

    @Test
    fun a34KdevChallengeMatchesKeyCreation() {
        assertArrayEquals(app.ashleaf.storage.KeystoreKeys.K_DEV_CHALLENGE_TEXT.encodeToByteArray(), AttestationVerifier.KDEV_CHALLENGE)
    }

    @Test
    fun a34PeerDeviceFailingAttestationStoresNothing() {
        // B's verifier rejects A's device (e.g. not GrapheneOS): B shows DEVICE, neither stores.
        b.db.close()
        b = Device("b2", 9, check = AttestationCheck { _, _, _, _ -> throw AttestationException(AttestationFailure.BOOT_KEY) })
        a.tor.link(b.tor)
        val fa = a.flow(Role.A, words)
        assertTrue(fa.start())
        val fb = b.flow(Role.B, words)
        assertTrue(fb.start())
        a.tor.wire.pump()
        assertEquals(PairingState.Failed(PairingState.Reason.DEVICE), b.last)
        assertTrue(a.last is PairingState.Failed || a.last == PairingState.Waiting)
        assertTrue(a.db.contactIds().isEmpty() && b.db.contactIds().isEmpty())
    }

    @Test
    fun wrongWordsFailAuthenticationAndStoreNothing() {
        val fa = a.flow(Role.A, words)
        fa.start()
        val fb = b.flow(Role.B, ByteArray(32) { 1 })
        fb.start()
        a.tor.wire.pump()
        assertEquals(PairingState.Failed(PairingState.Reason.AUTH), b.last)
        assertTrue(a.last is PairingState.Failed)
        assertTrue(a.db.contactIds().isEmpty() && b.db.contactIds().isEmpty())
    }

    @Test
    fun tamperedMessageFailsPairing() {
        val fa = a.flow(Role.A, words)
        fa.start()
        val fb = b.flow(Role.B, words)
        a.tor.tamperNext = true // M2
        fb.start()
        a.tor.wire.pump()
        assertTrue(b.last is PairingState.Failed)
        assertTrue(a.last is PairingState.Failed)
        assertTrue(a.db.contactIds().isEmpty() && b.db.contactIds().isEmpty())
    }

    @Test
    fun unreachableAndLockAbortCleanly() {
        val fb = b.flow(Role.B, words)
        fb.start() // A does not host
        a.tor.wire.pump()
        assertEquals(PairingState.Failed(PairingState.Reason.UNREACHABLE), b.last)

        val (fa, _) = toCompare()
        a.coordinator.abortPairing() // lock
        a.tor.wire.pump()
        assertTrue(a.tor.calls.last() == "pairClose")
        assertNull(fa.safetyNumber())
        assertTrue(b.last is PairingState.Failed)
        assertTrue(a.db.contactIds().isEmpty() && b.db.contactIds().isEmpty())
    }

    @Test
    fun f3PairingClosedByTimeoutFails() {
        val (fa, _) = toCompare()
        a.tor.pairCallback!!(app.ashleaf.tor.PairEvent.Closed(PairChannel.End.CLOSED))
        assertEquals(PairingState.Failed(PairingState.Reason.CLOSED), a.last)
        assertNull(fa.safetyNumber())
    }

    /** A32/E5: a signed conversation deletion in pieces; the receiver acts only on a whole, verified one. */
    @Test
    fun a32DeleteConversationIsSignedAssembledAndReplaySafe() {
        val (fa, fb) = toCompare()
        fa.confirm(); fb.confirm()
        a.tor.wire.pump()
        assertMessagesFlow()
        val idA = a.db.contactIds().single()
        val idB = b.db.contactIds().single()
        assertTrue(b.db.ids(idB, now).isNotEmpty())

        val before = a.tor.queued.size
        a.coordinator.withMessenger { it.deleteConversation(idA) }
        assertTrue(a.db.ids(idA, now).isEmpty()) // own ones at once
        val parts = a.tor.queued.drop(before).map { it.second }
        assertEquals(5, parts.size)
        assertEquals(5, a.db.pendingOutbox(idA).size) // until ACK (A32)

        // A tampered piece: libsignal rejects, no messages are deleted.
        val bad = parts[2].copyOf().also { it[it.size - 1] = (it[it.size - 1] + 1).toByte() }
        assertTrue(b.coordinator.withMessenger { it.receive(idB, bad) } is Inbound.Rejected)

        val results = parts.map { ct -> b.coordinator.withMessenger { it.receive(idB, ct) } }
        assertEquals(Inbound.Control, results[3])
        assertEquals(Inbound.ConversationDeleted, results[4])
        assertTrue(b.db.ids(idB, now).isEmpty())
        assertTrue(b.db.contactIds().contains(idB)) // the contact and the session stay

        // B acknowledged the pieces; A's outgoing queue empties.
        val acks = b.tor.queued.takeLast(5).map { it.second }
        acks.forEach { ct -> a.coordinator.withMessenger { it.receive(idA, ct) } }
        assertTrue(a.db.pendingOutbox(idA).isEmpty())

        // Replay (same ciphertext): no repeated action.
        b.coordinator.withMessenger { it.send(idB, digits(33), Ttl.DAY_1) }
        assertTrue(b.coordinator.withMessenger { it.receive(idB, parts[4]) } !is Inbound.ConversationDeleted)
        assertTrue(b.db.ids(idB, now).isNotEmpty())
    }
}
