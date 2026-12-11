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
import app.ashleaf.storage.ContactState
import app.ashleaf.identity.Notify
import app.ashleaf.identity.OnionKeys
import app.ashleaf.identity.SignedMessages
import app.ashleaf.parser.FrameType
import app.ashleaf.parser.RecordParser
import org.junit.Assert.assertNotNull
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
 * A37 (review 07): wipe notices between two devices (K_notify, ML-DSA, isolated
 * parser); `:tor` faked (arming and trigger as in RAM). Base as in HandshakeFlowTest:
 * the isolated parser; `:tor` faked. K_dev is a JDK P-256 key (StrongBox on a device) and the
 * attestation chain is test filler whose first "certificate" is the challenge. Runs offline.
 */
@RunWith(AndroidJUnit4::class)
class NoticeFlowTest {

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
        dir = File(ctx.noBackupFilesDir, "notice").apply { deleteRecursively(); mkdirs() }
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

    /** `:tor` trigger: the reason's armed ciphertexts as NOTIFY records to the peer (in order). */
    private fun fired(from: Device, reason: Int): List<ByteArray> =
        checkNotNull(from.tor.armed[from.handle]).filter { it.first == reason }.map { RecordParser.notify(it.second.copyOf()) }

    private fun state(d: Device): ContactState? = d.db.contactIds().singleOrNull()?.let { id -> d.db.loadContact(id)?.also { it.wipe() }?.state }

    @Test
    fun pairingArmsEveryReasonForTheContact() {
        pair()
        val armed = checkNotNull(a.tor.armed[a.handle])
        // 5 STATUS pieces for each reason; duress = STATUS 0x05 + REVOCATION (10).
        assertEquals(5, armed.count { it.first == 0x02 })
        assertEquals(5, armed.count { it.first == 0x03 })
        assertEquals(5, armed.count { it.first == 0x04 })
        assertEquals(10, armed.count { it.first == 0x05 })
        assertTrue(armed.all { it.second.size == RecordParser.NOTIFY_LEN })
        assertNotNull(b.tor.armed[b.handle])
    }

    @Test
    fun wipeNoticeShownAndNothingDeleted() {
        pair()
        fired(a, 0x03).forEach(b::deliver)
        assertEquals(listOf<Inbound>(Inbound.PeerNotice(0x03)), b.results.filter { it !is Inbound.Control })
        // The other reasons of the same arming share the msg_id (only one ever fires): the second is skipped as a replay.
        fired(a, 0x04).forEach(b::deliver)
        assertEquals(1, b.results.count { it is Inbound.PeerNotice })
        // J5: the contact, session and messaging stay (A25: no automatic deletion).
        assertEquals(ContactState.ACTIVE, state(b))
    }

    @Test
    fun duressSignalsDangerAndRevokesWithoutDeleting() {
        pair()
        val idB = b.db.contactIds().single()
        fired(a, 0x05).forEach(b::deliver)
        val shown = b.results.filter { it !is Inbound.Control }
        assertEquals(listOf(Inbound.PeerNotice(0x05), Inbound.Revoked), shown)
        assertEquals(ContactState.REVOKED, state(b))
        // Nothing is armed or sent for a revoked one; incoming is rejected.
        assertTrue(checkNotNull(b.tor.armed[b.handle]).isEmpty())
        val out = b.tor.queued.size
        now += 30L * 60 * 60 * 1000
        assertEquals(0, b.coordinator.handshakes())
        assertEquals(out, b.tor.queued.size)
        // The user deletes it themself (J5).
        assertTrue(b.coordinator.removeFlaggedContact(idB))
        assertTrue(b.db.contactIds().isEmpty())
        assertTrue("remove${b.handle}" in b.tor.calls)
    }

    @Test
    fun replayTamperAndWrongDirectionRejected() {
        pair()
        val records = fired(a, 0x02)
        records.forEach(b::deliver)
        assertEquals(1, b.results.count { it is Inbound.PeerNotice })
        records.forEach(b::deliver) // replay: msg_id does not grow → skipped silently
        assertEquals(1, b.results.count { it is Inbound.PeerNotice })
        val bad = fired(a, 0x03).first().also { it[RecordParser.HEADER + 100] = (it[RecordParser.HEADER + 100].toInt() xor 1).toByte() }
        b.deliver(bad)
        assertEquals(Inbound.Rejected(Inbound.Reason.CRYPTO), b.results.last())
        // The own notice back to itself: the key of the peer's direction does not open it.
        fired(a, 0x04).first().let(a::deliver)
        assertEquals(Inbound.Rejected(Inbound.Reason.CRYPTO), a.results.last())
        assertEquals(ContactState.ACTIVE, state(b))
    }

    @Test
    fun notifyChannelCarriesOnlyNotices() {
        pair()
        // A conversation deletion signed with A's real keys in the notice channel is rejected.
        val c = checkNotNull(a.db.loadContact(a.db.contactIds().single()))
        val seeds = checkNotNull(a.db.loadIdentity())
        val identity = IdentityKeys(seeds.ed, seeds.ml)
        val own = Signal.fingerprintId(identity.edPublic, identity.mlPublic, a.binding.publicKey)
        val peer = Signal.fingerprintId(c.edPublic, c.mlPublic, c.kdevPublic)
        val prk = OnionKeys.connPrk(c.ownConnSeed, c.peerConnSeed) // A = role A
        val key = Notify.key(prk, 'A')
        prk.wipe()
        val parts = SignedMessages.deleteConversation(Notify.msgId(now), identity, own, peer, random)
        identity.wipe()
        parts.forEachIndexed { i, p ->
            val frame = Messenger.build(FrameType.SIGNED_PART, (i + 1).toLong(), p)
            b.deliver(RecordParser.notify(Notify.seal(key, 'A', frame)))
        }
        key.wipe()
        assertEquals(Inbound.Rejected(Inbound.Reason.MALFORMED), b.results.last())
        assertTrue(b.results.none { it == Inbound.ConversationDeleted })
    }

    @Test
    fun wipeFiresArmedNoticesAndLeavesTorRunning() {
        pair()
        assertTrue(a.coordinator.wipe(0x03))
        assertEquals(0x03, a.tor.firedReason)
        assertTrue("release" in a.tor.calls)
        assertFalse("shutdown" in a.tor.calls)
        assertTrue(a.coordinator.wipe(null)) // a later wipe call does not stop the triggered `:tor`
        assertFalse("shutdown" in a.tor.calls)
        // `:tor` not running: no trigger, an ordinary stop and the disk state is destroyed on the caller's side.
        b.tor.fireResult = -1
        assertFalse(b.coordinator.wipe(0x02))
        assertTrue("shutdown" in b.tor.calls)
    }
}
