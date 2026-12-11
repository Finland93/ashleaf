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
import app.ashleaf.storage.Pad
import app.ashleaf.storage.PadBody
import app.ashleaf.storage.PadLock
import app.ashleaf.storage.PadLockedException
import app.ashleaf.storage.Ttl
import org.junit.Assert.assertThrows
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
 * A39/L1–L4: pad lock between two devices. T-34 (PAD_COMPROMISED locks both ends),
 * L2 ("Check failed" per pad, a second rejection locks), new pads and blocking the old identifier.
 * Base as in NoticeFlowTest: isolated parser, `:tor` faked, runs offline.
 */
@RunWith(AndroidJUnit4::class)
class PadLockFlowTest {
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
        dir = File(ctx.noBackupFilesDir, "padlockflow").apply { deleteRecursively(); mkdirs() }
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

    private fun id(d: Device): Long = d.db.contactIds().single()

    /** A sends with pad [aOut], B sends with pad [bOut]; pages 1–99. */
    private fun pads(aOut: Int, bOut: Int) {
        a.coordinator.setPads(id(a), Pad(aOut, 1, 99), Pad(bOut, 1, 99))
        b.coordinator.setPads(id(b), Pad(bOut, 1, 99), Pad(aOut, 1, 99))
    }

    private fun body(page: Int) = SecretBuffer.takeOwnership(
        ByteArray(PadBody.DIGITS) { i ->
            if (i < PadBody.GROUP_DIGITS) page.toString().padStart(5, '0')[i].digitToInt().toByte() else ((i * 7) % 10).toByte()
        },
    )

    private fun send(d: Device, page: Int): Long = checkNotNull(d.coordinator.withMessenger { it.send(id(d), body(page), Ttl.DAY_1) })

    /** Delivered in both directions until the queues are empty (ACKs included). */
    private fun exchange() {
        while (true) {
            val fromA = a.newOut()
            val fromB = b.newOut()
            if (fromA.isEmpty() && fromB.isEmpty()) return
            fromA.forEach(b::deliver)
            fromB.forEach(a::deliver)
        }
    }

    private fun received(d: Device): List<Long> = d.results.filterIsInstance<Inbound.Message>().map { it.id }

    @Test
    fun t34PadCompromisedLocksBothEndsUntilNewPads() {
        pair()
        pads(100, 200)
        send(a, 1)
        exchange()
        assertEquals(1, received(b).size)
        // B's message is on the way when A reports the pad compromised.
        send(b, 1)
        val inFlight = b.newOut()
        a.coordinator.withMessenger { it.padCompromised(id(a)) }
        assertEquals(PadLock.OWN_COMPROMISED, a.db.padLock(id(a)))
        inFlight.forEach(a::deliver)
        assertTrue(a.results.contains(Inbound.PadMessageRejected))
        assertEquals(0, received(a).size)
        exchange()
        assertTrue(b.results.contains(Inbound.PadCompromised))
        assertEquals(PadLock.PEER_COMPROMISED, b.db.padLock(id(b)))
        // L3: sending blocked on both ends; earlier messages stay.
        assertThrows(PadLockedException::class.java) { send(a, 2) }
        assertThrows(PadLockedException::class.java) { send(b, 2) }
        assertEquals(2, b.db.ids(id(b), now).size) // received + own sent
        // L4: the earlier identifier is not accepted; new pads remove the lock, the same page number works in a new pad.
        assertFalse(a.coordinator.replacePads(id(a), Pad(100, 1, 99), Pad(201, 1, 99)))
        assertFalse(a.coordinator.replacePads(id(a), Pad(101, 1, 99), Pad(200, 1, 99)))
        assertTrue(a.coordinator.replacePads(id(a), Pad(101, 1, 99), Pad(201, 1, 99)))
        assertTrue(b.coordinator.replacePads(id(b), Pad(201, 1, 99), Pad(101, 1, 99)))
        assertNull(a.db.padLock(id(a)))
        send(a, 1)
        exchange()
        assertEquals(2, received(b).size)
    }

    @Test
    fun padCompromisedForOldPadIsIgnoredSilently() {
        pair()
        pads(100, 200)
        a.coordinator.withMessenger { it.padCompromised(id(a)) }
        val late = a.newOut()
        // B has already recorded new pads: the report concerns a pad that is current in neither direction.
        assertTrue(b.coordinator.replacePads(id(b), Pad(300, 1, 99), Pad(400, 1, 99)))
        late.forEach(b::deliver)
        assertFalse(b.results.contains(Inbound.PadCompromised))
        assertTrue(b.results.none { it is Inbound.Rejected })
        assertNull(b.db.padLock(id(b)))
    }

    @Test
    fun l2CheckFailedCountsPerPadAndSecondLocksBothEnds() {
        pair()
        pads(100, 200)
        for (p in 1..3) send(a, p)
        exchange()
        val (m1, m2, m3) = received(b)
        assertEquals(1, b.coordinator.withMessenger { it.checkFailed(id(b), m1) })
        assertNull(b.coordinator.withMessenger { it.checkFailed(id(b), m1) }) // only once
        exchange()
        assertEquals(listOf(Inbound.PeerCheckFailed(false)), a.results.filterIsInstance<Inbound.PeerCheckFailed>())
        assertNull(a.db.padLock(id(a)))
        assertEquals(2, b.coordinator.withMessenger { it.checkFailed(id(b), m2) })
        assertEquals(PadLock.CHECK_FAILED, b.db.padLock(id(b)))
        exchange()
        assertTrue(a.results.contains(Inbound.PeerCheckFailed(true)))
        assertEquals(PadLock.CHECK_FAILED, a.db.padLock(id(a)))
        // New pad: the counter starts over, and a message of the earlier pad does not increase it.
        assertTrue(a.coordinator.replacePads(id(a), Pad(101, 1, 99), Pad(201, 1, 99)))
        assertTrue(b.coordinator.replacePads(id(b), Pad(201, 1, 99), Pad(101, 1, 99)))
        assertNull(b.coordinator.withMessenger { it.checkFailed(id(b), m3) })
        send(a, 1)
        exchange()
        assertEquals(1, b.coordinator.withMessenger { it.checkFailed(id(b), received(b).last()) })
        exchange()
        assertNull(a.db.padLock(id(a)))
        assertNull(b.db.padLock(id(b)))
    }
}
