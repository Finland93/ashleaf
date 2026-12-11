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
import app.ashleaf.storage.MessageKind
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
import org.junit.Assert.assertArrayEquals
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
 * A40: text messages between two devices. Fixed size, retention, deleting an own message also
 * from the receiver, and independence from pads. Base as in NoticeFlowTest; runs offline.
 */
@RunWith(AndroidJUnit4::class)
class TextFlowTest {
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
        dir = File(ctx.noBackupFilesDir, "textflow").apply { deleteRecursively(); mkdirs() }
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

    /** Character indices: H(9) e(32) i(36). */
    private fun text(vararg g: Int) = SecretBuffer.takeOwnership(ByteArray(g.size) { g[it].toByte() })

    private fun sendText(d: Device, ttl: Ttl, vararg g: Int): Long =
        checkNotNull(d.coordinator.withMessenger { it.sendText(id(d), text(*g), ttl) })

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
    fun textArrivesWithoutPadsAndKeepsFixedSize() {
        pair() // no pads: text does not need them (A40/T7)
        val sizes = mutableSetOf<Int>()
        sendText(a, Ttl.HOUR_1, 9, 32, 36)
        sizes += a.tor.queued.last().second.size
        sendText(a, Ttl.DAY_7, *IntArray(600) { it % 87 })
        sizes += a.tor.queued.last().second.size
        assertEquals(1, sizes.size) // the length does not show in the ciphertext size
        exchange()
        val (short, long) = received(b)
        b.db.read(short, now)!!.also { m ->
            assertEquals(MessageKind.TEXT, m.kind)
            m.body.withBytes<Unit> { bytes ->
                assertEquals(3, ((bytes[0].toInt() and 0xFF) shl 8) or (bytes[1].toInt() and 0xFF))
                assertArrayEquals(byteArrayOf(9, 32, 36), bytes.copyOfRange(2, 5))
            }
            m.body.wipe()
        }
        b.db.read(long, now)!!.body.wipe()
        // The sent one was acknowledged (E8).
        assertTrue(a.results.any { it is Inbound.Acked })
    }

    @Test
    fun invalidTextRejectedBeforeSending() {
        pair()
        val before = a.tor.queued.size
        for (bad in listOf(IntArray(0), IntArray(601) { 1 }, intArrayOf(1, 87), intArrayOf(255))) {
            assertThrows(IllegalArgumentException::class.java) { sendText(a, Ttl.HOUR_1, *bad) }
        }
        assertEquals(before, a.tor.queued.size)
    }

    @Test
    fun deletingOwnMessageDeletesItAtReceiverWithNotice() {
        pair()
        val first = sendText(a, Ttl.DAY_1, 2, 3)
        sendText(a, Ttl.DAY_1, 4, 5)
        exchange()
        val (r1, r2) = received(b)
        assertTrue(checkNotNull(a.coordinator.withMessenger { it.deleteMessage(id(a), first) }))
        assertNull(a.db.read(first, now))
        exchange()
        assertTrue(b.results.contains(Inbound.MessageDeletedBySender))
        assertNull(b.db.read(r1, now))
        b.db.read(r2, now)!!.body.wipe() // the second message stays
        // Deleting a received one affects only the own device: nothing goes to the network.
        val out = b.tor.queued.size
        assertTrue(checkNotNull(b.coordinator.withMessenger { it.deleteMessage(id(b), r2) }))
        assertEquals(out, b.tor.queued.size)
        assertNull(b.db.read(r2, now))
        // Unknown message: nothing.
        assertFalse(checkNotNull(a.coordinator.withMessenger { it.deleteMessage(id(a), first) }))
    }

    @Test
    fun padLockDoesNotBlockText() {
        pair()
        a.coordinator.setPads(id(a), Pad(100, 1, 99), Pad(200, 1, 99))
        b.coordinator.setPads(id(b), Pad(200, 1, 99), Pad(100, 1, 99))
        a.coordinator.withMessenger { it.padCompromised(id(a)) }
        exchange()
        sendText(a, Ttl.MIN_5, 10)
        sendText(b, Ttl.MIN_5, 11)
        exchange()
        assertEquals(1, received(a).size)
        assertEquals(1, received(b).size)
    }
}
