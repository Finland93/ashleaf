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
 * A25/G9 (review 09): a third-party report between four devices. Base as in
 * HandshakeFlowTest: a handshake between two devices with the real libsignal, ML-DSA and
 * the isolated parser; `:tor` faked. K_dev is a JDK P-256 key (StrongBox on a device) and the
 * attestation chain is test filler whose first "certificate" is the challenge. Runs offline.
 */
@RunWith(AndroidJUnit4::class)
class ReportFlowTest {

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

    private lateinit var devices: List<Device>

    private val marks = HashMap<Device, Int>()

    @Before
    fun setUp() {
        if (PairingParser.backend == null) PairingParser.backend = IsolatedParser(ctx)
        dir = File(ctx.noBackupFilesDir, "report").apply { deleteRecursively(); mkdirs() }
        devices = listOf(Device("a", 7), Device("b", 9), Device("c", 11), Device("d", 13))
    }

    @After
    fun tearDown() {
        devices.forEach { it.db.close() }
        dir.deleteRecursively()
    }

    private fun ownEd(d: Device): ByteArray {
        val s = checkNotNull(d.db.loadIdentity())
        val k = IdentityKeys(s.ed, s.ml)
        return k.edPublic.copyOf().also { k.wipe() }
    }

    private fun peerEd(d: Device, id: Long): ByteArray = checkNotNull(d.db.loadContact(id)).also { it.wipe() }.edPublic

    /** (device, handle) → (peer, its handle) by the identity public key. */
    private fun route(d: Device, h: Int): Pair<Device, Int>? {
        val id = d.db.contactForHandle(h) ?: return null
        val ed = peerEd(d, id)
        val to = devices.firstOrNull { ownEd(it).contentEquals(ed) } ?: return null
        val mine = ownEd(d)
        val back = to.db.contactIds().firstOrNull { peerEd(to, it).contentEquals(mine) } ?: return null
        return to to checkNotNull(to.db.torHandle(back))
    }

    private fun pair(x: Device, y: Device) {
        x.tor.link(y.tor)
        val words = ByteArray(32).also(random::nextBytes)
        val fx = x.flow(Role.A, words)
        assertTrue(fx.start())
        val fy = y.flow(Role.B, words)
        assertTrue(fy.start())
        x.tor.wire.pump()
        fx.confirm()
        fy.confirm()
        x.tor.wire.pump()
        flush()
    }

    private fun flush() = devices.forEach { marks[it] = it.tor.queued.size }

    /** Routes everyone's queues to the peers until nothing more is sent. */
    private fun exchange() {
        repeat(60) {
            var moved = false
            for (d in devices) {
                val out = d.tor.queued.drop(marks[d] ?: 0)
                marks[d] = d.tor.queued.size
                for ((h, ct) in out) {
                    val (to, th) = route(d, h) ?: continue
                    moved = true
                    checkNotNull(to.tor.callback)(th, ct.copyOf())
                }
            }
            if (!moved) return
        }
        error("exchange did not finish")
    }

    private fun idOf(d: Device, peer: Device): Long = d.db.contactIds().single { peerEd(d, it).contentEquals(ownEd(peer)) }

    @Test
    fun reportWarnsOnlyThoseWhoKnowTheContactAndDeletesNothing() {
        val (a, b, c, d) = devices
        pair(a, b)
        pair(a, c)
        pair(b, c)
        pair(a, d)
        val bC = idOf(b, c)
        // C's device fails attestation in A's handshake → 5.2 on A → 0x0A to B and D.
        c.keys.deviceOk = false
        assertTrue(a.coordinator.handshakes() >= 1)
        exchange()
        assertTrue(a.results.any { it == Inbound.ContactRemoved(clone = false) })
        assertEquals(3 - 1, a.db.contactIds().size)
        // B knows C: a lasting warning and a handshake at once; no deletion.
        assertTrue(b.results.contains(Inbound.Reported(bC)))
        assertTrue(b.db.isReported(bC))
        assertEquals(2, b.db.contactIds().size)
        assertTrue(bC in b.db.handshakesDue(now))
        // D does not know C: nothing visible.
        assertTrue(d.results.none { it is Inbound.Reported || it is Inbound.Rejected })
        assertTrue(d.db.contactIds().none { d.db.isReported(it) })
        // Acknowledging removes the warning; user deletion is allowed only for a warned one.
        assertTrue(b.coordinator.dismissReport(bC))
        assertFalse(b.db.isReported(bC))
        assertFalse(b.coordinator.removeFlaggedContact(bC))
        b.db.setReported(bC, true)
        assertTrue(b.coordinator.removeFlaggedContact(bC))
        assertEquals(1, b.db.contactIds().size)
    }
}
