package app.ashleaf.identity

import app.ashleaf.crypto.CryptoException
import app.ashleaf.crypto.SecretBuffer
import app.ashleaf.crypto.Sodium
import app.ashleaf.crypto.signal.Signal
import app.ashleaf.parser.EnvelopeKind
import app.ashleaf.parser.FrameParser
import app.ashleaf.parser.FrameType
import app.ashleaf.parser.PairingKind
import app.ashleaf.parser.PairingLayout
import app.ashleaf.parser.PairingParser
import app.ashleaf.parser.ParseException
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.security.SecureRandom

/** Pairing abort. Carries no data. Rule 19: shown to the user, not swallowed. */
class PairingException(val reason: Reason) : Exception(reason.name) {
    /** ATTESTATION = the peer's K_dev chain does not pass the attestation check (A34). */
    enum class Reason { MALFORMED, AUTH, STATE, ATTESTATION }
}

/**
 * Keys derived from the words (review 02 section 4).
 * SECURITY-REVIEW: [CRYPTO] separate versioned HKDF labels; E and PRK are wiped at once.
 */
class PairingKeys private constructor(
    val kPair: SecretBuffer,
    val onionSeed: SecretBuffer,
    val clientAuth: SecretBuffer,
) {
    fun wipe() {
        kPair.wipe()
        onionSeed.wipe()
        clientAuth.wipe()
    }

    companion object {
        private val SALT = "ashleaf/v1/pair-salt".encodeToByteArray()
        private val AUTH = "ashleaf/v1/pair/auth".encodeToByteArray()
        private val ONION = "ashleaf/v1/pair/onion".encodeToByteArray()
        private val CLIENT_AUTH = "ashleaf/v1/pair/client-auth".encodeToByteArray()

        /** Takes ownership of [entropy] and wipes it. */
        fun derive(entropy: SecretBuffer): PairingKeys {
            require(entropy.size == Bip39.ENTROPY_BYTES)
            val prk = try { Sodium.hkdfExtract(SALT, entropy) } finally { entropy.wipe() }
            try {
                return PairingKeys(
                    Sodium.hkdfExpand(prk, AUTH, 32),
                    Sodium.hkdfExpand(prk, ONION, 32),
                    Sodium.hkdfExpand(prk, CLIENT_AUTH, 32),
                )
            } finally {
                prk.wipe()
            }
        }
    }
}

/** The peer's data, authenticated. [connSeed] is a secret. */
class PeerBundle(
    val edPublic: ByteArray,
    val mlPublic: ByteArray,
    /** libsignal identity (33 bytes), pinned to the session (review 04, 2.1). */
    val signalIdentity: ByteArray,
    val kdevPublic: ByteArray,
    val chain: ByteArray,
    val connSeed: SecretBuffer,
)

/**
 * Inner frames PAIR_INIT and PAIR_CONFIRM: empty body, padded to the 1 KiB size class.
 * Counters per direction: B→A PAIR_INIT 1, A→B PAIR_CONFIRM 1, B→A PAIR_CONFIRM 2.
 *
 * SECURITY-REVIEW: the decrypted frame is parsed in `:parser` (isolated process), and
 * only the expected type and counter with an empty body is accepted; no other decrypted content is accepted during pairing.
 */
internal object PairingFrames {
    const val FRAME_BYTES = 1024
    private const val FRAME_VERSION: Byte = 1
    const val PAIR_INIT: Byte = 0x0A
    const val PAIR_CONFIRM: Byte = 0x0B

    fun frame(type: Byte, counter: Long): ByteArray =
        ByteBuffer.allocate(FRAME_BYTES).put(FRAME_VERSION).put(type).putLong(counter).putShort(0).array()

    fun pairInit() = frame(PAIR_INIT, 1)

    fun confirmFromA() = frame(PAIR_CONFIRM, 1)

    fun confirmFromB() = frame(PAIR_CONFIRM, 2)

    /** Is the decrypted frame of the expected type and counter, with an empty body? Otherwise MALFORMED. [plaintext] is wiped. */
    fun require(plaintext: SecretBuffer, type: FrameType, counter: Long) {
        val f = try {
            plaintext.withBytes { FrameParser.parse(it) }
        } catch (e: ParseException) {
            throw PairingException(PairingException.Reason.MALFORMED).apply { initCause(e) }
        } finally {
            plaintext.wipe()
        }
        if (f.type != type || f.counter != counter || f.bodyLen != 0) throw PairingException(PairingException.Reason.MALFORMED)
    }
}

/**
 * Building and authenticating messages (review 02 section 5, review 04 section 3).
 * Structure check: the Rust parser.
 * SECURITY-REVIEW: [CRYPTO] transcript, role separation, check order (MAC before signatures).
 */
internal object PairingProtocol {
    const val ROLE_A: Byte = PairingLayout.ROLE_A
    const val ROLE_B: Byte = PairingLayout.ROLE_B
    const val AUTH_BYTES = PairingLayout.AUTH

    private val TRANSCRIPT = "ashleaf/v1/pair/transcript".encodeToByteArray()
    private val SIG = "ashleaf/v1/pair/sig-".encodeToByteArray()
    private val MAC = "ashleaf/v1/pair/mac-".encodeToByteArray()

    /**
     * body = version ‖ role ‖ nonce ‖ Ed25519 ‖ ML-DSA-87 ‖ libsignal identity ‖ K_dev ‖ chain
     * ‖ prekey bundle (A only) ‖ connection seed. The bundle is in the body, so it is under the transcript and
     * thus under auth_A (review 04, 3.1).
     */
    fun body(
        role: Byte,
        nonce: ByteArray,
        edPublic: ByteArray,
        mlPublic: ByteArray,
        signalIdentity: ByteArray,
        binding: DeviceBinding,
        bundle: ByteArray,
        connSeed: SecretBuffer,
    ): ByteArray {
        require(nonce.size == PairingLayout.NONCE && edPublic.size == PairingLayout.ED25519_PUBLIC)
        require(mlPublic.size == PairingLayout.MLDSA87_PUBLIC && connSeed.size == PairingLayout.CONN_SEED)
        require(signalIdentity.size == PairingLayout.SIGNAL_IDENTITY)
        require(bundle.size == if (role == ROLE_A) PairingLayout.PREKEY_BUNDLE else 0)
        require(binding.publicKey.size in 1..PairingLayout.KDEV_MAX && binding.chain.size <= PairingLayout.CHAIN_MAX)
        val out = ByteArrayOutputStream()
        out.write(PairingLayout.VERSION.toInt())
        out.write(role.toInt())
        out.write(nonce)
        out.write(edPublic)
        out.write(mlPublic)
        out.write(signalIdentity)
        out.write(ByteBuffer.allocate(2).putShort(binding.publicKey.size.toShort()).array())
        out.write(binding.publicKey)
        out.write(ByteBuffer.allocate(4).putInt(binding.chain.size).array())
        out.write(binding.chain)
        out.write(bundle)
        connSeed.withBytes { out.write(it) }
        // Note: the internal buffer of ByteArrayOutputStream contains the seed; it is the message to send,
        // which lives as long as the pairing itself (the outgoing queue is wiped later).
        return out.toByteArray()
    }

    private fun lp(out: ByteArrayOutputStream, b: ByteArray) {
        out.write(ByteBuffer.allocate(4).putInt(b.size).array())
        out.write(b)
    }

    /** h = SHA-256(lp(label) ‖ lp(body_B) ‖ lp(body_A)). */
    fun transcript(bodyB: ByteArray, bodyA: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        lp(out, TRANSCRIPT)
        lp(out, bodyB)
        lp(out, bodyA)
        return Sodium.sha256(out.toByteArray())
    }

    private fun sigMsg(role: Byte, h: ByteArray) = SIG + byteArrayOf(role) + h

    private fun macMsg(role: Byte, h: ByteArray, ed: ByteArray, ml: ByteArray) = MAC + byteArrayOf(role) + h + ed + ml

    fun auth(role: Byte, h: ByteArray, identity: IdentityKeys, kPair: SecretBuffer, random: SecureRandom): ByteArray {
        val m = sigMsg(role, h)
        val ed = Sodium.ed25519Sign(identity.edSeed, m)
        val ml = MlDsa87.sign(identity.mlSeed, m, random)
        val mac = Sodium.hmacSha256(kPair, macMsg(role, h, ed, ml))
        return ed + ml + mac
    }

    /** MAC first (constant time), then both signatures. Error = AUTH. */
    fun verifyAuth(role: Byte, h: ByteArray, auth: ByteArray, edPublic: ByteArray, mlPublic: ByteArray, kPair: SecretBuffer) {
        if (auth.size != AUTH_BYTES) throw PairingException(PairingException.Reason.MALFORMED)
        val ed = auth.copyOfRange(0, PairingLayout.ED25519_SIG)
        val ml = auth.copyOfRange(PairingLayout.ED25519_SIG, PairingLayout.ED25519_SIG + PairingLayout.MLDSA87_SIG)
        val mac = auth.copyOfRange(PairingLayout.ED25519_SIG + PairingLayout.MLDSA87_SIG, AUTH_BYTES)
        try {
            Sodium.hmacSha256Verify(mac, kPair, macMsg(role, h, ed, ml))
            val m = sigMsg(role, h)
            Sodium.ed25519Verify(ed, m, edPublic)
            MlDsa87.verify(mlPublic, m, ml)
        } catch (e: CryptoException) {
            throw PairingException(PairingException.Reason.AUTH).apply { initCause(e) }
        }
    }

    fun parse(msg: ByteArray, kind: PairingKind): PairingLayout = try {
        PairingParser.parse(msg, kind)
    } catch (e: ParseException) {
        throw PairingException(PairingException.Reason.MALFORMED).apply { initCause(e) }
    }

    fun bundle(body: ByteArray, l: PairingLayout): PeerBundle = PeerBundle(
        edPublic = body.copyOfRange(PairingLayout.OFF_ED25519, PairingLayout.OFF_ED25519 + PairingLayout.ED25519_PUBLIC),
        mlPublic = body.copyOfRange(PairingLayout.OFF_MLDSA, PairingLayout.OFF_MLDSA + PairingLayout.MLDSA87_PUBLIC),
        signalIdentity = body.copyOfRange(PairingLayout.OFF_SIGNAL_ID, PairingLayout.OFF_SIGNAL_ID + PairingLayout.SIGNAL_IDENTITY),
        kdevPublic = body.copyOfRange(l.kdevOff, l.kdevOff + l.kdevLen),
        chain = body.copyOfRange(l.chainOff, l.chainOff + l.chainLen),
        connSeed = SecretBuffer.takeOwnership(body.copyOfRange(l.seedOff, l.seedOff + PairingLayout.CONN_SEED)),
    )

    fun prekeyBundle(body: ByteArray, l: PairingLayout): ByteArray = body.copyOfRange(l.bundleOff, l.bundleOff + l.bundleLen)

    /** Pre-check of the libsignal wrapper in the isolated process before decryption (A22/P1). */
    fun envelope(bytes: ByteArray, expected: EnvelopeKind) {
        val k = try {
            FrameParser.envelope(bytes)
        } catch (e: ParseException) {
            throw PairingException(PairingException.Reason.MALFORMED).apply { initCause(e) }
        }
        if (k != expected) throw PairingException(PairingException.Reason.MALFORMED)
    }

    /** A libsignal error during pairing = authentication error (rule 19: rejected, shown to the user). */
    inline fun <T> signal(block: () -> T): T = try {
        block()
    } catch (e: CryptoException) {
        throw PairingException(PairingException.Reason.AUTH).apply { initCause(e) }
    }
}

/** Shared state: keys, own connection seed, wiping. Any error ends the session. */
abstract class PairingSession internal constructor(
    protected val identity: IdentityKeys,
    protected val binding: DeviceBinding,
    /** Own libsignal identity; borrowed, the caller owns and wipes it. */
    protected val signalPair: SecretBuffer,
    entropy: SecretBuffer,
    protected val random: SecureRandom,
    /** Monotonic time (storage `MonotonicClock`), ms. */
    protected val clock: () -> Long,
    /** Check of the peer's K_dev chain (A34). In release always the full check. */
    private val attestation: AttestationCheck,
) {
    private var keys: PairingKeys? = PairingKeys.derive(entropy)

    /**
     * The peer's K_dev chain is checked and its leaf must be the K_dev sent in the
     * pairing. The challenge is the fixed creation challenge of K_dev; the patch level age is checked from a fresh
     * handshake (G6), because this chain describes the key creation time.
     */
    // SECURITY-REVIEW: runs after authenticating the peer and before the libsignal session.
    protected fun checkPeerDevice(peer: PeerBundle) {
        try {
            attestation.verify(peer.chain, AttestationVerifier.KDEV_CHALLENGE, null, peer.kdevPublic)
        } catch (e: AttestationException) {
            throw PairingException(PairingException.Reason.ATTESTATION).apply { initCause(e) }
        }
    }
    private var ownSeed: SecretBuffer? = SecretBuffer.takeOwnership(ByteArray(PairingLayout.CONN_SEED).also(random::nextBytes))
    protected var step = 0
    protected val signalPublic: ByteArray = Signal.identityPublic(signalPair)

    val isWiped: Boolean get() = keys == null

    protected val kPair: SecretBuffer get() = keys?.kPair ?: throw PairingException(PairingException.Reason.STATE)
    protected val seed: SecretBuffer get() = ownSeed ?: throw PairingException(PairingException.Reason.STATE)


    /**
     * A30, review 06 section 5: temporary pairing address from the words. A hosts ([onionHost]),
     * B is the client ([onionClient]). The caller owns the returned keys and wipes them (TorHostClient wipes).
     * SECURITY-REVIEW: [CRYPTO] only before authentication (the keys are wiped in finish and on abort).
     */
    fun onionHost(): OnionKeys.HostKeys {
        val k = keys ?: throw PairingException(PairingException.Reason.STATE)
        return OnionKeys.HostKeys(
            0, Sodium.ed25519Expand(k.onionSeed), OnionKeys.address(Sodium.ed25519Public(k.onionSeed)), Sodium.x25519Public(k.clientAuth),
        )
    }

    fun onionClient(): OnionKeys.ClientKeys {
        val k = keys ?: throw PairingException(PairingException.Reason.STATE)
        return OnionKeys.ClientKeys(
            0, OnionKeys.address(Sodium.ed25519Public(k.onionSeed)), k.clientAuth.withBytes { SecretBuffer.takeOwnership(it.copyOf()) },
        )
    }
    protected fun nonce() = ByteArray(PairingLayout.NONCE).also(random::nextBytes)

    protected fun expect(s: Int) {
        if (isWiped || step != s) throw PairingException(PairingException.Reason.STATE)
    }

    /** Runs a step; an error wipes the session (review 02: no new attempt with the same words). */
    protected inline fun <T> guarded(block: () -> T): T {
        var ok = false
        try {
            return block().also { ok = true }
        } finally {
            if (!ok) abort()
        }
    }

    /**
     * Successful authentication: K_pair and the derived keys are wiped, the own seed and the session move
     * to the confirmation step ([PendingPairing]).
     */
    protected fun finish(role: Byte, peer: PeerBundle, session: SecretBuffer): PendingPairing {
        val s = seed
        val safety = try {
            Signal.fingerprint(
                Signal.fingerprintId(identity.edPublic, identity.mlPublic, binding.publicKey), signalPublic,
                Signal.fingerprintId(peer.edPublic, peer.mlPublic, peer.kdevPublic), peer.signalIdentity,
            )
        } catch (e: CryptoException) {
            session.wipe()
            throw e
        }
        ownSeed = null
        keys?.wipe()
        keys = null
        return PendingPairing(role, peer, s, safety, session, signalPair, clock)
    }

    open fun abort() {
        keys?.wipe()
        keys = null
        ownSeed?.wipe()
        ownSeed = null
    }
}

/** Device A: shows the words. M1 in → M2 out → M3 in. */
class PairingInitiator(
    identity: IdentityKeys,
    binding: DeviceBinding,
    signalPair: SecretBuffer,
    entropy: SecretBuffer,
    random: SecureRandom,
    clock: () -> Long,
    attestation: AttestationCheck,
) : PairingSession(identity, binding, signalPair, entropy, random, clock, attestation) {

    private var bodyB: ByteArray? = null
    private var h: ByteArray? = null

    // SECURITY-REVIEW: prekeys only in memory for the duration of this pairing (review 04, 2.3);
    // wiped right after decrypting M3 and on every abort.
    private var prekeys: Signal.Prekeys? = null

    fun onM1(m1: ByteArray): ByteArray {
        expect(0)
        return guarded {
            PairingProtocol.parse(m1, PairingKind.M1)
            val pk = Signal.prekeysGenerate(signalPair, clock())
            prekeys = pk
            val bodyA = PairingProtocol.body(
                PairingProtocol.ROLE_A, nonce(), identity.edPublic, identity.mlPublic, signalPublic, binding, pk.bundle, seed,
            )
            val t = PairingProtocol.transcript(m1, bodyA)
            val auth = PairingProtocol.auth(PairingProtocol.ROLE_A, t, identity, kPair, random)
            bodyB = m1.copyOf()
            h = t
            step = 1
            bodyA + auth
        }
    }

    /** auth_B first; only then does libsignal decrypt PAIR_INIT (no unauthenticated data to libsignal). */
    fun onM3(m3: ByteArray): PendingPairing {
        expect(1)
        return guarded {
            val l3 = PairingProtocol.parse(m3, PairingKind.M3)
            val b = checkNotNull(bodyB)
            val l = PairingProtocol.parse(b, PairingKind.M1)
            val peer = PairingProtocol.bundle(b, l)
            var ok = false
            try {
                val auth = m3.copyOfRange(0, PairingLayout.AUTH)
                PairingProtocol.verifyAuth(PairingProtocol.ROLE_B, checkNotNull(h), auth, peer.edPublic, peer.mlPublic, kPair)
                checkPeerDevice(peer)
                val init = m3.copyOfRange(l3.tailOff, l3.tailOff + l3.tailLen)
                PairingProtocol.envelope(init, EnvelopeKind.PREKEY)
                val opened = PairingProtocol.signal {
                    Signal.accept(signalPair, peer.signalIdentity, checkNotNull(prekeys), init)
                }
                try {
                    PairingFrames.require(opened.plaintext, FrameType.PAIR_INIT, 1)
                } catch (e: PairingException) {
                    opened.session.wipe()
                    throw e
                }
                prekeys?.wipe()
                prekeys = null
                b.fill(0)
                bodyB = null
                step = 2
                ok = true
                finish(PairingProtocol.ROLE_A, peer, opened.session)
            } finally {
                if (!ok) peer.connSeed.wipe()
            }
        }
    }

    override fun abort() {
        super.abort()
        prekeys?.wipe()
        prekeys = null
    }
}

/** Device B: enters the words. M1 out → M2 in → M3 out. */
class PairingResponder(
    identity: IdentityKeys,
    binding: DeviceBinding,
    signalPair: SecretBuffer,
    entropy: SecretBuffer,
    random: SecureRandom,
    clock: () -> Long,
    attestation: AttestationCheck,
) : PairingSession(identity, binding, signalPair, entropy, random, clock, attestation) {

    private var bodyB: ByteArray? = null

    fun start(): ByteArray {
        expect(0)
        return guarded {
            val b = PairingProtocol.body(
                PairingProtocol.ROLE_B, nonce(), identity.edPublic, identity.mlPublic, signalPublic, binding, ByteArray(0), seed,
            )
            bodyB = b
            step = 1
            b.copyOf()
        }
    }

    /** auth_A first; only then does libsignal process A's prekey bundle. Returns M3. */
    fun onM2(m2: ByteArray): Pair<ByteArray, PendingPairing> {
        expect(1)
        return guarded {
            val l = PairingProtocol.parse(m2, PairingKind.M2)
            val bodyA = m2.copyOfRange(0, l.bodyLen)
            val authA = m2.copyOfRange(l.authOff, m2.size)
            val peer = PairingProtocol.bundle(bodyA, l)
            var ok = false
            try {
                val h = PairingProtocol.transcript(checkNotNull(bodyB), bodyA)
                PairingProtocol.verifyAuth(PairingProtocol.ROLE_A, h, authA, peer.edPublic, peer.mlPublic, kPair)
                checkPeerDevice(peer)
                val bundle = PairingProtocol.prekeyBundle(bodyA, l)
                val sealed = PairingProtocol.signal {
                    Signal.initiate(signalPair, peer.signalIdentity, bundle, clock(), PairingFrames.pairInit())
                }
                val authB = try {
                    PairingProtocol.auth(PairingProtocol.ROLE_B, h, identity, kPair, random)
                } catch (e: CryptoException) {
                    sealed.session.wipe()
                    throw e
                }
                bodyA.fill(0)
                bodyB?.fill(0)
                bodyB = null
                step = 2
                ok = true
                (authB + sealed.ciphertext) to finish(PairingProtocol.ROLE_B, peer, sealed.session)
            } finally {
                if (!ok) peer.connSeed.wipe()
            }
        }
    }
}

/**
 * An authenticated pairing that waits for mutual safety number confirmation (review 04,
 * 3.2 and 4: M4, M5). The contact is activated only when [isComplete].
 *
 * - A: [confirmLocal] → M4; then [onPeerConfirm](M5).
 * - B: [onPeerConfirm](M4) and [confirmLocal] in either order; the latter returns M5.
 *
 * [session] is always the newest libsignal session state. SECURITY-REVIEW (review 04, 2.6): the caller must
 * store it (compare-and-swap) before sending the returned message. Any error
 * or rejection by the user ([abort]) wipes everything; no partially paired contact remains.
 */
class PendingPairing internal constructor(
    private val role: Byte,
    val peer: PeerBundle,
    val ownConnSeed: SecretBuffer,
    /** Safety number: 60 digits (0–9), the same on both devices. */
    val safetyNumber: ByteArray,
    session: SecretBuffer,
    private val signalPair: SecretBuffer,
    private val clock: () -> Long,
) {
    private var current: SecretBuffer? = session
    private var localConfirmed = false
    private var peerConfirmed = false
    private var sent = false

    val session: SecretBuffer get() = current ?: throw PairingException(PairingException.Reason.STATE)
    val isComplete: Boolean get() = current != null && localConfirmed && peerConfirmed && (role == PairingProtocol.ROLE_A || sent)
    val isWiped: Boolean get() = current == null

    private fun replace(next: SecretBuffer) {
        current?.wipe()
        current = next
    }

    private inline fun <T> guarded(block: () -> T): T {
        if (isWiped) throw PairingException(PairingException.Reason.STATE)
        var ok = false
        try {
            return block().also { ok = true }
        } finally {
            if (!ok) abort()
        }
    }

    private fun seal(frame: ByteArray): ByteArray {
        val s = PairingProtocol.signal { Signal.encrypt(signalPair, peer.signalIdentity, session, frame, clock()) }
        replace(s.session)
        return s.ciphertext
    }

    /** The user confirmed that the safety numbers match. Returns the message to send, or null. */
    fun confirmLocal(): ByteArray? = guarded {
        if (localConfirmed) throw PairingException(PairingException.Reason.STATE)
        localConfirmed = true
        when {
            role == PairingProtocol.ROLE_A -> seal(PairingFrames.confirmFromA())
            peerConfirmed -> seal(PairingFrames.confirmFromB()).also { sent = true }
            else -> null
        }
    }

    /** The peer's PAIR_CONFIRM (A: M5, B: M4). Returns B's M5 if the own confirmation is already done. */
    fun onPeerConfirm(msg: ByteArray): ByteArray? = guarded {
        // A cannot get M5 before its own M4 (B cannot encrypt before decrypting M4).
        if (peerConfirmed || (role == PairingProtocol.ROLE_A && !localConfirmed)) {
            throw PairingException(PairingException.Reason.STATE)
        }
        PairingProtocol.envelope(msg, EnvelopeKind.SIGNAL)
        val opened = PairingProtocol.signal { Signal.decrypt(signalPair, peer.signalIdentity, session, msg) }
        replace(opened.session)
        PairingFrames.require(opened.plaintext, FrameType.PAIR_CONFIRM, if (role == PairingProtocol.ROLE_A) 2 else 1)
        peerConfirmed = true
        if (role == PairingProtocol.ROLE_B && localConfirmed) seal(PairingFrames.confirmFromB()).also { sent = true } else null
    }

    /** Rejection by the user, a timeout or an error: all pairing secrets are wiped. */
    fun abort() {
        current?.wipe()
        current = null
        peer.connSeed.wipe()
        ownConnSeed.wipe()
        safetyNumber.fill(0)
    }

    /** The finished pairing has been stored: this object's copies are wiped. */
    fun wipe() = abort()
}
