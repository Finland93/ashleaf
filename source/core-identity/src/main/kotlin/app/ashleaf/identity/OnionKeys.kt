package app.ashleaf.identity

import app.ashleaf.crypto.SecretBuffer
import app.ashleaf.crypto.Sodium
import org.bouncycastle.crypto.digests.SHA3Digest
import java.nio.ByteBuffer

/**
 * Per-connection onion keys (review 06 sections 2–4, A26).
 *
 * ```text
 * PRK_conn = HKDF-Extract("ashleaf/v1/conn-salt", seed_A ‖ seed_B)
 * offset   = uint32_be(Expand(PRK_conn, "ashleaf/v1/onion/offset", 4)) mod 86 400
 * e(t)     = floor((t − offset) / 86 400)
 * seed     = Expand(PRK_conn, "ashleaf/v1/onion/" ‖ lbl ‖ "/" ‖ X ‖ uint64_be(e), 32), lbl ∈ {svc, auth}
 * ```
 *
 * Derivation happens in the main process. `:tor` gets only [HostKeys] and [ClientKeys] values for epochs e and e±1
 * (A26/P4), never `PRK_conn`.
 *
 * SECURITY-REVIEW: [CRYPTO] separate labels per use, role and epoch; HKDF and key computations
 * from libsodium; SHA3-256 (Bouncy Castle) only for the address checksum (A26/P2).
 */
/** Half-open interval [from, until) in milliseconds. */
class Window(val from: Long, val until: Long) {
    operator fun contains(t: Long): Boolean = t >= from && t < until
}

object OnionKeys {
    const val SEED_BYTES = 32
    const val DAY_SECONDS = 86_400L
    const val OVERLAP_MS = 3_600_000L
    private const val DAY_MS = DAY_SECONDS * 1000
    private val SALT = "ashleaf/v1/conn-salt".toByteArray(Charsets.US_ASCII)
    private val OFFSET = "ashleaf/v1/onion/offset".toByteArray(Charsets.US_ASCII)
    private const val PREFIX = "ashleaf/v1/onion/"
    private const val ONION_VERSION: Byte = 3
    private val CHECKSUM = ".onion checksum".toByteArray(Charsets.US_ASCII)
    private const val B32 = "abcdefghijklmnopqrstuvwxyz234567"

    /** Host keys for one epoch: expanded Ed25519 for Tor and the peer's client auth public key. */
    class HostKeys(val epoch: Long, val serviceKey: SecretBuffer, val address: String, val clientAuthPublic: ByteArray) {
        fun wipe() = serviceKey.wipe()
        override fun toString() = "HostKeys(***)"
    }

    /** Client keys for the peer's service for one epoch. */
    class ClientKeys(val epoch: Long, val address: String, val authPrivate: SecretBuffer) {
        fun wipe() = authPrivate.wipe()
        override fun toString() = "ClientKeys(***)"
    }

    /** The seeds are consumed (wiped) after derivation. Order by role: A first. */
    fun connPrk(seedA: SecretBuffer, seedB: SecretBuffer): SecretBuffer {
        require(seedA.size == SEED_BYTES && seedB.size == SEED_BYTES)
        val ikm = SecretBuffer.concat(seedA, seedB)
        try {
            return Sodium.hkdfExtract(SALT, ikm)
        } finally {
            ikm.wipe()
            seedA.wipe()
            seedB.wipe()
        }
    }

    fun offsetSeconds(prk: SecretBuffer): Int {
        val b = Sodium.hkdfExpand(prk, OFFSET, 4)
        try {
            val v = b.withBytes { ByteBuffer.wrap(it).int.toLong() and 0xFFFF_FFFFL }
            return (v % DAY_SECONDS).toInt()
        } finally {
            b.wipe()
        }
    }

    fun epoch(nowMillis: Long, offsetSeconds: Int): Long =
        Math.floorDiv(nowMillis - offsetSeconds * 1000L, DAY_MS)

    /** Host: the current epoch, the previous one for an hour after the boundary and the next one for an hour before it (A26/P1). */
    fun hostedEpochs(nowMillis: Long, offsetSeconds: Int): List<Long> {
        val e = epoch(nowMillis, offsetSeconds)
        val into = nowMillis - offsetSeconds * 1000L - e * DAY_MS
        return buildList {
            add(e)
            if (into < OVERLAP_MS) add(e - 1)
            if (into >= DAY_MS - OVERLAP_MS) add(e + 1)
        }
    }

    /**
     * Hosting and client window of epoch [epoch] in milliseconds: epoch ± 1 h
     * (matches [hostedEpochs]). `:tor` activates keys from this without the PRK (A27/C6).
     */
    fun window(epoch: Long, offsetSeconds: Int): Window {
        val start = epoch * DAY_MS + offsetSeconds * 1000L
        return Window(start - OVERLAP_MS, start + DAY_MS + OVERLAP_MS)
    }

    /** C6: when locked `:tor` gets epochs e … e+[LOCKED_AHEAD] (the main process cannot derive keys when locked). */
    const val LOCKED_AHEAD = 7

    /** Epochs whose keys are given to `:tor`: unlocked e−1 … e+1, locked e−1 … e+7 (A27/C6). */
    fun scheduledEpochs(nowMillis: Long, offsetSeconds: Int, locked: Boolean): List<Long> {
        val e = epoch(nowMillis, offsetSeconds)
        return (e - 1..e + if (locked) LOCKED_AHEAD.toLong() else 1L).toList()
    }

    /** Client: the epoch of our own clock first, then the neighbours (tolerates a ±1 h clock difference). */
    fun clientEpochs(nowMillis: Long, offsetSeconds: Int): List<Long> {
        val e = epoch(nowMillis, offsetSeconds)
        return listOf(e, e + 1, e - 1)
    }

    internal fun seed(prk: SecretBuffer, label: String, role: Char, epoch: Long): SecretBuffer {
        require((label == "svc" || label == "auth") && (role == 'A' || role == 'B'))
        val info = "$PREFIX$label/$role".toByteArray(Charsets.US_ASCII) + ByteBuffer.allocate(8).putLong(epoch).array()
        return Sodium.hkdfExpand(prk, info, SEED_BYTES)
    }

    /** [role] = role of the service host (our own role). */
    fun host(prk: SecretBuffer, role: Char, epoch: Long): HostKeys {
        val svc = seed(prk, "svc", role, epoch)
        val auth = seed(prk, "auth", role, epoch)
        try {
            val address = address(Sodium.ed25519Public(svc))
            return HostKeys(epoch, Sodium.ed25519Expand(svc), address, Sodium.x25519Public(auth))
        } finally {
            svc.wipe()
            auth.wipe()
        }
    }

    /** [peerRole] = role of the peer (the service host). */
    fun client(prk: SecretBuffer, peerRole: Char, epoch: Long): ClientKeys {
        val svc = seed(prk, "svc", peerRole, epoch)
        try {
            return ClientKeys(epoch, address(Sodium.ed25519Public(svc)), seed(prk, "auth", peerRole, epoch))
        } finally {
            svc.wipe()
        }
    }

    /** rend-spec-v3: base32(pubkey ‖ checksum[0..2] ‖ 0x03), lower case, without ".onion". */
    fun address(publicKey: ByteArray): String {
        require(publicKey.size == Sodium.ED25519_PUBLIC_BYTES)
        return base32(publicKey + checksum(publicKey) + byteArrayOf(ONION_VERSION))
    }

    fun isValidAddress(address: String): Boolean {
        if (address.length != 56 || address.any { it !in B32 }) return false
        val raw = base32Decode(address) ?: return false
        val pub = raw.copyOfRange(0, 32)
        val check = checksum(pub)
        return raw[34] == ONION_VERSION && raw[32] == check[0] && raw[33] == check[1]
    }

    private fun checksum(pub: ByteArray): ByteArray {
        val d = SHA3Digest(256)
        val input = CHECKSUM + pub + byteArrayOf(ONION_VERSION)
        d.update(input, 0, input.size)
        val out = ByteArray(32)
        d.doFinal(out, 0)
        return out.copyOfRange(0, 2)
    }

    private fun base32(b: ByteArray): String {
        val sb = StringBuilder()
        var buffer = 0
        var bits = 0
        for (x in b) {
            buffer = (buffer shl 8) or (x.toInt() and 0xFF)
            bits += 8
            while (bits >= 5) {
                sb.append(B32[(buffer shr (bits - 5)) and 31])
                bits -= 5
            }
        }
        if (bits > 0) sb.append(B32[(buffer shl (5 - bits)) and 31])
        return sb.toString()
    }

    private fun base32Decode(s: String): ByteArray? {
        val out = java.io.ByteArrayOutputStream()
        var buffer = 0
        var bits = 0
        for (c in s) {
            val v = B32.indexOf(c)
            if (v < 0) return null
            buffer = (buffer shl 5) or v
            bits += 5
            if (bits >= 8) {
                out.write((buffer shr (bits - 8)) and 0xFF)
                bits -= 8
            }
        }
        return out.toByteArray().takeIf { it.size == 35 }
    }
}
