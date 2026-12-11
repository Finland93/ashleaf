package app.ashleaf.parser

import java.io.ByteArrayOutputStream

/** Certificate signature algorithm (matches the Rust `SIG_*` values). */
enum class CertSigAlg(val code: Long) { ECDSA_SHA256(1), ECDSA_SHA384(2), RSA_SHA256(3), RSA_SHA384(4), RSA_SHA512(5) }

/** One certificate of the chain, parsed. `tbs` and `spki` are whole DER structures. */
class ParsedCert internal constructor(
    val der: ByteArray,
    val tbs: ByteArray,
    val sigAlg: CertSigAlg,
    val signature: ByteArray,
    val spki: ByteArray,
    /** INTEGER content (may start with 0x00). */
    val serial: ByteArray,
    val issuer: ByteArray,
    val subject: ByteArray,
)

/** KeyDescription of the leaf. The values are not yet accepted; that is done in core-identity. */
class KeyDescription internal constructor(
    val attestationVersion: Long,
    val attestationSecurityLevel: Long,
    val keyMintVersion: Long,
    val keyMintSecurityLevel: Long,
    val challenge: ByteArray,
    val verifiedBootKey: ByteArray,
    val deviceLocked: Boolean,
    val verifiedBootState: Long,
    /** YYYYMM, or -1 if missing. */
    val osPatchLevel: Long,
    val packageCount: Long,
    /** Name of the first package (empty if there are no packages). */
    val packageName: ByteArray,
    val packageVersion: Long,
    /** SHA-256 digests of the signing keys (0–4). */
    val signatureDigests: List<ByteArray>,
)

class ParsedChain internal constructor(val certs: List<ParsedCert>, val leaf: KeyDescription)

/**
 * Parsing of the attestation chain in the isolated process (A34/G4). The answer is checked
 * again: every offset is within the input and within its own certificate.
 */
object AttestationParser {
    const val MIN_CERTS = 2
    const val MAX_CERTS = 6
    const val MAX_CERT = 4096
    const val CERT_FIELDS = 13
    const val LEAF_FIELDS = 20
    const val MAX_DIGESTS = 4
    const val FIELDS = 1 + MAX_CERTS * CERT_FIELDS + LEAF_FIELDS
    const val ERR_ATTEST_LAYOUT = -105
    const val MAX_CHAIN = 16384
    private const val LEAF = 1 + MAX_CERTS * CERT_FIELDS
    private const val DIGEST = 32

    /** The peer's `DeviceChain`-encoded chain as is: `(length:u16 BE ‖ DER)*`, leaf first. */
    fun parseEncoded(encoded: ByteArray): ParsedChain {
        val b = PairingParser.backend ?: throw ParseException(PairingParser.ERR_NO_BACKEND)
        if (encoded.size !in 1..MAX_CHAIN) throw ParseException(ERR_ATTEST_LAYOUT)
        val out = LongArray(FIELDS)
        val code = b.parseAttestation(encoded, out)
        if (code != 0) throw ParseException(code)
        return fromFields(encoded, out)
    }

    /** [chain] leaf first, DER certificates. Error = [ParseException]. */
    fun parse(chain: List<ByteArray>): ParsedChain {
        if (chain.size !in MIN_CERTS..MAX_CERTS || chain.any { it.size !in 1..MAX_CERT }) {
            throw ParseException(ERR_ATTEST_LAYOUT)
        }
        val input = ByteArrayOutputStream().apply {
            for (c in chain) {
                write(c.size ushr 8)
                write(c.size and 0xFF)
                write(c)
            }
        }.toByteArray()
        return parseEncoded(input)
    }

    // SECURITY-REVIEW: the isolated process answer is not trusted. The certificate bounds are read
    // from the length fields only after Rust has accepted the chain; the count must match and every field
    // must lie within its own certificate.
    private fun fromFields(input: ByteArray, out: LongArray): ParsedChain {
        val bounds = ArrayList<IntRange>()
        var p = 0
        while (p < input.size) {
            if (p + 2 > input.size) throw ParseException(ERR_ATTEST_LAYOUT)
            val len = ((input[p].toInt() and 0xFF) shl 8) or (input[p + 1].toInt() and 0xFF)
            if (len !in 1..MAX_CERT || p + 2 + len > input.size || bounds.size == MAX_CERTS) throw ParseException(ERR_ATTEST_LAYOUT)
            bounds += (p + 2) until (p + 2 + len)
            p += 2 + len
        }
        if (bounds.size < MIN_CERTS || out[0] != bounds.size.toLong()) throw ParseException(ERR_ATTEST_LAYOUT)
        val certs = bounds.mapIndexed { i, r ->
            val f = i * CERT_FIELDS + 1
            fun part(k: Int): ByteArray = range(input, out[f + k], out[f + k + 1], r.first, r.last + 1)
            val alg = CertSigAlg.entries.firstOrNull { it.code == out[f + 2] } ?: throw ParseException(ERR_ATTEST_LAYOUT)
            ParsedCert(input.copyOfRange(r.first, r.last + 1), part(0), alg, part(3), part(5), part(7), part(9), part(11))
        }
        val lo = bounds[0].first
        val hi = bounds[0].last + 1
        fun leafPart(k: Int): ByteArray = range(input, out[LEAF + k], out[LEAF + k + 1], lo, hi)
        val digestCount = out[LEAF + 15]
        if (digestCount !in 0..MAX_DIGESTS.toLong() || out[LEAF + 8] !in 0..1 || out[LEAF + 11] < 0) {
            throw ParseException(ERR_ATTEST_LAYOUT)
        }
        val digests = (0 until digestCount.toInt()).map { range(input, out[LEAF + 16 + it], DIGEST.toLong(), lo, hi) }
        val name = if (out[LEAF + 11] == 0L) ByteArray(0) else leafPart(12)
        val leaf = KeyDescription(
            attestationVersion = out[LEAF],
            attestationSecurityLevel = out[LEAF + 1],
            keyMintVersion = out[LEAF + 2],
            keyMintSecurityLevel = out[LEAF + 3],
            challenge = leafPart(4),
            // rootOfTrust missing (e.g. the emulator's software Keystore) = empty; the verifier rejects it (BOOT_KEY).
            verifiedBootKey = if (out[LEAF + 7] == 0L) ByteArray(0) else leafPart(6),
            deviceLocked = out[LEAF + 8] == 1L,
            verifiedBootState = out[LEAF + 9],
            osPatchLevel = out[LEAF + 10],
            packageCount = out[LEAF + 11],
            packageName = name,
            packageVersion = out[LEAF + 14],
            signatureDigests = digests,
        )
        return ParsedChain(certs, leaf)
    }

    private fun range(input: ByteArray, off: Long, len: Long, lo: Int, hi: Int): ByteArray {
        if (off < lo || len < 0 || off + len > hi) throw ParseException(ERR_ATTEST_LAYOUT)
        return input.copyOfRange(off.toInt(), (off + len).toInt())
    }
}
