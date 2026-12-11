package app.ashleaf.identity

import app.ashleaf.parser.AttestationParser
import app.ashleaf.parser.CertSigAlg
import app.ashleaf.parser.ParseException
import app.ashleaf.parser.ParsedChain
import org.bouncycastle.crypto.Digest
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.digests.SHA384Digest
import org.bouncycastle.crypto.digests.SHA512Digest
import org.bouncycastle.crypto.params.ECPublicKeyParameters
import org.bouncycastle.crypto.params.RSAKeyParameters
import org.bouncycastle.crypto.signers.DSADigestSigner
import org.bouncycastle.crypto.signers.ECDSASigner
import org.bouncycastle.crypto.signers.RSADigestSigner
import org.bouncycastle.crypto.util.PublicKeyFactory
import java.math.BigInteger
import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.time.LocalDate
import java.time.ZoneOffset

/** Why the attestation was rejected. Carries no data. */
enum class AttestationFailure {
    PARSE, SIGNATURE, CHAIN_NAME, ROOT, REVOKED, SECURITY_LEVEL, BOOT_STATE, BOOT_KEY, UNLOCKED, PATCH, APP_ID, CHALLENGE, KEY,
}

class AttestationException(val reason: AttestationFailure) : GeneralSecurityException("attestation: $reason")

/**
 * Accepted roots (SubjectPublicKeyInfo DER), revoked serial numbers (hex, lower case, without
 * leading zeros) and the official GrapheneOS `verifiedBootKey` digests (hex). A34/G1, G2, G5.
 */
class AttestationPolicy(
    roots: List<ByteArray>,
    val revokedSerials: Set<String>,
    val grapheneOsBootKeys: Set<String>,
) {
    val roots: List<ByteArray> = roots.map { it.copyOf() }

    companion object {
        private const val DIR = "/app/ashleaf/identity/attestation/"

        private fun resource(name: String): ByteArray =
            checkNotNull(AttestationPolicy::class.java.getResourceAsStream(DIR + name)) { name }.use { it.readBytes() }

        private fun lines(name: String) =
            String(resource(name), Charsets.US_ASCII).lines().map { it.trim() }.filter { it.isNotEmpty() }

        /** Data embedded in the app. */
        fun embedded(): AttestationPolicy = AttestationPolicy(
            roots = listOf(resource("root-rsa.spki.der"), resource("root-ec.spki.der")),
            revokedSerials = lines("revoked-serials.txt").toSet(),
            grapheneOsBootKeys = lines("grapheneos-boot-keys.txt").map { it.substringBefore(' ') }.toSet(),
        )
    }
}

/**
 * Check of the Android Key Attestation chain (A34). Parsing in the isolated process
 * ([AttestationParser]); signatures (Bouncy Castle, G3) and conditions here.
 *
 * [packageName] and [signingDigest] are this app's own: the peer must be the same app
 * with the same signing key.
 */
class AttestationVerifier(
    private val policy: AttestationPolicy,
    private val packageName: String,
    signingDigest: ByteArray,
) {
    private val signingDigest = signingDigest.copyOf()

    companion object {
        const val STRONGBOX = 2L
        const val BOOT_SELF_SIGNED = 1L
        const val PATCH_MAX_AGE_DAYS = 60L

        /** Fixed creation challenge of K_dev (same as core-storage `KeystoreKeys`; an app test compares them). */
        val KDEV_CHALLENGE: ByteArray get() = "ashleaf/v1/kdev".encodeToByteArray()
        private const val DAY_MS = 86_400_000L
        private const val RSA_MIN_BITS = 2048
    }

    /**
     * Checks the peer's `DeviceChain`-encoded chain. [nowMs] = the largest time seen; null skips
     * only the patch level age (the K_dev chain describes the key creation time, the age is checked from a fresh
     * handshake, G6). [expectedLeafSpki] = the pinned key (K_dev) or null.
     * Returns the public key of the leaf (SubjectPublicKeyInfo DER).
     */
    // SECURITY-REVIEW: every attestation condition; any deviation = AttestationException.
    fun verify(encoded: ByteArray, challenge: ByteArray, nowMs: Long?, expectedLeafSpki: ByteArray? = null): ByteArray {
        val chain = try {
            AttestationParser.parseEncoded(encoded)
        } catch (_: ParseException) {
            throw AttestationException(AttestationFailure.PARSE)
        }
        return verify(chain, challenge, nowMs, expectedLeafSpki)
    }

    fun verify(chain: ParsedChain, challenge: ByteArray, nowMs: Long?, expectedLeafSpki: ByteArray? = null): ByteArray {
        val certs = chain.certs
        // 1. Signatures and names from the leaf to the root; the root signs itself.
        for (i in certs.indices) {
            val issuer = if (i + 1 < certs.size) certs[i + 1] else certs[i]
            if (!MessageDigest.isEqual(certs[i].issuer, issuer.subject)) fail(AttestationFailure.CHAIN_NAME)
            if (!signatureValid(certs[i].sigAlg, issuer.spki, certs[i].tbs, certs[i].signature)) fail(AttestationFailure.SIGNATURE)
        }
        // 2. The root is accepted (the whole key, not the name).
        val rootSpki = certs.last().spki
        if (policy.roots.none { MessageDigest.isEqual(it, rootSpki) }) fail(AttestationFailure.ROOT)
        // 3. No revoked serial numbers.
        for (c in certs) if (BigInteger(c.serial).toString(16) in policy.revokedSerials) fail(AttestationFailure.REVOKED)
        // 4. Leaf conditions.
        val k = chain.leaf
        if (k.attestationSecurityLevel != STRONGBOX || k.keyMintSecurityLevel != STRONGBOX) fail(AttestationFailure.SECURITY_LEVEL)
        if (k.verifiedBootState != BOOT_SELF_SIGNED) fail(AttestationFailure.BOOT_STATE)
        if (hex(k.verifiedBootKey) !in policy.grapheneOsBootKeys) fail(AttestationFailure.BOOT_KEY)
        if (!k.deviceLocked) fail(AttestationFailure.UNLOCKED)
        if (nowMs != null && !patchFresh(k.osPatchLevel, nowMs)) fail(AttestationFailure.PATCH)
        if (k.packageCount != 1L || !MessageDigest.isEqual(k.packageName, packageName.toByteArray(Charsets.UTF_8)) ||
            k.signatureDigests.size != 1 || !MessageDigest.isEqual(k.signatureDigests[0], signingDigest)
        ) {
            fail(AttestationFailure.APP_ID)
        }
        if (!MessageDigest.isEqual(k.challenge, challenge)) fail(AttestationFailure.CHALLENGE)
        val leafSpki = certs.first().spki
        if (expectedLeafSpki != null && !MessageDigest.isEqual(leafSpki, expectedLeafSpki)) fail(AttestationFailure.KEY)
        return leafSpki
    }

    private fun fail(r: AttestationFailure): Nothing = throw AttestationException(r)

    /** osPatchLevel = YYYYMM; at most 60 days from the first day of the month. */
    private fun patchFresh(level: Long, nowMs: Long): Boolean {
        if (level !in 200001..299912) return false
        val month = (level % 100).toInt()
        if (month !in 1..12) return false
        val start = LocalDate.of((level / 100).toInt(), month, 1).atStartOfDay(ZoneOffset.UTC).toInstant().toEpochMilli()
        return nowMs - start <= PATCH_MAX_AGE_DAYS * DAY_MS
    }

    // SECURITY-REVIEW: [CRYPTO] Bouncy Castle lightweight API; the key type must match the algorithm,
    // EC only P-256/P-384, RSA ≥ 2048 bits. Any exception in parsing = invalid.
    private fun signatureValid(alg: CertSigAlg, spki: ByteArray, tbs: ByteArray, sig: ByteArray): Boolean {
        val key = try {
            PublicKeyFactory.createKey(spki)
        } catch (_: java.io.IOException) {
            return false
        } catch (_: IllegalArgumentException) {
            return false
        }
        val digest: Digest = when (alg) {
            CertSigAlg.ECDSA_SHA256, CertSigAlg.RSA_SHA256 -> SHA256Digest()
            CertSigAlg.ECDSA_SHA384, CertSigAlg.RSA_SHA384 -> SHA384Digest()
            CertSigAlg.RSA_SHA512 -> SHA512Digest()
        }
        val ec = alg == CertSigAlg.ECDSA_SHA256 || alg == CertSigAlg.ECDSA_SHA384
        val signer = when {
            ec && key is ECPublicKeyParameters && key.parameters.curve.fieldSize in setOf(256, 384) ->
                DSADigestSigner(ECDSASigner(), digest)
            !ec && key is RSAKeyParameters && key.modulus.bitLength() >= RSA_MIN_BITS -> RSADigestSigner(digest)
            else -> return false
        }
        signer.init(false, key)
        signer.update(tbs, 0, tbs.size)
        return try {
            signer.verifySignature(sig)
        } catch (_: IllegalArgumentException) {
            false
        } catch (_: IllegalStateException) {
            false
        }
    }

    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
}
