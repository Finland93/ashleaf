package app.ashleaf.identity

import app.ashleaf.parser.InProcessParser
import app.ashleaf.parser.InProcessParsing
import app.ashleaf.parser.PairingParser
import org.bouncycastle.asn1.ASN1EncodableVector
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.DERBitString
import org.bouncycastle.asn1.DERNull
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.DERSet
import org.bouncycastle.asn1.DERTaggedObject
import org.bouncycastle.asn1.ASN1Boolean
import org.bouncycastle.asn1.ASN1Enumerated
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.Extensions
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x509.Time
import org.bouncycastle.asn1.x509.V3TBSCertificateGenerator
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import java.io.File
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.time.LocalDate
import java.time.ZoneOffset
import java.util.Date

/**
 * A34/G1–G5: checking the chain and the conditions. The acceptance path is tested with the test's own
 * chains (own root only in this test); Google's public chains test real
 * signatures and rejection of an unknown root. The real Google root: unverified (needs a Pixel).
 */
class AttestationVerifierTest {

    companion object {
        @JvmStatic
        @BeforeClass
        @OptIn(InProcessParsing::class)
        fun install() {
            PairingParser.backend = InProcessParser
        }

        private val ECDSA_SHA256 = AlgorithmIdentifier(ASN1ObjectIdentifier("1.2.840.10045.4.3.2"))
        private val KEY_DESCRIPTION = ASN1ObjectIdentifier("1.3.6.1.4.1.11129.2.1.17")
        private const val PKG = "app.ashleaf"
        private val DIGEST = ByteArray(32) { 0x5A }
        private val BOOT_KEY = ByteArray(32) { 0x11 }
        private val CHALLENGE = "ashleaf/v1/kdev".toByteArray()
        private val PATCH_MS = LocalDate.of(2026, 11, 1).atStartOfDay(ZoneOffset.UTC).toInstant().toEpochMilli()
        private val NOW = PATCH_MS + 30L * 86_400_000L
    }

    private fun ec(): KeyPair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

    private data class Leaf(
        val challenge: ByteArray = CHALLENGE,
        val attSec: Int = 2,
        val kmSec: Int = 2,
        val bootKey: ByteArray = BOOT_KEY,
        val locked: Boolean = true,
        val bootState: Int = 1,
        val patch: Int = 202611,
        val pkg: String = PKG,
        val digest: ByteArray = DIGEST,
    )

    private fun tagged(tag: Int, v: org.bouncycastle.asn1.ASN1Encodable) = DERTaggedObject(true, tag, v)

    private fun keyDescription(l: Leaf): ByteArray {
        val appId = DERSequence(
            arrayOf(
                DERSet(DERSequence(arrayOf(DEROctetString(l.pkg.toByteArray()), ASN1Integer(1)))),
                DERSet(DEROctetString(l.digest)),
            ),
        )
        val sw = DERSequence(tagged(709, DEROctetString(appId.encoded)))
        val rot = DERSequence(
            arrayOf(DEROctetString(l.bootKey), ASN1Boolean.getInstance(l.locked), ASN1Enumerated(l.bootState), DEROctetString(ByteArray(32))),
        )
        val hw = DERSequence(arrayOf(tagged(704, rot), tagged(706, ASN1Integer(l.patch.toLong()))))
        return DERSequence(
            arrayOf(
                ASN1Integer(3), ASN1Enumerated(l.attSec), ASN1Integer(4), ASN1Enumerated(l.kmSec),
                DEROctetString(l.challenge), DEROctetString(ByteArray(0)), sw, hw,
            ),
        ).encoded
    }

    private fun cert(subject: String, issuer: String, pub: KeyPair, signer: KeyPair, serial: Long, ext: ByteArray?): ByteArray {
        val g = V3TBSCertificateGenerator()
        g.setSerialNumber(ASN1Integer(serial))
        g.setSignature(ECDSA_SHA256)
        g.setIssuer(X500Name("CN=$issuer"))
        g.setSubject(X500Name("CN=$subject"))
        g.setStartDate(Time(Date(0)))
        g.setEndDate(Time(Date(4_000_000_000_000L)))
        g.setSubjectPublicKeyInfo(SubjectPublicKeyInfo.getInstance(pub.public.encoded))
        if (ext != null) g.setExtensions(Extensions(Extension(KEY_DESCRIPTION, false, DEROctetString(ext))))
        val tbs = g.generateTBSCertificate()
        val sig = Signature.getInstance("SHA256withECDSA").apply { initSign(signer.private); update(tbs.encoded) }.sign()
        val v = ASN1EncodableVector()
        v.add(tbs)
        v.add(ECDSA_SHA256)
        v.add(DERBitString(sig))
        return DERSequence(v).encoded
    }

    private val root = ec()
    private val inter = ec()
    private val leafKey = ec()

    private fun chain(l: Leaf = Leaf(), rootSerial: Long = 1, leafIssuer: String = "inter"): List<ByteArray> = listOf(
        cert("leaf", leafIssuer, leafKey, inter, 3, keyDescription(l)),
        cert("inter", "root", inter, root, 2, null),
        cert("root", "root", root, root, rootSerial, null),
    )

    private fun encode(c: List<ByteArray>): ByteArray = c.fold(ByteArray(0)) { acc, d ->
        acc + byteArrayOf((d.size ushr 8).toByte(), d.size.toByte()) + d
    }

    private fun policy(revoked: Set<String> = emptySet(), bootKeys: Set<String> = setOf("11".repeat(32))) =
        AttestationPolicy(listOf(SubjectPublicKeyInfo.getInstance(root.public.encoded).encoded), revoked, bootKeys)

    private fun verifier(p: AttestationPolicy = policy()) = AttestationVerifier(p, PKG, DIGEST)

    private fun reason(block: () -> Unit): AttestationFailure =
        try {
            block()
            throw AssertionError("accepted")
        } catch (e: AttestationException) {
            e.reason
        }

    @Test
    fun validChainAccepted() {
        val spki = verifier().verify(encode(chain()), CHALLENGE, NOW, leafKey.public.encoded)
        assertArrayEquals(leafKey.public.encoded, spki)
        // K_dev at pairing: the patch level age is not checked (nowMs = null).
        verifier().verify(encode(chain(Leaf(patch = 202001))), CHALLENGE, null)
    }

    @Test
    fun eachConditionRejects() {
        val v = verifier()
        fun r(l: Leaf, now: Long? = NOW) = reason { v.verify(encode(chain(l)), CHALLENGE, now) }
        assertEquals(AttestationFailure.CHALLENGE, r(Leaf(challenge = "x".toByteArray())))
        assertEquals(AttestationFailure.SECURITY_LEVEL, r(Leaf(attSec = 1)))
        assertEquals(AttestationFailure.SECURITY_LEVEL, r(Leaf(kmSec = 1)))
        assertEquals(AttestationFailure.BOOT_STATE, r(Leaf(bootState = 0)))
        assertEquals(AttestationFailure.BOOT_STATE, r(Leaf(bootState = 2)))
        assertEquals(AttestationFailure.BOOT_KEY, r(Leaf(bootKey = ByteArray(32))))
        assertEquals(AttestationFailure.UNLOCKED, r(Leaf(locked = false)))
        assertEquals(AttestationFailure.PATCH, r(Leaf(patch = 202608)))
        assertEquals(AttestationFailure.PATCH, r(Leaf(patch = 202613)))
        assertEquals(AttestationFailure.APP_ID, r(Leaf(pkg = "app.other")))
        assertEquals(AttestationFailure.APP_ID, r(Leaf(digest = ByteArray(32))))
    }

    @Test
    fun chainProblemsReject() {
        assertEquals(AttestationFailure.ROOT, reason { verifier(AttestationPolicy(listOf(ByteArray(10)), emptySet(), setOf("11".repeat(32)))).verify(encode(chain()), CHALLENGE, NOW) })
        assertEquals(AttestationFailure.REVOKED, reason { verifier(policy(revoked = setOf("2"))).verify(encode(chain()), CHALLENGE, NOW) })
        assertEquals(AttestationFailure.CHAIN_NAME, reason { verifier().verify(encode(chain(leafIssuer = "other")), CHALLENGE, NOW) })
        assertEquals(AttestationFailure.KEY, reason { verifier().verify(encode(chain()), CHALLENGE, NOW, ec().public.encoded) })
        val c = chain().toMutableList()
        c[0] = c[0].copyOf().also { it[it.size - 3] = (it[it.size - 3].toInt() xor 1).toByte() }
        val r = reason { verifier().verify(encode(c), CHALLENGE, NOW) }
        assertTrue("$r", r == AttestationFailure.SIGNATURE || r == AttestationFailure.PARSE)
        // Replacing an intermediate certificate with another key: the signature does not match.
        val swapped = listOf(chain()[0], cert("inter", "root", ec(), root, 2, null), chain()[2])
        assertEquals(AttestationFailure.SIGNATURE, reason { verifier().verify(encode(swapped), CHALLENGE, NOW) })
        assertEquals(AttestationFailure.PARSE, reason { verifier().verify(ByteArray(3), CHALLENGE, NOW) })
    }

    @Test
    fun embeddedDataAndGoogleVectors() {
        val p = AttestationPolicy.embedded()
        assertEquals(2, p.roots.size)
        assertEquals(1850, p.revokedSerials.size)
        assertEquals(25, p.grapheneOsBootKeys.size)
        val rsa = MessageDigest.getInstance("SHA-256").digest(p.roots[0])
        assertEquals("feb2ea7551ee316e", rsa.joinToString("") { "%02x".format(it) }.take(16))
        // Google's public chains:
        // - The TEE chains end at Google's REAL RSA root: signatures, root and revocation list
        //   are accepted; rejection comes only from the security level (TEE is not StrongBox).
        // - RSA StrongBox ends at Google's test root: ROOT.
        // - EC StrongBox: the leaf issuer is the 3rd certificate of the chain, not the 2nd: CHAIN_NAME.
        val dir = File("src/test/resources/attestation/google")
        for ((d, want) in listOf(
            "algorithm_EC_SecurityLevel_TEE" to AttestationFailure.SECURITY_LEVEL,
            "algorithm_RSA_SecurityLevel_TEE" to AttestationFailure.SECURITY_LEVEL,
            "algorithm_RSA_SecurityLevel_StrongBox" to AttestationFailure.ROOT,
            "algorithm_EC_SecurityLevel_StrongBox" to AttestationFailure.CHAIN_NAME,
        )) {
            val enc = encode((0..3).map { File(dir, "$d/cert$it.der").readBytes() })
            assertEquals(d, want, reason { AttestationVerifier(p, PKG, DIGEST).verify(enc, "abc".toByteArray(), NOW) })
        }
        assertTrue(BigInteger("e35d38c6897d47e8", 16).signum() > 0)
    }
}
