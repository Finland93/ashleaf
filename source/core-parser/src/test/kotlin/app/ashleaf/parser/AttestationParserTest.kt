package app.ashleaf.parser

import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Before
import org.junit.Test
import java.io.File

/** A34/G4: parsing of the attestation chain with Google's public test chains. */
@OptIn(InProcessParsing::class)
class AttestationParserTest {

    private val dir = File("../core-identity/src/test/resources/attestation/google")

    private fun chain(name: String) = (0..3).map { File(dir, "$name/cert$it.der").readBytes() }

    @Before
    fun install() {
        PairingParser.backend = InProcessParser
    }

    @After
    fun uninstall() {
        PairingParser.backend = null
    }

    @Test
    fun strongBoxEcChainFields() {
        val c = chain("algorithm_EC_SecurityLevel_StrongBox")
        val p = AttestationParser.parse(c)
        assertEquals(4, p.certs.size)
        assertEquals(CertSigAlg.ECDSA_SHA256, p.certs[0].sigAlg)
        assertEquals(CertSigAlg.RSA_SHA256, p.certs[3].sigAlg)
        assertEquals(0x30, p.certs[0].tbs[0].toInt())
        assertEquals(0x30, p.certs[0].spki[0].toInt())
        val k = p.leaf
        assertEquals(3L, k.attestationVersion)
        assertEquals(2L, k.attestationSecurityLevel)
        assertEquals(2L, k.keyMintSecurityLevel)
        assertArrayEquals("abc".toByteArray(), k.challenge)
        assertArrayEquals(ByteArray(32), k.verifiedBootKey)
        assertFalse(k.deviceLocked)
        assertEquals(2L, k.verifiedBootState)
        assertEquals(201907L, k.osPatchLevel)
        assertEquals(13L, k.packageCount)
        assertArrayEquals("android".toByteArray(), k.packageName)
        assertEquals(1, k.signatureDigests.size)
        assertEquals(32, k.signatureDigests[0].size)
    }

    @Test
    fun allVectorsParse() {
        for ((name, level) in listOf(
            "algorithm_EC_SecurityLevel_StrongBox" to 2L, "algorithm_EC_SecurityLevel_TEE" to 1L,
            "algorithm_RSA_SecurityLevel_StrongBox" to 2L, "algorithm_RSA_SecurityLevel_TEE" to 1L,
        )) {
            assertEquals(name, level, AttestationParser.parse(chain(name)).leaf.attestationSecurityLevel)
        }
    }

    @Test
    fun invalidChainsRejected() {
        val c = chain("algorithm_EC_SecurityLevel_StrongBox")
        assertThrows(ParseException::class.java) { AttestationParser.parse(c.take(1)) }
        assertThrows(ParseException::class.java) { AttestationParser.parse(c.drop(1)) } // leaf missing
        assertThrows(ParseException::class.java) { AttestationParser.parse(listOf(c[1], c[0], c[2], c[3])) }
        assertThrows(ParseException::class.java) { AttestationParser.parse(listOf(c[0].copyOf(c[0].size - 1)) + c.drop(1)) }
        assertThrows(ParseException::class.java) { AttestationParser.parse(listOf(ByteArray(5000)) + c.drop(1)) }
    }

    @Test
    fun lyingBackendIsCaught() {
        val c = chain("algorithm_EC_SecurityLevel_StrongBox")
        PairingParser.backend = object : ParserBackend {
            override fun parsePairing(msg: ByteArray, kind: Int, out: IntArray) = -1
            override fun parseFrame(frame: ByteArray, out: LongArray) = -1
            override fun envelopeKind(bytes: ByteArray) = -1
            override fun assembleSigned(input: ByteArray, out: LongArray) = -1
            override fun parseRecord(record: ByteArray, out: LongArray) = -1
            override fun parseAttestation(input: ByteArray, out: LongArray): Int {
                val code = InProcessParser.parseAttestation(input, out)
                out[1] = input.size.toLong() // the leaf tbs points outside the input
                return code
            }
        }
        assertThrows(ParseException::class.java) { AttestationParser.parse(c) }
    }
}
