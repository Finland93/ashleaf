package app.ashleaf.identity

import app.ashleaf.crypto.CryptoException
import app.ashleaf.crypto.SecretBuffer
import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters
import org.bouncycastle.crypto.params.ParametersWithContext
import org.bouncycastle.crypto.signers.MLDSASigner
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * ML-DSA-87 against the official NIST ACVP test vectors (FIPS 204).
 * Source and checksums: the file headers.
 *
 * - keyGen: [MlDsa87.publicKey] from the seed = the NIST public key (25 cases).
 * - sigVer (external interface, pure): all 15 cases with BC's signer and
 *   context (confirms the library and parameter set); our own [MlDsa87.verify] uses
 *   an empty context, so it runs the empty-context case and also checks
 *   that valid signatures made with a context are rejected.
 * - sigGen is left out: the vectors give an expanded private key, the interface takes only a seed.
 */
class MlDsa87VectorTest {

    private fun hex(s: String): ByteArray {
        require(s.length % 2 == 0)
        return ByteArray(s.length / 2) { i -> s.substring(2 * i, 2 * i + 2).toInt(16).toByte() }
    }

    private fun rows(name: String): List<List<String>> {
        val stream = checkNotNull(javaClass.getResourceAsStream("/acvp/$name")) { name }
        return stream.bufferedReader().readLines()
            .filter { it.isNotBlank() && !it.startsWith("#") }
            .map { it.trim().split(' ') }
    }

    private class SigCase(val tcId: Int, val passed: Boolean, val pk: ByteArray, val ctx: ByteArray, val msg: ByteArray, val sig: ByteArray)

    private fun sigCases(): List<SigCase> = rows("ml-dsa-87-sigver.txt").map { r ->
        assertEquals(6, r.size)
        SigCase(r[0].toInt(), r[1].toBooleanStrict(), hex(r[2]), if (r[3] == "-") ByteArray(0) else hex(r[3]), hex(r[4]), hex(r[5]))
    }

    @Test
    fun keyGenMatchesNist() {
        val cases = rows("ml-dsa-87-keygen.txt")
        assertEquals(25, cases.size)
        for (r in cases) {
            assertEquals(3, r.size)
            val seed = SecretBuffer.takeOwnership(hex(r[1]))
            val expected = hex(r[2])
            assertEquals(MlDsa87.PUBLIC_BYTES, expected.size)
            assertArrayEquals("tcId ${r[0]}", expected, MlDsa87.publicKey(seed))
            seed.wipe()
        }
    }

    @Test
    fun sigVerMatchesNistWithContext() {
        val cases = sigCases()
        assertEquals(15, cases.size)
        assertTrue(cases.any { it.passed } && cases.any { !it.passed })
        for (c in cases) {
            val s = MLDSASigner()
            s.init(false, ParametersWithContext(MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_87, c.pk), c.ctx))
            s.update(c.msg, 0, c.msg.size)
            assertEquals("tcId ${c.tcId}", c.passed, s.verifySignature(c.sig))
        }
    }

    @Test
    fun ownVerifyAgreesOnEmptyContextAndRejectsForeignContext() {
        val cases = sigCases()
        val empty = cases.filter { it.ctx.isEmpty() }
        assertTrue("no empty-context case in the vectors", empty.isNotEmpty())
        for (c in empty) {
            if (c.passed) {
                MlDsa87.verify(c.pk, c.msg, c.sig)
            } else {
                assertThrows("tcId ${c.tcId}", CryptoException::class.java) { MlDsa87.verify(c.pk, c.msg, c.sig) }
            }
        }
        // A valid signature with another context is not accepted for the app's (empty) context.
        val validWithContext = cases.filter { it.passed && it.ctx.isNotEmpty() }
        assertTrue(validWithContext.isNotEmpty())
        for (c in validWithContext) {
            val e = assertThrows("tcId ${c.tcId}", CryptoException::class.java) { MlDsa87.verify(c.pk, c.msg, c.sig) }
            assertEquals(CryptoException.Reason.AUTH, e.reason)
        }
    }
}
