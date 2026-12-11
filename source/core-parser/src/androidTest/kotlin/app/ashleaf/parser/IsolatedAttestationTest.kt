package app.ashleaf.parser

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.spec.ECGenParameterSpec

/**
 * A34/G4: the attestation chain of the device's own Keystore is parsed in the isolated process
 * through a Binder call. On the emulator the chain is neither StrongBox nor GrapheneOS (rejecting it is
 * core-identity's job); this verifies the structure, the challenge and the leaf key.
 */
@RunWith(AndroidJUnit4::class)
class IsolatedAttestationTest {
    private lateinit var client: IsolatedParser
    private val alias = "ashleaf.test.attest"

    @Before
    fun bind() {
        client = IsolatedParser(ApplicationProvider.getApplicationContext())
        PairingParser.backend = client
    }

    @After
    fun unbind() {
        PairingParser.backend = null
        client.close()
        KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(alias)
    }

    @Test
    fun keystoreChainParsesInIsolatedProcess() {
        val challenge = "ashleaf/test/9c".encodeToByteArray()
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").apply {
            initialize(
                KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setAttestationChallenge(challenge)
                    .build(),
            )
            generateKeyPair()
        }
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val certs = ks.getCertificateChain(alias).map { it.encoded }
        val p = AttestationParser.parse(certs)
        assertEquals(certs.size, p.certs.size)
        assertArrayEquals(challenge, p.leaf.challenge)
        assertArrayEquals(ks.getCertificate(alias).publicKey.encoded, p.certs[0].spki)
        assertEquals(false, p.leaf.attestationSecurityLevel == 2L && p.leaf.verifiedBootKey.size == 32 && p.leaf.deviceLocked)
        // A modified chain is rejected in the isolated process.
        val bad = certs.toMutableList().also { it[0] = it[0].copyOf(it[0].size - 1) }
        assertThrows(ParseException::class.java) { AttestationParser.parse(bad) }
    }
}
