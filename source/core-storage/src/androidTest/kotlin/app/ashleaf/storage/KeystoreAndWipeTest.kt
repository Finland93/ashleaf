package app.ashleaf.storage

import android.security.keystore.UserNotAuthenticatedException
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import app.ashleaf.crypto.SecretBuffer
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.GeneralSecurityException
import java.security.SecureRandom

/**
 * Keystore keys and the crypto wipe with the real AndroidKeyStore.
 * The emulator has no StrongBox: the debug version uses a TEE/software Keystore (rule 21).
 * Requires that a screen lock PIN is set on the emulator (K_wrap needs it).
 */
@RunWith(AndroidJUnit4::class)
class KeystoreAndWipeTest {

    private fun clearKeystore() {
        val ks = KeystoreKeys.keyStore()
        ks.aliases().toList().forEach { ks.deleteEntry(it) }
    }

    @Before fun before() = clearKeystore()

    @After fun after() = clearKeystore()

    @Test
    fun auxKeySealsVaultFilesWithAad() {
        KeystoreKeys.generateAll()
        val aux = KeystoreKeys.aux()
        val secret = SecretBuffer.takeOwnership(ByteArray(32) { 4 })
        val blob = Vault.seal(aux, VaultName.DURESS, secret)
        val back = Vault.open(aux, VaultName.DURESS, blob)
        back.withBytes { assertArrayEquals(ByteArray(32) { 4 }, it) }
        assertThrows(VaultException::class.java) { Vault.open(aux, VaultName.ATTEMPTS, blob) }
        back.wipe()
    }

    @Test
    fun wrapKeyRequiresDeviceCredential() {
        KeystoreKeys.generateAll()
        // The device is unlocked: K_aux works, so the error below is not caused by the lock.
        Vault.seal(KeystoreKeys.aux(), VaultName.R, SecretBuffer.takeOwnership(ByteArray(32)))
        // Timeout 0 = every operation needs PIN confirmation: the Cipher is prepared
        // (for BiometricPrompt), but encrypting without confirmation fails.
        val cipher = KeystoreKeys.prepareWrapEncrypt()
        val e = assertThrows(GeneralSecurityException::class.java) {
            KeystoreKeys.authenticated(cipher).encrypt(ByteArray(1), SecretBuffer.takeOwnership(ByteArray(32)))
        }
        assertTrue(generateSequence<Throwable>(e) { it.cause }.any { it.toString().contains("not authenticated", ignoreCase = true) || it is UserNotAuthenticatedException })
    }

    @Test
    fun generateAllRefusesToOverwrite() {
        KeystoreKeys.generateAll()
        assertThrows(IllegalStateException::class.java) { KeystoreKeys.generateAll() }
    }

    @Test
    fun deviceKeyIsEcP256SigningKeyWithChain() {
        KeystoreKeys.generateAll()
        val pub = KeystoreKeys.devicePublicKey()
        val key = java.security.KeyFactory.getInstance("EC").generatePublic(java.security.spec.X509EncodedKeySpec(pub))
        assertEquals(256, (key as java.security.interfaces.ECPublicKey).params.order.bitLength())
        assertTrue(pub.size <= 200)

        // Chain: the first certificate is K_dev's own.
        val chain = KeystoreKeys.deviceChain()
        val first = ((chain[0].toInt() and 0xff) shl 8) or (chain[1].toInt() and 0xff)
        val cert = java.security.cert.CertificateFactory.getInstance("X.509")
            .generateCertificate(chain.copyOfRange(2, 2 + first).inputStream())
        assertArrayEquals(pub, cert.publicKey.encoded)

        // The signature works and verifies with the public key.
        val msg = byteArrayOf(1, 2, 3)
        val sig = KeystoreKeys.deviceSign(msg)
        val v = java.security.Signature.getInstance("SHA256withECDSA")
        v.initVerify(key)
        v.update(msg)
        assertTrue(v.verify(sig))
    }

    @Test
    fun a36HandshakeChainCarriesChallengeAndKeyIsDeleted() {
        val challenge = ByteArray(32) { (it * 7 + 1).toByte() }
        val chain = KeystoreKeys.handshakeChain(challenge)
        // The fresh key was deleted at once; K_dev was neither created nor changed.
        assertFalse(KeystoreKeys.keyStore().containsAlias(KeystoreKeys.K_HANDSHAKE))
        assertFalse(KeystoreKeys.hasDeviceKey())
        // The leaf is X.509, and its attestation extension (1.3.6.1.4.1.11129.2.1.17) contains the challenge.
        val first = ((chain[0].toInt() and 0xff) shl 8) or (chain[1].toInt() and 0xff)
        val leaf = java.security.cert.CertificateFactory.getInstance("X.509")
            .generateCertificate(chain.copyOfRange(2, 2 + first).inputStream()) as java.security.cert.X509Certificate
        val ext = checkNotNull(leaf.getExtensionValue("1.3.6.1.4.1.11129.2.1.17"))
        assertTrue((0..ext.size - 32).any { i -> ext.copyOfRange(i, i + 32).contentEquals(challenge) })
        // Two calls = two different keys (fresh at every handshake).
        val again = KeystoreKeys.handshakeChain(challenge)
        val first2 = ((again[0].toInt() and 0xff) shl 8) or (again[1].toInt() and 0xff)
        val leaf2 = java.security.cert.CertificateFactory.getInstance("X.509")
            .generateCertificate(again.copyOfRange(2, 2 + first2).inputStream())
        assertFalse(leaf.publicKey.encoded.contentEquals(leaf2.publicKey.encoded))
        assertThrows(IllegalArgumentException::class.java) { KeystoreKeys.handshakeChain(ByteArray(31)) }
    }

    @Test
    fun missingDeviceKeyIsAddedOnceButNeverReplaced() {
        // An install from early versions: K_wrap and K_aux exist, K_dev is missing.
        KeystoreKeys.generateAll()
        KeystoreKeys.keyStore().deleteEntry(KeystoreKeys.K_DEV)
        assertFalse(KeystoreKeys.hasDeviceKey())
        assertTrue(KeystoreKeys.generateDeviceKeyIfMissing())
        assertTrue(KeystoreKeys.hasDeviceKey())
        val pub = KeystoreKeys.devicePublicKey()
        // An existing one is not replaced.
        assertFalse(KeystoreKeys.generateDeviceKeyIfMissing())
        assertArrayEquals(pub, KeystoreKeys.devicePublicKey())
    }

    @Test
    fun wipeDeletesKeysAndFiles() {
        KeystoreKeys.generateAll()
        val ctx = ApplicationProvider.getApplicationContext<android.content.Context>()
        val vault = File(ctx.noBackupFilesDir, "vault-wipetest").apply { mkdirs() }
        File(vault, VaultName.R.fileName).writeBytes(Vault.seal(KeystoreKeys.aux(), VaultName.R, SecretBuffer.takeOwnership(ByteArray(32))))
        val dbDir = File(ctx.noBackupFilesDir, "db-wipetest").apply { mkdirs() }
        MessageDatabase.open(File(dbDir, MessageDatabase.FILE_NAME), SecretBuffer.takeOwnership(ByteArray(32) { 1 }), SecureRandom()).close()

        val report = CryptoWipe.wipeAll(listOf(vault, dbDir), emptyList())

        assertTrue(report.complete)
        assertFalse(KeystoreKeys.keyStore().aliases().hasMoreElements())
        assertFalse(vault.exists())
        assertFalse(dbDir.exists())
        assertEquals(0, report.keystoreFailures)
    }
}
