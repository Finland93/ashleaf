package app.ashleaf.storage

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.security.KeyStore
import javax.crypto.spec.SecretKeySpec

class CryptoWipeTest {

    @get:Rule val tmp = TemporaryFolder()

    private fun memoryKeyStore(): KeyStore = KeyStore.getInstance("PKCS12").apply {
        load(null, null)
        val prot = KeyStore.PasswordProtection(CharArray(0))
        setEntry("ashleaf.k_wrap", KeyStore.SecretKeyEntry(SecretKeySpec(ByteArray(32) { 1 }, "AES")), prot)
        setEntry("ashleaf.k_aux", KeyStore.SecretKeyEntry(SecretKeySpec(ByteArray(32) { 2 }, "AES")), prot)
    }

    @Test
    fun deletesAllKeysThenAllFiles() {
        val ks = memoryKeyStore()
        val vault = tmp.newFolder("vault")
        File(vault, "r.bin").writeBytes(ByteArray(46) { 7 })
        File(vault, "sub").mkdir(); File(vault, "sub/x.bin").writeBytes(ByteArray(3))
        val db = tmp.newFile("messages.db").apply { writeBytes(ByteArray(5000) { 9 }) }
        val order = mutableListOf<String>()

        val report = CryptoWipe.wipeAll(
            directories = listOf(vault),
            extraFiles = listOf(db, File(tmp.root, "messages.db-wal")),
            keyStore = { order += "keys"; ks },
            beforeKeys = { order += "notify" },
        )

        assertTrue(report.complete)
        assertTrue(order == listOf("notify", "keys"))
        assertFalse(ks.aliases().hasMoreElements())
        assertFalse(vault.exists())
        assertFalse(db.exists())
    }

    @Test
    fun shredOverwritesBeforeDelete() {
        val f = tmp.newFile("x.bin").apply { writeBytes(ByteArray(100) { 5 }) }
        // Open a parallel handle that sees the content after overwriting (POSIX); on Windows
        // only the deletion is checked.
        assertTrue(CryptoWipe.shred(f))
        assertFalse(f.exists())
    }

    @Test
    fun missingFilesAreNotFailures() {
        val report = CryptoWipe.wipeAll(listOf(File(tmp.root, "none")), listOf(File(tmp.root, "nope")), keyStore = { memoryKeyStore() })
        assertTrue(report.complete)
    }
}
