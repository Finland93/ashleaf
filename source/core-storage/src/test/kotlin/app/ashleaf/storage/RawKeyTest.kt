package app.ashleaf.storage

import app.ashleaf.crypto.SecretBuffer
import org.junit.Assert.assertEquals
import org.junit.Test

/** Review 01 K4: SQLCipher raw key format, no PBKDF2. */
class RawKeyTest {
    @Test
    fun formatIsXQuoteHexQuote() {
        val k = SecretBuffer.takeOwnership(ByteArray(32) { it.toByte() })
        val raw = MessageDatabase.rawKey(k)
        assertEquals(67, raw.size)
        assertEquals(
            "x'000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'",
            String(raw, Charsets.US_ASCII),
        )
        k.wipe()
    }

    @Test
    fun highNibblesEncoded() {
        val k = SecretBuffer.takeOwnership(ByteArray(32) { 0xff.toByte() })
        val raw = MessageDatabase.rawKey(k)
        assertEquals("x'" + "ff".repeat(32) + "'", String(raw, Charsets.US_ASCII))
        k.wipe()
    }
}
