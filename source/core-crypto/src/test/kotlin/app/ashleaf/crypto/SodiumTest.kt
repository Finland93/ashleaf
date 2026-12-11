package app.ashleaf.crypto

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/**
 * Tests of the Kotlin wrapper against the real libsodium (native library built for the development machine).
 * Vectors: RFC 5869 A.1, libsodium 1.0.22 test/default (XChaCha20-Poly1305, Argon2id).
 */
class SodiumTest {

    private fun hex(s: String): ByteArray =
        s.filterNot { it.isWhitespace() }.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    @Test
    fun hkdfRfc5869A1() {
        val ikm = SecretBuffer.takeOwnership(hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"))
        val prk = Sodium.hkdfExtract(hex("000102030405060708090a0b0c"), ikm)
        prk.withBytes {
            assertArrayEquals(hex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"), it)
        }
        val okm = Sodium.hkdfExpand(prk, hex("f0f1f2f3f4f5f6f7f8f9"), 42)
        okm.withBytes {
            assertArrayEquals(
                hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"),
                it,
            )
        }
        listOf(ikm, prk, okm).forEach { it.wipe() }
    }

    @Test
    fun aeadRoundTripAndAuthFailure() {
        val key = SecretBuffer.takeOwnership(ByteArray(32) { 7 })
        val ad = "ashleaf/v1/msg|1|2|3".encodeToByteArray()
        val msg = "12345 67890".encodeToByteArray()
        val sealed = Sodium.aeadEncrypt(key, ad, msg)
        assertEquals(msg.size + Sodium.AEAD_OVERHEAD, sealed.size)
        val back = Sodium.aeadDecrypt(key, ad, sealed)
        back.withBytes { assertArrayEquals(msg, it) }
        back.wipe()

        sealed[sealed.size - 1] = (sealed[sealed.size - 1].toInt() xor 1).toByte()
        val e = assertThrows(CryptoException::class.java) { Sodium.aeadDecrypt(key, ad, sealed) }
        assertEquals(CryptoException.Reason.AUTH, e.reason)
        key.wipe()
    }

    @Test
    fun aeadRejectsWrongAd() {
        val key = SecretBuffer.takeOwnership(ByteArray(32) { 1 })
        val sealed = Sodium.aeadEncrypt(key, "a".encodeToByteArray(), "1".encodeToByteArray())
        assertThrows(CryptoException::class.java) { Sodium.aeadDecrypt(key, "b".encodeToByteArray(), sealed) }
        key.wipe()
    }

    @Test
    fun argon2idLibsodiumVector() {
        val passwd = SecretBuffer.takeOwnership(
            hex(
                "a347ae92bce9f80f6f595a4480fc9c2fe7e7d7148d371e9487d75f5c23008ffae065577a928febd9b1973a5a95073acdbeb6a030cfc0d79caa2dc5cd011cef02c08da232d76d52dfbca38ca8dcbd665b17d1665f7cf5fe59772ec909733b24de97d6f58d220b20c60d7c07ec1fd93c52c31020300c6c1facd77937a597c7a6",
            ),
        )
        val out = Sodium.argon2id(passwd, hex("5541fbc995d5c197ba290346d2c559de"), 5, 7_256_678, 155)
        out.withBytes {
            assertArrayEquals(
                hex(
                    "18acec5d6507739f203d1f5d9f1d862f7c2cdac4f19d2bdff64487e60d969e3ced615337b9eec6ac4461c6ca07f0939741e57c24d0005c7ea171a0ee1e7348249d135b38f222e4dad7b9a033ed83f5ca27277393e316582033c74affe2566a2bea47f91f0fd9fe49ece7e1f79f3ad6e9b23e0277c8ecc4b313225748dd2a80f5679534a0700e246a79a49b3f74eb89ec6205fe1eeb941c73b1fcf1",
                ),
                it,
            )
        }
        passwd.wipe(); out.wipe()
    }

    @Test
    fun lengthErrorsAreReported() {
        val shortKey = SecretBuffer.takeOwnership(ByteArray(31))
        val e = assertThrows(CryptoException::class.java) {
            Sodium.aeadEncrypt(shortKey, ByteArray(0), ByteArray(1))
        }
        assertEquals(CryptoException.Reason.LENGTH, e.reason)
        shortKey.wipe()
    }

    // --- Identity and pairing: review 02 ---

    @Test
    fun sha256Abc() {
        assertArrayEquals(
            hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
            Sodium.sha256("abc".encodeToByteArray()),
        )
    }

    /** Vector computed independently with .NET HMACSHA256 (key 0x00..0x1f, data "abc"). */
    @Test
    fun hmacVectorAndVerify() {
        val key = SecretBuffer.takeOwnership(ByteArray(32) { it.toByte() })
        val tag = Sodium.hmacSha256(key, "abc".encodeToByteArray())
        assertArrayEquals(hex("f0133729c4163dede81e21cd47839256da58171238c8a0d874397c73b14e1e47"), tag)
        Sodium.hmacSha256Verify(tag, key, "abc".encodeToByteArray())
        val e = assertThrows(CryptoException::class.java) { Sodium.hmacSha256Verify(tag, key, "abd".encodeToByteArray()) }
        assertEquals(CryptoException.Reason.AUTH, e.reason)
        key.wipe()
    }

    /** RFC 8032 section 7.1, TEST 2. */
    @Test
    fun ed25519Rfc8032Test2() {
        val seed = SecretBuffer.takeOwnership(hex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"))
        val pk = Sodium.ed25519Public(seed)
        assertArrayEquals(hex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"), pk)
        val sig = Sodium.ed25519Sign(seed, byteArrayOf(0x72))
        assertArrayEquals(
            hex(
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da" +
                    "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
            sig,
        )
        Sodium.ed25519Verify(sig, byteArrayOf(0x72), pk)
        val e = assertThrows(CryptoException::class.java) { Sodium.ed25519Verify(sig, byteArrayOf(0x73), pk) }
        assertEquals(CryptoException.Reason.AUTH, e.reason)
        seed.wipe()
    }
}
