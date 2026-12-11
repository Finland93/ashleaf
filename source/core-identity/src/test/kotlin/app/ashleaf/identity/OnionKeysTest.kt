package app.ashleaf.identity

import app.ashleaf.crypto.SecretBuffer
import app.ashleaf.crypto.Sodium
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Review 06 sections 2–4 and 8. The HKDF vectors were computed independently with .NET HMACSHA256
 * (RFC 5869 by hand: Extract = HMAC(salt, IKM), Expand T1 = HMAC(PRK, info ‖ 0x01)), 2026-12-07.
 * Seeds: seed_A = 0x00..0x1f, seed_B = 0x20..0x3f.
 */
class OnionKeysTest {

    private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
    private fun hexOf(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
    private fun buf(b: ByteArray) = SecretBuffer.takeOwnership(b)

    private fun prk(): SecretBuffer = OnionKeys.connPrk(buf(ByteArray(32) { it.toByte() }), buf(ByteArray(32) { (it + 32).toByte() }))

    @Test
    fun connPrkVectorAndRoleOrder() {
        prk().withBytes { assertEquals("944ee9e68f50e3cf2dfe705f8197c03ab1110f8b3d17d0265a8558de108bbf0f", hexOf(it)) }
        val swapped = OnionKeys.connPrk(buf(ByteArray(32) { (it + 32).toByte() }), buf(ByteArray(32) { it.toByte() }))
        swapped.withBytes { assertNotEquals("944ee9e68f50e3cf2dfe705f8197c03ab1110f8b3d17d0265a8558de108bbf0f", hexOf(it)) }
        assertThrows(IllegalArgumentException::class.java) { OnionKeys.connPrk(buf(ByteArray(31)), buf(ByteArray(32))) }
    }

    @Test
    fun offsetVectorAndEpochBoundaries() {
        val p = prk()
        // 0xc807459c mod 86 400 = 57 372
        val off = OnionKeys.offsetSeconds(p)
        assertEquals(57_372, off)
        val boundary = (20_000L * 86_400 + off) * 1000
        assertEquals(20_000L, OnionKeys.epoch(boundary, off))
        assertEquals(19_999L, OnionKeys.epoch(boundary - 1, off))
        assertEquals(20_000L, OnionKeys.epoch(boundary + 86_400_000L - 1, off))
        assertEquals(20_001L, OnionKeys.epoch(boundary + 86_400_000L, off))
    }

    @Test
    fun hostedEpochsOverlapOneHour() {
        val off = 57_372
        val boundary = (20_000L * 86_400 + off) * 1000
        val hour = 3_600_000L
        assertEquals(listOf(20_000L, 19_999L), OnionKeys.hostedEpochs(boundary, off))
        assertEquals(listOf(20_000L, 19_999L), OnionKeys.hostedEpochs(boundary + hour - 1, off))
        assertEquals(listOf(20_000L), OnionKeys.hostedEpochs(boundary + hour, off))
        assertEquals(listOf(20_000L), OnionKeys.hostedEpochs(boundary + 86_400_000L - hour - 1, off))
        assertEquals(listOf(20_000L, 20_001L), OnionKeys.hostedEpochs(boundary + 86_400_000L - hour, off))
        // Client: own epoch first, then the neighbours.
        assertEquals(listOf(20_000L, 20_001L, 19_999L), OnionKeys.clientEpochs(boundary + 5 * hour, off))
    }

    @Test
    fun perEpochSeedVectors() {
        val p = prk()
        OnionKeys.seed(p, "svc", 'A', 20_000).withBytes {
            assertEquals("6bd9c2fd2a25df24ea010437ff3c058a7dfae903866f24bfae26bc6286980588", hexOf(it))
        }
        OnionKeys.seed(p, "auth", 'B', 20_000).withBytes {
            assertEquals("f4525713715ba869c0018b67494bde33f5e5052a7005e718ef562e345646ab08", hexOf(it))
        }
    }

    @Test
    fun allDerivedKeysDistinct() {
        val p = prk()
        val all = mutableSetOf<String>()
        for (lbl in listOf("svc", "auth")) for (role in listOf('A', 'B')) for (e in 19_999L..20_001L) {
            OnionKeys.seed(p, lbl, role, e).withBytes { all.add(hexOf(it)) }
        }
        assertEquals(12, all.size)
        assertThrows(IllegalArgumentException::class.java) { OnionKeys.seed(p, "svc", 'C', 1) }
    }

    @Test
    fun addressMatchesTorTestVector() {
        // Tor src/test/test_hs_common.c (test_build_address): RFC 8032 TEST 1 public key.
        val pub = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        val a = OnionKeys.address(pub)
        assertEquals("25njqamcweflpvkl73j4szahhihoc4xt3ktcgjnpaingr5yhkenl5sid", a)
        assertTrue(OnionKeys.isValidAddress(a))
        // A checksum or version error is detected.
        assertFalse(OnionKeys.isValidAddress(a.replaceRange(52, 53, if (a[52] == 'a') "b" else "a")))
        assertFalse(OnionKeys.isValidAddress(a.dropLast(1) + "e"))
        assertFalse(OnionKeys.isValidAddress(a.dropLast(1)))
        assertFalse(OnionKeys.isValidAddress(a.uppercase()))
    }

    @Test
    fun hostAndClientAgree() {
        val p = prk()
        val hostA = OnionKeys.host(p, 'A', 20_000)
        val clientOfA = OnionKeys.client(p, 'A', 20_000)
        assertEquals(hostA.address, clientOfA.address)
        assertTrue(OnionKeys.isValidAddress(hostA.address))
        clientOfA.authPrivate.withBytes { assertArrayEquals(hostA.clientAuthPublic, Sodium.x25519Public(buf(it.copyOf()))) }
        // The service key is an expanded Ed25519 (Tor's ED25519-V3), scalar clamped.
        hostA.serviceKey.withBytes {
            assertEquals(64, it.size)
            assertEquals(0, it[0].toInt() and 7)
        }
        // B's service is a different address.
        assertNotEquals(hostA.address, OnionKeys.host(p, 'B', 20_000).address)
        hostA.wipe()
        clientOfA.wipe()
        assertTrue(hostA.serviceKey.isWiped)
    }

    @Test
    fun windowMatchesHostedEpochs() {
        // A27/C6: :tor activates the keys by time window; the window must match hostedEpochs.
        val offset = 57_372
        val rnd = java.util.Random(7)
        repeat(20_000) {
            val t = 1_796_000_000_000L + rnd.nextLong(400L * 86_400_000L)
            val e = OnionKeys.epoch(t, offset)
            val byWindow = (e - 2..e + 2).filter { x -> t in OnionKeys.window(x, offset) }
            assertEquals(OnionKeys.hostedEpochs(t, offset).sorted(), byWindow)
        }
        val w = OnionKeys.window(20_000, offset)
        assertEquals(86_400_000L + 2 * OnionKeys.OVERLAP_MS, w.until - w.from)
        assertTrue(w.from in w)
        assertFalse(w.until in w)
    }

    @Test
    fun scheduledEpochsUnlockedAndLocked() {
        val offset = 100
        val t = 1_796_000_000_000L
        val e = OnionKeys.epoch(t, offset)
        assertEquals((e - 1..e + 1).toList(), OnionKeys.scheduledEpochs(t, offset, locked = false))
        // C6: when locked, 7 days ahead.
        assertEquals((e - 1..e + OnionKeys.LOCKED_AHEAD).toList(), OnionKeys.scheduledEpochs(t, offset, locked = true))
        assertEquals(7, OnionKeys.LOCKED_AHEAD)
    }
}
