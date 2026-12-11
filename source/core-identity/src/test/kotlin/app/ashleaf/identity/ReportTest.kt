package app.ashleaf.identity

import app.ashleaf.crypto.SecretBuffer
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** A25/G9 (review 09): the third-party report identifier. */
class ReportTest {
    private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
    private fun prk(b: Int) = SecretBuffer.takeOwnership(ByteArray(32) { b.toByte() })

    @Test
    fun vectors() {
        // Computed with OpenSSL: K = HMAC(PRK, "ashleaf/v1/report" ‖ 01), T = HMAC(K, "ashleaf/v1/report-tag" ‖ fpid).
        val k = Report.key(prk(0x11))
        assertArrayEquals(hex("69df67feec6851a94598d51e06d3584ea047cc4d3a0c80c554e59b5b9bf431a9"), k.withBytes { it.copyOf() })
        assertArrayEquals(hex("ad1f00173b47986015e55d0f619a906e4dca1d547fc44ddbd7fa9d2131164241"), Report.tag(k, ByteArray(32) { 0x22 }))
    }

    @Test
    fun matchesOnlySameFpidAndPair() {
        val k = Report.key(prk(0x11))
        val fp = ByteArray(32) { 0x22 }
        val t = Report.tag(k, fp)
        assertTrue(Report.matches(k, fp, t))
        assertFalse(Report.matches(k, ByteArray(32) { 0x23 }, t))
        assertFalse(Report.matches(Report.key(prk(0x12)), fp, t)) // another pair
        assertFalse(Report.matches(k, fp, t.copyOf(31)))
        assertFalse(Report.matches(k, fp, t.copyOf().also { it[0] = (it[0] + 1).toByte() }))
        assertThrows(IllegalArgumentException::class.java) { Report.tag(k, ByteArray(31)) }
    }
}
