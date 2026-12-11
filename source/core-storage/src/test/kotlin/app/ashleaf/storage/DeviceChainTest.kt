package app.ashleaf.storage

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/** Encoding of the K_dev attestation chain `length(2, BE) ‖ DER` (review 02 section 4). */
class DeviceChainTest {

    @Test
    fun encodesLengthPrefixedCertificates() {
        val out = DeviceChain.encode(listOf(byteArrayOf(1, 2, 3), ByteArray(300) { 9 }))
        val expected = byteArrayOf(0, 3, 1, 2, 3, 0x01, 0x2c) + ByteArray(300) { 9 }
        assertArrayEquals(expected, out)
    }

    @Test
    fun rejectsEmptyOversizedOrTooLong() {
        assertThrows(IllegalArgumentException::class.java) { DeviceChain.encode(emptyList()) }
        assertThrows(IllegalArgumentException::class.java) { DeviceChain.encode(listOf(ByteArray(0))) }
        assertThrows(IllegalArgumentException::class.java) { DeviceChain.encode(listOf(ByteArray(65536))) }
        // Over 16 KiB in total (the parser limit).
        assertThrows(IllegalArgumentException::class.java) {
            DeviceChain.encode(List(5) { ByteArray(4000) })
        }
        // Exactly the limit is accepted: 4 × (2 + 4094) = 16384.
        DeviceChain.encode(List(4) { ByteArray(4094) })
    }
}
