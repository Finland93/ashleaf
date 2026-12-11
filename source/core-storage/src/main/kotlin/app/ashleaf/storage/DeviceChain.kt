package app.ashleaf.storage

/**
 * Encoding of the K_dev attestation chain for the pairing body (review 02 section 4):
 * every certificate as `length(2, big-endian) ‖ DER`, at most [MAX_BYTES] in total.
 * Encoding only: the peer's chain is parsed by the Rust parser (rule 14).
 */
object DeviceChain {
    const val MAX_BYTES = 16384

    fun encode(certs: List<ByteArray>): ByteArray {
        require(certs.isNotEmpty()) { "empty chain" }
        require(certs.all { it.size in 1..0xffff }) { "certificate length" }
        val total = certs.sumOf { 2 + it.size }
        require(total <= MAX_BYTES) { "chain too long" }
        val out = ByteArray(total)
        var at = 0
        for (c in certs) {
            out[at] = (c.size ushr 8).toByte()
            out[at + 1] = c.size.toByte()
            c.copyInto(out, at + 2)
            at += 2 + c.size
        }
        return out
    }
}
