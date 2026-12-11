package app.ashleaf.identity

/**
 * Check of the peer's attestation chain. In release always [AttestationVerifier]
 * with the embedded data; the debug build's emulator acceptor is only in `app/src/debug` (rule 21).
 * Returns the public key of the leaf; rejection = [AttestationException].
 */
fun interface AttestationCheck {
    fun verify(encoded: ByteArray, challenge: ByteArray, nowMs: Long?, expectedLeafSpki: ByteArray?): ByteArray
}
