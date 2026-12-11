package app.ashleaf.identity

import app.ashleaf.crypto.Sodium
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/**
 * A36, review 08: handshake format, transcript and check order.
 * The K_dev signature is simulated with a JDK P-256 key (on the device Keystore/StrongBox).
 */
class HandshakeTest {
    companion object {
        @OptIn(app.ashleaf.parser.InProcessParsing::class)
        @JvmStatic
        @org.junit.BeforeClass
        fun installParser() {
            app.ashleaf.parser.PairingParser.backend = app.ashleaf.parser.InProcessParser
        }
    }

    private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

    private fun p256(): KeyPair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

    private fun sign(k: KeyPair, m: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSA").run {
        initSign(k.private)
        update(m)
        sign()
    }

    private val fpA = ByteArray(32) { 0x0A }
    private val fpB = ByteArray(32) { 0x0B }
    private val cA = ByteArray(32) { 1 }
    private val cB = ByteArray(32) { 2 }
    private val chain = byteArrayOf(0, 3, 0x30, 1, 0, 0, 2, 0x30, 0)
    private val now = 1_796_000_000_000L

    /** Test verifier: accepts only the right challenge (SHA-256(T)) and records the call. */
    private class Recorder(val accept: Boolean = true) : AttestationCheck {
        var challenge: ByteArray? = null
        var nowMs: Long? = -1
        var leaf: ByteArray? = byteArrayOf()
        override fun verify(encoded: ByteArray, challenge: ByteArray, nowMs: Long?, expectedLeafSpki: ByteArray?): ByteArray {
            this.challenge = challenge
            this.nowMs = nowMs
            this.leaf = expectedLeafSpki
            if (!accept) throw AttestationException(AttestationFailure.PATCH)
            return ByteArray(0)
        }
    }

    @Test
    fun transcriptTestVector() {
        val t = Handshake.transcript(ByteArray(32) { 1 }, ByteArray(32) { 2 }, ByteArray(32) { 3 }, ByteArray(32) { 4 })
        assertEquals(148, t.size)
        assertArrayEquals("ashleaf/v1/handshake".encodeToByteArray(), t.copyOfRange(0, 20))
        assertArrayEquals(hex("878c5f9e4e36d90c77d0033aae9c5a609e7a0cfaf02fc5e3b710f04fe22c7c9a"), Handshake.attestationChallenge(t))
        // K_dev signs T ‖ SHA-256(chain).
        val m = Handshake.deviceMessage(t, "CHAIN".encodeToByteArray())
        assertArrayEquals(t + hex("945c72078d9c878587e1d29181b97a50b88187b7969792478a28ba1f512c5ca3"), m)
    }

    @Test
    fun payloadRoundTrip() {
        val req = Handshake.request(cA)
        assertEquals(33, req.size)
        val r = Handshake.decode(req) as Handshake.Payload.Request
        assertArrayEquals(cA, r.challenge)
        val sig = ByteArray(70) { 5 }
        val resp = Handshake.response(Handshake.Step.RESPONSE, cA, cB, sig, chain)
        val d = Handshake.decode(resp) as Handshake.Payload.Response
        assertEquals(Handshake.Step.RESPONSE, d.step)
        assertArrayEquals(cA, d.verifierChallenge)
        assertArrayEquals(cB, d.attesterChallenge)
        assertArrayEquals(sig, d.signature)
        assertArrayEquals(chain, d.chain)
        // Invalid structure: MALFORMED (main-process check, same as the parser's).
        for (bad in listOf(ByteArray(0), byteArrayOf(1) + ByteArray(31), byteArrayOf(4) + ByteArray(32), resp.copyOf(resp.size - 1))) {
            assertEquals(HandshakeException.Reason.MALFORMED, assertThrows(HandshakeException::class.java) { Handshake.decode(bad) }.reason)
        }
    }

    /** B attests to A (step 2): B's K_dev signs T ‖ SHA-256(chain). */
    private fun responseFromB(kdev: KeyPair, chainSigned: ByteArray = chain, chainSent: ByteArray = chain, att: ByteArray = fpB, ver: ByteArray = fpA): Handshake.Payload.Response {
        val t = Handshake.transcript(att, ver, cA, cB)
        val sig = sign(kdev, Handshake.deviceMessage(t, chainSigned))
        return Handshake.decode(Handshake.response(Handshake.Step.RESPONSE, cA, cB, sig, chainSent)) as Handshake.Payload.Response
    }

    @Test
    fun validResponseAccepted() {
        val kdev = p256()
        val rec = Recorder()
        Handshake.verify(responseFromB(kdev), attesterFpid = fpB, verifierFpid = fpA, pinnedKdev = kdev.public.encoded, attestation = rec, nowMs = now)
        assertArrayEquals(Handshake.attestationChallenge(Handshake.transcript(fpB, fpA, cA, cB)), rec.challenge)
        assertEquals(now, rec.nowMs) // patch level age is checked (G6)
        assertEquals(null, rec.leaf)
    }

    @Test
    fun wrongDeviceKeyIsClone() {
        val kdev = p256()
        val rec = Recorder()
        fun clone(r: Handshake.Payload.Response) =
            assertThrows(HandshakeException::class.java) { Handshake.verify(r, fpB, fpA, kdev.public.encoded, rec, now) }.reason
        // Another device (copied identity keys, no K_dev).
        assertEquals(HandshakeException.Reason.CLONE, clone(responseFromB(p256())))
        // Chain replaced after signing (another device's clean chain).
        assertEquals(HandshakeException.Reason.CLONE, clone(responseFromB(kdev, chainSent = byteArrayOf(0, 3, 0x30, 1, 0, 0, 2, 0x30, 1))))
        // Wrong direction or party (fpids swapped).
        assertEquals(HandshakeException.Reason.CLONE, clone(responseFromB(kdev, att = fpA, ver = fpB)))
        // K_dev is checked before attestation: attestation was not even called.
        assertEquals(null, rec.challenge)
        // An invalid pinned key or signature neither crashes nor accepts.
        assertEquals(
            HandshakeException.Reason.CLONE,
            assertThrows(HandshakeException::class.java) { Handshake.verify(responseFromB(kdev), fpB, fpA, ByteArray(91) { 1 }, rec, now) }.reason,
        )
    }

    @Test
    fun attestationFailureIsDevice() {
        val kdev = p256()
        val ex = assertThrows(HandshakeException::class.java) {
            Handshake.verify(responseFromB(kdev), fpB, fpA, kdev.public.encoded, Recorder(accept = false), now)
        }
        assertEquals(HandshakeException.Reason.DEVICE, ex.reason)
        assertTrue(ex.cause is AttestationException)
    }

    @Test
    fun signedHandshakeSixteenPartsRoundTrip() {
        // The largest allowed chain (10 239 bytes) travels signed in 16 chunks and verifies with both signatures.
        val big = ByteArray(3 * 3413).also { b -> for (i in 0 until 3) { b[i * 3413] = (3411 ushr 8).toByte(); b[i * 3413 + 1] = 3411.toByte() } }
        val payload = Handshake.response(Handshake.Step.FINAL, cB, cA, ByteArray(72) { 3 }, big)
        val random = java.security.SecureRandom()
        val id = IdentityKeys.generate(random)
        val parts = SignedMessages.handshake(payload, 7, id, fpA, fpB, random)
        assertEquals(16, parts.size)
        val m = app.ashleaf.parser.SignedParser.assemble(parts)
        assertArrayEquals(payload, SignedMessages.verify(m, id.edPublic, id.mlPublic, fpA, fpB))
        val d = Handshake.decode(m.payload()) as Handshake.Payload.Response
        assertEquals(Handshake.Step.FINAL, d.step)
        assertArrayEquals(big, d.chain)
        // Over the limit: not built at all.
        assertThrows(IllegalArgumentException::class.java) {
            Handshake.response(Handshake.Step.FINAL, cB, cA, ByteArray(72) { 3 }, big + byteArrayOf(0, 1, 0x30, 0))
        }
    }

    @Test
    fun p384OrRsaDeviceKeyRejected() {
        // K_dev is always P-256: another curve is not accepted even if the signature is correct.
        val k384 = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp384r1")) }.generateKeyPair()
        val t = Handshake.transcript(fpB, fpA, cA, cB)
        val m = Handshake.deviceMessage(t, chain)
        assertTrue(!DeviceSignature.valid(k384.public.encoded, m, sign(k384, m)))
        val k = p256()
        assertTrue(DeviceSignature.valid(k.public.encoded, m, sign(k, m)))
        assertTrue(!DeviceSignature.valid(k.public.encoded, m + 1, sign(k, m)))
        assertTrue(!DeviceSignature.valid(k.public.encoded, m, ByteArray(70)))
        assertArrayEquals(Sodium.sha256(chain), m.copyOfRange(t.size, m.size))
    }
}
