package app.ashleaf.net

import android.content.Context
import app.ashleaf.identity.AttestationCheck
import app.ashleaf.identity.AttestationException
import app.ashleaf.identity.AttestationFailure
import app.ashleaf.parser.AttestationParser
import app.ashleaf.parser.ParseException
import java.security.MessageDigest

/**
 * DEBUG BUILD ONLY (rule 21): the emulator Keystore is neither StrongBox nor
 * GrapheneOS, so the test between emulators accepts the chain if it parses in the isolated
 * process and the challenge and the pinned key match. The root, security level, boot state, lock,
 * patch level and app identity are not checked.
 */
// SECURITY-REVIEW: a build check (verifyReleaseDex) makes sure EmulatorAttestation is not in the release APK.
object AttestationChecks {
    fun create(@Suppress("UNUSED_PARAMETER") ctx: Context): AttestationCheck = EmulatorAttestation
}

internal object EmulatorAttestation : AttestationCheck {
    override fun verify(encoded: ByteArray, challenge: ByteArray, nowMs: Long?, expectedLeafSpki: ByteArray?): ByteArray {
        val chain = try {
            AttestationParser.parseEncoded(encoded)
        } catch (_: ParseException) {
            throw AttestationException(AttestationFailure.PARSE)
        }
        if (!MessageDigest.isEqual(chain.leaf.challenge, challenge)) throw AttestationException(AttestationFailure.CHALLENGE)
        val spki = chain.certs.first().spki
        if (expectedLeafSpki != null && !MessageDigest.isEqual(spki, expectedLeafSpki)) throw AttestationException(AttestationFailure.KEY)
        return spki
    }
}
