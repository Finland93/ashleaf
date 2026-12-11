package app.ashleaf.net

import android.content.Context
import android.content.pm.PackageManager
import app.ashleaf.identity.AttestationCheck
import app.ashleaf.identity.AttestationPolicy
import app.ashleaf.identity.AttestationVerifier
import java.security.MessageDigest

/**
 * A34: the release build always checks the full attestation (Google roots, StrongBox, GrapheneOS key,
 * locked device, patch level, same app with the same signing key).
 */
// SECURITY-REVIEW: the only release implementation; no exceptions and no setting that weakens it.
object AttestationChecks {
    fun create(ctx: Context): AttestationCheck {
        val v = AttestationVerifier(AttestationPolicy.embedded(), ctx.packageName, ownSigningDigest(ctx))
        return AttestationCheck { encoded, challenge, nowMs, expected -> v.verify(encoded, challenge, nowMs, expected) }
    }

    /** SHA-256 of the own signing certificate (the same value the Keystore writes to attestationApplicationId). */
    fun ownSigningDigest(ctx: Context): ByteArray {
        val info = ctx.packageManager.getPackageInfo(ctx.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
        val signers = checkNotNull(info.signingInfo).apkContentsSigners
        check(signers.size == 1) { "signers" }
        return MessageDigest.getInstance("SHA-256").digest(signers[0].toByteArray())
    }
}
