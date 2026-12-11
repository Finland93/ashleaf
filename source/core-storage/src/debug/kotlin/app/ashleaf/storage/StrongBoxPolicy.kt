package app.ashleaf.storage

/**
 * EMULATOR-EXCEPTION (rule 21): the debug version allows a TEE or
 * software Keystore, because the emulator has no StrongBox. Never in release;
 * a build check makes sure this string never ends up in the release APK.
 */
internal object StrongBoxPolicy {
    const val REQUIRED = false
    const val DEBUG_EXCEPTION_MARKER = "ASHLEAF_DEBUG_ONLY_STRONGBOX_FALLBACK"
}
