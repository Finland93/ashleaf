package app.ashleaf.storage

/**
 * Release: StrongBox is mandatory. Without it the app does not start.
 * SECURITY-REVIEW: this file must be in the release sources; the debug exception is only in src/debug.
 */
internal object StrongBoxPolicy {
    const val REQUIRED = true
}
