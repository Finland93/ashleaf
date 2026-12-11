package app.ashleaf.crypto

import java.security.MessageDigest

/**
 * The only place where secrets (passcodes, keys, pairing words) are kept (rule 10).
 *
 * - The data is in a ByteArray, never in a String.
 * - [wipe] zeroes the array; after that any use fails with [IllegalStateException].
 * - [toString] reveals neither the content nor the length.
 *
 * SECURITY-REVIEW: zeroing and constant-time comparison. The JVM may still copy the array
 * during garbage collection; this is an Android limitation (memory forensics).
 */
class SecretBuffer private constructor(private var bytes: ByteArray?) : AutoCloseable {

    val size: Int
        get() = checkNotNull(bytes) { WIPED }.size

    val isWiped: Boolean
        get() = bytes == null

    /** Lends the array for the duration of the block. The block must not keep a reference or copy the data into a String. */
    inline fun <T> withBytes(block: (ByteArray) -> T): T = block(raw())

    @PublishedApi
    internal fun raw(): ByteArray = checkNotNull(bytes) { WIPED }

    fun wipe() {
        bytes?.fill(0)
        bytes = null
    }

    override fun close() = wipe()

    /** Constant-time comparison (rule 13). */
    fun contentEqualsConstantTime(other: SecretBuffer): Boolean =
        MessageDigest.isEqual(raw(), other.raw())

    override fun toString(): String = "SecretBuffer(***)"

    companion object {
        private const val WIPED = "SecretBuffer has already been wiped"

        fun allocate(size: Int): SecretBuffer {
            require(size >= 0)
            return SecretBuffer(ByteArray(size))
        }

        /** Takes ownership of the array. The caller must no longer use the array itself. */
        fun takeOwnership(bytes: ByteArray): SecretBuffer = SecretBuffer(bytes)

        /** New buffer = a ‖ b. The sources are kept; the caller wipes them itself. */
        fun concat(a: SecretBuffer, b: SecretBuffer): SecretBuffer {
            val out = ByteArray(a.size + b.size)
            a.raw().copyInto(out, 0)
            b.raw().copyInto(out, a.size)
            return SecretBuffer(out)
        }
    }
}
