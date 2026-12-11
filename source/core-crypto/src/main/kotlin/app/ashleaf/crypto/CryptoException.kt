package app.ashleaf.crypto

/**
 * Crypto error. Rule 19: errors are not swallowed; the caller rejects the data and shows the event to the user.
 * The message never contains keys, passcodes or data.
 */
class CryptoException(val reason: Reason) : Exception(reason.name) {
    enum class Reason {
        INIT,
        LENGTH,
        FAILURE,
        AUTH,
        /** libsignal: input does not parse. */
        MALFORMED,
        /** libsignal: the peer identity is not the pinned key. */
        UNTRUSTED,
        /** libsignal: the message has already been decrypted (replay), rejected silently. */
        DUPLICATE,
        /** libsignal: authentication or decryption failed. */
        INVALID,
        /** libsignal: wrong state (session missing, prekey used, session not acknowledged). */
        STATE,
        UNKNOWN,
    }

    companion object {
        /** Native codes: ashleaf-sodium and ashleaf-signal `Error::jni_code`. */
        fun fromNative(code: Int): CryptoException = CryptoException(
            when (code) {
                -1 -> Reason.INIT
                -2 -> Reason.LENGTH
                -3 -> Reason.FAILURE
                -4 -> Reason.AUTH
                -10 -> Reason.MALFORMED
                -11 -> Reason.UNTRUSTED
                -12 -> Reason.DUPLICATE
                -13 -> Reason.INVALID
                -14 -> Reason.STATE
                else -> Reason.UNKNOWN
            },
        )
    }
}
