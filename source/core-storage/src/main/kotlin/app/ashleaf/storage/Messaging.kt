package app.ashleaf.storage

import app.ashleaf.crypto.SecretBuffer

/**
 * Decrypted inner frame to store. [digest] = SHA-256 of the libsignal ciphertext, so that
 * a replay of the same ciphertext (E8: the sender resends until ACK) can be acknowledged
 * again without decrypting. [body] and [retention] only for a pad message; null for a control frame.
 */
class InboundFrame(
    val counter: Long,
    val digest: ByteArray,
    val body: SecretBuffer?,
    val retention: Retention?,
    /** A32: SIGNED_PART body (msg_id ‖ index ‖ count ‖ data); stored in the same transaction. */
    val part: ByteArray? = null,
    /** A40: type of the stored body (pad: digit groups, text: length ‖ characters). */
    val kind: MessageKind = MessageKind.PAD,
) {
    init {
        require(digest.size == DIGEST_BYTES)
        require((body == null) == (retention == null))
        require(part == null || (body == null && part.size > PART_HEADER))
    }

    companion object {
        const val DIGEST_BYTES = 32
        const val PART_HEADER = 10
    }
}

/** Outgoing ciphertext waiting for the peer's ACK (E8). */
class OutboxEntry(val counter: Long, val ciphertext: ByteArray)

/** The received counter is not greater than the previous one (replay). Nothing was stored. */
class ReplayException : IllegalStateException("counter does not grow")

/** The page number has already been used in this direction. Nothing was stored. */
class PageReusedException : IllegalStateException("page already used")

/** Page number of a pad message = group 0. */
internal fun pageNumber(body: SecretBuffer): Int = body.withBytes { b ->
    var page = 0
    for (i in 0 until PadBody.GROUP_DIGITS) page = page * 10 + b[i]
    page
}

/**
 * A30/F5: pad identifier (one 5-digit group) and page range 00001–99999. Never sent over the network;
 * the users check it on paper.
 */
class Pad(val padId: Int, val firstPage: Int, val lastPage: Int) {
    init {
        require(padId in 0..MAX && firstPage in 1..MAX && lastPage in firstPage..MAX)
    }

    operator fun contains(page: Int): Boolean = page in firstPage..lastPage

    override fun toString(): String = "Pad(***)" // rule 3: not for logs

    companion object {
        const val MAX = 99_999
    }
}

/** F5: no outgoing pad recorded or the page is outside its range. Nothing was stored. */
class PageOutOfRangeException : IllegalStateException("page outside the pad")

/** A39/L3: reason for the pad mode lock (database: contacts.pad_lock, 0 = not locked). */
enum class PadLock(val code: Int) {
    /** The user reported the pad as compromised. */
    OWN_COMPROMISED(1),

    /** The peer reported the pad as compromised (PAD_COMPROMISED 0x07). */
    PEER_COMPROMISED(2),

    /** Two "Check failed" rejections in the same pad (L2). */
    CHECK_FAILED(3),
    ;

    companion object {
        fun ofCode(code: Int): PadLock? = entries.firstOrNull { it.code == code }
    }
}

/** A39/L3: pad mode is locked; sending is blocked. */
class PadLockedException : IllegalStateException("pad mode locked")

/** A40: type of the stored message (database: messages.kind). */
enum class MessageKind(val code: Int) {
    PAD(0),
    TEXT(1),
    ;

    companion object {
        // SECURITY-REVIEW: an unknown code = a database integrity error; the type is never guessed.
        fun ofCode(code: Int): MessageKind = entries.firstOrNull { it.code == code } ?: throw IllegalStateException("message type")
    }
}
