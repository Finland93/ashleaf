package app.ashleaf.net

import app.ashleaf.crypto.SecretBuffer
import app.ashleaf.storage.ContactState
import app.ashleaf.storage.Direction
import app.ashleaf.storage.MessageHeader
import app.ashleaf.storage.StoredMessage
import app.ashleaf.storage.PadLock

/**
 * Contact list and conversation messages for the views. Everything null when locked.
 *
 * SECURITY-REVIEW:
 * - The pseudonym and digit groups are returned as SecretBuffers; the caller wipes them ([Row.wipe],
 *   [StoredMessage.body]) when leaving the view, on lock and when going to the background.
 * - [open] returns only the headers (A40/V3). [view] decrypts one message and starts the E4 timer: called only
 *   while the user holds a finger on the message.
 */
class Conversations(private val tor: TorCoordinator) {

    class Row(
        val contactId: Long,
        /** null = "Unnamed" (F6). */
        val name: SecretBuffer?,
        /** F5: both pads recorded. */
        val padsReady: Boolean,
        /** E9: "No contact for X hours" or null. */
        val silentHours: Int?,
        /** A37/J5: the peer revoked its identity; messaging blocked, the data is left for the user to delete. */
        val revoked: Boolean = false,
        /** A25: another contact reported this one compromised; stays until the user acknowledges or deletes. */
        val reported: Boolean = false,
        /** A39/L3: the reason for the pad lock, or null. */
        val padLock: PadLock? = null,
        /** A39/L4: the last page of either direction used. */
        val padsExhausted: Boolean = false,
        /** A41/M4: pads 30 days old (reminder). */
        val padsDue: Boolean = false,
    ) {
        fun wipe() {
            name?.wipe()
        }
    }


    /** Active and revoked (A37) contacts in the order added. */
    fun contacts(): List<Row>? {
        val silent = tor.silence()
        return tor.withDbAt { db, now ->
            db.contactIds().mapNotNull { id ->
                val c = db.loadContact(id) ?: return@mapNotNull null
                c.wipe()
                if (c.state != ContactState.ACTIVE && c.state != ContactState.REVOKED) return@mapNotNull null
                val pads = db.loadPad(id, Direction.SENT) != null && db.loadPad(id, Direction.RECEIVED) != null
                Row(
                    id, db.loadPseudonym(id), pads, silent[id], c.state == ContactState.REVOKED, db.isReported(id),
                    db.padLock(id), pads && db.padsExhausted(id), db.padsDue(id, now),
                )
            }
        }
    }

    /** A40/V3: the conversation headers from oldest to newest. The content is not decrypted and no timer starts. */
    fun open(contactId: Long): List<MessageHeader>? = tor.withDbAt { db, now -> db.headers(contactId, now) }

    /**
     * A40/V3: the message content only for the duration of the press. E4: the timer of a received one (or 60 s of a "Read" message) starts here.
     * The caller wipes [StoredMessage.body] at once on release, on lock and when going to the background.
     */
    // SECURITY-REVIEW: only a message of the open conversation; null = expired, deleted or locked.
    fun view(contactId: Long, messageId: Long): StoredMessage? = tor.withDbAt { db, now ->
        if (db.conversationOf(messageId) != contactId) null else db.read(messageId, now)
    }

}
