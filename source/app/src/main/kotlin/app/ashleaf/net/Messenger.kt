package app.ashleaf.net

import app.ashleaf.crypto.CryptoException
import app.ashleaf.crypto.SecretBuffer
import app.ashleaf.crypto.Sodium
import app.ashleaf.crypto.signal.Signal
import app.ashleaf.parser.EnvelopeKind
import app.ashleaf.parser.FrameParser
import app.ashleaf.parser.FrameType
import app.ashleaf.parser.SignedParser
import app.ashleaf.identity.IdentityKeys
import app.ashleaf.identity.SignedMessages
import app.ashleaf.identity.AttestationCheck
import app.ashleaf.identity.AttestationException
import app.ashleaf.identity.AttestationFailure
import app.ashleaf.identity.Handshake
import app.ashleaf.identity.HandshakeException
import app.ashleaf.identity.Notify
import app.ashleaf.identity.Report
import app.ashleaf.identity.OnionKeys
import app.ashleaf.parser.RecordKind
import app.ashleaf.parser.RecordParser
import app.ashleaf.storage.Role
import java.security.MessageDigest
import app.ashleaf.parser.ParseException
import app.ashleaf.storage.ContactState
import app.ashleaf.storage.InboundFrame
import app.ashleaf.storage.MessageDatabase
import app.ashleaf.storage.MessageKind
import app.ashleaf.storage.PadBody
import app.ashleaf.storage.PadLock
import app.ashleaf.storage.PadLockedException
import app.ashleaf.storage.PageOutOfRangeException
import app.ashleaf.storage.PageReusedException
import app.ashleaf.storage.ReplayException
import app.ashleaf.storage.Direction
import app.ashleaf.storage.Retention
import app.ashleaf.storage.Ttl
import java.nio.ByteBuffer

/** Outgoing ciphertext to the transport (`TorHostClient.enqueue` with the contact's handle). */
fun interface Outbound {
    /** False if the `:tor` queue is full; the outgoing one stays in the database and is given again (E8). */
    fun enqueue(contactId: Long, ciphertext: ByteArray): Boolean
}

/** Result of receiving. A rejection is shown to the user (rule 19); the content is not revealed. */
sealed interface Inbound {
    data class Message(val id: Long) : Inbound

    /** The peer's ACK; [known] = whether the acknowledged message was still waiting (E8). */
    data class Acked(val known: Boolean) : Inbound

    /** An already decrypted ciphertext (the sender's retry): the ACK was sent again, no second copy. */
    data object Duplicate : Inbound

    /** A control frame without an action (COVER). */
    data object Control : Inbound

    /** A32/E5: the peer's signed deletion was verified; the conversation messages were deleted. */
    data object ConversationDeleted : Inbound

    /**
     * A36/5.2: own finding in the handshake. The contact was deleted, a block entry recorded and
     * STATUS 0x08 given to `:tor`. [clone] = K_dev signature wrong; otherwise attestation.
     */
    data class ContactRemoved(val clone: Boolean) : Inbound

    /** A36: the peer reported (STATUS 0x08) that the own identity is in use on another device. */
    data object IdentityCloned : Inbound

    /** A37/J5: the peer wiped the app (STATUS 0x02–0x04) or is in danger (0x05). Nothing is deleted. */
    data class PeerNotice(val code: Int) : Inbound

    /** A37/J5: the peer revoked its identity; the contact was marked blocked, the data stays. */
    data object Revoked : Inbound

    /** A25/G9: another contact reported the contact [contactId] compromised; a warning, no deletion. */
    data class Reported(val contactId: Long) : Inbound

    /** A39/L3: a pad message arrived while the pad mode is locked; it was not stored. */
    data object PadMessageRejected : Inbound

    /** A39/L1: the peer reported the current pad compromised; pad mode locked. */
    data object PadCompromised : Inbound

    /** A40/V5: "Message deleted by sender". */
    data object MessageDeletedBySender : Inbound

    /** A39/L2: the peer's "Check failed" for a sent message; [locked] = a second rejection locked. */
    data class PeerCheckFailed(val locked: Boolean) : Inbound

    data class Rejected(val reason: Reason) : Inbound

    enum class Reason { NOT_ACTIVE, MALFORMED, CRYPTO, REPLAY, UNSUPPORTED }
}

/**
 * The own device's keys for the handshake (A36). The app gives the Keystore implementation; the default does not work (fail-closed).
 */
interface DeviceKeys {
    /** ECDSA P-256 / SHA-256 with K_dev (DER). */
    fun sign(message: ByteArray): ByteArray

    /** The chain of a fresh StrongBox attestation key with the challenge [challenge] (the key is deleted at once). */
    fun handshakeChain(challenge: ByteArray): ByteArray

    object None : DeviceKeys {
        override fun sign(message: ByteArray): ByteArray = throw java.security.GeneralSecurityException("device binding missing")
        override fun handshakeChain(challenge: ByteArray): ByteArray = throw java.security.GeneralSecurityException("device binding missing")
    }
}

/**
 * Message pipeline in the main process (reviews 04–05, A29/E4 and E8).
 *
 * Sending: PAD_MESSAGE frame (115 digits + the sender's retention code) → libsignal → session, own copy,
 * page and ciphertext in the same transaction → [Outbound]. Receiving: wrapper in `:parser` → decrypt →
 * frame in `:parser` → session, counter and message in the same transaction → ACK.
 *
 * SECURITY-REVIEW:
 * - The ciphertext is given to the transport only once the session state is stored (no chain key reuse).
 * - The plaintext frame and body are wiped at once; the identity key is loaded for the call and wiped.
 * - Only SignalMessage is accepted after pairing; a PreKey wrapper is rejected (A22/P2).
 * - Crypto error = rejection without storing (rule 19); only [CryptoException] and [ParseException]
 *   are handled, no general Exception.
 * - SIGNED_PART (DELETE_CONVERSATION etc.) is handled in [completeSigned].
 */
class Messenger(
    private val db: MessageDatabase,
    private val outbound: Outbound,
    private val clock: () -> Long,
    /** The receiver's own maximum time (can only shorten). */
    private val receiverTtl: () -> Ttl = { Ttl.DAY_7 },
    /** The public key (SPKI) of the own K_dev for the safety number identifier (A32). */
    private val ownDevice: () -> ByteArray = { throw IllegalStateException("device binding missing") },
    private val random: java.security.SecureRandom = java.security.SecureRandom(),
    /** A36: verification of the peer's handshake chain. The default always rejects (fail-closed). */
    private val attestation: AttestationCheck = AttestationCheck { _, _, _, _ -> throw AttestationException(AttestationFailure.PARSE) },
    private val deviceKeys: DeviceKeys = DeviceKeys.None,
) {
    companion object {
        /** G6: a handshake about once a day at a random time (20–28 h). */
        const val HANDSHAKE_MIN_MS = 20L * 60 * 60 * 1000
        const val HANDSHAKE_SPREAD_MS = 8L * 60 * 60 * 1000
        /** A pending challenge expires in 72 h (G6). */
        const val CHALLENGE_MAX_AGE_MS = 72L * 60 * 60 * 1000
        /** Step 1 requests are answered at most once an hour (review 08 section 3). */
        const val RESPONSE_MIN_INTERVAL_MS = 60L * 60 * 1000
        const val STATUS_IDENTITY_CLONED = 0x08

        /** A37: wipe notice reasons (STATUS); 0x05 = duress, accompanied by REVOCATION. */
        const val STATUS_WIPED_PASSCODE = 0x02
        const val STATUS_WIPED_PANIC = 0x03
        const val STATUS_WIPED_TIMER = 0x04
        const val STATUS_DANGER = 0x05

        /** A39/L2: "Your message failed the check" (SPEC 7, 8.6). */
        const val STATUS_CHECK_FAILED = 0x09
        val WIPE_NOTICES = STATUS_WIPED_PASSCODE..STATUS_DANGER

        /** Inner frame: version 1, type, counter, body_len, body, zero padding; always 1 024 bytes. */
        fun build(type: FrameType, counter: Long, body: ByteArray): ByteArray {
            require(body.size <= FrameParser.CLASS_1K - FrameParser.HEADER)
            return ByteBuffer.allocate(FrameParser.CLASS_1K)
                .put(1).put(type.code.toByte()).putLong(counter).putShort(body.size.toShort()).put(body)
                .array()
        }
    }

    /**
     * Sends a pad message. [body] = 23 groups as digit values (group 0 = page); taken into ownership and
     * wiped. Page already used = [app.ashleaf.storage.PageReusedException] before encryption.
     * Returns the id of the own copy.
     */
    @Synchronized
    fun send(contactId: Long, body: SecretBuffer, ttl: Ttl): Long {
        var frame: ByteArray? = null
        try {
            PadBody.requireValid(body)
            requireActive(contactId)
            // SECURITY-REVIEW: A39/L3: nothing is sent in a locked pad mode. F5: no sending without an outgoing pad
            // or outside its range.
            if (db.padLock(contactId) != null) throw PadLockedException()
            if (!db.isPageAllowed(contactId, pageOf(body))) throw PageOutOfRangeException()
            if (db.isPageUsed(contactId, Direction.SENT, pageOf(body))) {
                throw PageReusedException()
            }
            val counter = db.nextSendCounter(contactId)
            frame = body.withBytes { b ->
                val payload = ByteArray(FrameParser.PAD_BODY)
                System.arraycopy(b, 0, payload, 0, PadBody.DIGITS)
                payload[PadBody.DIGITS] = ttl.code.toByte()
                try {
                    build(FrameType.PAD_MESSAGE, counter, payload)
                } finally {
                    payload.fill(0)
                }
            }
            val now = clock()
            val sealed = encrypt(contactId, frame, now)
            val id = db.commitSentMessage(
                contactId, sealed.version, sealed.session, counter, sealed.ciphertext,
                body, Retention(ttl.millis, ttl == Ttl.ON_READ), now,
            )
            outbound.enqueue(contactId, sealed.ciphertext)
            return id
        } finally {
            frame?.fill(0)
            body.wipe()
        }
    }

    /** E8: unacknowledged outgoing ones to the transport again (unlock, queue expiry). The same ciphertext. */
    @Synchronized
    fun resendPending(contactId: Long) {
        for (e in db.pendingOutbox(contactId)) {
            if (!outbound.enqueue(contactId, e.ciphertext)) return
        }
    }

    /** Handles the ciphertext of a SIGNAL record from `:tor`. Does not throw on crypto errors. */
    @Synchronized
    fun receive(contactId: Long, ciphertext: ByteArray): Inbound {
        if (!isActive(contactId)) return Inbound.Rejected(Inbound.Reason.NOT_ACTIVE)
        val kind = try {
            FrameParser.envelope(ciphertext)
        } catch (_: ParseException) {
            return Inbound.Rejected(Inbound.Reason.MALFORMED)
        }
        if (kind != EnvelopeKind.SIGNAL) return Inbound.Rejected(Inbound.Reason.MALFORMED)
        val digest = Sodium.sha256(ciphertext)

        val row = db.loadSession(contactId) ?: return Inbound.Rejected(Inbound.Reason.NOT_ACTIVE)
        val identity = db.loadSignalIdentity() ?: run {
            row.session.wipe()
            return Inbound.Rejected(Inbound.Reason.NOT_ACTIVE)
        }
        val opened = try {
            Signal.decrypt(identity, row.peerIdentity, row.session, ciphertext)
        } catch (e: CryptoException) {
            if (e.reason == CryptoException.Reason.DUPLICATE) {
                val counter = db.ackCounterFor(contactId, digest)
                if (counter != null) {
                    sendAck(contactId, counter)
                    return Inbound.Duplicate
                }
            }
            return Inbound.Rejected(Inbound.Reason.CRYPTO)
        } finally {
            identity.wipe()
            row.session.wipe()
        }

        // Ownership of the session moves to the database at commit (it wipes it); otherwise wiped here.
        var sessionOwned = true
        fun commit(frame: InboundFrame): Long? {
            sessionOwned = false
            return try {
                db.commitReceived(contactId, row.version, opened.session, frame, clock())
            } catch (_: ReplayException) {
                null
            }
        }
        try {
            val parsed = try {
                opened.plaintext.withBytes { FrameParser.parse(it) }
            } catch (_: ParseException) {
                return Inbound.Rejected(Inbound.Reason.MALFORMED)
            }
            if (parsed.counter <= 0) return Inbound.Rejected(Inbound.Reason.MALFORMED)
            when (parsed.type) {
                FrameType.PAD_MESSAGE -> {
                    val (digits, code) = opened.plaintext.withBytes { pt ->
                        pt.copyOfRange(parsed.bodyOff, parsed.bodyOff + PadBody.DIGITS) to pt[parsed.bodyOff + PadBody.DIGITS].toInt()
                    }
                    val body = SecretBuffer.takeOwnership(digits)
                    val senderTtl = Ttl.ofCode(code)
                    if (senderTtl == null) {
                        body.wipe()
                        return Inbound.Rejected(Inbound.Reason.MALFORMED)
                    }
                    val id = commit(InboundFrame(parsed.counter, digest, body, Retention.effective(senderTtl, receiverTtl())))
                        ?: return Inbound.Rejected(Inbound.Reason.REPLAY)
                    sendAck(contactId, parsed.counter)
                    return when (id) {
                        MessageDatabase.REJECTED_PAD_LOCKED -> Inbound.PadMessageRejected
                        MessageDatabase.REJECTED_DELETED -> Inbound.MessageDeletedBySender
                        else -> Inbound.Message(id)
                    }
                }
                FrameType.ACK -> {
                    val acked = opened.plaintext.withBytes { ByteBuffer.wrap(it, parsed.bodyOff, FrameParser.ACK_BODY).long }
                    commit(InboundFrame(parsed.counter, digest, null, null)) ?: return Inbound.Rejected(Inbound.Reason.REPLAY)
                    return Inbound.Acked(db.acknowledge(contactId, acked))
                }
                FrameType.COVER -> {
                    commit(InboundFrame(parsed.counter, digest, null, null)) ?: return Inbound.Rejected(Inbound.Reason.REPLAY)
                    return Inbound.Control
                }
                FrameType.SIGNED_PART -> {
                    val part = opened.plaintext.withBytes { it.copyOfRange(parsed.bodyOff, parsed.bodyOff + parsed.bodyLen) }
                    commit(InboundFrame(parsed.counter, digest, null, null, part)) ?: return Inbound.Rejected(Inbound.Reason.REPLAY)
                    part.fill(0)
                    sendAck(contactId, parsed.counter)
                    return completeSigned(contactId)
                }
                // Pairing is over.
                FrameType.PAIR_INIT, FrameType.PAIR_CONFIRM -> return Inbound.Rejected(Inbound.Reason.UNSUPPORTED)
                // A40: the parser checked the size, length, retention code and character set (also the padding).
                FrameType.TEXT_MESSAGE -> {
                    val (stored, code) = opened.plaintext.withBytes { pt ->
                        pt.copyOfRange(parsed.bodyOff + 1, parsed.bodyOff + FrameParser.TEXT_BODY) to pt[parsed.bodyOff].toInt()
                    }
                    val body = SecretBuffer.takeOwnership(stored)
                    val senderTtl = Ttl.ofCode(code)
                    if (senderTtl == null) {
                        body.wipe()
                        return Inbound.Rejected(Inbound.Reason.MALFORMED)
                    }
                    val frame = InboundFrame(parsed.counter, digest, body, Retention.effective(senderTtl, receiverTtl()), kind = MessageKind.TEXT)
                    val id = commit(frame) ?: return Inbound.Rejected(Inbound.Reason.REPLAY)
                    sendAck(contactId, parsed.counter)
                    return if (id == MessageDatabase.REJECTED_DELETED) Inbound.MessageDeletedBySender else Inbound.Message(id)
                }
            }
        } finally {
            if (sessionOwned) opened.session.wipe()
            opened.plaintext.wipe()
        }
    }

    /**
     * A40: sends a text message. [glyphs] = 1–600 character indices (< 87); taken into ownership and
     * wiped. The frame is always the same size (padded to 600 characters). No pad and no pad lock (T7).
     * Returns the id of the own copy.
     */
    // SECURITY-REVIEW: the character set and length are checked before encryption; the plaintext frame and body are wiped.
    @Synchronized
    fun sendText(contactId: Long, glyphs: SecretBuffer, ttl: Ttl): Long {
        var frame: ByteArray? = null
        var stored: ByteArray? = null
        try {
            require(glyphs.size in 1..FrameParser.TEXT_MAX) { "text length" }
            glyphs.withBytes { g -> require(g.all { (it.toInt() and 0xFF) < FrameParser.TEXT_GLYPHS }) { "character set" } }
            requireActive(contactId)
            val n = glyphs.size
            stored = ByteArray(MessageDatabase.TEXT_STORED)
            stored[0] = (n ushr 8).toByte()
            stored[1] = n.toByte()
            glyphs.withBytes { g -> System.arraycopy(g, 0, stored, 2, n) }
            // Padding with random character indices (not zeros).
            for (i in 2 + n until stored.size) stored[i] = random.nextInt(FrameParser.TEXT_GLYPHS).toByte()
            val counter = db.nextSendCounter(contactId)
            val payload = ByteArray(FrameParser.TEXT_BODY)
            frame = try {
                payload[0] = ttl.code.toByte()
                System.arraycopy(stored, 0, payload, 1, stored.size)
                build(FrameType.TEXT_MESSAGE, counter, payload)
            } finally {
                payload.fill(0)
            }
            val now = clock()
            val sealed = encrypt(contactId, frame, now)
            val body = SecretBuffer.takeOwnership(stored)
            stored = null
            val id = db.commitSentMessage(
                contactId, sealed.version, sealed.session, counter, sealed.ciphertext,
                body, Retention(ttl.millis, ttl == Ttl.ON_READ), now, kind = MessageKind.TEXT,
            )
            outbound.enqueue(contactId, sealed.ciphertext)
            return id
        } finally {
            frame?.fill(0)
            stored?.fill(0)
            glyphs.wipe()
        }
    }

    /**
     * A40/V5: deleting a message. Own sent one: a signed DELETE_MESSAGE to the outgoing queue (until ACK), if
     * the contact is active; the receiver destroys it and shows "Message deleted by sender". Received one:
     * only from this device. In both a crypto wipe at once. False = not a message of this contact.
     */
    // SECURITY-REVIEW: the request goes out before the local deletion (counter read from the row); nothing is sent for a foreign message.
    @Synchronized
    fun deleteMessage(contactId: Long, messageId: Long): Boolean {
        val counter = db.sentCounter(contactId, messageId)
        if (counter != null && isActive(contactId)) {
            sendSigned(contactId, keep = true) { msgId, identity, own, peer ->
                SignedMessages.deleteMessage(counter, msgId, identity, own, peer, random)
            }
        }
        return db.deleteMessage(contactId, messageId)
    }

    /**
     * A39/L1: the user reported the pad compromised. Lock first (a failed send does not unlock
     * the pad mode), then a signed PAD_COMPROMISED with the outgoing pad's identifier through the outgoing queue.
     */
    // SECURITY-REVIEW: the lock is removed only by replacePads (L4).
    @Synchronized
    fun padCompromised(contactId: Long) {
        requireActive(contactId)
        db.setPadLock(contactId, PadLock.OWN_COMPROMISED)
        val pad = db.loadPad(contactId, Direction.SENT) ?: return
        sendSigned(contactId, keep = true) { msgId, identity, own, peer ->
            SignedMessages.padCompromised(pad.padId, msgId, identity, own, peer, random)
        }
    }

    /**
     * A39/L2: the user marked a received message "Check failed" (computed on paper). Returns the incoming
     * pad's rejection count or null (cannot be marked). STATUS 0x09 to the peer.
     */
    @Synchronized
    fun checkFailed(contactId: Long, messageId: Long): Int? {
        requireActive(contactId)
        val n = db.markCheckFailed(contactId, messageId) ?: return null
        sendSigned(contactId, keep = true) { msgId, identity, own, peer ->
            SignedMessages.status(STATUS_CHECK_FAILED, msgId, identity, own, peer, random)
        }
        return n
    }

    /**
     * A32/E5: conversation deletion. A signed message (Ed25519 + ML-DSA-87) in pieces to the outgoing queue
     * until ACK; own messages are deleted at once. msg_id = own counter (grows, never repeats).
     */
    // SECURITY-REVIEW: the signature binds the direction and the conversation (fpids); the identity seeds are wiped.
    @Synchronized
    fun deleteConversation(contactId: Long) {
        requireActive(contactId)
        sendSigned(contactId, keep = true) { msgId, identity, own, peer ->
            SignedMessages.deleteConversation(msgId, identity, own, peer, random)
        }
        db.deleteConversation(contactId)
    }

    /**
     * A signed message in pieces. [keep] = to the outgoing queue until ACK (E8); otherwise only the session state
     * is stored and the pieces are given to `:tor` (5.2: the contact is deleted right after).
     * msg_id = own counter (grows, never repeats). The identity seeds are wiped.
     */
    // SECURITY-REVIEW: the signature binds the direction and the conversation (fpids); the ciphertext goes to the transport only after storing.
    private fun sendSigned(
        contactId: Long,
        keep: Boolean,
        make: (msgId: Long, identity: IdentityKeys, own: ByteArray, peer: ByteArray) -> List<ByteArray>,
    ) {
        val seeds = db.loadIdentity() ?: throw IllegalStateException("identity missing")
        val identity = IdentityKeys(seeds.ed, seeds.ml)
        val parts = try {
            val c = checkNotNull(db.loadContact(contactId)).also { it.wipe() }
            val own = Signal.fingerprintId(identity.edPublic, identity.mlPublic, ownDevice())
            val peer = Signal.fingerprintId(c.edPublic, c.mlPublic, c.kdevPublic)
            make(db.nextSendCounter(contactId), identity, own, peer)
        } finally {
            identity.wipe()
        }
        for (p in parts) {
            val counter = db.nextSendCounter(contactId)
            val frame = build(FrameType.SIGNED_PART, counter, p)
            try {
                val now = clock()
                val sealed = encrypt(contactId, frame, now)
                if (keep) {
                    db.commitSentPart(contactId, sealed.version, sealed.session, counter, sealed.ciphertext, now)
                } else {
                    db.commitSentControl(contactId, sealed.version, sealed.session)
                }
                outbound.enqueue(contactId, sealed.ciphertext)
            } finally {
                frame.fill(0)
            }
        }
    }

    // --- A25/G9: third-party report 0x0A (review 09) ---

    /** The pair's (reporter, receiver) K_report from the contact's seeds. The caller wipes. */
    private fun reportKey(contactId: Long): SecretBuffer? {
        val c = db.loadContact(contactId) ?: return null
        val prk = if (c.role == Role.A) OnionKeys.connPrk(c.ownConnSeed, c.peerConnSeed) else OnionKeys.connPrk(c.peerConnSeed, c.ownConnSeed)
        c.wipe()
        try {
            return Report.key(prk)
        } finally {
            prk.wipe()
        }
    }

    /**
     * A report to all active contacts through the outgoing queue (until ACK). Each gets its own
     * pair-specific identifier, so neither the set of receivers nor the content reveals the reported one.
     */
    // SECURITY-REVIEW: an error with a single contact does not stop the others; the deletion (5.2) is already done before this.
    private fun reportToOthers(reportedFpid: ByteArray) {
        for (id in db.contactIds()) {
            if (!isActive(id)) continue
            val key = reportKey(id) ?: continue
            val tag = try {
                Report.tag(key, reportedFpid)
            } finally {
                key.wipe()
            }
            try {
                sendSigned(id, keep = true) { msgId, identity, own, peer ->
                    SignedMessages.reported(tag, msgId, identity, own, peer, random)
                }
            } catch (_: IllegalStateException) {
                // Session missing: this contact is left without a report.
            } catch (_: CryptoException) {
                // Same.
            } finally {
                tag.fill(0)
            }
        }
    }

    /**
     * A25: a received 0x0A. The identifier is computed for every other contact and compared
     * in constant time; a match = a lasting warning and a new handshake at once (G6). Never a deletion.
     */
    // SECURITY-REVIEW: a missing match shows in no way (Control); the reporter cannot mark itself.
    private fun onReported(senderId: Long, tag: ByteArray): Inbound {
        val key = reportKey(senderId) ?: return Inbound.Rejected(Inbound.Reason.NOT_ACTIVE)
        try {
            var hit: Long? = null
            for (id in db.contactIds()) {
                if (id == senderId) continue
                val c = db.loadContact(id) ?: continue
                c.wipe()
                val fp = Signal.fingerprintId(c.edPublic, c.mlPublic, c.kdevPublic)
                if (Report.matches(key, fp, tag) && hit == null) hit = id
            }
            val id = hit ?: return Inbound.Control
            db.setReported(id, true)
            db.handshakeNow(id, clock())
            return Inbound.Reported(id)
        } finally {
            key.wipe()
        }
    }

    // --- A37: wipe notices (review 07) ---

    /**
     * J1/J2: a contact's ready notices for `:tor` to arm: (reason, NOTIFY ciphertext 1 064 B).
     * Reason 0x02–0x04 = STATUS; 0x05 = STATUS 0x05 and REVOCATION (duress). All pieces of the same reason
     * are sent on the trigger; msg_id from the notice range (REVOCATION = STATUS + 1). null = not active.
     */
    // SECURITY-REVIEW: [CRYPTO] K_notify by the own role; the PRK, the key and the identity seeds are wiped;
    // the plaintext frames are wiped right after encryption; nothing is stored (E9).
    @Synchronized
    fun notices(contactId: Long): List<Pair<Int, ByteArray>>? {
        val c = db.loadContact(contactId) ?: return null
        if (c.state != ContactState.ACTIVE) {
            c.wipe()
            return null
        }
        val role = c.role
        val prk = if (role == Role.A) OnionKeys.connPrk(c.ownConnSeed, c.peerConnSeed) else OnionKeys.connPrk(c.peerConnSeed, c.ownConnSeed)
        val key = try {
            Notify.key(prk, role.letter)
        } finally {
            prk.wipe()
        }
        val seeds = db.loadIdentity() ?: run {
            key.wipe()
            throw IllegalStateException("identity missing")
        }
        val identity = IdentityKeys(seeds.ed, seeds.ml)
        val out = ArrayList<Pair<Int, ByteArray>>()
        var ok = false
        try {
            val own = Signal.fingerprintId(identity.edPublic, identity.mlPublic, ownDevice())
            val peer = Signal.fingerprintId(c.edPublic, c.mlPublic, c.kdevPublic)
            val msgId = Notify.msgId(clock())
            fun seal(reason: Int, parts: List<ByteArray>) {
                parts.forEachIndexed { i, p ->
                    val frame = build(FrameType.SIGNED_PART, (i + 1).toLong(), p)
                    try {
                        out += reason to Notify.seal(key, role.letter, frame)
                    } finally {
                        frame.fill(0)
                        p.fill(0)
                    }
                }
            }
            for (code in WIPE_NOTICES) {
                seal(code, SignedMessages.status(code, msgId, identity, own, peer, random))
            }
            seal(STATUS_DANGER, SignedMessages.revocation(msgId + 1, identity, own, peer, random))
            ok = true
            return out
        } finally {
            identity.wipe()
            key.wipe()
            c.wipe()
            if (!ok) out.forEach { it.second.fill(0) }
        }
    }

    /**
     * J2: an arrived NOTIFY record (size 1 156 B) → K_notify (the peer's role) → frame in `:parser` →
     * SIGNED_PART → assembly and both signatures ([completeSigned]). No libsignal and no ACK.
     */
    // SECURITY-REVIEW: the record and the frame are parsed again; only SIGNED_PART with a msg_id of the notice range;
    // a decryption or structure error = rejection without storing (rule 19).
    @Synchronized
    fun receiveNotify(contactId: Long, record: ByteArray): Inbound {
        if (!isActive(contactId)) return Inbound.Rejected(Inbound.Reason.NOT_ACTIVE)
        val r = try {
            RecordParser.parse(record)
        } catch (_: ParseException) {
            return Inbound.Rejected(Inbound.Reason.MALFORMED)
        }
        if (r.kind != RecordKind.NOTIFY) return Inbound.Rejected(Inbound.Reason.MALFORMED)
        val c = db.loadContact(contactId) ?: return Inbound.Rejected(Inbound.Reason.NOT_ACTIVE)
        val peerRole = c.role.peer
        val prk = if (c.role == Role.A) OnionKeys.connPrk(c.ownConnSeed, c.peerConnSeed) else OnionKeys.connPrk(c.peerConnSeed, c.ownConnSeed)
        c.wipe()
        val key = try {
            Notify.key(prk, peerRole.letter)
        } finally {
            prk.wipe()
        }
        val frame = try {
            Notify.open(key, peerRole.letter, record.copyOfRange(r.ctOff, r.ctOff + r.ctLen))
        } catch (_: CryptoException) {
            return Inbound.Rejected(Inbound.Reason.CRYPTO)
        } finally {
            key.wipe()
        }
        try {
            val parsed = try {
                frame.withBytes { FrameParser.parse(it) }
            } catch (_: ParseException) {
                return Inbound.Rejected(Inbound.Reason.MALFORMED)
            }
            if (parsed.type != FrameType.SIGNED_PART) return Inbound.Rejected(Inbound.Reason.MALFORMED)
            val part = frame.withBytes { it.copyOfRange(parsed.bodyOff, parsed.bodyOff + parsed.bodyLen) }
            try {
                if (!db.storeNotifyPart(contactId, part, clock())) return Inbound.Rejected(Inbound.Reason.MALFORMED)
            } finally {
                part.fill(0)
            }
            return completeSigned(contactId, fromNotify = true)
        } finally {
            frame.wipe()
        }
    }

    // --- A36: handshake (5, 5.1, 5.2; review 08) ---

    /** G6: due handshakes (every minute while unlocked). Returns the number started. */
    @Synchronized
    fun runDueHandshakes(): Int {
        val now = clock()
        var started = 0
        for (id in db.handshakesDue(now)) {
            if (!isActive(id)) continue // A37/J5: nothing is sent to a revoked one
            val c = ByteArray(Handshake.CHALLENGE).also(random::nextBytes)
            db.beginHandshake(id, c, now, now + HANDSHAKE_MIN_MS + (random.nextDouble() * HANDSHAKE_SPREAD_MS).toLong())
            sendSigned(id, keep = true) { msgId, identity, own, peer ->
                SignedMessages.handshake(Handshake.request(c), msgId, identity, own, peer, random)
            }
            started++
        }
        return started
    }

    /** Fpids (own, peer) and the peer's pinned K_dev. */
    private class Parties(val own: ByteArray, val peer: ByteArray, val peerKdev: ByteArray)

    /**
     * A handshake message whose both identity signatures are already verified.
     * A wrong or expired challenge is skipped (a late reply to a replaced handshake); only
     * a K_dev or attestation error triggers 5.2.
     */
    // SECURITY-REVIEW: [CRYPTO] challenges in constant time and single-use; K_dev first, then attestation with full conditions.
    private fun onHandshake(contactId: Long, payload: ByteArray, p: Parties): Inbound {
        val decoded = try {
            Handshake.decode(payload)
        } catch (_: HandshakeException) {
            return Inbound.Rejected(Inbound.Reason.MALFORMED)
        }
        val now = clock()
        return when (decoded) {
            is Handshake.Payload.Request -> {
                val last = db.lastResponseAt(contactId)
                if (last != 0L && now >= last && now - last < RESPONSE_MIN_INTERVAL_MS) return Inbound.Control
                val own = ByteArray(Handshake.CHALLENGE).also(random::nextBytes)
                db.saveResponderChallenges(contactId, decoded.challenge, own, now)
                respond(contactId, Handshake.Step.RESPONSE, decoded.challenge, own, p)
            }
            is Handshake.Payload.Response -> {
                val ok = when (decoded.step) {
                    Handshake.Step.RESPONSE -> {
                        val mine = db.pendingInitChallenge(contactId, now, CHALLENGE_MAX_AGE_MS)
                        mine != null && MessageDigest.isEqual(mine, decoded.verifierChallenge)
                    }
                    Handshake.Step.FINAL -> {
                        val pend = db.pendingResponderChallenges(contactId, now, CHALLENGE_MAX_AGE_MS)
                        pend != null && MessageDigest.isEqual(pend.second, decoded.verifierChallenge) &&
                            MessageDigest.isEqual(pend.first, decoded.attesterChallenge)
                    }
                }
                if (!ok) return Inbound.Control
                // Single-use: the challenge out before the check.
                if (decoded.step == Handshake.Step.RESPONSE) db.clearInitChallenge(contactId) else db.clearResponderChallenges(contactId)
                try {
                    Handshake.verify(decoded, attesterFpid = p.peer, verifierFpid = p.own, pinnedKdev = p.peerKdev, attestation = attestation, nowMs = now)
                } catch (e: HandshakeException) {
                    return compromised(contactId, clone = e.reason == HandshakeException.Reason.CLONE)
                }
                if (decoded.step == Handshake.Step.RESPONSE) {
                    // The peer was accepted: own attestation to the peer's challenge (step 3).
                    respond(contactId, Handshake.Step.FINAL, decoded.attesterChallenge, decoded.verifierChallenge, p)
                } else {
                    Inbound.Control
                }
            }
        }
    }

    /** Own reply: a fresh attestation chain with the challenge SHA-256(T) and the K_dev signature T ‖ SHA-256(chain). */
    private fun respond(contactId: Long, step: Handshake.Step, verifierChallenge: ByteArray, ownChallenge: ByteArray, p: Parties): Inbound {
        val t = Handshake.transcript(p.own, p.peer, verifierChallenge, ownChallenge)
        val payload = try {
            val chain = deviceKeys.handshakeChain(Handshake.attestationChallenge(t))
            val sig = deviceKeys.sign(Handshake.deviceMessage(t, chain))
            Handshake.response(step, verifierChallenge, ownChallenge, sig, chain)
        } catch (_: java.security.GeneralSecurityException) {
            return Inbound.Rejected(Inbound.Reason.UNSUPPORTED)
        } catch (_: java.security.ProviderException) {
            return Inbound.Rejected(Inbound.Reason.UNSUPPORTED)
        } catch (_: app.ashleaf.storage.KeystoreKeys.StrongBoxRequiredException) {
            return Inbound.Rejected(Inbound.Reason.UNSUPPORTED)
        }
        sendSigned(contactId, keep = true) { msgId, identity, own, peer ->
            SignedMessages.handshake(payload, msgId, identity, own, peer, random)
        }
        return Inbound.Control
    }

    /**
     * 5.2 (review 08 section 4): STATUS 0x08 to `:tor`, a block entry and the contact's complete
     * deletion at once, without user confirmation. The caller (coordinator) keeps the handle retired ≤ 24 h.
     */
    // SECURITY-REVIEW: nothing but hashes stays in the database; the notice reveals nothing but the code.
    private fun compromised(contactId: Long, clone: Boolean): Inbound {
        val c = checkNotNull(db.loadContact(contactId)).also { it.wipe() }
        val digests = listOf(Sodium.sha256(c.kdevPublic), Sodium.sha256(c.edPublic + c.mlPublic))
        try {
            sendSigned(contactId, keep = false) { msgId, identity, own, peer ->
                SignedMessages.status(STATUS_IDENTITY_CLONED, msgId, identity, own, peer, random)
            }
        } finally {
            db.blockAndDeleteContact(contactId, digests)
        }
        // A25/G9: to all other contacts (also those who do not know the reported one).
        reportToOthers(Signal.fingerprintId(c.edPublic, c.mlPublic, c.kdevPublic))
        return Inbound.ContactRemoved(clone)
    }

    /**
     * A32: when all pieces are in the database, they are assembled in the isolated parser and both
     * signatures are verified with the peer's keys. Only then the action. The pieces are always deleted at the end.
     */
    // SECURITY-REVIEW: no action without two valid signatures; replay blocked in the database (last_msg_id).
    private fun completeSigned(contactId: Long, fromNotify: Boolean = false): Inbound {
        val parts = db.completedSigned(contactId) ?: return Inbound.Control
        try {
            val m = try {
                SignedParser.assemble(parts)
            } catch (_: ParseException) {
                db.deleteSignedParts(contactId)
                return Inbound.Rejected(Inbound.Reason.MALFORMED)
            }
            val seeds = db.loadIdentity()
            try {
                val c = db.loadContact(contactId)?.also { it.wipe() } ?: run {
                    seeds?.wipe()
                    return Inbound.Rejected(Inbound.Reason.NOT_ACTIVE)
                }
                seeds ?: return Inbound.Rejected(Inbound.Reason.NOT_ACTIVE)
                val identity = IdentityKeys(seeds.ed, seeds.ml)
                val own = try {
                    Signal.fingerprintId(identity.edPublic, identity.mlPublic, ownDevice())
                } finally {
                    identity.wipe()
                }
                val peer = Signal.fingerprintId(c.edPublic, c.mlPublic, c.kdevPublic)
                val payload = try {
                    SignedMessages.verify(m, c.edPublic, c.mlPublic, peer, own)
                } catch (_: CryptoException) {
                    db.deleteSignedParts(contactId)
                    return Inbound.Rejected(Inbound.Reason.CRYPTO)
                }
                // A37/J2: only wipe notices and revocation in the notice channel.
                val notifyType = m.innerType == SignedParser.REVOCATION ||
                    (m.innerType == SignedParser.STATUS && payload.size == 1 && payload[0].toInt() in WIPE_NOTICES)
                if (fromNotify && !notifyType) return Inbound.Rejected(Inbound.Reason.MALFORMED)
                // Pieces out before the action (5.2 deletes the contact, and the same message is not handled twice).
                db.deleteSignedParts(contactId)
                return when (m.innerType) {
                    SignedParser.DELETE_CONVERSATION -> {
                        db.deleteConversation(contactId)
                        Inbound.ConversationDeleted
                    }
                    SignedParser.HANDSHAKE -> onHandshake(contactId, payload, Parties(own, peer, c.kdevPublic))
                    // A40/V5: only the sender's own message (its counter in this conversation); a notice always.
                    SignedParser.DELETE_MESSAGE -> {
                        db.deleteReceivedByCounter(contactId, SignedParser.messageCounter(payload), clock())
                        Inbound.MessageDeletedBySender
                    }
                    // A39/L1: lock only if the identifier is the current pad of either direction; otherwise nothing visible.
                    SignedParser.PAD_COMPROMISED -> {
                        val padId = SignedParser.padId(payload)
                        val current = Direction.entries.mapNotNull { db.loadPad(contactId, it)?.padId }
                        if (padId in current) {
                            db.setPadLock(contactId, PadLock.PEER_COMPROMISED)
                            Inbound.PadCompromised
                        } else {
                            Inbound.Control
                        }
                    }
                    // A37/J5: no automatic deletion; messaging is blocked (isActive), the user deletes it themself.
                    SignedParser.REVOCATION -> {
                        db.revokeContact(contactId)
                        Inbound.Revoked
                    }
                    // A36: the original device shows a notice; deletes and wipes nothing (rule 7).
                    SignedParser.STATUS -> if (payload[0].toInt() == STATUS_IDENTITY_CLONED) {
                        Inbound.IdentityCloned
                    } else {
                        val code = payload[0].toInt()
                        when {
                            payload.size == 1 && code in WIPE_NOTICES -> Inbound.PeerNotice(code)
                            // A39/L2: counted at the outgoing pad; a second rejection locks.
                            payload.size == 1 && code == STATUS_CHECK_FAILED ->
                                Inbound.PeerCheckFailed(db.peerCheckFailed(contactId) >= MessageDatabase.CHECK_FAILED_LOCK)
                            payload.size == 1 + Report.TAG_BYTES && code == SignedParser.STATUS_REPORTED ->
                                onReported(contactId, payload.copyOfRange(1, payload.size))
                            else -> Inbound.Rejected(Inbound.Reason.UNSUPPORTED)
                        }
                    }
                    else -> Inbound.Rejected(Inbound.Reason.UNSUPPORTED)
                }
            } finally {
                m.wipe()
                db.deleteSignedParts(contactId) // also on rejection paths; the contact may already be deleted (5.2)
            }
        } finally {
            parts.forEach { it.fill(0) }
        }
    }

    private fun sendAck(contactId: Long, ackedCounter: Long) {
        val counter = db.nextSendCounter(contactId)
        val frame = build(FrameType.ACK, counter, ByteBuffer.allocate(FrameParser.ACK_BODY).putLong(ackedCounter).array())
        val sealed = try {
            encrypt(contactId, frame, clock())
        } finally {
            frame.fill(0)
        }
        db.commitSentControl(contactId, sealed.version, sealed.session)
        outbound.enqueue(contactId, sealed.ciphertext)
    }

    private class Encrypted(val session: SecretBuffer, val ciphertext: ByteArray, val version: Long)

    private fun encrypt(contactId: Long, frame: ByteArray, now: Long): Encrypted {
        val row = db.loadSession(contactId) ?: throw IllegalStateException("session missing")
        val identity = db.loadSignalIdentity()
        if (identity == null) {
            row.session.wipe()
            throw IllegalStateException("identity missing")
        }
        try {
            val s = Signal.encrypt(identity, row.peerIdentity, row.session, frame, now)
            return Encrypted(s.session, s.ciphertext, row.version)
        } finally {
            identity.wipe()
            row.session.wipe()
        }
    }

    private fun isActive(contactId: Long): Boolean {
        val c = db.loadContact(contactId) ?: return false
        c.wipe()
        return c.state == ContactState.ACTIVE
    }

    private fun requireActive(contactId: Long) = check(isActive(contactId)) { "contact is not active" }

    private fun pageOf(body: SecretBuffer): Int = body.withBytes { b ->
        var p = 0
        for (i in 0 until PadBody.GROUP_DIGITS) p = p * 10 + b[i]
        p
    }

}
