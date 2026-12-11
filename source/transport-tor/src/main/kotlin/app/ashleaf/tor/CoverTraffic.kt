package app.ashleaf.tor

import app.ashleaf.parser.RecordKind
import app.ashleaf.parser.RecordParser
import java.security.SecureRandom

/**
 * Cover traffic intervals (B2, decided 2026-12-07): exponential distribution, mean 30 s; below 1 s and
 * above 180 s are drawn again. The same distribution in every state.
 *
 * SECURITY-REVIEW: randomness from `SecureRandom` (no seed on disk); u ∈ (0, 1], so
 * ln(u) is always finite.
 */
class SlotTimer(private val uniform: Uniform = SecureUniform()) {

    /** Uniform distribution on (0, 1]. */
    fun interface Uniform {
        fun next(): Double
    }

    internal class SecureUniform : Uniform {
        private val random = SecureRandom()
        // 53 random bits; +1 excludes zero.
        override fun next(): Double = ((random.nextLong() ushr 11) + 1) * (1.0 / (1L shl 53))
    }

    companion object {
        const val MEAN_MS = 30_000.0
        const val MIN_MS = 1_000L
        const val MAX_MS = 180_000L
    }

    fun nextDelayMillis(): Long {
        while (true) {
            val u = uniform.next()
            require(u > 0.0 && u <= 1.0)
            val d = Math.round(-Math.log(u) * MEAN_MS)
            if (d in MIN_MS..MAX_MS) return d
        }
    }
}

/**
 * The outgoing queue of one contact in the RAM of the `:tor` process (A26/P3).
 * Every drawn slot sends one record: the oldest valid SIGNAL, or DUMMY.
 * Adding to the queue never changes the timer (a real message must not show in the timing).
 *
 * SECURITY-REVIEW: the queue is bounded ([MAX_QUEUE]); TTL 24 h; expired and [wipe]d records are zeroed.
 * The records are libsignal-encrypted; `:tor` does not see the content.
 */
class OutboundLane(private val timer: SlotTimer, private val clock: () -> Long) {

    companion object {
        const val TTL_MS = 24L * 60 * 60 * 1000
        const val MAX_QUEUE = 512
    }

    private class Entry(val record: ByteArray, val at: Long)

    private val queue = ArrayDeque<Entry>()

    var nextSlotAt: Long = clock() + timer.nextDelayMillis()
        private set

    var expiredCount = 0
        private set

    val isEmpty: Boolean get() = queue.isEmpty()

    /** [record] = a finished SIGNAL record. A full queue or a wrong size = false. */
    fun enqueue(record: ByteArray): Boolean {
        if (record.size != RecordParser.SIZE || queue.size >= MAX_QUEUE) return false
        queue.addLast(Entry(record, clock()))
        return true
    }

    /** The record for the slot, or null if the slot has not come yet. Draws the next slot. */
    fun take(): ByteArray? {
        val now = clock()
        if (now < nextSlotAt) return null
        nextSlotAt = now + timer.nextDelayMillis()
        while (true) {
            val e = queue.removeFirstOrNull() ?: return RecordParser.dummy()
            if (now - e.at > TTL_MS || now < e.at) {
                e.record.fill(0)
                expiredCount++
                continue
            }
            return e.record
        }
    }

    /**
     * A failed send: SIGNAL returns to the head of the queue (retry), DUMMY is dropped.
     * The timer does not change. false = not returned (DUMMY, wrong size or full queue).
     */
    fun retry(record: ByteArray): Boolean {
        if (record.size != RecordParser.SIZE || !retriable(record) || queue.size >= MAX_QUEUE) {
            return false
        }
        queue.addFirst(Entry(record, clock()))
        return true
    }

    /**
     * A slot without a connection: the next one is drawn and no record is taken (the queue stays). The timer advances
     * the same way regardless of the connection, so a new connection causes no burst.
     */
    fun skip() {
        val now = clock()
        if (now >= nextSlotAt) nextSlotAt = now + timer.nextDelayMillis()
    }

    fun clear() = wipe()

    fun wipe() {
        queue.forEach { it.record.fill(0) }
        queue.clear()
    }
}

/**
 * Queues of all contacts. [handle] is an internal identifier of the `:tor` process (not a pseudonym,
 * not an address, rule 9). Every contact has its own independent timer.
 */
class CoverScheduler(
    private val timerFactory: (Int) -> SlotTimer = { SlotTimer() },
    private val clock: () -> Long,
) {
    private val lanes = HashMap<Int, OutboundLane>()

    fun add(handle: Int) {
        if (handle !in lanes) lanes[handle] = OutboundLane(timerFactory(handle), clock)
    }

    fun remove(handle: Int) {
        lanes.remove(handle)?.wipe()
    }

    fun enqueue(handle: Int, record: ByteArray): Boolean = lanes[handle]?.enqueue(record) ?: false

    fun nextWake(): Long = lanes.values.minOfOrNull { it.nextSlotAt } ?: Long.MAX_VALUE

    /** All due slots: (handle, record). Slots that are not ready ([ready] = false) are skipped. */
    fun due(ready: (Int) -> Boolean = { true }): List<Pair<Int, ByteArray>> = lanes.mapNotNull { (h, l) ->
        if (ready(h)) {
            l.take()?.let { h to it }
        } else {
            l.skip()
            null
        }
    }

    fun retry(handle: Int, record: ByteArray): Boolean = lanes[handle]?.retry(record) ?: false

    /** A37/J4: all queues empty (notifications sent or expired). */
    fun allEmpty(): Boolean = lanes.values.all { it.isEmpty }

    /** A37/J1: on trigger the ordinary queued records are zeroed; the timers and lanes stay. */
    fun clearQueues() = lanes.values.forEach { it.clear() }

    fun wipe() {
        lanes.values.forEach { it.wipe() }
        lanes.clear()
    }
}

/** SIGNAL and NOTIFY (A37) return to the queue after a failed send; DUMMY does not. */
internal fun retriable(record: ByteArray): Boolean =
    record.size == RecordParser.SIZE &&
        (record[1] == RecordKind.SIGNAL.code.toByte() || record[1] == RecordKind.NOTIFY.code.toByte())
