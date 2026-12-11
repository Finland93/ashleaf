package app.ashleaf.tor

import app.ashleaf.parser.RecordKind
import java.io.Closeable
import java.io.IOException
import java.util.concurrent.Executor

/**
 * Outgoing connections to the peers' onion services and sending cover traffic (A26/P3).
 *
 * Every contact has one outgoing stream (write only) to one of the active addresses
 * (newest epoch first). A slot is used only when the stream is open; otherwise the slot is skipped and the queue
 * stays. A failed SIGNAL returns to the head of the queue; the stream is closed and a new attempt is made
 * with an exponential, randomised delay.
 *
 * SECURITY-REVIEW:
 * - Connections only to [setAddresses] addresses (TorHostCore: active client auth addresses).
 * - The delay is randomised (SecureRandom), so retries do not synchronise with others.
 * - The queue of a deleted contact is zeroed and the stream closed, also the result of a pending connection.
 * - A sent record is zeroed.
 */
class LinkManager(
    private val scheduler: CoverScheduler,
    private val connector: Connector,
    private val executor: Executor,
    private val clock: () -> Long,
    private val jitter: SlotTimer.Uniform = SlotTimer.SecureUniform(),
) {
    companion object {
        const val BACKOFF_MIN_MS = 5_000L
        const val BACKOFF_MAX_MS = 10L * 60 * 1000
    }

    /** An open outgoing stream. [write] sends one 1 156-byte record. */
    interface Link : Closeable {
        @Throws(IOException::class)
        fun write(record: ByteArray)
    }

    fun interface Connector {
        @Throws(IOException::class)
        fun connect(address: String): Link
    }

    private class State {
        var addresses: List<String> = emptyList()
        var link: Link? = null
        var linkAddress: String? = null
        var connecting = false
        var failures = 0
        var attempt = 0
        var retryAt = 0L
    }

    private val states = HashMap<Int, State>()

    @Synchronized
    fun add(handle: Int) {
        if (handle !in states) states[handle] = State()
        scheduler.add(handle)
    }

    @Synchronized
    fun remove(handle: Int) {
        states.remove(handle)?.let { closeLink(it) }
        scheduler.remove(handle)
    }

    @Synchronized
    fun wipe() {
        states.values.forEach(::closeLink)
        states.clear()
        scheduler.wipe()
    }

    /** Active addresses (newest first). A stream to an address that is no longer active is closed. */
    @Synchronized
    fun setAddresses(handle: Int, addresses: List<String>) {
        val s = states[handle] ?: return
        s.addresses = addresses.toList()
        if (s.linkAddress != null && s.linkAddress !in addresses) closeLink(s)
    }

    @Synchronized
    fun isConnected(handle: Int): Boolean = states[handle]?.link != null

    @Synchronized
    fun enqueue(handle: Int, record: ByteArray): Boolean = handle in states && scheduler.enqueue(handle, record)

    /** Starts due connection attempts and sends. Called at the latest at the [nextWake] moment. */
    fun tick() {
        val tasks = mutableListOf<Runnable>()
        synchronized(this) {
            val now = clock()
            for ((h, s) in states) {
                if (s.link == null && !s.connecting && s.addresses.isNotEmpty() && now >= s.retryAt) {
                    s.connecting = true
                    val address = s.addresses[s.attempt % s.addresses.size]
                    tasks += Runnable { connect(h, s, address) }
                }
            }
            // Connections first, so a stream that just finished shows below (a direct executor in tests).
            tasks.forEach(executor::execute)
            tasks.clear()
            for ((h, record) in scheduler.due { states[it]?.link != null }) {
                val s = states.getValue(h)
                val link = checkNotNull(s.link)
                sending++
                tasks += Runnable { send(h, s, link, record) }
            }
        }
        tasks.forEach(executor::execute)
    }

    @Synchronized
    fun nextWake(): Long {
        var next = scheduler.nextWake()
        for (s in states.values) {
            if (s.link == null && !s.connecting && s.addresses.isNotEmpty()) next = minOf(next, s.retryAt)
        }
        return next
    }

    private fun connect(handle: Int, s: State, address: String) {
        val link = try {
            connector.connect(address)
        } catch (_: IOException) {
            null
        }
        synchronized(this) {
            s.connecting = false
            if (states[handle] !== s || address !in s.addresses) {
                link?.closeQuietly()
                return
            }
            if (link == null) {
                failed(s)
            } else {
                s.link = link
                s.linkAddress = address
                s.failures = 0
            }
        }
    }

    // Records being sent: A37/J4 waits for these too (a failed one returns to the queue).
    private var sending = 0

    /** A37/J4: no records queued or being sent. */
    @Synchronized
    fun drained(): Boolean = sending == 0 && scheduler.allEmpty()

    /** A37/J1: on trigger the ordinary queues are emptied before adding the notifications. */
    @Synchronized
    fun clearQueues() = scheduler.clearQueues()

    private fun send(handle: Int, s: State, link: Link, record: ByteArray) {
        try {
            sendOnce(handle, s, link, record)
        } finally {
            synchronized(this) { sending-- }
        }
    }

    private fun sendOnce(handle: Int, s: State, link: Link, record: ByteArray) {
        try {
            link.write(record)
            record.fill(0)
        } catch (_: IOException) {
            synchronized(this) {
                if (states[handle] === s) {
                    // A returned SIGNAL is zeroed only once sent or when deleted.
                    val requeued = retriable(record) && scheduler.retry(handle, record)
                    if (!requeued) record.fill(0)
                    if (s.link === link) {
                        closeLink(s)
                        failed(s)
                    }
                } else {
                    record.fill(0)
                }
            }
        }
    }

    private fun failed(s: State) {
        s.failures++
        s.attempt++
        val base = BACKOFF_MIN_MS shl minOf(s.failures - 1, 20)
        val capped = minOf(base, BACKOFF_MAX_MS)
        val u = jitter.next()
        require(u > 0.0 && u <= 1.0)
        // Randomisation into [½, 1] · delay.
        s.retryAt = clock() + (capped * (0.5 + 0.5 * u)).toLong()
    }

    private fun closeLink(s: State) {
        s.link?.closeQuietly()
        s.link = null
        s.linkAddress = null
    }

    private fun Closeable.closeQuietly() {
        try {
            close()
        } catch (_: IOException) {
            // A close error does not change the state: the stream is out of use anyway.
        }
    }
}
