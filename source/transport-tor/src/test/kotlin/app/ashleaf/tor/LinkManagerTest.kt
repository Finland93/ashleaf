package app.ashleaf.tor

import app.ashleaf.parser.RecordKind
import app.ashleaf.parser.RecordParser
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException

class LinkManagerTest {

    private var now = 1_000_000L
    private val connects = mutableListOf<String>()
    private val written = mutableListOf<Pair<String, ByteArray>>()
    private var failConnect = false
    private var failWrite = false
    private val closed = mutableListOf<String>()

    private inner class FakeLink(val address: String) : LinkManager.Link {
        override fun write(record: ByteArray) {
            if (failWrite) throw IOException("x")
            written += address to record.copyOf()
        }

        override fun close() {
            closed += address
        }
    }

    private val connector = LinkManager.Connector { a ->
        connects += a
        if (failConnect) throw IOException("x")
        FakeLink(a)
    }

    // Fixed timer (-ln 0.95 · 30 s ≈ 1.54 s) and jitter 1.0: deterministic.
    private val scheduler = CoverScheduler({ SlotTimer { 0.95 } }) { now }
    private val m = LinkManager(scheduler, connector, { it.run() }, { now }) { 1.0 }

    private fun addr(c: Char) = c.toString().repeat(56)

    @Test
    fun noSlotsTakenWhileDisconnectedTimerStillAdvances() {
        m.add(1)
        scheduler.enqueue(1, RecordParser.signal(byteArrayOf(5)))
        // No addresses: no connection, slots are skipped without sending, the queue stays.
        now += 10_000
        m.tick()
        assertTrue(connects.isEmpty())
        assertTrue(written.isEmpty())
        m.setAddresses(1, listOf(addr('a')))
        m.tick()
        assertEquals(listOf(addr('a')), connects)
        // The connection was made, but a slot was just drawn: no burst right after connecting.
        assertTrue(written.isEmpty())
        now += 2_000
        m.tick()
        assertEquals(1, written.size)
        assertEquals(RecordKind.SIGNAL.code.toByte(), written[0].second[1])
    }

    @Test
    fun failedConnectBacksOffExponentiallyAndRotatesAddresses() {
        m.add(1)
        failConnect = true
        m.setAddresses(1, listOf(addr('a'), addr('b')))
        m.tick()
        assertEquals(1, connects.size)
        now += LinkManager.BACKOFF_MIN_MS - 1
        m.tick()
        assertEquals(1, connects.size)
        now += 1
        m.tick()
        assertEquals(listOf(addr('a'), addr('b')), connects)
        now += LinkManager.BACKOFF_MIN_MS
        m.tick()
        assertEquals(2, connects.size)
        now += LinkManager.BACKOFF_MIN_MS
        m.tick()
        assertEquals(3, connects.size)
        // Upper bound.
        repeat(20) {
            now += LinkManager.BACKOFF_MAX_MS
            m.tick()
        }
        assertEquals(23, connects.size)
        assertTrue(m.nextWake() <= now + LinkManager.BACKOFF_MAX_MS)
    }

    @Test
    fun failedWriteRequeuesSignalAndReconnects() {
        m.add(1)
        m.setAddresses(1, listOf(addr('a')))
        m.tick()
        val rec = RecordParser.signal(byteArrayOf(9))
        val expected = rec.copyOf()
        scheduler.enqueue(1, rec)
        failWrite = true
        now += 2_000
        m.tick()
        assertEquals(listOf(addr('a')), closed)
        failWrite = false
        now += LinkManager.BACKOFF_MIN_MS
        m.tick()
        assertEquals(2, connects.size)
        // In the next slot the same SIGNAL before DUMMY records; the sent copy is zeroed.
        assertEquals(1, written.size)
        assertArrayEquals(expected, written[0].second)
        assertTrue(rec.all { it == 0.toByte() })
    }

    @Test
    fun addressChangeClosesStaleLinkAndRemoveWipes() {
        m.add(1)
        m.setAddresses(1, listOf(addr('a')))
        m.tick()
        // The epoch changed: the old address is no longer active.
        m.setAddresses(1, listOf(addr('b'), addr('a')))
        assertTrue(closed.isEmpty())
        m.setAddresses(1, listOf(addr('b')))
        assertEquals(listOf(addr('a')), closed)
        m.tick()
        assertEquals(addr('b'), connects.last())
        val rec = RecordParser.signal(byteArrayOf(3))
        scheduler.enqueue(1, rec)
        m.remove(1)
        assertEquals(listOf(addr('a'), addr('b')), closed)
        assertTrue(rec.all { it == 0.toByte() })
        now += 10_000
        m.tick()
        assertTrue(written.isEmpty())
    }

    @Test
    fun connectResultAfterRemovalIsClosed() {
        val pending = mutableListOf<Runnable>()
        val deferred = LinkManager(scheduler, connector, { pending += it }, { now }) { 1.0 }
        deferred.add(1)
        deferred.setAddresses(1, listOf(addr('a')))
        deferred.tick()
        deferred.remove(1)
        pending.forEach { it.run() }
        assertEquals(listOf(addr('a')), closed)
    }
}
