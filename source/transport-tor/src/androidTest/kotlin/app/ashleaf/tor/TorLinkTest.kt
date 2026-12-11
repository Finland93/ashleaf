package app.ashleaf.tor

import android.content.Context
import android.net.LocalSocket
import android.net.LocalSocketAddress
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import app.ashleaf.crypto.SecretBuffer
import app.ashleaf.identity.OnionKeys
import app.ashleaf.parser.RecordParser
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.io.IOException
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * Incoming path through the per-contact service socket of the `:tor` process (Tor itself
 * has the network off; the test writes to the socket as Tor would). Parsing in the real isolated
 * process.
 */
@RunWith(AndroidJUnit4::class)
class TorLinkTest {

    private val ctx = ApplicationProvider.getApplicationContext<Context>()
    private lateinit var client: TorHostClient
    private val got = LinkedBlockingQueue<Pair<Int, ByteArray>>()
    private val onInbound: (Int, ByteArray) -> Unit = { h, ct -> got.put(h to ct) }

    @Before
    fun setUp() {
        client = TorHostClient(ctx)
    }

    @After
    fun tearDown() {
        client.register(null)
        client.wipeAll()
        client.close()
    }

    private fun keys(): Pair<List<HostKey>, List<ClientKey>> {
        val prk = OnionKeys.connPrk(
            SecretBuffer.takeOwnership(ByteArray(32) { 0x55 }),
            SecretBuffer.takeOwnership(ByteArray(32) { 0x66 }),
        )
        val now = System.currentTimeMillis()
        val offset = OnionKeys.offsetSeconds(prk)
        val hosts = mutableListOf<HostKey>()
        val clients = mutableListOf<ClientKey>()
        for (e in OnionKeys.scheduledEpochs(now, offset, false)) {
            val w = OnionKeys.window(e, offset)
            val h = OnionKeys.host(prk, 'A', e)
            hosts += HostKey(h.address, h.serviceKey, h.clientAuthPublic, w.from, w.until)
            val c = OnionKeys.client(prk, 'B', e)
            clients += ClientKey(c.address, c.authPrivate, w.from, w.until)
        }
        prk.wipe()
        return hosts to clients
    }

    private fun connect(handle: Int) = LocalSocket(LocalSocket.SOCKET_STREAM).apply {
        try {
            connect(LocalSocketAddress(File(ctx.noBackupFilesDir, "t/h$handle").path, LocalSocketAddress.Namespace.FILESYSTEM))
        } catch (e: IOException) {
            close()
            throw e
        }
    }

    /** The server closed the stream: reading returns EOF. */
    private fun assertClosedByPeer(s: LocalSocket) {
        s.soTimeout = 20_000
        assertEquals(-1, s.inputStream.read())
    }

    @Test
    fun inboundPathRateLimitBufferAndEnqueue() {
        assertEquals(TorHostProtocol.OK, client.register(onInbound))
        val (hosts, clients) = keys()
        assertEquals(TorHostProtocol.OK, client.setKeys(7, hosts, clients))

        // SIGNAL is passed on with the contact identifier, DUMMY is dropped.
        connect(7).use { s ->
            s.outputStream.write(RecordParser.dummy() + RecordParser.signal(byteArrayOf(1, 2, 3)) + RecordParser.dummy())
            s.outputStream.flush()
            val r = checkNotNull(got.poll(20, TimeUnit.SECONDS))
            assertEquals(7, r.first)
            assertArrayEquals(byteArrayOf(1, 2, 3), r.second)
        }

        // The fifth record within a second cuts the stream; four got through.
        connect(7).use { s ->
            repeat(5) { s.outputStream.write(RecordParser.signal(byteArrayOf(9))) }
            s.outputStream.flush()
            assertClosedByPeer(s)
        }
        repeat(4) { assertNotNull(got.poll(20, TimeUnit.SECONDS)) }
        assertNull(got.poll(1, TimeUnit.SECONDS))

        // An invalid record (the isolated parser rejects): the stream is cut.
        connect(7).use { s ->
            s.outputStream.write(RecordParser.dummy().also { it[1] = 9 })
            s.outputStream.flush()
            assertClosedByPeer(s)
        }
        assertNull(got.poll(1, TimeUnit.SECONDS))

        // The main process did not register: to the RAM buffer; registering empties the buffer.
        assertEquals(TorHostProtocol.OK, client.register(null))
        connect(7).use { s ->
            s.outputStream.write(RecordParser.signal(byteArrayOf(4)))
            s.outputStream.flush()
        }
        Thread.sleep(2_000)
        assertNull(got.poll(0, TimeUnit.SECONDS))
        assertEquals(TorHostProtocol.OK, client.register(onInbound))
        assertArrayEquals(byteArrayOf(4), checkNotNull(got.poll(20, TimeUnit.SECONDS)).second)

        // Outgoing queue: only a valid ciphertext for a known contact.
        assertEquals(TorHostProtocol.OK, client.enqueue(7, byteArrayOf(1)))
        assertEquals(TorHostProtocol.ERR_INPUT, client.enqueue(7, ByteArray(0)))
        assertEquals(TorHostProtocol.ERR_INPUT, client.enqueue(7, ByteArray(RecordParser.CIPHERTEXT_MAX + 1)))
        assertEquals(TorHostProtocol.ERR_INPUT, client.enqueue(99, byteArrayOf(1)))

        // Deletion closes the contact's socket.
        client.removeContact(7)
        assertThrows(IOException::class.java) { connect(7).close() }
    }

    @Test
    fun atMostTwoStreamsPerContact() {
        assertEquals(TorHostProtocol.OK, client.register(onInbound))
        val (hosts, clients) = keys()
        assertEquals(TorHostProtocol.OK, client.setKeys(3, hosts, clients))
        connect(3).use { a ->
            connect(3).use { b ->
                Thread.sleep(500)
                connect(3).use { c -> assertClosedByPeer(c) }
                // The first two work.
                b.outputStream.write(RecordParser.signal(byteArrayOf(2)))
                b.outputStream.flush()
                assertArrayEquals(byteArrayOf(2), checkNotNull(got.poll(20, TimeUnit.SECONDS)).second)
            }
            a.outputStream.write(RecordParser.signal(byteArrayOf(1)))
            a.outputStream.flush()
            assertArrayEquals(byteArrayOf(1), checkNotNull(got.poll(20, TimeUnit.SECONDS)).second)
        }
    }
}
