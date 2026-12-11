package app.ashleaf.tor

import android.net.LocalServerSocket
import android.net.LocalSocket
import android.net.LocalSocketAddress
import android.os.Process
import android.os.SystemClock
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import app.ashleaf.parser.RecordParser
import java.io.Closeable
import java.io.File
import java.io.IOException
import java.util.concurrent.atomic.AtomicInteger

/**
 * Target socket for the onion services of one contact `<base>/h<handle>` (A27/C2).
 * Tor (in the same process) connects every incoming stream here.
 *
 * SECURITY-REVIEW:
 * - The socket is in the app's private no_backup directory; in addition the peer UID is checked
 *   (SO_PEERCRED): only the same app (Tor in the `:tor` process). No TCP.
 * - At most [MAX_STREAMS] concurrent streams per contact (U4.8).
 * - Stream: rate limit and isolated parsing ([InboundLink]); only SIGNAL ciphertext is passed on.
 */
internal class InboundListener(
    private val path: String,
    private val handle: Int,
    /** A29/E9: a valid record (also DUMMY) arrived for this contact. */
    private val seen: (Int) -> Unit = {},
    private val deliver: (Int, ByteArray) -> Unit,
) : Closeable {

    companion object {
        const val MAX_STREAMS = 2
    }

    private val bound = LocalSocket(LocalSocket.SOCKET_STREAM)
    private val server: LocalServerSocket
    private val streams = AtomicInteger()
    private val open = HashSet<LocalSocket>()

    @Volatile
    private var closed = false

    init {
        File(path).delete()
        bound.bind(LocalSocketAddress(path, LocalSocketAddress.Namespace.FILESYSTEM))
        server = LocalServerSocket(bound.fileDescriptor)
        Thread(::acceptLoop, "tor-in").apply { isDaemon = true }.start()
    }

    private fun acceptLoop() {
        while (!closed) {
            val s = try {
                server.accept()
            } catch (_: IOException) {
                break
            }
            val uid = try {
                s.peerCredentials.uid
            } catch (_: IOException) {
                -1
            }
            if (closed || uid != Process.myUid()) {
                closeQuietly(s)
                continue
            }
            if (streams.incrementAndGet() > MAX_STREAMS) {
                streams.decrementAndGet()
                closeQuietly(s)
                continue
            }
            synchronized(open) { open += s }
            Thread({ stream(s) }, "tor-in-s").apply { isDaemon = true }.start()
        }
    }

    private fun stream(s: LocalSocket) {
        try {
            val limiter = RateLimit(InboundLink.MAX_PER_SECOND, 1000, SystemClock::elapsedRealtime)
            InboundLink.run(s.inputStream, limiter, RecordParser::parse, { seen(handle) }) { deliver(handle, it) }
        } catch (_: IOException) {
            // inputStream was not available: the stream is closed below.
        } finally {
            synchronized(open) { open -= s }
            closeQuietly(s)
            streams.decrementAndGet()
        }
    }

    override fun close() {
        closed = true
        // LocalServerSocket.close does not wake accept(); shutdown does.
        try {
            Os.shutdown(bound.fileDescriptor, OsConstants.SHUT_RDWR)
        } catch (_: ErrnoException) {
            // Already closed.
        }
        closeQuietly(server)
        closeQuietly(bound)
        synchronized(open) {
            open.forEach(::closeQuietly)
            open.clear()
        }
        File(path).delete()
    }

    private fun closeQuietly(c: Closeable) {
        try {
            c.close()
        } catch (_: IOException) {
            // An error on close does not change the outcome.
        }
    }
}

/**
 * Outgoing stream through Tor's Unix SOCKS socket to `<address>.onion:1` (A27/C2).
 * SECURITY-REVIEW: onion targets only (Socks5 checks; Tor `OnionTrafficOnly`).
 */
internal class SocksConnector(private val socksPath: String) : LinkManager.Connector {

    companion object {
        const val HANDSHAKE_TIMEOUT_MS = 120_000
        const val PORT = 1
    }

    private class SocketLink(private val s: LocalSocket) : LinkManager.Link {
        private val out = s.outputStream

        @Synchronized
        override fun write(record: ByteArray) {
            out.write(record)
            out.flush()
        }

        override fun close() = s.close()
    }

    override fun connect(address: String): LinkManager.Link {
        val s = LocalSocket(LocalSocket.SOCKET_STREAM)
        try {
            s.connect(LocalSocketAddress(socksPath, LocalSocketAddress.Namespace.FILESYSTEM))
            s.soTimeout = HANDSHAKE_TIMEOUT_MS
            Socks5.handshake(s.inputStream, s.outputStream, address, PORT)
            s.soTimeout = 0
            return SocketLink(s)
        } catch (e: IOException) {
            s.close()
            throw e
        }
    }
}

/**
 * A30: target socket of A's temporary pairing address. Accepts only one stream from a caller with the same UID
 * (Tor), then closes the listener; later attempts cannot join the same pairing.
 */
internal class PairHostListener(private val path: String, private val onStream: (PairStream) -> Unit) : Closeable {
    private val bound = LocalSocket(LocalSocket.SOCKET_STREAM)
    private val server: LocalServerSocket

    @Volatile
    private var closed = false

    init {
        File(path).delete()
        bound.bind(LocalSocketAddress(path, LocalSocketAddress.Namespace.FILESYSTEM))
        server = LocalServerSocket(bound.fileDescriptor)
        Thread(::acceptOne, "tor-pair").apply { isDaemon = true }.start()
    }

    private fun acceptOne() {
        while (!closed) {
            val s = try {
                server.accept()
            } catch (_: IOException) {
                return
            }
            val uid = try {
                s.peerCredentials.uid
            } catch (_: IOException) {
                -1
            }
            if (closed || uid != Process.myUid()) {
                closeQuietly(s)
                continue
            }
            close()
            val stream = try {
                PairStream(s.inputStream, s.outputStream, s)
            } catch (_: IOException) {
                closeQuietly(s)
                return
            }
            onStream(stream)
            return
        }
    }

    override fun close() {
        closed = true
        try {
            Os.shutdown(bound.fileDescriptor, OsConstants.SHUT_RDWR)
        } catch (_: ErrnoException) {
            // Already closed.
        }
        closeQuietly(server)
        closeQuietly(bound)
        File(path).delete()
    }
}

/** A30: B's connection to A's pairing address through Tor's SOCKS socket (same as [SocksConnector]). */
internal fun pairSocksConnect(socksPath: String, address: String, channel: PairChannel): PairStream {
    val s = LocalSocket(LocalSocket.SOCKET_STREAM)
    channel.track(s)
    try {
        s.connect(LocalSocketAddress(socksPath, LocalSocketAddress.Namespace.FILESYSTEM))
        s.soTimeout = SocksConnector.HANDSHAKE_TIMEOUT_MS
        Socks5.handshake(s.inputStream, s.outputStream, address, SocksConnector.PORT)
        s.soTimeout = 0
        return PairStream(s.inputStream, s.outputStream, s)
    } catch (e: IOException) {
        s.close()
        throw e
    }
}

private fun closeQuietly(c: Closeable) {
    try {
        c.close()
    } catch (_: IOException) {
        // Already closed.
    }
}
