package app.ashleaf.net

import app.ashleaf.crypto.SecretBuffer
import app.ashleaf.tor.ClientKey
import app.ashleaf.tor.HostKey
import app.ashleaf.tor.PairChannel
import app.ashleaf.tor.PairEvent

/**
 * Fake `:tor` (no network). Records the calls; the keys are wiped as the real client does.
 * Pairing: two [FakeTor]s are connected with [link]; messages travel through a shared queue ([Wire.pump]),
 * so neither side gets an event in the middle of its own processing.
 */
class FakeTor : TorPort {
    class Keys(val handle: Int, val hosts: List<String>, val clients: List<String>, val hostFrom: List<Long>, val clientFrom: List<Long>)

    class Wire {
        private val q = ArrayDeque<() -> Unit>()
        fun post(f: () -> Unit) = q.addLast(f)
        fun pump() {
            while (q.isNotEmpty()) q.removeFirst()()
        }
    }

    val calls = mutableListOf<String>()
    val keys = mutableListOf<Keys>()
    val queued = mutableListOf<Pair<Int, ByteArray>>()
    var callback: ((Int, ByteArray) -> Unit)? = null
    var pairCallback: ((PairEvent) -> Unit)? = null
    var pid: Int? = 100
    var enqueueResult = 0
    var silenceMap: Map<Int, Long> = emptyMap()

    var wire = Wire()
    private var peer: FakeTor? = null
    private var hosting = false
    private var connected = false
    val sent = mutableListOf<ByteArray>()

    fun link(other: FakeTor) {
        peer = other
        other.peer = this
        other.wire = wire
    }

    override fun start(): Boolean = true.also { calls += "start" }
    override fun instance(): Int? = pid
    override fun setKeys(handle: Int, hosts: List<HostKey>, clients: List<ClientKey>): Int {
        calls += "keys$handle"
        keys += Keys(handle, hosts.map { it.address }, clients.map { it.address }, hosts.map { it.from }, clients.map { it.from })
        hosts.forEach { it.serviceKey.wipe() }
        clients.forEach { it.authPrivate.wipe() }
        return 0
    }
    override fun setNetwork(enabled: Boolean): Int = 0.also { calls += "network$enabled" }
    override fun register(onInbound: ((Int, ByteArray) -> Unit)?, onPair: ((PairEvent) -> Unit)?): Int {
        calls += if (onInbound == null) "unregister" else "register"
        callback = onInbound
        pairCallback = onPair
        return 0
    }
    override fun enqueue(handle: Int, ciphertext: ByteArray): Int {
        queued += handle to ciphertext.copyOf()
        return enqueueResult
    }
    override fun removeContact(handle: Int): Int = 0.also { calls += "remove$handle" }
    override fun silence(): Map<Int, Long> = silenceMap

    /** A37: armed notices per handle (reason, NOTIFY ciphertext) as in `:tor` RAM. */
    val armed = HashMap<Int, List<Pair<Int, ByteArray>>>()
    var fireResult = 0
    var firedReason: Int? = null
    override fun arm(handle: Int, notices: List<Pair<Int, ByteArray>>): Int {
        armed[handle] = notices.map { it.first to it.second.copyOf() }
        notices.forEach { it.second.fill(0) }
        calls += "arm$handle"
        return 0
    }
    override fun fire(reason: Int): Int {
        calls += "fire$reason"
        if (fireResult < 0) return fireResult
        firedReason = reason
        return armed.values.sumOf { l -> l.count { it.first == reason } }
    }
    override fun release() {
        calls += "release"
    }
    override fun shutdown() {
        calls += "shutdown"
    }

    var hostAddress: String? = null

    override fun pairHost(address: String, serviceKey: SecretBuffer, clientAuthPublic: ByteArray): Int {
        serviceKey.wipe()
        calls += "pairHost"
        hostAddress = address
        hosting = true
        return 0
    }

    override fun pairConnect(address: String, authPrivate: SecretBuffer): Int {
        authPrivate.wipe()
        calls += "pairConnect"
        val p = peer
        if (p == null || !p.hosting) {
            wire.post { pairCallback?.invoke(PairEvent.Closed(PairChannel.End.UNREACHABLE)) }
            return 0
        }
        connected = true
        p.connected = true
        wire.post { p.pairCallback?.invoke(PairEvent.Connected) }
        wire.post { pairCallback?.invoke(PairEvent.Connected) }
        return 0
    }

    override fun pairSend(message: ByteArray): Int {
        val p = peer ?: return -1
        if (!connected) return -1
        val copy = message.copyOf()
        if (tamperNext) {
            tamperNext = false
            copy[copy.size / 2] = (copy[copy.size / 2].toInt() xor 1).toByte()
        }
        sent += copy.copyOf()
        wire.post { p.pairCallback?.invoke(PairEvent.Message(copy)) }
        return 0
    }

    /** An attacker on the line: the next message is modified. */
    var tamperNext = false

    override fun pairClose(): Int {
        calls += "pairClose"
        val p = peer
        val wasConnected = connected
        connected = false
        hosting = false
        wire.post { pairCallback?.invoke(PairEvent.Closed(PairChannel.End.CLOSED)) }
        if (wasConnected && p != null) {
            p.connected = false
            wire.post { p.pairCallback?.invoke(PairEvent.Closed(PairChannel.End.EOF)) }
        }
        return 0
    }
}
