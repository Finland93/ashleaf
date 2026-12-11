package app.ashleaf.tor

import app.ashleaf.crypto.SecretBuffer

/**
 * Host key of one epoch (A26): expanded Ed25519 (64 bytes), the peer's client auth public
 * key (X25519) and the validity window [from, until) in milliseconds (OnionKeys.window).
 */
class HostKey(
    val address: String,
    val serviceKey: SecretBuffer,
    val clientAuthPublic: ByteArray,
    val from: Long,
    val until: Long,
) {
    override fun toString() = "HostKey(***)"
}

/** Client key of one epoch for the peer's service (X25519 private) and its window. */
class ClientKey(val address: String, val authPrivate: SecretBuffer, val from: Long, val until: Long) {
    override fun toString() = "ClientKey(***)"
}

/**
 * Key scheduling in the `:tor` process (A26, A27/C6). The main process gives per-contact
 * epoch keys with their windows (unlocked e−1 … e+1, locked e−1 … e+7); this activates each
 * in Tor at the start of its window and removes it at the end. `:tor` needs no PRK and no epoch computation.
 *
 * SECURITY-REVIEW:
 * - The own key copy is wiped as soon as Tor has taken the key (Tor keeps it in memory,
 *   `DiscardPK`); future keys are in RAM only until the start of their window.
 * - Keys of replaced, deleted, expired and rejected inputs are wiped.
 * - Limits: [MAX_CONTACTS], [MAX_KEYS] (C6: 9 epochs).
 * - Residual: if the clock moves back to the start of a window, an already wiped key cannot be restored
 *   until the main process gives the keys again.
 */
class TorHostCore(
    private val tor: TorControl,
    private val serviceSocket: (Int) -> String,
    private val clock: () -> Long,
) {
    companion object {
        const val MAX_CONTACTS = 256
        const val MAX_KEYS = 12
        private val ADDRESS = Regex("[a-z2-7]{56}")
    }

    private class Entry(
        val address: String,
        var key: SecretBuffer?,
        val publicKey: ByteArray?,
        val from: Long,
        val until: Long,
        var active: Boolean = false,
    ) {
        fun wipe() {
            key?.wipe()
            key = null
        }
    }

    private class Contact(val hosts: MutableList<Entry>, val clients: MutableList<Entry>)

    private val contacts_ = HashMap<Int, Contact>()

    val contacts: Int get() = contacts_.size
    val activeServices: Int get() = contacts_.values.sumOf { c -> c.hosts.count { it.active } }
    val activeClientAuths: Int get() = contacts_.values.sumOf { c -> c.clients.count { it.active } }

    /** Failed additions of the previous [sync] (Tor error). */
    var lastFailures = 0
        private set

    /**
     * Replaces the keys of a contact. The keys move into this object's ownership (always wiped, also
     * on invalid input).
     */
    @Synchronized
    fun setKeys(handle: Int, hosts: List<HostKey>, clients: List<ClientKey>) {
        try {
            require(handle >= 0)
            require(hosts.size <= MAX_KEYS && clients.size <= MAX_KEYS)
            require(handle in contacts_ || contacts_.size < MAX_CONTACTS)
            hosts.forEach {
                require(ADDRESS.matches(it.address) && it.from < it.until)
                require(it.serviceKey.size == ControlClient.EXPANDED_KEY_BYTES && it.clientAuthPublic.size == ControlClient.X25519_BYTES)
            }
            clients.forEach {
                require(ADDRESS.matches(it.address) && it.from < it.until)
                require(it.authPrivate.size == ControlClient.X25519_BYTES)
            }
            require(hosts.map { it.address }.toSet().size == hosts.size)
            require(clients.map { it.address }.toSet().size == clients.size)
        } catch (e: IllegalArgumentException) {
            hosts.forEach { it.serviceKey.wipe() }
            clients.forEach { it.authPrivate.wipe() }
            throw e
        }
        val newHosts = hosts.map { Entry(it.address, it.serviceKey, it.clientAuthPublic.copyOf(), it.from, it.until) }
        val newClients = clients.map { Entry(it.address, it.authPrivate, null, it.from, it.until) }
        val old = contacts_[handle]
        if (old != null) {
            carryOver(old.hosts, newHosts) { tor.delOnion(it) }
            carryOver(old.clients, newClients) { tor.clientAuthRemove(it) }
        }
        contacts_[handle] = Contact(newHosts.toMutableList(), newClients.toMutableList())
        sync()
    }

    /** Already active addresses of the new set stay active (no needless removal and addition). */
    private fun carryOver(old: List<Entry>, new: List<Entry>, remove: (String) -> Unit) {
        val byAddress = new.associateBy { it.address }
        for (o in old) {
            val n = byAddress[o.address]
            if (o.active) {
                if (n != null) {
                    n.active = true
                    n.wipe()
                } else {
                    removeQuietly { remove(o.address) }
                }
            }
            o.wipe()
        }
    }

    @Synchronized
    fun removeContact(handle: Int) {
        val c = contacts_.remove(handle) ?: return
        clear(c)
    }

    /** Crypto wipe, duress or deleting contacts: everything out of Tor and memory. */
    @Synchronized
    fun wipeAll() {
        contacts_.values.forEach(::clear)
        contacts_.clear()
    }

    private fun clear(c: Contact) {
        c.hosts.forEach { e ->
            if (e.active) removeQuietly { tor.delOnion(e.address) }
            e.wipe()
        }
        c.clients.forEach { e ->
            if (e.active) removeQuietly { tor.clientAuthRemove(e.address) }
            e.wipe()
        }
    }

    /** On removal a Tor error must not prevent wiping our own keys; a connection error shuts Tor down anyway. */
    private inline fun removeQuietly(block: () -> Unit) {
        try {
            block()
        } catch (_: ControlException) {
            lastFailures++
        }
    }

    /** Activates and removes keys by the clock. Called at the [nextChange] moment. */
    @Synchronized
    fun sync() {
        val now = clock()
        var failures = 0
        for ((handle, c) in contacts_) {
            failures += step(c.hosts, now, add = { e ->
                tor.addOnion(checkNotNull(e.key), checkNotNull(e.publicKey), serviceSocket(handle), e.address)
            }, remove = { tor.delOnion(it) })
            failures += step(c.clients, now, add = { e ->
                tor.clientAuthAdd(e.address, checkNotNull(e.key))
            }, remove = { tor.clientAuthRemove(it) })
        }
        lastFailures = failures
    }

    private inline fun step(list: MutableList<Entry>, now: Long, add: (Entry) -> Unit, remove: (String) -> Unit): Int {
        var failures = 0
        val it = list.iterator()
        while (it.hasNext()) {
            val e = it.next()
            val inWindow = now >= e.from && now < e.until
            if (e.active && !inWindow) {
                try {
                    remove(e.address)
                } catch (_: ControlException) {
                    failures++
                }
                e.active = false
            }
            if (!e.active && inWindow && e.key != null) {
                try {
                    add(e)
                    e.active = true
                    e.wipe()
                } catch (x: ControlException) {
                    failures++
                    // A wrong key is not fixed by a new attempt.
                    if (x.code == ControlClient.WRONG_SERVICE) e.wipe()
                }
            }
            if (!e.active && (now >= e.until || e.key == null)) {
                e.wipe()
                it.remove()
            }
        }
        return failures
    }

    @Synchronized
    fun handles(): Set<Int> = contacts_.keys.toSet()

    /** Addresses of the peers' services for which Tor now has a client auth key (newest first). */
    @Synchronized
    fun activeClientAddresses(handle: Int): List<String> =
        contacts_[handle]?.clients?.filter { it.active }?.sortedByDescending { it.from }?.map { it.address }.orEmpty()

    /** The next moment when some key starts or ends (Long.MAX_VALUE = nothing). */
    @Synchronized
    fun nextChange(): Long {
        val now = clock()
        var next = Long.MAX_VALUE
        for (c in contacts_.values) {
            for (e in c.hosts + c.clients) {
                if (e.from > now) next = minOf(next, e.from)
                if (e.until > now) next = minOf(next, e.until)
            }
        }
        return next
    }
}
