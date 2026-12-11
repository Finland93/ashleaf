package app.ashleaf.net

import app.ashleaf.crypto.SecretBuffer
import app.ashleaf.identity.OnionKeys
import app.ashleaf.identity.Window
import app.ashleaf.storage.Role
import app.ashleaf.tor.ClientKey
import app.ashleaf.tor.HostKey

/**
 * Epoch keys with their windows for `:tor` (A26/P1, A27/C6, A29/E2).
 *
 * - Unlocked epochs e−1 … e+1, locked e−1 … e+7 ([OnionKeys.scheduledEpochs]).
 * - Host: epoch ± 1 h ([OnionKeys.window]); the own service is published an hour before the boundary.
 * - E2/H2: the client uses the address of epoch e+1 only at the boundary, when the peer has already published
 *   it (otherwise the lookup fails and Tor blocks a new lookup for about 15 min, H1).
 * - Windows that have already ended are not given (fewer keys in `:tor` memory).
 *
 * SECURITY-REVIEW: [CRYPTO] derivation only in the main process; `PRK_conn` and the seeds are wiped after derivation;
 * an interrupted derivation wipes the keys already derived. Seed order and letters by role.
 */
object KeySchedule {

    class Slot(val epoch: Long, val host: Window, val client: Window)

    fun slots(nowMillis: Long, offsetSeconds: Int, locked: Boolean): List<Slot> =
        OnionKeys.scheduledEpochs(nowMillis, offsetSeconds, locked).mapNotNull { e ->
            val w = OnionKeys.window(e, offsetSeconds)
            if (w.until <= nowMillis) null else Slot(e, w, Window(w.from + OnionKeys.OVERLAP_MS, w.until))
        }

    class Keys(val hosts: List<HostKey>, val clients: List<ClientKey>)

    /** The seeds are consumed (wiped). The keys move to the caller (TorPort.setKeys wipes them). */
    fun build(ownSeed: SecretBuffer, peerSeed: SecretBuffer, role: Role, nowMillis: Long, locked: Boolean): Keys {
        val prk = if (role == Role.A) OnionKeys.connPrk(ownSeed, peerSeed) else OnionKeys.connPrk(peerSeed, ownSeed)
        val hosts = mutableListOf<HostKey>()
        val clients = mutableListOf<ClientKey>()
        var ok = false
        try {
            val offset = OnionKeys.offsetSeconds(prk)
            for (s in slots(nowMillis, offset, locked)) {
                val h = OnionKeys.host(prk, role.letter, s.epoch)
                hosts += HostKey(h.address, h.serviceKey, h.clientAuthPublic, s.host.from, s.host.until)
                val c = OnionKeys.client(prk, role.peer.letter, s.epoch)
                clients += ClientKey(c.address, c.authPrivate, s.client.from, s.client.until)
            }
            ok = true
            return Keys(hosts, clients)
        } finally {
            prk.wipe()
            if (!ok) {
                hosts.forEach { it.serviceKey.wipe() }
                clients.forEach { it.authPrivate.wipe() }
            }
        }
    }
}
