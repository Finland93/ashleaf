package app.ashleaf.tor

import app.ashleaf.crypto.SecretBuffer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class TorHostCoreTest {

    private class FakeTor : TorControl {
        val calls = mutableListOf<String>()
        val failAdd = mutableMapOf<String, Int>()

        override fun addOnion(expandedKey: SecretBuffer, clientAuthPublic: ByteArray, target: String, expectedAddress: String) {
            check(!expandedKey.isWiped && expandedKey.size == 64)
            failAdd[expectedAddress]?.let { throw ControlException(it) }
            calls += "add ${expectedAddress.take(3)} $target"
        }

        override fun delOnion(address: String) {
            calls += "del ${address.take(3)}"
        }

        override fun clientAuthAdd(address: String, authPrivate: SecretBuffer) {
            check(!authPrivate.isWiped && authPrivate.size == 32)
            calls += "cadd ${address.take(3)}"
        }

        override fun clientAuthRemove(address: String) {
            calls += "crm ${address.take(3)}"
        }

        fun take(): List<String> = calls.toList().also { calls.clear() }
    }

    private val h = 3_600_000L
    private var now = 100 * h
    private val tor = FakeTor()
    private val core = TorHostCore(tor, { "/d/h$it" }) { now }

    private fun addr(c: Char) = c.toString().repeat(56)

    private fun host(c: Char, from: Long, until: Long) =
        HostKey(addr(c), SecretBuffer.takeOwnership(ByteArray(64) { 1 }), ByteArray(32), from, until)

    private fun client(c: Char, from: Long, until: Long) =
        ClientKey(addr(c), SecretBuffer.takeOwnership(ByteArray(32) { 2 }), from, until)

    @Test
    fun activatesOnlyWithinWindowAndExpires() {
        val future = host('b', now + 10 * h, now + 20 * h)
        core.setKeys(1, listOf(host('a', now - h, now + h), future), listOf(client('c', now - h, now + h)))
        assertEquals(listOf("add aaa /d/h1", "cadd ccc"), tor.take())
        assertEquals(1, core.activeServices)
        assertEquals(1, core.activeClientAuths)
        assertEquals(now + h, core.nextChange())

        now += h
        core.sync()
        assertEquals(listOf("del aaa", "crm ccc"), tor.take())
        assertEquals(now + 9 * h, core.nextChange())

        now += 9 * h
        core.sync()
        assertEquals(listOf("add bbb /d/h1"), tor.take())
        now += 10 * h
        core.sync()
        assertEquals(listOf("del bbb"), tor.take())
        assertEquals(Long.MAX_VALUE, core.nextChange())
    }

    @Test
    fun ownKeyCopyWipedOnceTorHasIt() {
        val a = host('a', now - h, now + h)
        val f = host('b', now + h, now + 2 * h)
        val c = client('c', now - h, now + h)
        core.setKeys(1, listOf(a, f), listOf(c))
        assertTrue(a.serviceKey.isWiped)
        assertTrue(c.authPrivate.isWiped)
        // A future key stays until its window starts.
        assertTrue(!f.serviceKey.isWiped)
    }

    @Test
    fun replacingKeysKeepsActiveServiceAndWipesOldCopies() {
        val oldFuture = host('b', now + h, now + 2 * h)
        core.setKeys(1, listOf(host('a', now - h, now + h), oldFuture), emptyList())
        tor.take()
        // Unlock/lock: the new set contains the same active address and a new future one.
        val again = host('a', now - h, now + h)
        core.setKeys(1, listOf(again, host('d', now + h, now + 2 * h)), emptyList())
        assertEquals(emptyList<String>(), tor.take())
        assertTrue(again.serviceKey.isWiped)
        assertTrue(oldFuture.serviceKey.isWiped)
        assertEquals(1, core.activeServices)
        // An active address that is not in the new set is removed.
        core.setKeys(1, emptyList(), emptyList())
        assertEquals(listOf("del aaa"), tor.take())
    }

    @Test
    fun lockedSevenDaySchedule() {
        // C6: 9 epochs when locked (e−1 … e+7), windows epoch ± 1 h. At most 2 active at a time.
        val day = 24 * h
        val start = now - day / 2
        val hosts = (0 until 9).map { i -> host('a' + i, start + (i - 1) * day - h, start + i * day + h) }
        core.setKeys(1, hosts, emptyList())
        var maxActive = 0
        var t = now
        while (t < start + 8 * day + 2 * h) {
            now = t
            core.sync()
            maxActive = maxOf(maxActive, core.activeServices)
            assertTrue(core.activeServices >= if (t < start + 8 * day) 1 else 0)
            t += h / 2
        }
        assertEquals(2, maxActive)
        assertEquals(0, core.activeServices)
        assertTrue(hosts.all { it.serviceKey.isWiped })
    }

    @Test
    fun wrongServiceDropsKeyTransientFailureRetries() {
        tor.failAdd[addr('a')] = ControlClient.WRONG_SERVICE
        tor.failAdd[addr('b')] = 550
        val a = host('a', now - h, now + h)
        val b = host('b', now - h, now + h)
        core.setKeys(1, listOf(a, b), emptyList())
        assertEquals(2, core.lastFailures)
        assertTrue(a.serviceKey.isWiped)
        assertTrue(!b.serviceKey.isWiped)
        tor.failAdd.clear()
        core.sync()
        assertEquals(listOf("add bbb /d/h1"), tor.take())
        assertEquals(0, core.lastFailures)
    }

    @Test
    fun removeContactAndWipeAll() {
        val f1 = host('b', now + h, now + 2 * h)
        core.setKeys(1, listOf(host('a', now - h, now + h), f1), listOf(client('c', now - h, now + h)))
        val f2 = host('e', now + h, now + 2 * h)
        core.setKeys(2, listOf(host('d', now - h, now + h), f2), emptyList())
        tor.take()
        core.removeContact(1)
        assertEquals(listOf("del aaa", "crm ccc"), tor.take())
        assertTrue(f1.serviceKey.isWiped)
        core.wipeAll()
        assertEquals(listOf("del ddd"), tor.take())
        assertTrue(f2.serviceKey.isWiped)
        assertEquals(0, core.activeServices)
        assertEquals(0, core.contacts)
    }

    @Test
    fun rejectsInvalidInputAndWipesIt() {
        val ok = host('a', now - h, now + h)
        // Too many keys (C6: 9 epochs + margin), wrong sizes, window, the same address twice, address format.
        val many = (0..TorHostCore.MAX_KEYS).map { host('a' + it % 26, now, now + h) }
        assertThrows(IllegalArgumentException::class.java) { core.setKeys(1, many, emptyList()) }
        assertTrue(many.all { it.serviceKey.isWiped })
        val bad = listOf(
            HostKey(addr('a'), SecretBuffer.takeOwnership(ByteArray(32)), ByteArray(32), now, now + h),
            HostKey(addr('a'), SecretBuffer.takeOwnership(ByteArray(64)), ByteArray(31), now, now + h),
            host('a', now + h, now + h),
            HostKey("A".repeat(56), SecretBuffer.takeOwnership(ByteArray(64)), ByteArray(32), now, now + h),
        )
        bad.forEach { k -> assertThrows(IllegalArgumentException::class.java) { core.setKeys(1, listOf(k), emptyList()) } }
        assertThrows(IllegalArgumentException::class.java) { core.setKeys(1, listOf(ok, host('a', now, now + h)), emptyList()) }
        assertThrows(IllegalArgumentException::class.java) { core.setKeys(-1, emptyList(), emptyList()) }
        assertThrows(IllegalArgumentException::class.java) {
            core.setKeys(1, emptyList(), listOf(ClientKey(addr('c'), SecretBuffer.takeOwnership(ByteArray(31)), now, now + h)))
        }
        assertEquals(emptyList<String>(), tor.take())
        assertEquals(0, core.contacts)
    }

    @Test
    fun contactLimit() {
        repeat(TorHostCore.MAX_CONTACTS) { core.setKeys(it, emptyList(), emptyList()) }
        assertThrows(IllegalArgumentException::class.java) { core.setKeys(TorHostCore.MAX_CONTACTS, emptyList(), emptyList()) }
        // Updating an existing one succeeds.
        core.setKeys(0, emptyList(), emptyList())
    }

    @Test
    fun perContactSocketAndActiveClientAddresses() {
        core.setKeys(2, listOf(host('a', now - h, now + h)), listOf(client('c', now - 2 * h, now + h), client('d', now - h, now + 2 * h), client('e', now + h, now + 3 * h)))
        assertEquals(listOf("add aaa /d/h2", "cadd ccc", "cadd ddd"), tor.take())
        // Newest first; the future one (e) is not in Tor yet.
        assertEquals(listOf(addr('d'), addr('c')), core.activeClientAddresses(2))
        assertEquals(emptyList<String>(), core.activeClientAddresses(9))
        core.removeContact(2)
        assertEquals(emptyList<String>(), core.activeClientAddresses(2))
    }
}
