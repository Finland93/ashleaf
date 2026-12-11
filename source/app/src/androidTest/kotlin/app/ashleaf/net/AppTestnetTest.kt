package app.ashleaf.net

import android.util.Base64
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import app.ashleaf.crypto.SecretBuffer
import app.ashleaf.crypto.signal.Signal
import app.ashleaf.identity.AttestationCheck
import app.ashleaf.identity.AttestationException
import app.ashleaf.identity.AttestationFailure
import app.ashleaf.identity.AttestationVerifier
import app.ashleaf.identity.DeviceBinding
import app.ashleaf.identity.IdentityKeys
import app.ashleaf.parser.IsolatedParser
import app.ashleaf.parser.PairingParser
import app.ashleaf.storage.Direction
import app.ashleaf.storage.IdentitySeeds
import app.ashleaf.storage.MessageDatabase
import app.ashleaf.storage.MessageKind
import app.ashleaf.storage.Pad
import app.ashleaf.storage.PadBody
import app.ashleaf.storage.Role
import app.ashleaf.storage.Ttl
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.SecureRandom
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * A33/D7: the whole app chain between two emulators in a private Tor network:
 * the real `:tor` (TorHostService, debug switch `testnet.conf`), TorCoordinator, pairing, pad messages
 * in both directions, acknowledgement, a message arriving while locked and a signed conversation deletion (A32).
 * Runs only with `scripts/testnet/run-app-testnet-e2e.ps1` (airplane mode, the only connection `adb reverse` to the bridge).
 */
@RunWith(AndroidJUnit4::class)
class AppTestnetTest {

    private val ctx = ApplicationProvider.getApplicationContext<android.content.Context>()
    private val args = InstrumentationRegistry.getArguments()
    private val random = SecureRandom()
    private val got = LinkedBlockingQueue<Inbound>()

    private fun digits(page: Int) = SecretBuffer.takeOwnership(
        ByteArray(PadBody.DIGITS) { i -> if (i < 5) page.toString().padStart(5, '0')[i].digitToInt().toByte() else (i % 10).toByte() },
    )

    private fun <T : Inbound> next(type: Class<T>, minutes: Long = 15): T {
        val end = System.nanoTime() + TimeUnit.MINUTES.toNanos(minutes)
        while (System.nanoTime() < end) {
            val x = got.poll(5, TimeUnit.SECONDS) ?: continue
            if (type.isInstance(x)) return type.cast(x)!!
            assertTrue("unexpected $x", x is Inbound.Acked || x is Inbound.Control || x is Inbound.Duplicate)
        }
        throw AssertionError("aikakatkaisu: ${type.simpleName}")
    }

    @Test
    fun wholeAppOverPrivateTorNetwork() {
        val role = args.getString("role")
        val cfg = args.getString("testnet")
        val wordsHex = args.getString("words")
        assumeTrue(role != null && cfg != null && wordsHex != null && wordsHex.length == 64)
        val me = role!!.single()
        require(me == 'A' || me == 'B')

        if (PairingParser.backend == null) PairingParser.backend = IsolatedParser(ctx)
        // The debug switch is read when `:tor` starts; written before the first bind.
        val conf = File(ctx.noBackupFilesDir, "testnet.conf")
        conf.parentFile!!.mkdirs() // `pm clear` removes the folder before the run.
        conf.writeBytes(Base64.decode(cfg, Base64.DEFAULT))
        val dir = File(ctx.noBackupFilesDir, "apptn").apply { deleteRecursively(); mkdirs() }
        val db = MessageDatabase.open(File(dir, "m.db"), SecretBuffer.takeOwnership(ByteArray(32).also(random::nextBytes)), random)
        val binding = DeviceBinding(ByteArray(91) { me.code.toByte() }, ByteArray(300) { me.code.toByte() })
        val tor = TorCoordinator(
            TorHostPort(ctx), System::currentTimeMillis, onInbound = { _, x -> got += x }, ownDevice = { binding.publicKey },
            // A34: the test's filler chain; only the K_dev challenge and the peer's filler (A/B byte) are accepted.
            attestation = AttestationCheck { chain, challenge, _, kdev ->
                if (!challenge.contentEquals(AttestationVerifier.KDEV_CHALLENGE) || kdev == null || chain.any { it != kdev[0] }) {
                    throw AttestationException(AttestationFailure.KEY)
                }
                kdev
            },
        )
        try {
            val k = IdentityKeys.generate(random)
            db.saveIdentity(IdentitySeeds(k.edSeed, k.mlSeed))
            db.saveSignalIdentity(Signal.identityGenerate())
            assertTrue("tor.open", tor.open(db))

            // 1. Pairing over the test network. Fixed words only in this test (the same on both).
            val states = LinkedBlockingQueue<PairingState>()
            val words = SecretBuffer.takeOwnership(ByteArray(32) { (it * 7 + 3).toByte() })
            val flow = tor.beginPairing(if (me == 'A') Role.A else Role.B, words, binding, random) { states += it }
            assertTrue(flow.start())
            fun until(minutes: Long, want: (PairingState) -> Boolean): PairingState {
                val end = System.nanoTime() + TimeUnit.MINUTES.toNanos(minutes)
                while (System.nanoTime() < end) {
                    val s = states.poll(5, TimeUnit.SECONDS) ?: continue
                    if (s is PairingState.Failed) throw AssertionError("pairing: $s")
                    if (want(s)) return s
                }
                throw AssertionError("pairing: timeout")
            }
            until(25) { it == PairingState.Compare }
            flow.confirm()
            val id = (until(10) { it is PairingState.Done } as PairingState.Done).contactId
            db.setPad(id, Direction.SENT, Pad(if (me == 'A') 1 else 2, 1, Pad.MAX))
            db.setPad(id, Direction.RECEIVED, Pad(if (me == 'A') 2 else 1, 1, Pad.MAX))

            if (me == 'A') {
                // 2. A → B and the acknowledgement.
                tor.withMessenger { it.send(id, digits(11), Ttl.DAY_1) }
                assertEquals(Inbound.Acked(true), next(Inbound.Acked::class.java))
                // 3. B is now locked: the message stays in the `:tor` buffer and is delivered after unlock.
                Thread.sleep(60_000)
                tor.withMessenger { it.send(id, digits(33), Ttl.DAY_1) }
                next(Inbound.Message::class.java, 20)
                // 4a. A40: a text message (fixed frame) and its deletion also from the receiver (V5).
                val text = checkNotNull(tor.withMessenger { it.sendText(id, SecretBuffer.takeOwnership(byteArrayOf(9, 32, 36)), Ttl.HOUR_1) })
                next(Inbound.Acked::class.java, 20)
                assertTrue(checkNotNull(tor.withMessenger { it.deleteMessage(id, text) }))
                // 4. Signed conversation deletion (A32).
                tor.withMessenger { it.deleteConversation(id) }
                // The pieces travel with cover traffic at a random delay (rule 15): wait until B has
                // acknowledged each (E8: the outgoing queue empties only on acknowledgement) before `:tor` is closed.
                val end = System.nanoTime() + TimeUnit.MINUTES.toNanos(20)
                while (tor.withDb { it.pendingOutbox(id).isNotEmpty() } == true) {
                    assertTrue("deletion pieces not acknowledged", System.nanoTime() < end)
                    Thread.sleep(5_000)
                }
                // 5. A37: panic. The armed notices leave `:tor` without keys; `:tor` ends by itself
                // after sending and destroys Tor's folder (J4).
                tor.lock()
                assertTrue("trigger", tor.wipe(Messenger.STATUS_WIPED_PANIC))
                val torDir = File(ctx.noBackupFilesDir, "t")
                val stop = System.nanoTime() + TimeUnit.MINUTES.toNanos(25)
                while (TorHostPort.torRunning(ctx) || torDir.exists()) {
                    assertTrue(":tor did not end", System.nanoTime() < stop)
                    Thread.sleep(5_000)
                }
            } else {
                next(Inbound.Message::class.java)
                tor.lock()
                Thread.sleep(180_000)
                assertTrue("tor.open (avaus)", tor.open(db))
                next(Inbound.Message::class.java)
                tor.withMessenger { it.send(id, digits(22), Ttl.DAY_1) }
                // 4a. A40: a text message arrives and is deleted at the sender's request.
                val t = next(Inbound.Message::class.java, 20)
                db.read(t.id, System.currentTimeMillis())!!.also { assertEquals(MessageKind.TEXT, it.kind) }.body.wipe()
                next(Inbound.MessageDeletedBySender::class.java, 20)
                assertNull(db.read(t.id, System.currentTimeMillis()))
                next(Inbound.ConversationDeleted::class.java, 20)
                assertEquals(0, db.ids(id, System.currentTimeMillis()).size)
                // 5. A37: A's panic notice as NOTIFY records over the real `:tor`; nothing is deleted.
                assertEquals(Inbound.PeerNotice(Messenger.STATUS_WIPED_PANIC), next(Inbound.PeerNotice::class.java, 25))
                assertEquals(1, db.contactIds().size)
                // The ACKs of the last pieces travel with cover traffic (at most 180 s per slot): `:tor` is kept
                // running so A's outgoing queue empties (A checks it).
                Thread.sleep(60_000)
            }
        } finally {
            tor.lock()
            tor.detach()
            db.close()
            dir.deleteRecursively()
            conf.delete()
        }
    }
}
