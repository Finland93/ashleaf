package app.ashleaf.storage

import app.ashleaf.crypto.SecretBuffer
import java.io.File
import java.nio.ByteBuffer

/** Dead man's switch periods. The code is stored in `vault/dms.bin` encrypted with K_aux. */
enum class DmsPeriod(val code: Int, val millis: Long) {
    OFF(0, 0),
    H24(1, 24L * 3_600_000),
    D3(2, 72L * 3_600_000),
    D7(3, 168L * 3_600_000),
    ;

    companion object {
        fun fromCode(code: Int): DmsPeriod? = entries.firstOrNull { it.code == code }
    }
}

/**
 * Deadline without keys in device-protected (DE) storage, so the check works also
 * after a reboot before the first unlock.
 *
 * `dms.bin` = version (1) ‖ deadline (8) ‖ largest wall-clock time seen (8).
 * Time = max(now, largest seen): moving the clock backwards does not extend the deadline (threat model U3.8).
 *
 * SECURITY-REVIEW: a corrupted file = expired (fail-safe); the file reveals only
 * that the timer is on, not the period and no keys.
 */
class DeadManSwitch(private val dir: File) {

    enum class Check { DISARMED, OK, EXPIRED }

    private val file = File(dir, FILE)
    private val pending = File(dir, PENDING)

    /** After a successful unlock or a settings change. OFF removes the timer. */
    fun arm(period: DmsPeriod, now: Long) {
        val seen = maxOf(now, read()?.second ?: Long.MIN_VALUE)
        if (period == DmsPeriod.OFF) {
            file.delete()
            return
        }
        write(seen + period.millis, seen)
    }

    fun deadline(): Long? = read()?.first

    fun check(now: Long): Check {
        if (!file.exists()) return Check.DISARMED
        val (deadline, seen) = read() ?: return Check.EXPIRED
        val effective = maxOf(now, seen)
        if (effective > seen) write(deadline, effective)
        return if (effective >= deadline) Check.EXPIRED else Check.OK
    }

    /** A wipe done in the BFU state: the files are deleted when they become available. */
    fun markWipePending() = AccessFiles.write(pending, byteArrayOf(1))

    fun wipePending(): Boolean = pending.exists()

    fun clearAll() {
        file.delete()
        pending.delete()
    }

    private fun read(): Pair<Long, Long>? {
        val b = AccessFiles.readLimited(file, SIZE) ?: return null
        if (b.size != SIZE || b[0] != VERSION) return null
        val buf = ByteBuffer.wrap(b, 1, 16)
        return buf.long to buf.long
    }

    private fun write(deadline: Long, seen: Long) {
        val b = ByteBuffer.allocate(SIZE).put(VERSION).putLong(deadline).putLong(seen).array()
        AccessFiles.write(file, b)
    }

    companion object {
        const val FILE = "dms.bin"
        const val PENDING = "wipe-pending"
        private const val SIZE = 17
        private const val VERSION: Byte = 1
    }
}

/**
 * The chosen period in `vault/dms.bin`, encrypted with K_aux (1 byte). A missing file = OFF.
 *
 * SECURITY-REVIEW: a tampered or unknown value = the shortest period (fail-safe); an attacker cannot
 * switch the timer off by breaking the file.
 */
object DmsSetting {
    private const val SIZE = 1

    fun read(cfg: AccessConfig): DmsPeriod {
        val file = File(cfg.vaultDir, VaultName.DMS.fileName)
        if (!file.exists()) return DmsPeriod.OFF
        val blob = AccessFiles.readLimited(file, 64) ?: return DmsPeriod.H24
        val b = try { Vault.open(cfg.aux(), VaultName.DMS, blob) } catch (_: VaultException) { return DmsPeriod.H24 }
        return try {
            if (b.size != SIZE) DmsPeriod.H24 else b.withBytes { DmsPeriod.fromCode(it[0].toInt()) } ?: DmsPeriod.H24
        } finally {
            b.wipe()
        }
    }

    fun write(cfg: AccessConfig, period: DmsPeriod) {
        val b = SecretBuffer.takeOwnership(byteArrayOf(period.code.toByte()))
        try {
            AccessFiles.write(File(cfg.vaultDir, VaultName.DMS.fileName), Vault.seal(cfg.aux(), VaultName.DMS, b))
        } finally {
            b.wipe()
        }
    }
}
