package com.example.data.logging

import com.example.data.db.ConnectionLogDao
import com.example.data.db.ConnectionLogEntity
import com.example.engine.MatchDecision
import com.example.engine.PacketContext
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.concurrent.atomic.AtomicInteger

/** Summary of a log rotation pass. */
data class LogRotationResult(
    val deletedByAge: Int,
    val deletedByCap: Int,
    val remainingCount: Int,
) {
    val totalDeleted: Int get() = deletedByAge + deletedByCap
}

/**
 * Decoupled, bounded asynchronous logger that persists firewall connection decisions to Room.
 *
 * Key design choices:
 * - [record] is non-blocking (`Channel.trySend` with `DROP_OLDEST`) so slow SQLite writes
 *   never stall the VPN packet loop.
 * - Writes are batched in chunks for high throughput and low flash wear.
 * - Enforces both age-based expiration (`maxAgeDays`) and hard row count capping (`maxEntries`)
 *   automatically every [rotationEveryInserts] inserts and on explicit [rotateNow] calls.
 */
class ConnectionLogger(
    private val logDao: ConnectionLogDao,
    private val maxEntriesProvider: () -> Int,
    private val maxAgeDaysProvider: () -> Int,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    private val rotationEveryInserts: Int = 100,
) {
    private val scope = CoroutineScope(SupervisorJob() + ioDispatcher)
    private val channel = Channel<ConnectionLogEntity>(
        capacity = 1_024,
        onBufferOverflow = BufferOverflow.DROP_OLDEST,
    )
    private val insertsSinceRotation = AtomicInteger(0)

    @Volatile
    private var started = false

    fun start() {
        if (started) return
        synchronized(this) {
            if (started) return
            started = true
            scope.launch { runBatchLoop() }
        }
    }

    /** Enqueues a packet decision without blocking the caller. */
    fun record(packet: PacketContext, decision: MatchDecision) {
        start()
        val entry = ConnectionLogEntity(
            timestampMs = packet.timestampMs,
            packageName = packet.packageName.orEmpty().ifBlank { "unknown" },
            appLabel = packet.appLabel.orEmpty().ifBlank {
                packet.packageName?.substringAfterLast('.') ?: "Unknown App"
            },
            uid = packet.uid,
            destinationIp = packet.destinationIp.orEmpty(),
            domain = packet.domain.orEmpty(),
            port = packet.port,
            protocol = packet.protocol.name,
            action = decision.action.name,
            matchedRuleId = decision.matchedRuleId,
            matchedRuleName = decision.matchedRuleName,
            reason = decision.reason,
        )
        channel.trySend(entry)
    }

    /** Writes a single log entry directly on IO (handy for tests and simulator records). */
    suspend fun recordImmediate(packet: PacketContext, decision: MatchDecision) = withContext(ioDispatcher) {
        val entry = ConnectionLogEntity(
            timestampMs = packet.timestampMs,
            packageName = packet.packageName.orEmpty().ifBlank { "unknown" },
            appLabel = packet.appLabel.orEmpty().ifBlank {
                packet.packageName?.substringAfterLast('.') ?: "Unknown App"
            },
            uid = packet.uid,
            destinationIp = packet.destinationIp.orEmpty(),
            domain = packet.domain.orEmpty(),
            port = packet.port,
            protocol = packet.protocol.name,
            action = decision.action.name,
            matchedRuleId = decision.matchedRuleId,
            matchedRuleName = decision.matchedRuleName,
            reason = decision.reason,
        )
        logDao.insertAll(listOf(entry))
        if (insertsSinceRotation.incrementAndGet() >= rotationEveryInserts) {
            rotateNow()
        }
    }

    /** Prunes expired logs and trims total row count to the configured maximum cap. */
    suspend fun rotateNow(
        maxEntries: Int = maxEntriesProvider(),
        maxAgeDays: Int = maxAgeDaysProvider(),
    ): LogRotationResult = withContext(ioDispatcher) {
        insertsSinceRotation.set(0)
        val safeMaxEntries = maxEntries.coerceAtLeast(1)
        val cutoffMs = clockMs() - (maxAgeDays.coerceAtLeast(1).toLong() * MILLIS_PER_DAY)
        val deletedByAge = logDao.deleteOlderThan(cutoffMs)
        val deletedByCap = logDao.trimToMaxEntries(safeMaxEntries)
        val remaining = logDao.count()
        LogRotationResult(
            deletedByAge = deletedByAge,
            deletedByCap = deletedByCap,
            remainingCount = remaining,
        )
    }

    suspend fun clearAll() = withContext(ioDispatcher) {
        logDao.clearAll()
        insertsSinceRotation.set(0)
    }

    private suspend fun runBatchLoop() {
        val batch = mutableListOf<ConnectionLogEntity>()
        while (true) {
            // Block waiting for the first item in the next batch.
            val first = channel.receive()
            batch.add(first)

            // Coalesce additional buffered items briefly (up to 64 items) to reduce DB transactions.
            val drainDeadline = System.currentTimeMillis() + 80L
            while (batch.size < 64) {
                val next = channel.tryReceive().getOrNull()
                if (next != null) {
                    batch.add(next)
                } else if (System.currentTimeMillis() < drainDeadline) {
                    delay(10L)
                } else {
                    break
                }
            }

            runCatching {
                logDao.insertAll(batch.toList())
                if (insertsSinceRotation.addAndGet(batch.size) >= rotationEveryInserts) {
                    rotateNow()
                }
            }
            batch.clear()
        }
    }

    companion object {
        private const val MILLIS_PER_DAY = 86_400_000L
    }
}
