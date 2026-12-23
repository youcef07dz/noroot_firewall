package com.example.data.db

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Transaction
import androidx.room.Update
import kotlinx.coroutines.flow.Flow

@Dao
interface FirewallRuleDao {

    @Query("SELECT * FROM firewall_rules ORDER BY priority ASC, id ASC")
    fun observeAll(): Flow<List<FirewallRuleEntity>>

    @Query("SELECT * FROM firewall_rules ORDER BY priority ASC, id ASC")
    suspend fun getAll(): List<FirewallRuleEntity>

    @Query("SELECT * FROM firewall_rules WHERE targetType = 'APP' AND targetValue = :packageName LIMIT 1")
    suspend fun findAppRule(packageName: String): FirewallRuleEntity?

    @Query("SELECT COALESCE(MAX(priority), -1) FROM firewall_rules")
    suspend fun maxPriority(): Int

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(rule: FirewallRuleEntity): Long

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertAll(rules: List<FirewallRuleEntity>)

    @Update
    suspend fun update(rule: FirewallRuleEntity)

    @Query("UPDATE firewall_rules SET enabled = :enabled, updatedAtMs = :updatedAtMs WHERE id = :id")
    suspend fun setEnabled(id: Long, enabled: Boolean, updatedAtMs: Long)

    @Query("UPDATE firewall_rules SET priority = :priority, updatedAtMs = :updatedAtMs WHERE id = :id")
    suspend fun setPriority(id: Long, priority: Int, updatedAtMs: Long)

    @Query("DELETE FROM firewall_rules WHERE id = :id")
    suspend fun deleteById(id: Long)

    @Query("DELETE FROM firewall_rules")
    suspend fun deleteAll()

    /** Atomically normalizes and saves a full ordered list of rule IDs (index -> priority). */
    @Transaction
    suspend fun saveOrder(orderedIds: List<Long>, nowMs: Long = System.currentTimeMillis()) {
        orderedIds.forEachIndexed { index, id ->
            setPriority(id = id, priority = index, updatedAtMs = nowMs)
        }
    }

    /** Moves a single rule to a new index and re-numbers priorities cleanly in one transaction. */
    @Transaction
    suspend fun moveRule(ruleId: Long, delta: Int, nowMs: Long = System.currentTimeMillis()): Boolean {
        val all = getAll().toMutableList()
        val currentIndex = all.indexOfFirst { it.id == ruleId }
        if (currentIndex == -1) return false
        val targetIndex = (currentIndex + delta).coerceIn(0, all.lastIndex)
        if (targetIndex == currentIndex) return false
        val moved = all.removeAt(currentIndex)
        all.add(targetIndex, moved)
        all.forEachIndexed { index, entity ->
            if (entity.priority != index) {
                setPriority(entity.id, index, nowMs)
            }
        }
        return true
    }
}

@Dao
interface ConnectionLogDao {

    @Query("SELECT * FROM connection_logs ORDER BY timestampMs DESC, id DESC LIMIT :limit")
    fun observeRecent(limit: Int = 200): Flow<List<ConnectionLogEntity>>

    @Query("SELECT COUNT(*) FROM connection_logs")
    fun observeCount(): Flow<Int>

    @Query("SELECT COUNT(*) FROM connection_logs WHERE action = 'BLOCK'")
    fun observeBlockedCount(): Flow<Int>

    @Query("SELECT COUNT(*) FROM connection_logs WHERE action = 'ALLOW'")
    fun observeAllowedCount(): Flow<Int>

    @Query("SELECT DISTINCT packageName FROM connection_logs WHERE packageName != '' ORDER BY packageName ASC")
    fun observeLoggedPackages(): Flow<List<String>>

    /**
     * Multi-facet filtered log query supporting free-text search, app package, action,
     * domain substring, IP substring, and inclusive timestamp bounds.
     */
    @Query(
        """
        SELECT * FROM connection_logs
        WHERE (:action IS NULL OR action = :action)
          AND (:packageName IS NULL OR packageName = :packageName)
          AND (:domainFilter IS NULL OR LOWER(domain) LIKE '%' || LOWER(:domainFilter) || '%')
          AND (:ipFilter IS NULL OR destinationIp LIKE '%' || :ipFilter || '%')
          AND (:sinceMs IS NULL OR timestampMs >= :sinceMs)
          AND (:untilMs IS NULL OR timestampMs <= :untilMs)
          AND (
              :searchQuery IS NULL OR :searchQuery = '' OR
              LOWER(appLabel) LIKE '%' || LOWER(:searchQuery) || '%' OR
              LOWER(packageName) LIKE '%' || LOWER(:searchQuery) || '%' OR
              LOWER(domain) LIKE '%' || LOWER(:searchQuery) || '%' OR
              LOWER(destinationIp) LIKE '%' || LOWER(:searchQuery) || '%' OR
              LOWER(reason) LIKE '%' || LOWER(:searchQuery) || '%'
          )
        ORDER BY timestampMs DESC, id DESC
        LIMIT :limit
        """
    )
    fun observeFiltered(
        action: String? = null,
        packageName: String? = null,
        domainFilter: String? = null,
        ipFilter: String? = null,
        searchQuery: String? = null,
        sinceMs: Long? = null,
        untilMs: Long? = null,
        limit: Int = 500,
    ): Flow<List<ConnectionLogEntity>>

    @Query("SELECT COUNT(*) FROM connection_logs")
    suspend fun count(): Int

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertAll(logs: List<ConnectionLogEntity>)

    @Query("DELETE FROM connection_logs WHERE timestampMs < :cutoffMs")
    suspend fun deleteOlderThan(cutoffMs: Long): Int

    /**
     * Keeps only the newest [maxEntries] rows ordered by `(timestampMs DESC, id DESC)`.
     * Returns the number of pruned rows.
     */
    @Query(
        """
        DELETE FROM connection_logs
        WHERE id NOT IN (
            SELECT id FROM connection_logs
            ORDER BY timestampMs DESC, id DESC
            LIMIT :maxEntries
        )
        """
    )
    suspend fun trimToMaxEntries(maxEntries: Int): Int

    @Query("DELETE FROM connection_logs")
    suspend fun clearAll()
}
