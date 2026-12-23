package com.example.data.repository

import android.content.Context
import com.example.data.apps.InstalledAppsProvider
import com.example.data.db.ConnectionLogEntity
import com.example.data.db.FirewallDatabase
import com.example.data.db.FirewallRuleEntity
import com.example.data.logging.ConnectionLogger
import com.example.data.logging.LogRotationResult
import com.example.data.prefs.FirewallPreferences
import com.example.data.prefs.FirewallSettings
import com.example.engine.DefaultPolicy
import com.example.engine.DnsDomainCache
import com.example.engine.FirewallProtocol
import com.example.engine.FirewallRule
import com.example.engine.MatchDecision
import com.example.engine.PacketContext
import com.example.engine.RuleAction
import com.example.engine.RuleEngine
import com.example.engine.RuleTargetType
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch

/** Filter parameters for the connection log viewer. */
data class LogFilterCriteria(
    val searchQuery: String = "",
    val action: RuleAction? = null,
    val packageName: String? = null,
    val domainFilter: String = "",
    val ipFilter: String = "",
    val sinceMs: Long? = null,
    val untilMs: Long? = null,
    val limit: Int = 500,
)

/**
 * Single source of truth coordinating Room persistence, preferences, the live
 * [RuleEngine], [DnsDomainCache], [ConnectionLogger], and [InstalledAppsProvider].
 *
 * Whenever rules or the default policy change in Room/Preferences, [ruleEngine] is
 * hot-reloaded automatically so an active [com.example.vpn.FirewallVpnService]
 * picks up edits immediately without restarting the tunnel.
 */
class FirewallRepository(context: Context) {

    private val database = FirewallDatabase.getInstance(context)
    private val ruleDao = database.ruleDao()
    private val logDao = database.logDao()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    val preferences = FirewallPreferences(context)
    val appsProvider = InstalledAppsProvider(context)
    val domainCache = DnsDomainCache(maxEntries = 2_048)

    val ruleEngine = RuleEngine(
        initialDefaultPolicy = preferences.settings.value.defaultPolicy,
        domainCache = domainCache,
    )

    val logger = ConnectionLogger(
        logDao = logDao,
        maxEntriesProvider = { preferences.settings.value.maxLogEntries },
        maxAgeDaysProvider = { preferences.settings.value.maxLogAgeDays },
    )

    val settings: StateFlow<FirewallSettings> = preferences.settings
    val rules: Flow<List<FirewallRuleEntity>> = ruleDao.observeAll()
    val totalLogCount: Flow<Int> = logDao.observeCount()
    val allowedLogCount: Flow<Int> = logDao.observeAllowedCount()
    val blockedLogCount: Flow<Int> = logDao.observeBlockedCount()
    val loggedPackages: Flow<List<String>> = logDao.observeLoggedPackages()

    init {
        logger.start()
        // Keep the live in-memory RuleEngine continuously synchronized with Room + Preferences.
        scope.launch {
            combine(ruleDao.observeAll(), preferences.settings) { entities, currentSettings ->
                entities.map { it.toEngineRule() } to currentSettings.defaultPolicy
            }.collect { (engineRules, policy) ->
                ruleEngine.update(engineRules, policy)
            }
        }
    }

    fun observeRecentLogs(limit: Int = 6): Flow<List<ConnectionLogEntity>> =
        logDao.observeRecent(limit)

    fun observeFilteredLogs(criteria: LogFilterCriteria): Flow<List<ConnectionLogEntity>> =
        logDao.observeFiltered(
            action = criteria.action?.name,
            packageName = criteria.packageName?.takeIf { it.isNotBlank() },
            domainFilter = criteria.domainFilter.trim().takeIf { it.isNotEmpty() },
            ipFilter = criteria.ipFilter.trim().takeIf { it.isNotEmpty() },
            searchQuery = criteria.searchQuery.trim().takeIf { it.isNotEmpty() },
            sinceMs = criteria.sinceMs,
            untilMs = criteria.untilMs,
            limit = criteria.limit,
        )

    /** Creates a new rule appended to the bottom priority, or updates an existing rule. */
    suspend fun saveRule(rule: FirewallRule): Long {
        val now = System.currentTimeMillis()
        val entity = if (rule.id == 0L) {
            val nextPriority = ruleDao.maxPriority() + 1
            FirewallRuleEntity.fromEngineRule(rule.copy(priority = nextPriority), nowMs = now)
                .copy(createdAtMs = now)
        } else {
            FirewallRuleEntity.fromEngineRule(rule, nowMs = now)
        }
        return if (rule.id == 0L) {
            ruleDao.insert(entity)
        } else {
            ruleDao.update(entity)
            rule.id
        }
    }

    suspend fun setRuleEnabled(ruleId: Long, enabled: Boolean) {
        ruleDao.setEnabled(ruleId, enabled, System.currentTimeMillis())
    }

    suspend fun moveRuleUp(ruleId: Long): Boolean = ruleDao.moveRule(ruleId, delta = -1)

    suspend fun moveRuleDown(ruleId: Long): Boolean = ruleDao.moveRule(ruleId, delta = 1)

    suspend fun deleteRule(ruleId: Long) {
        ruleDao.deleteById(ruleId)
        val remaining = ruleDao.getAll()
        ruleDao.saveOrder(remaining.map { it.id })
    }

    /**
     * Toggles a top-level per-app firewall rule for [packageName].
     * When [action] is `null`, removes the app's explicit rule so it falls back to other rules / default policy.
     */
    suspend fun setAppRule(packageName: String, appLabel: String, action: RuleAction?) {
        val existing = ruleDao.findAppRule(packageName)
        if (action == null) {
            if (existing != null) {
                deleteRule(existing.id)
            }
            return
        }
        val verb = if (action == RuleAction.BLOCK) "Block" else "Allow"
        val ruleName = "$verb $appLabel"
        if (existing != null) {
            ruleDao.update(
                existing.copy(
                    name = ruleName,
                    action = action.name,
                    enabled = true,
                    updatedAtMs = System.currentTimeMillis(),
                )
            )
        } else {
            val nextPriority = ruleDao.maxPriority() + 1
            ruleDao.insert(
                FirewallRuleEntity(
                    name = ruleName,
                    targetType = RuleTargetType.APP.name,
                    targetValue = packageName,
                    action = action.name,
                    enabled = true,
                    priority = nextPriority,
                    packageName = null,
                    port = null,
                    protocol = FirewallProtocol.ANY.name,
                    notes = "Created from Apps screen",
                )
            )
        }
    }

    /** Quickly inserts a block rule from a log entry (placed at the top priority so it takes effect immediately). */
    suspend fun insertTopPriorityRule(
        name: String,
        targetType: RuleTargetType,
        targetValue: String,
        action: RuleAction,
        notes: String = "",
    ): Long {
        val existing = ruleDao.getAll()
        val insertedId = ruleDao.insert(
            FirewallRuleEntity(
                name = name,
                targetType = targetType.name,
                targetValue = targetValue.trim(),
                action = action.name,
                enabled = true,
                priority = 0,
                protocol = FirewallProtocol.ANY.name,
                notes = notes,
            )
        )
        ruleDao.saveOrder(listOf(insertedId) + existing.map { it.id })
        return insertedId
    }

    /** Adds curated starter rules when requested by the user from an empty rules list. */
    suspend fun loadStarterRules() {
        val existing = ruleDao.getAll()
        if (existing.isNotEmpty()) return
        val now = System.currentTimeMillis()
        val starters = listOf(
            FirewallRuleEntity(
                name = "Allow Local LAN",
                targetType = RuleTargetType.CIDR.name,
                targetValue = "192.168.0.0/16",
                action = RuleAction.ALLOW.name,
                priority = 0,
                notes = "Keep local printers, routers, and LAN casting reachable",
                createdAtMs = now,
                updatedAtMs = now,
            ),
            FirewallRuleEntity(
                name = "Allow Private 10/8",
                targetType = RuleTargetType.CIDR.name,
                targetValue = "10.0.0.0/8",
                action = RuleAction.ALLOW.name,
                priority = 1,
                notes = "RFC 1918 private subnet",
                createdAtMs = now,
                updatedAtMs = now,
            ),
            FirewallRuleEntity(
                name = "Block DoubleClick Ads",
                targetType = RuleTargetType.DOMAIN.name,
                targetValue = ".doubleclick.net",
                action = RuleAction.BLOCK.name,
                priority = 2,
                notes = "Matches apex and all subdomains via leading dot",
                createdAtMs = now,
                updatedAtMs = now,
            ),
            FirewallRuleEntity(
                name = "Block Example Telemetry",
                targetType = RuleTargetType.DOMAIN.name,
                targetValue = "*.telemetry.example.com",
                action = RuleAction.BLOCK.name,
                priority = 3,
                notes = "Wildcard subdomain example — safe to edit or delete",
                createdAtMs = now,
                updatedAtMs = now,
            ),
        )
        ruleDao.insertAll(starters)
    }

    fun setDefaultPolicy(policy: DefaultPolicy) {
        preferences.setDefaultPolicy(policy)
        ruleEngine.updateDefaultPolicy(policy)
    }

    fun evaluatePacket(packet: PacketContext): MatchDecision = ruleEngine.evaluate(packet)

    suspend fun logSimulationResult(packet: PacketContext, decision: MatchDecision) {
        logger.recordImmediate(packet, decision)
    }

    suspend fun rotateLogsNow(): LogRotationResult = logger.rotateNow()

    suspend fun clearAllLogs() = logger.clearAll()
}
