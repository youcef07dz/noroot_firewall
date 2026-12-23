package com.example.ui

import android.app.Application
import android.graphics.drawable.Drawable
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.NetShieldApp
import com.example.data.apps.InstalledAppInfo
import com.example.data.db.ConnectionLogEntity
import com.example.data.db.FirewallRuleEntity
import com.example.data.logging.LogRotationResult
import com.example.data.prefs.FirewallSettings
import com.example.data.repository.LogFilterCriteria
import com.example.engine.DefaultPolicy
import com.example.engine.FirewallRule
import com.example.engine.MatchDecision
import com.example.engine.PacketContext
import com.example.engine.RuleAction
import com.example.engine.RuleTargetType
import com.example.vpn.VpnRuntimeStatus
import com.example.vpn.VpnStateHolder
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

/** Filter presets for the Logs screen time range chips. */
enum class LogTimeRange(val label: String, val durationMs: Long?) {
    ALL("All Time", null),
    MIN_15("15m", 15 * 60_000L),
    HOUR_1("1h", 60 * 60_000L),
    HOURS_24("24h", 24 * 60 * 60_000L),
    DAYS_7("7d", 7 * 24 * 60 * 60_000L),
}

enum class AppFilterMode(val label: String) {
    ALL("All"),
    BLOCKED("Blocked"),
    ALLOWED("Allowed"),
    USER("User Apps"),
    SYSTEM("System"),
}

data class FirewallUiMessage(
    val text: String,
    val undoRule: FirewallRule? = null,
)

@OptIn(ExperimentalCoroutinesApi::class)
class FirewallViewModel(application: Application) : AndroidViewModel(application) {

    private val repository = (application as NetShieldApp).repository

    val vpnStatus: StateFlow<VpnRuntimeStatus> = VpnStateHolder.status

    val settings: StateFlow<FirewallSettings> = repository.settings

    val rules: StateFlow<List<FirewallRuleEntity>> = repository.rules
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    val recentLogs: StateFlow<List<ConnectionLogEntity>> = repository.observeRecentLogs(6)
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    val totalLogCount: StateFlow<Int> = repository.totalLogCount
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), 0)

    val allowedLogCount: StateFlow<Int> = repository.allowedLogCount
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), 0)

    val blockedLogCount: StateFlow<Int> = repository.blockedLogCount
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), 0)

    val loggedPackages: StateFlow<List<String>> = repository.loggedPackages
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    // Apps state
    private val _installedApps = MutableStateFlow<List<InstalledAppInfo>>(emptyList())
    val installedApps: StateFlow<List<InstalledAppInfo>> = _installedApps.asStateFlow()

    private val _appsLoading = MutableStateFlow(true)
    val appsLoading: StateFlow<Boolean> = _appsLoading.asStateFlow()

    private val _appSearch = MutableStateFlow("")
    val appSearch: StateFlow<String> = _appSearch.asStateFlow()

    private val _appFilter = MutableStateFlow(AppFilterMode.ALL)
    val appFilter: StateFlow<AppFilterMode> = _appFilter.asStateFlow()

    // Rules filter state
    private val _ruleTypeFilter = MutableStateFlow<RuleTargetType?>(null)
    val ruleTypeFilter: StateFlow<RuleTargetType?> = _ruleTypeFilter.asStateFlow()

    // Log filter state
    private val _logSearch = MutableStateFlow("")
    val logSearch: StateFlow<String> = _logSearch.asStateFlow()

    private val _logActionFilter = MutableStateFlow<RuleAction?>(null)
    val logActionFilter: StateFlow<RuleAction?> = _logActionFilter.asStateFlow()

    private val _logPackageFilter = MutableStateFlow<String?>(null)
    val logPackageFilter: StateFlow<String?> = _logPackageFilter.asStateFlow()

    private val _logDomainFilter = MutableStateFlow("")
    val logDomainFilter: StateFlow<String> = _logDomainFilter.asStateFlow()

    private val _logIpFilter = MutableStateFlow("")
    val logIpFilter: StateFlow<String> = _logIpFilter.asStateFlow()

    private val _logTimeRange = MutableStateFlow(LogTimeRange.ALL)
    val logTimeRange: StateFlow<LogTimeRange> = _logTimeRange.asStateFlow()

    private val _message = MutableStateFlow<FirewallUiMessage?>(null)
    val message: StateFlow<FirewallUiMessage?> = _message.asStateFlow()

    private val primaryLogFilters = combine(
        _logSearch,
        _logActionFilter,
        _logPackageFilter,
    ) { search, action, pkg ->
        Triple(search, action, pkg)
    }

    private val secondaryLogFilters = combine(
        _logDomainFilter,
        _logIpFilter,
        _logTimeRange,
    ) { domain, ip, range ->
        Triple(domain, ip, range)
    }

    private val logFilterCriteria = combine(primaryLogFilters, secondaryLogFilters) { primary, secondary ->
        val (search, action, pkg) = primary
        val (domain, ip, range) = secondary
        val sinceMs = range.durationMs?.let { System.currentTimeMillis() - it }
        LogFilterCriteria(
            searchQuery = search,
            action = action,
            packageName = pkg,
            domainFilter = domain,
            ipFilter = ip,
            sinceMs = sinceMs,
            limit = 500,
        )
    }

    val filteredLogs: StateFlow<List<ConnectionLogEntity>> = logFilterCriteria
        .flatMapLatest { criteria -> repository.observeFilteredLogs(criteria) }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    init {
        refreshInstalledApps()
    }

    fun refreshInstalledApps() {
        viewModelScope.launch {
            _appsLoading.value = true
            _installedApps.value = repository.appsProvider.loadInstalledApps()
            _appsLoading.value = false
        }
    }

    fun loadAppIcon(packageName: String): Drawable? =
        repository.appsProvider.loadAppIcon(packageName)

    fun setAppSearch(query: String) {
        _appSearch.value = query
    }

    fun setAppFilter(mode: AppFilterMode) {
        _appFilter.value = mode
    }

    fun setRuleTypeFilter(type: RuleTargetType?) {
        _ruleTypeFilter.value = type
    }

    fun setLogSearch(query: String) {
        _logSearch.value = query
    }

    fun setLogActionFilter(action: RuleAction?) {
        _logActionFilter.value = action
    }

    fun setLogPackageFilter(packageName: String?) {
        _logPackageFilter.value = packageName
    }

    fun setLogDomainFilter(domain: String) {
        _logDomainFilter.value = domain
    }

    fun setLogIpFilter(ip: String) {
        _logIpFilter.value = ip
    }

    fun setLogTimeRange(range: LogTimeRange) {
        _logTimeRange.value = range
    }

    fun resetLogFilters() {
        _logSearch.value = ""
        _logActionFilter.value = null
        _logPackageFilter.value = null
        _logDomainFilter.value = ""
        _logIpFilter.value = ""
        _logTimeRange.value = LogTimeRange.ALL
    }

    fun clearMessage() {
        _message.value = null
    }

    fun setDefaultPolicy(policy: DefaultPolicy) {
        repository.setDefaultPolicy(policy)
        val label = if (policy == DefaultPolicy.ALLOW_BY_DEFAULT) {
            "Allow by default"
        } else {
            "Block by default"
        }
        _message.value = FirewallUiMessage("Default policy set to $label")
    }

    fun setAppRule(app: InstalledAppInfo, action: RuleAction?) {
        viewModelScope.launch {
            repository.setAppRule(app.packageName, app.label, action)
            val status = when (action) {
                RuleAction.BLOCK -> "Blocked ${app.label}"
                RuleAction.ALLOW -> "Allowed ${app.label}"
                null -> "Cleared explicit rule for ${app.label}"
            }
            _message.value = FirewallUiMessage(status)
        }
    }

    fun saveRule(rule: FirewallRule) {
        viewModelScope.launch {
            repository.saveRule(rule)
            val verb = if (rule.id == 0L) "Added" else "Updated"
            _message.value = FirewallUiMessage("$verb rule \"${rule.name}\"")
        }
    }

    fun toggleRuleEnabled(ruleId: Long, enabled: Boolean) {
        viewModelScope.launch {
            repository.setRuleEnabled(ruleId, enabled)
        }
    }

    fun moveRuleUp(ruleId: Long) {
        viewModelScope.launch {
            repository.moveRuleUp(ruleId)
        }
    }

    fun moveRuleDown(ruleId: Long) {
        viewModelScope.launch {
            repository.moveRuleDown(ruleId)
        }
    }

    fun deleteRule(entity: FirewallRuleEntity) {
        viewModelScope.launch {
            repository.deleteRule(entity.id)
            _message.value = FirewallUiMessage(
                text = "Deleted rule \"${entity.name}\"",
                undoRule = entity.toEngineRule().copy(id = 0L),
            )
        }
    }

    fun loadStarterRules() {
        viewModelScope.launch {
            repository.loadStarterRules()
            _message.value = FirewallUiMessage("Loaded starter firewall rules")
        }
    }

    fun quickBlockFromLog(targetType: RuleTargetType, targetValue: String, label: String) {
        viewModelScope.launch {
            repository.insertTopPriorityRule(
                name = "Block $label",
                targetType = targetType,
                targetValue = targetValue,
                action = RuleAction.BLOCK,
                notes = "Created from connection log",
            )
            _message.value = FirewallUiMessage("Added top-priority block rule for $targetValue")
        }
    }

    fun evaluateTestPacket(packet: PacketContext, alsoLog: Boolean = false): MatchDecision {
        val decision = repository.evaluatePacket(packet)
        if (alsoLog) {
            viewModelScope.launch {
                repository.logSimulationResult(packet, decision)
                _message.value = FirewallUiMessage("Logged simulated ${decision.action.name} decision")
            }
        }
        return decision
    }

    fun updateMaxLogEntries(maxEntries: Int) {
        repository.preferences.setMaxLogEntries(maxEntries)
    }

    fun updateMaxLogAgeDays(days: Int) {
        repository.preferences.setMaxLogAgeDays(days)
    }

    fun updateDnsBlocking(enabled: Boolean) {
        repository.preferences.setDnsBlockingEnabled(enabled)
    }

    fun updateIpv6Capture(enabled: Boolean) {
        repository.preferences.setIpv6CaptureEnabled(enabled)
    }

    fun updateLogAllowedConnections(enabled: Boolean) {
        repository.preferences.setLogAllowedConnections(enabled)
    }

    fun updateUpstreamDns(ip: String) {
        repository.preferences.setUpstreamDnsIp(ip)
    }

    fun rotateLogsNow(onResult: ((LogRotationResult) -> Unit)? = null) {
        viewModelScope.launch {
            val result = repository.rotateLogsNow()
            onResult?.invoke(result)
            _message.value = FirewallUiMessage(
                "Rotated logs: removed ${result.totalDeleted}, ${result.remainingCount} kept"
            )
        }
    }

    fun clearAllLogs() {
        viewModelScope.launch {
            repository.clearAllLogs()
            _message.value = FirewallUiMessage("Cleared all connection logs")
        }
    }

    fun postMessage(text: String) {
        _message.value = FirewallUiMessage(text)
    }
}
