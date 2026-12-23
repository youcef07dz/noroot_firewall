package com.example

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.Rule
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.outlined.Apps
import androidx.compose.material.icons.outlined.History
import androidx.compose.material.icons.outlined.Rule
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.SnackbarResult
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.example.data.db.ConnectionLogEntity
import com.example.engine.FirewallRule
import com.example.ui.FirewallViewModel
import com.example.ui.screens.AppsScreen
import com.example.ui.screens.LogsScreen
import com.example.ui.screens.RulesScreen
import com.example.ui.screens.StatusScreen
import com.example.ui.sheets.LimitsAndArchitectureSheet
import com.example.ui.sheets.LogDetailSheet
import com.example.ui.sheets.LogFilterSheet
import com.example.ui.sheets.RuleEditorSheet
import com.example.ui.sheets.RuleTesterSheet
import com.example.ui.sheets.SettingsSheet
import com.example.ui.theme.NetShieldTheme
import com.example.vpn.FirewallVpnService
import com.example.vpn.TunnelState

private enum class FirewallTab(
    val label: String,
    val selectedIcon: ImageVector,
    val unselectedIcon: ImageVector,
    val testTag: String,
) {
    STATUS("Status", Icons.Filled.Shield, Icons.Outlined.Shield, "nav_status"),
    APPS("Apps", Icons.Filled.Apps, Icons.Outlined.Apps, "nav_apps"),
    RULES("Rules", Icons.Filled.Rule, Icons.Outlined.Rule, "nav_rules"),
    LOGS("Logs", Icons.Filled.History, Icons.Outlined.History, "nav_logs"),
}

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            NetShieldTheme {
                NetShieldAppRoot()
            }
        }
    }
}

@Composable
private fun NetShieldAppRoot(
    viewModel: FirewallViewModel = viewModel(),
) {
    val context = LocalContext.current
    val snackbarHostState = remember { SnackbarHostState() }

    val vpnStatus by viewModel.vpnStatus.collectAsStateWithLifecycle()
    val settings by viewModel.settings.collectAsStateWithLifecycle()
    val rules by viewModel.rules.collectAsStateWithLifecycle()
    val recentLogs by viewModel.recentLogs.collectAsStateWithLifecycle()
    val totalLogCount by viewModel.totalLogCount.collectAsStateWithLifecycle()
    val allowedLogCount by viewModel.allowedLogCount.collectAsStateWithLifecycle()
    val blockedLogCount by viewModel.blockedLogCount.collectAsStateWithLifecycle()
    val loggedPackages by viewModel.loggedPackages.collectAsStateWithLifecycle()
    val installedApps by viewModel.installedApps.collectAsStateWithLifecycle()
    val appsLoading by viewModel.appsLoading.collectAsStateWithLifecycle()
    val appSearch by viewModel.appSearch.collectAsStateWithLifecycle()
    val appFilter by viewModel.appFilter.collectAsStateWithLifecycle()
    val ruleTypeFilter by viewModel.ruleTypeFilter.collectAsStateWithLifecycle()
    val filteredLogs by viewModel.filteredLogs.collectAsStateWithLifecycle()
    val logSearch by viewModel.logSearch.collectAsStateWithLifecycle()
    val logActionFilter by viewModel.logActionFilter.collectAsStateWithLifecycle()
    val logPackageFilter by viewModel.logPackageFilter.collectAsStateWithLifecycle()
    val logDomainFilter by viewModel.logDomainFilter.collectAsStateWithLifecycle()
    val logIpFilter by viewModel.logIpFilter.collectAsStateWithLifecycle()
    val logTimeRange by viewModel.logTimeRange.collectAsStateWithLifecycle()
    val uiMessage by viewModel.message.collectAsStateWithLifecycle()

    var currentTab by remember { mutableStateOf(FirewallTab.STATUS) }
    var editingRule by remember { mutableStateOf<FirewallRule?>(null) }
    var showRuleEditor by remember { mutableStateOf(false) }
    var showRuleTester by remember { mutableStateOf(false) }
    var showSettings by remember { mutableStateOf(false) }
    var showLimits by remember { mutableStateOf(false) }
    var showLogFilters by remember { mutableStateOf(false) }
    var selectedLog by remember { mutableStateOf<ConnectionLogEntity?>(null) }

    // Return to Status tab on back press from secondary tabs.
    BackHandler(enabled = currentTab != FirewallTab.STATUS) {
        currentTab = FirewallTab.STATUS
    }

    // Android 13+ notification permission launcher for the persistent VPN status notification.
    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission(),
    ) { /* Tunnel starts regardless; notification shows if permission granted. */ }

    // System VPN consent launcher required once before establishing any VpnService tunnel.
    val vpnConsentLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            FirewallVpnService.start(context)
        } else {
            viewModel.postMessage(context.getString(R.string.error_vpn_permission_denied))
        }
    }

    val toggleVpn: () -> Unit = {
        if (vpnStatus.state == TunnelState.RUNNING || vpnStatus.state == TunnelState.STARTING) {
            FirewallVpnService.stop(context)
        } else {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) !=
                PackageManager.PERMISSION_GRANTED
            ) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
            val prepareIntent = VpnService.prepare(context)
            if (prepareIntent != null) {
                vpnConsentLauncher.launch(prepareIntent)
            } else {
                FirewallVpnService.start(context)
            }
        }
    }

    // Surface ViewModel feedback & Undo snackbar for deleted rules.
    LaunchedEffect(uiMessage) {
        val msg = uiMessage ?: return@LaunchedEffect
        val actionLabel = if (msg.undoRule != null) "Undo" else null
        val res = snackbarHostState.showSnackbar(
            message = msg.text,
            actionLabel = actionLabel,
            duration = SnackbarDuration.Short,
        )
        if (res == SnackbarResult.ActionPerformed && msg.undoRule != null) {
            viewModel.saveRule(msg.undoRule)
        }
        viewModel.clearMessage()
    }

    BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
        val useRail = maxWidth >= 600.dp

        Scaffold(
            contentWindowInsets = WindowInsets.safeDrawing,
            snackbarHost = { SnackbarHost(snackbarHostState) },
            bottomBar = {
                if (!useRail) {
                    NavigationBar {
                        FirewallTab.entries.forEach { tab ->
                            val selected = currentTab == tab
                            NavigationBarItem(
                                selected = selected,
                                onClick = { currentTab = tab },
                                icon = {
                                    Icon(
                                        imageVector = if (selected) tab.selectedIcon else tab.unselectedIcon,
                                        contentDescription = tab.label,
                                    )
                                },
                                label = { Text(tab.label) },
                                modifier = Modifier.testTag(tab.testTag),
                            )
                        }
                    }
                }
            },
        ) { innerPadding ->
            Row(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding),
            ) {
                if (useRail) {
                    NavigationRail {
                        FirewallTab.entries.forEach { tab ->
                            val selected = currentTab == tab
                            NavigationRailItem(
                                selected = selected,
                                onClick = { currentTab = tab },
                                icon = {
                                    Icon(
                                        imageVector = if (selected) tab.selectedIcon else tab.unselectedIcon,
                                        contentDescription = tab.label,
                                    )
                                },
                                label = { Text(tab.label) },
                                modifier = Modifier.testTag(tab.testTag),
                            )
                        }
                    }
                }

                when (currentTab) {
                    FirewallTab.STATUS -> StatusScreen(
                        vpnStatus = vpnStatus,
                        settings = settings,
                        activeRuleCount = rules.count { it.enabled },
                        totalRuleCount = rules.size,
                        allowedCount = allowedLogCount,
                        blockedCount = blockedLogCount,
                        totalLogCount = totalLogCount,
                        recentLogs = recentLogs,
                        onToggleVpn = toggleVpn,
                        onChangeDefaultPolicy = viewModel::setDefaultPolicy,
                        onOpenSettings = { showSettings = true },
                        onOpenLimits = { showLimits = true },
                        onOpenRuleTester = { showRuleTester = true },
                        onViewAllLogs = { currentTab = FirewallTab.LOGS },
                        onSelectLog = { selectedLog = it },
                    )

                    FirewallTab.APPS -> AppsScreen(
                        apps = installedApps,
                        isLoading = appsLoading,
                        rules = rules,
                        defaultPolicy = settings.defaultPolicy,
                        searchQuery = appSearch,
                        filterMode = appFilter,
                        onSearchChange = viewModel::setAppSearch,
                        onFilterChange = viewModel::setAppFilter,
                        onSetAppRule = viewModel::setAppRule,
                        onRefreshApps = viewModel::refreshInstalledApps,
                        loadAppIcon = viewModel::loadAppIcon,
                        onAppInfoError = viewModel::postMessage,
                    )

                    FirewallTab.RULES -> RulesScreen(
                        rules = rules,
                        defaultPolicy = settings.defaultPolicy,
                        typeFilter = ruleTypeFilter,
                        onTypeFilterChange = viewModel::setRuleTypeFilter,
                        onAddRule = {
                            editingRule = null
                            showRuleEditor = true
                        },
                        onEditRule = { entity ->
                            editingRule = entity.toEngineRule()
                            showRuleEditor = true
                        },
                        onToggleEnabled = viewModel::toggleRuleEnabled,
                        onMoveUp = viewModel::moveRuleUp,
                        onMoveDown = viewModel::moveRuleDown,
                        onDeleteRule = viewModel::deleteRule,
                        onLoadStarterRules = viewModel::loadStarterRules,
                        onOpenRuleTester = { showRuleTester = true },
                    )

                    FirewallTab.LOGS -> LogsScreen(
                        logs = filteredLogs,
                        totalLogCount = totalLogCount,
                        maxLogEntries = settings.maxLogEntries,
                        searchQuery = logSearch,
                        actionFilter = logActionFilter,
                        packageFilter = logPackageFilter,
                        domainFilter = logDomainFilter,
                        ipFilter = logIpFilter,
                        timeRange = logTimeRange,
                        onSearchChange = viewModel::setLogSearch,
                        onActionFilterChange = viewModel::setLogActionFilter,
                        onTimeRangeChange = viewModel::setLogTimeRange,
                        onOpenAdvancedFilters = { showLogFilters = true },
                        onResetFilters = viewModel::resetLogFilters,
                        onClearLogs = viewModel::clearAllLogs,
                        onSelectLog = { selectedLog = it },
                    )
                }
            }
        }
    }

    // Modal sheets
    if (showRuleEditor) {
        RuleEditorSheet(
            initialRule = editingRule,
            installedApps = installedApps,
            onDismiss = { showRuleEditor = false },
            onSave = { rule ->
                viewModel.saveRule(rule)
                showRuleEditor = false
            },
        )
    }

    if (showRuleTester) {
        RuleTesterSheet(
            onDismiss = { showRuleTester = false },
            onEvaluate = { packet, alsoLog -> viewModel.evaluateTestPacket(packet, alsoLog) },
        )
    }

    if (showSettings) {
        SettingsSheet(
            settings = settings,
            totalLogCount = totalLogCount,
            onUpdateMaxEntries = viewModel::updateMaxLogEntries,
            onUpdateMaxAgeDays = viewModel::updateMaxLogAgeDays,
            onUpdateDnsBlocking = viewModel::updateDnsBlocking,
            onUpdateIpv6Capture = viewModel::updateIpv6Capture,
            onUpdateLogAllowed = viewModel::updateLogAllowedConnections,
            onUpdateUpstreamDns = viewModel::updateUpstreamDns,
            onRotateNow = { viewModel.rotateLogsNow() },
            onDismiss = { showSettings = false },
        )
    }

    if (showLimits) {
        LimitsAndArchitectureSheet(onDismiss = { showLimits = false })
    }

    if (showLogFilters) {
        LogFilterSheet(
            loggedPackages = loggedPackages,
            selectedPackage = logPackageFilter,
            domainFilter = logDomainFilter,
            ipFilter = logIpFilter,
            onApply = { pkg, domain, ip ->
                viewModel.setLogPackageFilter(pkg)
                viewModel.setLogDomainFilter(domain)
                viewModel.setLogIpFilter(ip)
            },
            onReset = viewModel::resetLogFilters,
            onDismiss = { showLogFilters = false },
        )
    }

    selectedLog?.let { entry ->
        LogDetailSheet(
            log = entry,
            onDismiss = { selectedLog = null },
            onQuickBlock = viewModel::quickBlockFromLog,
        )
    }
}
