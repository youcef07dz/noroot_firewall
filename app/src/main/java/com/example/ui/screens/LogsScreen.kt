package com.example.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.DeleteSweep
import androidx.compose.material.icons.outlined.FilterList
import androidx.compose.material.icons.outlined.History
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.db.ConnectionLogEntity
import com.example.engine.RuleAction
import com.example.ui.LogTimeRange
import com.example.ui.components.ActionPill
import com.example.ui.components.EmptyStatePanel
import com.example.ui.components.formatLogTime
import com.example.ui.theme.MonoDataStyle
import com.example.ui.theme.NetShieldColors

@Composable
fun LogsScreen(
    logs: List<ConnectionLogEntity>,
    totalLogCount: Int,
    maxLogEntries: Int,
    searchQuery: String,
    actionFilter: RuleAction?,
    packageFilter: String?,
    domainFilter: String,
    ipFilter: String,
    timeRange: LogTimeRange,
    onSearchChange: (String) -> Unit,
    onActionFilterChange: (RuleAction?) -> Unit,
    onTimeRangeChange: (LogTimeRange) -> Unit,
    onOpenAdvancedFilters: () -> Unit,
    onResetFilters: () -> Unit,
    onClearLogs: () -> Unit,
    onSelectLog: (ConnectionLogEntity) -> Unit,
    modifier: Modifier = Modifier,
) {
    var confirmClear by remember { mutableStateOf(false) }
    val advancedCount = remember(packageFilter, domainFilter, ipFilter) {
        var c = 0
        if (!packageFilter.isNullOrBlank()) c++
        if (domainFilter.isNotBlank()) c++
        if (ipFilter.isNotBlank()) c++
        c
    }
    val hasAnyFilter = searchQuery.isNotBlank() || actionFilter != null ||
        timeRange != LogTimeRange.ALL || advancedCount > 0

    Column(modifier = modifier.fillMaxSize()) {
        // Header
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 12.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "Connection Logs",
                    style = MaterialTheme.typography.headlineMedium,
                    color = MaterialTheme.colorScheme.onBackground,
                )
                Text(
                    text = "${logs.size} shown · $totalLogCount / $maxLogEntries stored",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Row {
                IconButton(
                    onClick = onOpenAdvancedFilters,
                    modifier = Modifier.testTag("logs_filter_button"),
                ) {
                    BadgedBox(
                        badge = {
                            if (advancedCount > 0) {
                                Badge { Text(advancedCount.toString()) }
                            }
                        },
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.FilterList,
                            contentDescription = "Advanced log filters",
                        )
                    }
                }
                IconButton(
                    onClick = { confirmClear = true },
                    enabled = totalLogCount > 0,
                    modifier = Modifier.testTag("logs_clear_button"),
                ) {
                    Icon(
                        imageVector = Icons.Outlined.DeleteSweep,
                        contentDescription = "Clear all logs",
                    )
                }
            }
        }

        // Storage cap bar
        val usageFraction = (totalLogCount.toFloat() / maxLogEntries.coerceAtLeast(1).toFloat()).coerceIn(0f, 1f)
        LinearProgressIndicator(
            progress = { usageFraction },
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp)
                .height(4.dp)
                .clip(RoundedCornerShape(2.dp)),
            color = if (usageFraction > 0.85f) NetShieldColors.current.warning else MaterialTheme.colorScheme.primary,
            trackColor = MaterialTheme.colorScheme.surfaceContainerHigh,
        )

        Spacer(Modifier.height(10.dp))

        // Search bar
        OutlinedTextField(
            value = searchQuery,
            onValueChange = onSearchChange,
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp)
                .testTag("logs_search_input"),
            placeholder = { Text("Search app, domain, IP, or rule reason") },
            leadingIcon = { Icon(Icons.Outlined.Search, contentDescription = null) },
            trailingIcon = {
                if (searchQuery.isNotEmpty()) {
                    IconButton(onClick = { onSearchChange("") }) {
                        Icon(Icons.Outlined.Close, contentDescription = "Clear search")
                    }
                }
            },
            singleLine = true,
            shape = RoundedCornerShape(14.dp),
        )

        Spacer(Modifier.height(8.dp))

        // Action + Time Range chip strip
        LazyRow(
            contentPadding = PaddingValues(horizontal = 16.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            item {
                FilterChip(
                    selected = actionFilter == null,
                    onClick = { onActionFilterChange(null) },
                    label = { Text("All Actions") },
                )
            }
            item {
                FilterChip(
                    selected = actionFilter == RuleAction.BLOCK,
                    onClick = {
                        onActionFilterChange(if (actionFilter == RuleAction.BLOCK) null else RuleAction.BLOCK)
                    },
                    label = { Text("Blocked") },
                )
            }
            item {
                FilterChip(
                    selected = actionFilter == RuleAction.ALLOW,
                    onClick = {
                        onActionFilterChange(if (actionFilter == RuleAction.ALLOW) null else RuleAction.ALLOW)
                    },
                    label = { Text("Allowed") },
                )
            }
            items(LogTimeRange.entries.filter { it != LogTimeRange.ALL }) { range ->
                FilterChip(
                    selected = timeRange == range,
                    onClick = {
                        onTimeRangeChange(if (timeRange == range) LogTimeRange.ALL else range)
                    },
                    label = { Text(range.label) },
                )
            }
            if (hasAnyFilter) {
                item {
                    TextButton(onClick = onResetFilters) {
                        Text("Reset")
                    }
                }
            }
        }

        Spacer(Modifier.height(8.dp))

        if (logs.isEmpty()) {
            EmptyStatePanel(
                icon = Icons.Outlined.History,
                title = if (hasAnyFilter) "No logs match these filters" else "No connection logs yet",
                body = if (hasAnyFilter) {
                    "Adjust or reset your search, app, domain, IP, or time-range filters."
                } else {
                    "Enable the local firewall VPN or run a simulation from the Rule Tester to log connection decisions."
                },
                actionLabel = if (hasAnyFilter) "Reset Filters" else null,
                onAction = if (hasAnyFilter) onResetFilters else null,
            )
        } else {
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(horizontal = 16.dp, vertical = 6.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                items(logs, key = { it.id }) { entry ->
                    LogEntryCard(entry = entry, onClick = { onSelectLog(entry) })
                }
                item { Spacer(Modifier.height(12.dp)) }
            }
        }
    }

    if (confirmClear) {
        AlertDialog(
            onDismissRequest = { confirmClear = false },
            title = { Text("Clear all connection logs?") },
            text = { Text("This deletes all $totalLogCount stored log entries from the local Room database.") },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirmClear = false
                        onClearLogs()
                    },
                ) {
                    Text("Clear", color = NetShieldColors.current.block)
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmClear = false }) {
                    Text("Cancel")
                }
            },
        )
    }
}

@Composable
private fun LogEntryCard(
    entry: ConnectionLogEntity,
    onClick: () -> Unit,
) {
    val action = runCatching { RuleAction.valueOf(entry.action) }.getOrDefault(RuleAction.ALLOW)

    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .clickable(onClick = onClick)
            .testTag("log_row_${entry.id}"),
        color = MaterialTheme.colorScheme.surfaceContainer,
        shape = RoundedCornerShape(14.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 11.dp),
            verticalArrangement = Arrangement.spacedBy(5.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = entry.appLabel.ifBlank { entry.packageName },
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                Spacer(Modifier.size(8.dp))
                Text(
                    text = formatLogTime(entry.timestampMs),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.size(8.dp))
                ActionPill(action = action)
            }

            if (entry.domain.isNotBlank()) {
                Text(
                    text = entry.domain,
                    style = MonoDataStyle,
                    color = MaterialTheme.colorScheme.primary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "${entry.destinationIp.ifBlank { "—" }}:${entry.port} (${entry.protocol})",
                    style = MonoDataStyle.copy(fontSize = MaterialTheme.typography.labelSmall.fontSize),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                Text(
                    text = entry.matchedRuleName ?: "Default",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
    }
}
