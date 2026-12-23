package com.example.ui.screens

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Block
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.ChevronRight
import androidx.compose.material.icons.outlined.GppGood
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.Policy
import androidx.compose.material.icons.outlined.PowerSettingsNew
import androidx.compose.material.icons.outlined.Rule
import androidx.compose.material.icons.outlined.Security
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.Storage
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.db.ConnectionLogEntity
import com.example.data.prefs.FirewallSettings
import com.example.engine.DefaultPolicy
import com.example.engine.RuleAction
import com.example.ui.components.ActionPill
import com.example.ui.components.MetricCard
import com.example.ui.components.formatLogTime
import com.example.ui.components.formatUptime
import com.example.ui.theme.MonoDataStyle
import com.example.ui.theme.NetShieldColors
import com.example.vpn.TunnelState
import com.example.vpn.VpnRuntimeStatus
import kotlinx.coroutines.delay

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun StatusScreen(
    vpnStatus: VpnRuntimeStatus,
    settings: FirewallSettings,
    activeRuleCount: Int,
    totalRuleCount: Int,
    allowedCount: Int,
    blockedCount: Int,
    totalLogCount: Int,
    recentLogs: List<ConnectionLogEntity>,
    onToggleVpn: () -> Unit,
    onChangeDefaultPolicy: (DefaultPolicy) -> Unit,
    onOpenSettings: () -> Unit,
    onOpenLimits: () -> Unit,
    onOpenRuleTester: () -> Unit,
    onViewAllLogs: () -> Unit,
    onSelectLog: (ConnectionLogEntity) -> Unit,
    modifier: Modifier = Modifier,
) {
    val semantic = NetShieldColors.current
    val isRunning = vpnStatus.state == TunnelState.RUNNING
    val isStarting = vpnStatus.state == TunnelState.STARTING
    val isError = vpnStatus.state == TunnelState.ERROR

    var nowMs by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(isRunning, vpnStatus.startedAtMs) {
        while (isRunning) {
            nowMs = System.currentTimeMillis()
            delay(1_000L)
        }
    }

    val heroAccent by animateColorAsState(
        targetValue = when {
            isRunning -> MaterialTheme.colorScheme.primary
            isError -> semantic.block
            else -> MaterialTheme.colorScheme.onSurfaceVariant
        },
        label = "hero_accent",
    )

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        // Header row
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column {
                    Text(
                        text = "NetShield",
                        style = MaterialTheme.typography.displaySmall,
                        color = MaterialTheme.colorScheme.onBackground,
                    )
                    Text(
                        text = "Rootless Local VpnService Firewall",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Row {
                    IconButton(
                        onClick = onOpenLimits,
                        modifier = Modifier.testTag("limits_button"),
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.Info,
                            contentDescription = "Architecture and rootless limits",
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    IconButton(
                        onClick = onOpenSettings,
                        modifier = Modifier.testTag("settings_button"),
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.Settings,
                            contentDescription = "Firewall settings",
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        }

        // Hero Shield Control Card
        item {
            HeroVpnCard(
                vpnStatus = vpnStatus,
                nowMs = nowMs,
                accent = heroAccent,
                isRunning = isRunning,
                isStarting = isStarting,
                onToggleVpn = onToggleVpn,
            )
        }

        // Default Policy Card
        item {
            Surface(
                color = MaterialTheme.colorScheme.surfaceContainer,
                shape = RoundedCornerShape(18.dp),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Icon(
                                imageVector = Icons.Outlined.Policy,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(18.dp),
                            )
                            Text(
                                text = "Default Fallback Policy",
                                style = MaterialTheme.typography.titleMedium,
                                color = MaterialTheme.colorScheme.onSurface,
                            )
                        }
                        TextButton(
                            onClick = onOpenRuleTester,
                            modifier = Modifier.testTag("status_test_rules_button"),
                        ) {
                            Text("Test Rules")
                        }
                    }

                    SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                        SegmentedButton(
                            selected = settings.defaultPolicy == DefaultPolicy.ALLOW_BY_DEFAULT,
                            onClick = { onChangeDefaultPolicy(DefaultPolicy.ALLOW_BY_DEFAULT) },
                            shape = SegmentedButtonDefaults.itemShape(index = 0, count = 2),
                            modifier = Modifier.testTag("policy_allow_default"),
                        ) {
                            Text("Allow Default")
                        }
                        SegmentedButton(
                            selected = settings.defaultPolicy == DefaultPolicy.BLOCK_BY_DEFAULT,
                            onClick = { onChangeDefaultPolicy(DefaultPolicy.BLOCK_BY_DEFAULT) },
                            shape = SegmentedButtonDefaults.itemShape(index = 1, count = 2),
                            modifier = Modifier.testTag("policy_block_default"),
                        ) {
                            Text("Block Default")
                        }
                    }

                    Text(
                        text = if (settings.defaultPolicy == DefaultPolicy.ALLOW_BY_DEFAULT) {
                            "Unmatched traffic is allowed unless blocked by an enabled rule above it."
                        } else {
                            "Zero-trust mode: unmatched traffic is blocked unless explicitly allowed by a rule."
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }

        // 2x2 Metrics Grid
        item {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    MetricCard(
                        title = "Allowed",
                        value = allowedCount.toString(),
                        subtitle = "Session: ${vpnStatus.sessionAllowed}",
                        icon = Icons.Outlined.CheckCircle,
                        accent = semantic.allow,
                        modifier = Modifier.weight(1f),
                    )
                    MetricCard(
                        title = "Blocked",
                        value = blockedCount.toString(),
                        subtitle = "DNS blocked: ${vpnStatus.dnsQueriesBlocked}",
                        icon = Icons.Outlined.Block,
                        accent = semantic.block,
                        modifier = Modifier.weight(1f),
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    MetricCard(
                        title = "Active Rules",
                        value = "$activeRuleCount/$totalRuleCount",
                        subtitle = "IP, CIDR, domain & app",
                        icon = Icons.Outlined.Rule,
                        accent = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.weight(1f),
                    )
                    MetricCard(
                        title = "Log Retention",
                        value = totalLogCount.toString(),
                        subtitle = "Cap ${settings.maxLogEntries} · ${settings.maxLogAgeDays}d",
                        icon = Icons.Outlined.Storage,
                        accent = semantic.warning,
                        modifier = Modifier.weight(1f),
                    )
                }
            }
        }

        // Architecture transparency strip
        item {
            Surface(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(16.dp))
                    .clickable(onClick = onOpenLimits)
                    .testTag("limits_banner"),
                color = MaterialTheme.colorScheme.surfaceContainer,
                shape = RoundedCornerShape(16.dp),
                border = BorderStroke(1.dp, semantic.warning.copy(alpha = 0.28f)),
            ) {
                Row(
                    modifier = Modifier.padding(14.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Box(
                        modifier = Modifier
                            .size(36.dp)
                            .clip(RoundedCornerShape(11.dp))
                            .background(semantic.warningContainer),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.Security,
                            contentDescription = null,
                            tint = semantic.warning,
                            modifier = Modifier.size(20.dp),
                        )
                    }
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "No-Root VpnService Scope & Limits",
                            style = MaterialTheme.typography.titleSmall,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                        Text(
                            text = "Covers traffic inside the local TUN; view IPv6, DoH, TCP & API 26–28 notes.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    Icon(
                        imageVector = Icons.Outlined.ChevronRight,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }

        // Recent Decisions preview
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "Recent Decisions",
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onBackground,
                )
                TextButton(onClick = onViewAllLogs) {
                    Text("View All")
                }
            }
        }

        if (recentLogs.isEmpty()) {
            item {
                Surface(
                    color = MaterialTheme.colorScheme.surfaceContainer,
                    shape = RoundedCornerShape(16.dp),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(16.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.GppGood,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Text(
                            text = "No connection decisions logged yet. Start the firewall tunnel or run the Rule Tester to record decisions.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        } else {
            items(recentLogs, key = { it.id }) { log ->
                RecentDecisionRow(log = log, onClick = { onSelectLog(log) })
            }
        }

        item { Spacer(Modifier.height(12.dp)) }
    }
}

@Composable
private fun HeroVpnCard(
    vpnStatus: VpnRuntimeStatus,
    nowMs: Long,
    accent: Color,
    isRunning: Boolean,
    isStarting: Boolean,
    onToggleVpn: () -> Unit,
) {
    val semantic = NetShieldColors.current
    val pulseTransition = rememberInfiniteTransition(label = "radar_pulse")
    val pulse by pulseTransition.animateFloat(
        initialValue = 0.0f,
        targetValue = 1.0f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 2_200, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Restart,
        ),
        label = "pulse",
    )

    val bgBrush = Brush.linearGradient(
        colors = if (isRunning) {
            listOf(
                MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.72f),
                MaterialTheme.colorScheme.surfaceContainer,
            )
        } else {
            listOf(
                MaterialTheme.colorScheme.surfaceContainerHigh,
                MaterialTheme.colorScheme.surfaceContainer,
            )
        }
    )

    Surface(
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(
            width = 1.dp,
            color = if (isRunning) accent.copy(alpha = 0.55f) else MaterialTheme.colorScheme.outlineVariant,
        ),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Box(
            modifier = Modifier
                .background(bgBrush)
                .padding(20.dp),
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column(
                        modifier = Modifier.weight(1f),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(9.dp)
                                    .clip(CircleShape)
                                    .background(accent),
                            )
                            Text(
                                text = when (vpnStatus.state) {
                                    TunnelState.RUNNING -> "TUNNEL ACTIVE"
                                    TunnelState.STARTING -> "ESTABLISHING TUN"
                                    TunnelState.ERROR -> "TUNNEL ERROR"
                                    TunnelState.STOPPED -> "PROTECTION PAUSED"
                                },
                                style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.SemiBold),
                                color = accent,
                            )
                        }
                        Text(
                            text = when (vpnStatus.state) {
                                TunnelState.RUNNING -> "Firewall Protecting"
                                TunnelState.STARTING -> "Starting VPN..."
                                TunnelState.ERROR -> "Attention Required"
                                TunnelState.STOPPED -> "Firewall Inactive"
                            },
                            style = MaterialTheme.typography.headlineMedium,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                        Text(
                            text = when {
                                isRunning && !vpnStatus.routingSummary.isNullOrBlank() ->
                                    "${vpnStatus.routingSummary}\nUptime ${vpnStatus.startedAtMs?.let { formatUptime(it, nowMs) } ?: "00:00"} · ${vpnStatus.cachedDomains} DNS hosts cached"
                                isRunning && vpnStatus.startedAtMs != null ->
                                    "Uptime ${formatUptime(vpnStatus.startedAtMs, nowMs)} · ${vpnStatus.cachedDomains} DNS hosts cached"
                                vpnStatus.lastError != null -> vpnStatus.lastError
                                else -> "Tap below to accept VPN consent and route traffic through the local filter."
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = if (vpnStatus.lastError != null) semantic.block else MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }

                    Spacer(Modifier.width(12.dp))

                    // Pulsing radar shield icon button
                    Box(
                        modifier = Modifier
                            .size(76.dp)
                            .clip(CircleShape)
                            .clickable(onClick = onToggleVpn)
                            .testTag("vpn_shield_toggle"),
                        contentAlignment = Alignment.Center,
                    ) {
                        Canvas(modifier = Modifier.fillMaxSize()) {
                            val center = this.center
                            val baseRadius = size.minDimension * 0.34f
                            if (isRunning) {
                                drawCircle(
                                    color = accent.copy(alpha = (1f - pulse) * 0.45f),
                                    radius = baseRadius + (size.minDimension * 0.16f * pulse),
                                    center = center,
                                    style = Stroke(width = 3f),
                                )
                            }
                            drawCircle(
                                color = accent.copy(alpha = if (isRunning) 0.22f else 0.10f),
                                radius = baseRadius * 1.15f,
                                center = center,
                            )
                        }
                        Box(
                            modifier = Modifier
                                .size(52.dp)
                                .clip(CircleShape)
                                .background(
                                    if (isRunning) accent else MaterialTheme.colorScheme.surfaceContainerHighest
                                ),
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(
                                imageVector = Icons.Outlined.PowerSettingsNew,
                                contentDescription = if (isRunning) "Stop firewall VPN" else "Start firewall VPN",
                                tint = if (isRunning) MaterialTheme.colorScheme.onPrimary else MaterialTheme.colorScheme.onSurface,
                                modifier = Modifier.size(26.dp),
                            )
                        }
                    }
                }

                Button(
                    onClick = onToggleVpn,
                    enabled = !isStarting,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                        .testTag("vpn_primary_button"),
                    shape = RoundedCornerShape(14.dp),
                    colors = if (isRunning) {
                        ButtonDefaults.buttonColors(
                            containerColor = semantic.blockContainer,
                            contentColor = semantic.block,
                        )
                    } else {
                        ButtonDefaults.buttonColors(
                            containerColor = MaterialTheme.colorScheme.primary,
                            contentColor = MaterialTheme.colorScheme.onPrimary,
                        )
                    },
                ) {
                    Text(
                        text = when (vpnStatus.state) {
                            TunnelState.RUNNING -> "Stop Firewall Tunnel"
                            TunnelState.STARTING -> "Preparing Local TUN..."
                            TunnelState.ERROR -> "Retry Firewall Tunnel"
                            TunnelState.STOPPED -> "Start Local Firewall"
                        },
                        style = MaterialTheme.typography.labelLarge,
                    )
                }
            }
        }
    }
}

@Composable
private fun RecentDecisionRow(
    log: ConnectionLogEntity,
    onClick: () -> Unit,
) {
    val action = runCatching { RuleAction.valueOf(log.action) }.getOrDefault(RuleAction.ALLOW)
    val destination = log.domain.ifBlank { log.destinationIp.ifBlank { "unknown" } }

    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .clickable(onClick = onClick),
        color = MaterialTheme.colorScheme.surfaceContainer,
        shape = RoundedCornerShape(14.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    text = log.appLabel.ifBlank { log.packageName },
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = "$destination · ${log.protocol}:${log.port}",
                    style = MonoDataStyle,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Column(horizontalAlignment = Alignment.End, verticalArrangement = Arrangement.spacedBy(4.dp)) {
                ActionPill(action = action)
                Text(
                    text = formatLogTime(log.timestampMs),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}
