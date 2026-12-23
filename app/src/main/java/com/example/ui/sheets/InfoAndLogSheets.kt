package com.example.ui.sheets

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExposedDropdownMenuBox
import androidx.compose.material3.ExposedDropdownMenuDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.MenuAnchorType
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Slider
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.example.data.db.ConnectionLogEntity
import com.example.data.prefs.FirewallSettings
import com.example.engine.IpCidrMatcher
import com.example.engine.RuleAction
import com.example.engine.RuleTargetType
import com.example.ui.components.ActionPill
import com.example.ui.components.formatLogDateTime
import com.example.ui.theme.MonoDataStyle
import com.example.ui.theme.NetShieldColors
import kotlin.math.roundToInt

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun LogDetailSheet(
    log: ConnectionLogEntity,
    onDismiss: () -> Unit,
    onQuickBlock: (RuleTargetType, String, String) -> Unit,
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val action = runCatching { RuleAction.valueOf(log.action) }.getOrDefault(RuleAction.ALLOW)

    ModalBottomSheet(onDismissRequest = onDismiss, sheetState = sheetState) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "Decision Details",
                    style = MaterialTheme.typography.headlineSmall,
                )
                ActionPill(action = action)
            }

            DetailRow("Application", log.appLabel)
            DetailRow("Package", log.packageName, mono = true)
            DetailRow("UID", if (log.uid >= 0) log.uid.toString() else "Unknown", mono = true)
            DetailRow("Domain", log.domain.ifBlank { "— (no DNS match cached)" }, mono = true)
            DetailRow("Destination IP", log.destinationIp.ifBlank { "—" }, mono = true)
            DetailRow("Port / Protocol", "${log.port} / ${log.protocol}", mono = true)
            DetailRow("Matched Rule", log.matchedRuleName ?: "Default Fallback Policy")
            DetailRow("Reason", log.reason)
            DetailRow("Timestamp", formatLogDateTime(log.timestampMs), mono = true)

            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            Text(
                text = "Quick Block Rules",
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (log.domain.isNotBlank()) {
                    OutlinedButton(
                        onClick = {
                            onQuickBlock(RuleTargetType.DOMAIN, log.domain, log.domain)
                            onDismiss()
                        },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(48.dp),
                    ) { Text("Block Domain: ${log.domain}") }
                }
                if (log.destinationIp.isNotBlank()) {
                    OutlinedButton(
                        onClick = {
                            onQuickBlock(RuleTargetType.IP, log.destinationIp, log.destinationIp)
                            onDismiss()
                        },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(48.dp),
                    ) { Text("Block IP: ${log.destinationIp}") }
                }
                if (log.packageName.isNotBlank() && log.packageName != "unknown") {
                    OutlinedButton(
                        onClick = {
                            onQuickBlock(RuleTargetType.APP, log.packageName, log.appLabel)
                            onDismiss()
                        },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(48.dp),
                    ) { Text("Block App: ${log.appLabel}") }
                }
            }
            Spacer(Modifier.height(20.dp))
        }
    }
}

@Composable
private fun DetailRow(label: String, value: String, mono: Boolean = false) {
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Text(
            text = value,
            style = if (mono) MonoDataStyle else MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurface,
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun LogFilterSheet(
    loggedPackages: List<String>,
    selectedPackage: String?,
    domainFilter: String,
    ipFilter: String,
    onApply: (String?, String, String) -> Unit,
    onReset: () -> Unit,
    onDismiss: () -> Unit,
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var pkg by remember(selectedPackage) { mutableStateOf(selectedPackage.orEmpty()) }
    var domain by remember(domainFilter) { mutableStateOf(domainFilter) }
    var ip by remember(ipFilter) { mutableStateOf(ipFilter) }
    var expanded by remember { mutableStateOf(false) }

    ModalBottomSheet(onDismissRequest = onDismiss, sheetState = sheetState) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text("Filter Connection Logs", style = MaterialTheme.typography.headlineSmall)

            ExposedDropdownMenuBox(
                expanded = expanded,
                onExpandedChange = { expanded = it },
            ) {
                OutlinedTextField(
                    value = pkg,
                    onValueChange = { pkg = it },
                    label = { Text("App package") },
                    placeholder = { Text("All apps") },
                    trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(expanded = expanded) },
                    singleLine = true,
                    modifier = Modifier
                        .fillMaxWidth()
                        .menuAnchor(MenuAnchorType.PrimaryEditable),
                )
                ExposedDropdownMenu(
                    expanded = expanded,
                    onDismissRequest = { expanded = false },
                ) {
                    DropdownMenuItem(
                        text = { Text("All apps") },
                        onClick = {
                            pkg = ""
                            expanded = false
                        },
                    )
                    loggedPackages.forEach { p ->
                        DropdownMenuItem(
                            text = { Text(p, style = MonoDataStyle) },
                            onClick = {
                                pkg = p
                                expanded = false
                            },
                        )
                    }
                }
            }

            OutlinedTextField(
                value = domain,
                onValueChange = { domain = it },
                label = { Text("Domain contains") },
                placeholder = { Text("e.g. doubleclick") },
                textStyle = MonoDataStyle,
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )

            OutlinedTextField(
                value = ip,
                onValueChange = { ip = it },
                label = { Text("IP contains") },
                placeholder = { Text("e.g. 192.168.") },
                textStyle = MonoDataStyle,
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 6.dp, bottom = 22.dp),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                OutlinedButton(
                    onClick = {
                        onReset()
                        onDismiss()
                    },
                    modifier = Modifier
                        .weight(1f)
                        .height(48.dp),
                ) { Text("Reset") }
                Button(
                    onClick = {
                        onApply(pkg.trim().ifEmpty { null }, domain.trim(), ip.trim())
                        onDismiss()
                    },
                    modifier = Modifier
                        .weight(1f)
                        .height(48.dp),
                ) { Text("Apply") }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsSheet(
    settings: FirewallSettings,
    totalLogCount: Int,
    onUpdateMaxEntries: (Int) -> Unit,
    onUpdateMaxAgeDays: (Int) -> Unit,
    onUpdateDnsBlocking: (Boolean) -> Unit,
    onUpdateIpv6Capture: (Boolean) -> Unit,
    onUpdateLogAllowed: (Boolean) -> Unit,
    onUpdateUpstreamDns: (String) -> Unit,
    onRotateNow: () -> Unit,
    onDismiss: () -> Unit,
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var maxEntriesSlider by remember(settings.maxLogEntries) { mutableFloatStateOf(settings.maxLogEntries.toFloat()) }
    var maxAgeSlider by remember(settings.maxLogAgeDays) { mutableFloatStateOf(settings.maxLogAgeDays.toFloat()) }
    var upstreamDns by remember(settings.upstreamDnsIp) { mutableStateOf(settings.upstreamDnsIp) }
    val dnsValid = remember(upstreamDns) { IpCidrMatcher.validateIp(upstreamDns) }

    ModalBottomSheet(onDismissRequest = onDismiss, sheetState = sheetState) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text("Firewall Settings", style = MaterialTheme.typography.headlineSmall)

            SwitchSettingRow(
                title = "DNS domain blocking",
                subtitle = "Reply immediately with DNS REFUSED when a domain rule blocks a query",
                checked = settings.dnsBlockingEnabled,
                onCheckedChange = onUpdateDnsBlocking,
            )
            SwitchSettingRow(
                title = "Capture IPv6 route (::/0)",
                subtitle = "Routes IPv6 traffic through TUN for inspection (reconnect VPN to apply)",
                checked = settings.ipv6CaptureEnabled,
                onCheckedChange = onUpdateIpv6Capture,
            )
            SwitchSettingRow(
                title = "Log allowed connections",
                subtitle = "Turn off to keep only blocked decisions and cut SQLite writes",
                checked = settings.logAllowedConnections,
                onCheckedChange = onUpdateLogAllowed,
            )

            OutlinedTextField(
                value = upstreamDns,
                onValueChange = {
                    upstreamDns = it
                    if (IpCidrMatcher.validateIp(it).isValid) {
                        onUpdateUpstreamDns(it.trim())
                    }
                },
                label = { Text("Upstream DNS IP (protected socket)") },
                isError = !dnsValid.isValid,
                supportingText = {
                    Text(
                        if (!dnsValid.isValid) "Enter a valid IPv4/IPv6 DNS server (e.g. 8.8.8.8 or 1.1.1.1)"
                        else "Used when forwarding allowed DNS queries out of the TUN"
                    )
                },
                textStyle = MonoDataStyle,
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )

            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            Text("Log Retention & Rotation", style = MaterialTheme.typography.titleMedium)

            Column {
                Text(
                    text = "Max stored entries: ${(maxEntriesSlider.roundToInt() / 100) * 100} (current: $totalLogCount)",
                    style = MaterialTheme.typography.bodyMedium,
                )
                Slider(
                    value = maxEntriesSlider,
                    onValueChange = { maxEntriesSlider = it },
                    onValueChangeFinished = {
                        onUpdateMaxEntries(((maxEntriesSlider.roundToInt() / 100) * 100).coerceAtLeast(200))
                    },
                    valueRange = 200f..25_000f,
                )
            }

            Column {
                Text(
                    text = "Max log age: ${maxAgeSlider.roundToInt()} days",
                    style = MaterialTheme.typography.bodyMedium,
                )
                Slider(
                    value = maxAgeSlider,
                    onValueChange = { maxAgeSlider = it },
                    onValueChangeFinished = { onUpdateMaxAgeDays(maxAgeSlider.roundToInt()) },
                    valueRange = 1f..90f,
                )
            }

            OutlinedButton(
                onClick = onRotateNow,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp),
            ) {
                Text("Rotate & Prune Logs Now")
            }

            Spacer(Modifier.height(16.dp))
        }
    }
}

@Composable
private fun SwitchSettingRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
            Text(title, style = MaterialTheme.typography.titleSmall)
            Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Switch(checked = checked, onCheckedChange = onCheckedChange)
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun LimitsAndArchitectureSheet(onDismiss: () -> Unit) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val items = listOf(
        "First-Start VPN Consent" to "Android requires calling VpnService.prepare(context) and having the user accept the system VPN dialog once. No root, Magisk, or privileged APIs are used.",
        "Single Active VPN Slot" to "Android permits only one active VpnService at a time. Enabling another VPN will invoke onRevoke() and stop NetShield.",
        "Traffic Visibility Boundary" to "Only packets routed into NetShield's local TUN (10.88.0.1/32, optional fd88::1/128) can be inspected. Work-profile traffic, tethered clients, or apps explicitly disallowed bypass the tunnel.",
        "Encrypted DNS (DoH / DoT)" to "DNS-over-HTTPS (port 443) and DNS-over-TLS (port 853) encrypt hostnames so UDP/53 inspection cannot read those queries. App, IP, and CIDR rules still apply.",
        "IPv6 & Fragmentation" to "IPv6 default route capture (::/0) is supported when enabled. Common extension headers are skipped, while fragmented IPv6 DNS packets are not reassembled in pure Kotlin.",
        "API 26–28 App Attribution" to "Android 10+ (API 29+) provides ConnectivityManager.getConnectionOwnerUid(). On API 26–28 there is no non-root per-packet UID API, so packets log as Unknown unless isolated via per-app routing.",
        "Kernel-Bypass Per-App Routing" to "To keep allowed apps (like YouTube) working with full TCP, HTTPS, QUIC/HTTP3, and IPv6 without a native lwIP/tun2socks binary, Block-by-Default mode uses addDisallowedApplication() so allowed apps bypass the TUN completely while blocked apps hit the sinkhole (receiving immediate DNS REFUSED and TCP RST+ACK). In Allow-by-Default mode, blocked apps enter the sinkhole via addAllowedApplication(); when zero apps are blocked, Split-DNS mode routes only 10.88.0.2/32 for domain filtering and logging.",
        "Local Log Rotation" to "Logs persist in Room and are pruned automatically by both max age (days) and max row count so storage never grows without bound.",
    )

    ModalBottomSheet(onDismissRequest = onDismiss, sheetState = sheetState) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Text("Architecture & No-Root Limits", style = MaterialTheme.typography.headlineSmall)
            Text(
                text = "NetShield stays honest about what Android's public VpnService API can and cannot enforce without root access.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )

            items.forEach { (title, body) ->
                Surface(
                    color = MaterialTheme.colorScheme.surfaceContainer,
                    shape = RoundedCornerShape(14.dp),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(3.dp),
                    ) {
                        Text(
                            text = title,
                            style = MaterialTheme.typography.titleSmall,
                            color = NetShieldColors.current.warning,
                        )
                        Text(
                            text = body,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }

            TextButton(
                onClick = onDismiss,
                modifier = Modifier
                    .align(Alignment.End)
                    .padding(bottom = 18.dp),
            ) {
                Text("Close")
            }
        }
    }
}
