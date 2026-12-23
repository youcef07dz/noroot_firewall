package com.example.ui.sheets

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExposedDropdownMenuBox
import androidx.compose.material3.ExposedDropdownMenuDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.MenuAnchorType
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.example.data.apps.InstalledAppInfo
import com.example.engine.DomainMatcher
import com.example.engine.FirewallProtocol
import com.example.engine.FirewallRule
import com.example.engine.IpCidrMatcher
import com.example.engine.MatchDecision
import com.example.engine.PacketContext
import com.example.engine.RuleAction
import com.example.engine.RuleTargetType
import com.example.engine.ValidationResult
import com.example.ui.components.ActionPill
import com.example.ui.theme.MonoDataStyle
import com.example.ui.theme.NetShieldColors

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun RuleEditorSheet(
    initialRule: FirewallRule?,
    installedApps: List<InstalledAppInfo>,
    onDismiss: () -> Unit,
    onSave: (FirewallRule) -> Unit,
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var name by remember(initialRule) { mutableStateOf(initialRule?.name.orEmpty()) }
    var targetType by remember(initialRule) { mutableStateOf(initialRule?.targetType ?: RuleTargetType.DOMAIN) }
    var targetValue by remember(initialRule) { mutableStateOf(initialRule?.targetValue.orEmpty()) }
    var action by remember(initialRule) { mutableStateOf(initialRule?.action ?: RuleAction.BLOCK) }
    var enabled by remember(initialRule) { mutableStateOf(initialRule?.enabled ?: true) }
    var scopedPkg by remember(initialRule) { mutableStateOf(initialRule?.packageName.orEmpty()) }
    var portText by remember(initialRule) { mutableStateOf(initialRule?.port?.toString().orEmpty()) }
    var protocol by remember(initialRule) { mutableStateOf(initialRule?.protocol ?: FirewallProtocol.ANY) }
    var notes by remember(initialRule) { mutableStateOf(initialRule?.notes.orEmpty()) }
    var appMenuExpanded by remember { mutableStateOf(false) }

    val targetValidation: ValidationResult = remember(targetType, targetValue) {
        when (targetType) {
            RuleTargetType.IP -> IpCidrMatcher.validateIp(targetValue)
            RuleTargetType.CIDR -> IpCidrMatcher.validateCidr(targetValue)
            RuleTargetType.DOMAIN -> DomainMatcher.validateDomainRule(targetValue)
            RuleTargetType.APP -> {
                if (targetValue.trim().isEmpty()) ValidationResult.Invalid("Select or enter a package name")
                else ValidationResult.Valid
            }
        }
    }

    val parsedPort = portText.trim().takeIf { it.isNotEmpty() }?.toIntOrNull()
    val portError = if (portText.isNotBlank() && (parsedPort == null || parsedPort !in 1..65535)) {
        "Port must be between 1 and 65535"
    } else null

    val canSave = targetValidation.isValid && portError == null

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                text = if (initialRule == null) "New Firewall Rule" else "Edit Firewall Rule",
                style = MaterialTheme.typography.headlineSmall,
                color = MaterialTheme.colorScheme.onSurface,
            )

            // Action segmented toggle
            SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                SegmentedButton(
                    selected = action == RuleAction.BLOCK,
                    onClick = { action = RuleAction.BLOCK },
                    shape = SegmentedButtonDefaults.itemShape(index = 0, count = 2),
                ) { Text("Block") }
                SegmentedButton(
                    selected = action == RuleAction.ALLOW,
                    onClick = { action = RuleAction.ALLOW },
                    shape = SegmentedButtonDefaults.itemShape(index = 1, count = 2),
                ) { Text("Allow") }
            }

            // Target type chips
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                RuleTargetType.entries.forEach { type ->
                    FilterChip(
                        selected = targetType == type,
                        onClick = { targetType = type },
                        label = { Text(type.name) },
                    )
                }
            }

            // Target value input (with app picker for APP rules)
            if (targetType == RuleTargetType.APP && installedApps.isNotEmpty()) {
                ExposedDropdownMenuBox(
                    expanded = appMenuExpanded,
                    onExpandedChange = { appMenuExpanded = it },
                ) {
                    OutlinedTextField(
                        value = targetValue,
                        onValueChange = { targetValue = it },
                        label = { Text("Package name") },
                        placeholder = { Text("com.example.app") },
                        isError = !targetValidation.isValid && targetValue.isNotEmpty(),
                        supportingText = {
                            if (!targetValidation.isValid && targetValue.isNotEmpty()) {
                                Text((targetValidation as ValidationResult.Invalid).message)
                            }
                        },
                        trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(expanded = appMenuExpanded) },
                        singleLine = true,
                        modifier = Modifier
                            .fillMaxWidth()
                            .menuAnchor(MenuAnchorType.PrimaryEditable),
                    )
                    ExposedDropdownMenu(
                        expanded = appMenuExpanded,
                        onDismissRequest = { appMenuExpanded = false },
                    ) {
                        installedApps.take(40).forEach { app ->
                            DropdownMenuItem(
                                text = { Text("${app.label} (${app.packageName})") },
                                onClick = {
                                    targetValue = app.packageName
                                    if (name.isBlank()) name = "${action.name.lowercase().replaceFirstChar { it.uppercase() }} ${app.label}"
                                    appMenuExpanded = false
                                },
                            )
                        }
                    }
                }
            } else {
                val hint = when (targetType) {
                    RuleTargetType.IP -> "1.1.1.1 or 2001:db8::1"
                    RuleTargetType.CIDR -> "10.0.0.0/8 or 2001:db8::/32"
                    RuleTargetType.DOMAIN -> "example.com, *.ads.com, or .tracker.net"
                    RuleTargetType.APP -> "com.example.app"
                }
                val helper = when (targetType) {
                    RuleTargetType.DOMAIN -> "*.sub.com matches subdomains only; .example.com matches apex + subdomains"
                    RuleTargetType.CIDR -> "Supports IPv4 /0–/32 and IPv6 /0–/128"
                    RuleTargetType.IP -> "Exact IPv4 or IPv6 destination address"
                    RuleTargetType.APP -> "Android package name"
                }
                OutlinedTextField(
                    value = targetValue,
                    onValueChange = { targetValue = it },
                    label = { Text("Target ${targetType.name}") },
                    placeholder = { Text(hint) },
                    isError = !targetValidation.isValid && targetValue.isNotEmpty(),
                    supportingText = {
                        Text(
                            if (!targetValidation.isValid && targetValue.isNotEmpty()) {
                                (targetValidation as ValidationResult.Invalid).message
                            } else helper
                        )
                    },
                    textStyle = MonoDataStyle,
                    singleLine = true,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("rule_target_input"),
                )
            }

            OutlinedTextField(
                value = name,
                onValueChange = { name = it },
                label = { Text("Rule Name (optional)") },
                placeholder = { Text("e.g. Block Analytics Subdomains") },
                singleLine = true,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("rule_name_input"),
            )

            // Optional constraints: Port + Protocol
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                OutlinedTextField(
                    value = portText,
                    onValueChange = { if (it.length <= 5) portText = it.filter { ch -> ch.isDigit() } },
                    label = { Text("Port (opt)") },
                    placeholder = { Text("443") },
                    isError = portError != null,
                    supportingText = portError?.let { msg -> { Text(msg) } },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                )
                OutlinedTextField(
                    value = scopedPkg,
                    onValueChange = { scopedPkg = it },
                    label = { Text("App Scope (opt)") },
                    placeholder = { Text("Any app") },
                    enabled = targetType != RuleTargetType.APP,
                    singleLine = true,
                    modifier = Modifier.weight(1.4f),
                )
            }

            // Protocol chips
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                listOf(
                    FirewallProtocol.ANY,
                    FirewallProtocol.TCP,
                    FirewallProtocol.UDP,
                    FirewallProtocol.DNS,
                ).forEach { proto ->
                    FilterChip(
                        selected = protocol == proto,
                        onClick = { protocol = proto },
                        label = { Text(proto.name) },
                    )
                }
            }

            OutlinedTextField(
                value = notes,
                onValueChange = { notes = it },
                label = { Text("Notes (optional)") },
                maxLines = 2,
                modifier = Modifier.fillMaxWidth(),
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("Rule enabled", style = MaterialTheme.typography.bodyLarge)
                Switch(checked = enabled, onCheckedChange = { enabled = it })
            }

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 6.dp, bottom = 24.dp),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                OutlinedButton(
                    onClick = onDismiss,
                    modifier = Modifier
                        .weight(1f)
                        .height(48.dp),
                ) { Text("Cancel") }
                Button(
                    onClick = {
                        val finalName = name.trim().ifEmpty {
                            "${action.name.lowercase().replaceFirstChar { it.uppercase() }} ${targetValue.trim()}"
                        }
                        onSave(
                            FirewallRule(
                                id = initialRule?.id ?: 0L,
                                name = finalName,
                                targetType = targetType,
                                targetValue = targetValue.trim(),
                                action = action,
                                enabled = enabled,
                                priority = initialRule?.priority ?: 0,
                                packageName = if (targetType == RuleTargetType.APP) null else scopedPkg.trim().ifEmpty { null },
                                port = parsedPort,
                                protocol = protocol,
                                notes = notes.trim(),
                            )
                        )
                    },
                    enabled = canSave,
                    modifier = Modifier
                        .weight(1f)
                        .height(48.dp)
                        .testTag("save_rule_button"),
                ) { Text("Save Rule") }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun RuleTesterSheet(
    onDismiss: () -> Unit,
    onEvaluate: (PacketContext, Boolean) -> MatchDecision,
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var packageName by remember { mutableStateOf("com.example.browser") }
    var destinationIp by remember { mutableStateOf("192.168.1.42") }
    var domain by remember { mutableStateOf("ads.doubleclick.net") }
    var portText by remember { mutableStateOf("443") }
    var protocol by remember { mutableStateOf(FirewallProtocol.TCP) }
    var logResult by remember { mutableStateOf(true) }
    var result by remember { mutableStateOf<MatchDecision?>(null) }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                text = "Interactive Rule Tester",
                style = MaterialTheme.typography.headlineSmall,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Text(
                text = "Simulate a packet against your live Room ruleset to verify IP/CIDR/domain precedence before toggling the VPN.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )

            OutlinedTextField(
                value = packageName,
                onValueChange = { packageName = it },
                label = { Text("App package name") },
                singleLine = true,
                textStyle = MonoDataStyle,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = domain,
                onValueChange = { domain = it },
                label = { Text("Domain (DNS or resolved host)") },
                singleLine = true,
                textStyle = MonoDataStyle,
                modifier = Modifier.fillMaxWidth(),
            )
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedTextField(
                    value = destinationIp,
                    onValueChange = { destinationIp = it },
                    label = { Text("Destination IP") },
                    singleLine = true,
                    textStyle = MonoDataStyle,
                    modifier = Modifier.weight(1.6f),
                )
                OutlinedTextField(
                    value = portText,
                    onValueChange = { portText = it.filter { ch -> ch.isDigit() }.take(5) },
                    label = { Text("Port") },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    singleLine = true,
                    modifier = Modifier.weight(0.8f),
                )
            }

            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                listOf(FirewallProtocol.TCP, FirewallProtocol.UDP, FirewallProtocol.DNS).forEach { proto ->
                    FilterChip(
                        selected = protocol == proto,
                        onClick = { protocol = proto },
                        label = { Text(proto.name) },
                    )
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("Record decision in Room logs", style = MaterialTheme.typography.bodyMedium)
                Switch(checked = logResult, onCheckedChange = { logResult = it })
            }

            Button(
                onClick = {
                    val packet = PacketContext(
                        packageName = packageName.trim().ifEmpty { null },
                        appLabel = packageName.trim().substringAfterLast('.').ifEmpty { "Test App" },
                        uid = 10999,
                        destinationIp = destinationIp.trim().ifEmpty { null },
                        domain = domain.trim().ifEmpty { null },
                        port = portText.toIntOrNull() ?: 443,
                        protocol = protocol,
                    )
                    result = onEvaluate(packet, logResult)
                },
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp)
                    .testTag("run_rule_test_button"),
            ) {
                Text("Evaluate Packet")
            }

            result?.let { decision ->
                val colors = NetShieldColors.current
                val accent = if (decision.action == RuleAction.ALLOW) colors.allow else colors.block
                Surface(
                    color = if (decision.action == RuleAction.ALLOW) colors.allowContainer else colors.blockContainer,
                    shape = RoundedCornerShape(14.dp),
                    border = BorderStroke(1.dp, accent.copy(alpha = 0.4f)),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            ActionPill(action = decision.action)
                            Spacer(Modifier.width(2.dp))
                            Text(
                                text = decision.matchedRuleName ?: "Fallback Default Policy",
                                style = MaterialTheme.typography.titleSmall,
                                color = MaterialTheme.colorScheme.onSurface,
                            )
                        }
                        Text(
                            text = decision.reason,
                            style = MonoDataStyle,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }

            Spacer(Modifier.height(20.dp))
        }
    }
}
