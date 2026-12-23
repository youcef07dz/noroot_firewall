package com.example.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.ArrowDownward
import androidx.compose.material.icons.outlined.ArrowUpward
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.Edit
import androidx.compose.material.icons.outlined.PlayArrow
import androidx.compose.material.icons.outlined.Rule
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.db.FirewallRuleEntity
import com.example.engine.DefaultPolicy
import com.example.engine.FirewallProtocol
import com.example.engine.RuleAction
import com.example.engine.RuleTargetType
import com.example.ui.components.ActionPill
import com.example.ui.components.EmptyStatePanel
import com.example.ui.components.TargetTypeBadge
import com.example.ui.theme.MonoDataStyle
import com.example.ui.theme.NetShieldColors

@Composable
fun RulesScreen(
    rules: List<FirewallRuleEntity>,
    defaultPolicy: DefaultPolicy,
    typeFilter: RuleTargetType?,
    onTypeFilterChange: (RuleTargetType?) -> Unit,
    onAddRule: () -> Unit,
    onEditRule: (FirewallRuleEntity) -> Unit,
    onToggleEnabled: (Long, Boolean) -> Unit,
    onMoveUp: (Long) -> Unit,
    onMoveDown: (Long) -> Unit,
    onDeleteRule: (FirewallRuleEntity) -> Unit,
    onLoadStarterRules: () -> Unit,
    onOpenRuleTester: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val semantic = NetShieldColors.current
    val visibleRules = remember(rules, typeFilter) {
        if (typeFilter == null) rules
        else rules.filter { it.targetType == typeFilter.name }
    }

    Box(modifier = modifier.fillMaxSize()) {
        Column(modifier = Modifier.fillMaxSize()) {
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
                        text = "Rules",
                        style = MaterialTheme.typography.headlineMedium,
                        color = MaterialTheme.colorScheme.onBackground,
                    )
                    Text(
                        text = "Top-to-bottom precedence · First match wins",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                TextButton(
                    onClick = onOpenRuleTester,
                    modifier = Modifier.testTag("rules_test_button"),
                ) {
                    Icon(
                        imageVector = Icons.Outlined.PlayArrow,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp),
                    )
                    Spacer(Modifier.size(4.dp))
                    Text("Test")
                }
            }

            // Target type filter chips
            LazyRow(
                contentPadding = PaddingValues(horizontal = 16.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                item {
                    FilterChip(
                        selected = typeFilter == null,
                        onClick = { onTypeFilterChange(null) },
                        label = { Text("All (${rules.size})") },
                    )
                }
                itemsIndexed(RuleTargetType.entries) { _, type ->
                    val count = rules.count { it.targetType == type.name }
                    FilterChip(
                        selected = typeFilter == type,
                        onClick = { onTypeFilterChange(type) },
                        label = { Text("${type.name} ($count)") },
                    )
                }
            }

            Spacer(Modifier.height(8.dp))

            // Default fallback indicator
            Surface(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp),
                color = MaterialTheme.colorScheme.surfaceContainer,
                shape = RoundedCornerShape(12.dp),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 9.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = "Unmatched fallback policy",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Text(
                        text = if (defaultPolicy == DefaultPolicy.ALLOW_BY_DEFAULT) "ALLOW DEFAULT" else "BLOCK DEFAULT",
                        style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.SemiBold),
                        color = if (defaultPolicy == DefaultPolicy.ALLOW_BY_DEFAULT) semantic.allow else semantic.block,
                    )
                }
            }

            Spacer(Modifier.height(8.dp))

            if (visibleRules.isEmpty()) {
                EmptyStatePanel(
                    icon = Icons.Outlined.Rule,
                    title = if (rules.isEmpty()) "No firewall rules yet" else "No ${typeFilter?.name} rules",
                    body = if (rules.isEmpty()) {
                        "Create IP, CIDR, domain, or app rules — or load a starter set you can customize."
                    } else {
                        "Tap + to add a new rule for this target type."
                    },
                    actionLabel = if (rules.isEmpty()) "Load Starter Rules" else null,
                    onAction = if (rules.isEmpty()) onLoadStarterRules else null,
                )
            } else {
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 4.dp, bottom = 92.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    itemsIndexed(visibleRules, key = { _, entity -> entity.id }) { index, rule ->
                        RuleCard(
                            rule = rule,
                            displayPriority = rules.indexOfFirst { it.id == rule.id } + 1,
                            canMoveUp = typeFilter == null && index > 0,
                            canMoveDown = typeFilter == null && index < visibleRules.lastIndex,
                            onMoveUp = { onMoveUp(rule.id) },
                            onMoveDown = { onMoveDown(rule.id) },
                            onToggleEnabled = { onToggleEnabled(rule.id, it) },
                            onEdit = { onEditRule(rule) },
                            onDelete = { onDeleteRule(rule) },
                        )
                    }
                }
            }
        }

        FloatingActionButton(
            onClick = onAddRule,
            containerColor = MaterialTheme.colorScheme.primary,
            contentColor = MaterialTheme.colorScheme.onPrimary,
            modifier = Modifier
                .align(Alignment.BottomEnd)
                .padding(16.dp)
                .testTag("add_rule_fab"),
        ) {
            Icon(Icons.Outlined.Add, contentDescription = "Add firewall rule")
        }
    }
}

@Composable
private fun RuleCard(
    rule: FirewallRuleEntity,
    displayPriority: Int,
    canMoveUp: Boolean,
    canMoveDown: Boolean,
    onMoveUp: () -> Unit,
    onMoveDown: () -> Unit,
    onToggleEnabled: (Boolean) -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit,
) {
    val targetType = runCatching { RuleTargetType.valueOf(rule.targetType) }.getOrDefault(RuleTargetType.IP)
    val action = runCatching { RuleAction.valueOf(rule.action) }.getOrDefault(RuleAction.BLOCK)
    val protocol = runCatching { FirewallProtocol.valueOf(rule.protocol) }.getOrDefault(FirewallProtocol.ANY)

    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .alpha(if (rule.enabled) 1f else 0.58f),
        color = MaterialTheme.colorScheme.surfaceContainer,
        shape = RoundedCornerShape(16.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Column(
            modifier = Modifier.padding(start = 14.dp, end = 8.dp, top = 12.dp, bottom = 6.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(7.dp))
                        .background(MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.7f))
                        .padding(horizontal = 7.dp, vertical = 3.dp),
                ) {
                    Text(
                        text = "#$displayPriority",
                        style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.Bold),
                        color = MaterialTheme.colorScheme.primary,
                    )
                }
                TargetTypeBadge(type = targetType)
                ActionPill(action = action)
                Spacer(Modifier.weight(1f))
                Switch(
                    checked = rule.enabled,
                    onCheckedChange = onToggleEnabled,
                    modifier = Modifier.testTag("rule_toggle_${rule.id}"),
                )
            }

            Column(verticalArrangement = Arrangement.spacedBy(2.dp), modifier = Modifier.padding(end = 6.dp)) {
                Text(
                    text = rule.name,
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = rule.targetValue,
                    style = MonoDataStyle,
                    color = MaterialTheme.colorScheme.primary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                val extras = buildList {
                    rule.packageName?.takeIf { it.isNotBlank() }?.let { add("app: $it") }
                    if (rule.port != null && rule.port > 0) add("port: ${rule.port}")
                    if (protocol != FirewallProtocol.ANY) add("proto: ${protocol.name}")
                }
                if (extras.isNotEmpty()) {
                    Text(
                        text = extras.joinToString(" · "),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }

            // Actions row (all IconButtons preserve full 48.dp touch targets!)
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row {
                    IconButton(
                        onClick = onMoveUp,
                        enabled = canMoveUp,
                        modifier = Modifier.testTag("rule_up_${rule.id}"),
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.ArrowUpward,
                            contentDescription = "Increase priority of ${rule.name}",
                            modifier = Modifier.size(19.dp),
                        )
                    }
                    IconButton(
                        onClick = onMoveDown,
                        enabled = canMoveDown,
                        modifier = Modifier.testTag("rule_down_${rule.id}"),
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.ArrowDownward,
                            contentDescription = "Decrease priority of ${rule.name}",
                            modifier = Modifier.size(19.dp),
                        )
                    }
                }
                Row {
                    IconButton(
                        onClick = onEdit,
                        modifier = Modifier.testTag("rule_edit_${rule.id}"),
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.Edit,
                            contentDescription = "Edit ${rule.name}",
                            modifier = Modifier.size(19.dp),
                        )
                    }
                    IconButton(
                        onClick = onDelete,
                        modifier = Modifier.testTag("rule_delete_${rule.id}"),
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.DeleteOutline,
                            contentDescription = "Delete ${rule.name}",
                            tint = NetShieldColors.current.block,
                            modifier = Modifier.size(19.dp),
                        )
                    }
                }
            }
        }
    }
}
