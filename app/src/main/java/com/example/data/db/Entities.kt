package com.example.data.db

import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey
import com.example.engine.FirewallProtocol
import com.example.engine.FirewallRule
import com.example.engine.RuleAction
import com.example.engine.RuleTargetType

/** Room entity storing user-configured firewall rules (including per-app rules). */
@Entity(
    tableName = "firewall_rules",
    indices = [
        Index(value = ["priority"]),
        Index(value = ["enabled"]),
        Index(value = ["targetType", "targetValue"]),
    ],
)
data class FirewallRuleEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val name: String,
    val targetType: String,
    val targetValue: String,
    val action: String,
    val enabled: Boolean = true,
    val priority: Int = 0,
    val packageName: String? = null,
    val port: Int? = null,
    val protocol: String = FirewallProtocol.ANY.name,
    val notes: String = "",
    val createdAtMs: Long = System.currentTimeMillis(),
    val updatedAtMs: Long = System.currentTimeMillis(),
) {
    fun toEngineRule(): FirewallRule = FirewallRule(
        id = id,
        name = name,
        targetType = runCatching { RuleTargetType.valueOf(targetType) }.getOrDefault(RuleTargetType.IP),
        targetValue = targetValue,
        action = runCatching { RuleAction.valueOf(action) }.getOrDefault(RuleAction.BLOCK),
        enabled = enabled,
        priority = priority,
        packageName = packageName,
        port = port,
        protocol = runCatching { FirewallProtocol.valueOf(protocol) }.getOrDefault(FirewallProtocol.ANY),
        notes = notes,
    )

    companion object {
        fun fromEngineRule(rule: FirewallRule, nowMs: Long = System.currentTimeMillis()): FirewallRuleEntity =
            FirewallRuleEntity(
                id = rule.id,
                name = rule.name.trim(),
                targetType = rule.targetType.name,
                targetValue = rule.targetValue.trim(),
                action = rule.action.name,
                enabled = rule.enabled,
                priority = rule.priority,
                packageName = rule.packageName?.trim()?.takeIf { it.isNotEmpty() },
                port = rule.port?.takeIf { it in 1..65535 },
                protocol = rule.protocol.name,
                notes = rule.notes.trim(),
                updatedAtMs = nowMs,
            )
    }
}

/**
 * Room entity storing individual connection / DNS decisions produced by the firewall.
 * Indexed on common filter columns to keep log search and rotation queries fast.
 */
@Entity(
    tableName = "connection_logs",
    indices = [
        Index(value = ["timestampMs"]),
        Index(value = ["action"]),
        Index(value = ["packageName"]),
        Index(value = ["destinationIp"]),
        Index(value = ["domain"]),
    ],
)
data class ConnectionLogEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val timestampMs: Long,
    val packageName: String,
    val appLabel: String,
    val uid: Int,
    val destinationIp: String,
    val domain: String,
    val port: Int,
    val protocol: String,
    val action: String,
    val matchedRuleId: Long?,
    val matchedRuleName: String?,
    val reason: String,
)
