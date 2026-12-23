package com.example.engine

import java.util.concurrent.atomic.AtomicReference

/**
 * Pure-Kotlin, thread-safe firewall rule evaluation engine.
 *
 * Precedence model (explicit and deterministic):
 * 1. Only `enabled == true` rules participate.
 * 2. Rules are sorted strictly by ascending `priority` (ties broken by ascending `id`).
 * 3. First matching rule wins (`ALLOW` or `BLOCK`).
 * 4. If a rule specifies optional `packageName`, `port`, or `protocol` (other than `ANY`),
 *    all specified constraints must match in addition to its primary target (`APP`/`IP`/`CIDR`/`DOMAIN`).
 * 5. If no rule matches, the configured [DefaultPolicy] (`ALLOW_BY_DEFAULT` or `BLOCK_BY_DEFAULT`) decides.
 *
 * Rules can be hot-swapped atomically via [update] without blocking the VPN packet thread.
 */
class RuleEngine(
    initialRules: List<FirewallRule> = emptyList(),
    initialDefaultPolicy: DefaultPolicy = DefaultPolicy.ALLOW_BY_DEFAULT,
    private val domainCache: DnsDomainCache? = null,
) {
    private data class Snapshot(
        val orderedEnabledRules: List<FirewallRule>,
        val defaultPolicy: DefaultPolicy,
    )

    private val snapshotRef = AtomicReference(
        Snapshot(
            orderedEnabledRules = sortEnabled(initialRules),
            defaultPolicy = initialDefaultPolicy,
        )
    )

    fun update(rules: List<FirewallRule>, defaultPolicy: DefaultPolicy) {
        snapshotRef.set(
            Snapshot(
                orderedEnabledRules = sortEnabled(rules),
                defaultPolicy = defaultPolicy,
            )
        )
    }

    fun updateDefaultPolicy(defaultPolicy: DefaultPolicy) {
        val current = snapshotRef.get()
        snapshotRef.set(current.copy(defaultPolicy = defaultPolicy))
    }

    fun currentDefaultPolicy(): DefaultPolicy = snapshotRef.get().defaultPolicy

    fun snapshotRules(): List<FirewallRule> = snapshotRef.get().orderedEnabledRules

    /**
     * Evaluates [packet] against the active ruleset.
     * If `packet.domain` is absent and a [domainCache] is attached, resolves the destination IP
     * from the cache so domain rules can match subsequent TCP/UDP connections.
     */
    fun evaluate(packet: PacketContext): MatchDecision {
        val snapshot = snapshotRef.get()
        val effectiveDomain = packet.domain?.takeIf { it.isNotBlank() }
            ?: domainCache?.lookup(packet.destinationIp)

        for (rule in snapshot.orderedEnabledRules) {
            if (matchesRule(rule, packet, effectiveDomain)) {
                return MatchDecision(
                    action = rule.action,
                    matchedRuleId = rule.id,
                    matchedRuleName = rule.name,
                    reason = buildMatchReason(rule),
                    isDefaultPolicy = false,
                )
            }
        }

        val fallback = snapshot.defaultPolicy
        return MatchDecision(
            action = fallback.toAction(),
            matchedRuleId = null,
            matchedRuleName = null,
            reason = if (fallback == DefaultPolicy.ALLOW_BY_DEFAULT) {
                "Default policy: allow unmatched traffic"
            } else {
                "Default policy: block unmatched traffic"
            },
            isDefaultPolicy = true,
        )
    }

    private fun matchesRule(
        rule: FirewallRule,
        packet: PacketContext,
        effectiveDomain: String?,
    ): Boolean {
        // Check optional scoping constraints first (cheapest comparisons).
        val scopedPkg = rule.packageName?.trim()?.takeIf { it.isNotEmpty() }
        if (scopedPkg != null && !scopedPkg.equals(packet.packageName, ignoreCase = true)) {
            return false
        }
        if (rule.port != null && rule.port > 0 && rule.port != packet.port) {
            return false
        }
        if (rule.protocol != FirewallProtocol.ANY && rule.protocol != packet.protocol) {
            // Allow UDP rules to also match DNS (which rides on UDP/53).
            val udpMatchesDns = rule.protocol == FirewallProtocol.UDP && packet.protocol == FirewallProtocol.DNS
            if (!udpMatchesDns) return false
        }

        // Check primary target match.
        return when (rule.targetType) {
            RuleTargetType.APP -> {
                val targetPkg = rule.targetValue.trim()
                targetPkg.isNotEmpty() && targetPkg.equals(packet.packageName, ignoreCase = true)
            }
            RuleTargetType.IP -> {
                val ip = packet.destinationIp ?: return false
                IpCidrMatcher.matchesIp(rule.targetValue, ip)
            }
            RuleTargetType.CIDR -> {
                val ip = packet.destinationIp ?: return false
                IpCidrMatcher.matchesCidr(rule.targetValue, ip)
            }
            RuleTargetType.DOMAIN -> {
                DomainMatcher.matches(rule.targetValue, effectiveDomain)
            }
        }
    }

    private fun buildMatchReason(rule: FirewallRule): String {
        val verb = if (rule.action == RuleAction.ALLOW) "Allowed" else "Blocked"
        val scope = buildList {
            rule.packageName?.takeIf { it.isNotBlank() }?.let { add("app=$it") }
            if (rule.port != null && rule.port > 0) add("port=${rule.port}")
            if (rule.protocol != FirewallProtocol.ANY) add("proto=${rule.protocol.name}")
        }
        val suffix = if (scope.isEmpty()) "" else " (${scope.joinToString(", ")})"
        return "$verb by #${rule.priority + 1} ${rule.targetType.name} ${rule.targetValue}$suffix"
    }

    companion object {
        private fun sortEnabled(rules: List<FirewallRule>): List<FirewallRule> =
            rules
                .asSequence()
                .filter { it.enabled }
                .sortedWith(compareBy<FirewallRule> { it.priority }.thenBy { it.id })
                .toList()
    }
}
