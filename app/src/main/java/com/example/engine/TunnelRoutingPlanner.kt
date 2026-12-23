package com.example.engine

/**
 * Active Android `VpnService.Builder` routing strategy.
 *
 * Because pure-Kotlin TUN forwarding cannot carry arbitrary high-throughput TCP/TLS/QUIC
 * streams without a native userspace TCP/IP stack (such as `lwIP` or `tun2socks`), NetShield
 * uses Android's kernel-level per-app VPN routing so **allowed apps keep full native
 * TCP, HTTPS, QUIC/HTTP3, and IPv6 connectivity**, while blocked apps are routed into the
 * local sinkhole TUN where connections are rejected fast and logged:
 *
 * - [BLOCK_DEFAULT_ALLOWLIST]: `defaultPolicy == BLOCK_BY_DEFAULT`. Captures `0.0.0.0/0`
 *   (and optional `::/0`) and excludes `self` + every app whose effective `APP` rule is
 *   `ALLOW` via `addDisallowedApplication()`. Allowed apps (e.g. YouTube) work natively;
 *   all other apps are sinkholed, rejected (DNS `REFUSED` / TCP `RST+ACK`), and logged.
 * - [ALLOW_DEFAULT_BLOCKLIST]: `defaultPolicy == ALLOW_BY_DEFAULT` with one or more
 *   blocked apps. Includes ONLY blocked apps via `addAllowedApplication()`. Blocked apps
 *   are sinkholed and logged; all other apps keep full native connectivity.
 * - [ALLOW_DEFAULT_SPLIT_DNS]: `defaultPolicy == ALLOW_BY_DEFAULT` with zero blocked apps.
 *   Routes ONLY the virtual DNS server (`10.88.0.2/32`) through the TUN so DNS queries
 *   are inspected, logged, and domain-blocked with `REFUSED` while TCP/QUIC bypass the TUN.
 */
enum class TunnelRoutingMode {
    BLOCK_DEFAULT_ALLOWLIST,
    ALLOW_DEFAULT_BLOCKLIST,
    ALLOW_DEFAULT_SPLIT_DNS,
}

/** Deterministic output consumed by `FirewallVpnService` when calling `VpnService.Builder`. */
data class TunnelRoutingPlan(
    val mode: TunnelRoutingMode,
    val captureFullTraffic: Boolean,
    val allowedPackages: Set<String> = emptySet(),
    val disallowedPackages: Set<String> = emptySet(),
) {
    /** Short human-readable summary shown in the VPN status UI and notification. */
    fun summary(): String = when (mode) {
        TunnelRoutingMode.BLOCK_DEFAULT_ALLOWLIST -> {
            val userAllowed = (disallowedPackages.size - 1).coerceAtLeast(0)
            "Allowlist · $userAllowed allowed app${if (userAllowed == 1) "" else "s"} bypass TUN"
        }
        TunnelRoutingMode.ALLOW_DEFAULT_BLOCKLIST -> {
            val blocked = allowedPackages.size
            "Blocklist · $blocked blocked app${if (blocked == 1) "" else "s"} sinkholed"
        }
        TunnelRoutingMode.ALLOW_DEFAULT_SPLIT_DNS ->
            "Split-DNS · Domain filtering active, TCP/QUIC native"
    }
}

/** Pure-Kotlin planner converting firewall rules + default policy into a [TunnelRoutingPlan]. */
object TunnelRoutingPlanner {

    fun plan(
        selfPackage: String,
        rules: List<FirewallRule>,
        defaultPolicy: DefaultPolicy,
    ): TunnelRoutingPlan {
        // Resolve the effective per-app action strictly by rule precedence (first match wins).
        val effectiveAppActions = linkedMapOf<String, RuleAction>()
        rules
            .asSequence()
            .filter { it.enabled && it.targetType == RuleTargetType.APP }
            .sortedWith(compareBy<FirewallRule> { it.priority }.thenBy { it.id })
            .forEach { rule ->
                val pkg = rule.targetValue.trim()
                if (pkg.isNotEmpty() && !effectiveAppActions.containsKey(pkg)) {
                    effectiveAppActions[pkg] = rule.action
                }
            }

        return when (defaultPolicy) {
            DefaultPolicy.BLOCK_BY_DEFAULT -> {
                val bypassed = linkedSetOf(selfPackage)
                effectiveAppActions.forEach { (pkg, action) ->
                    if (action == RuleAction.ALLOW && pkg.isNotEmpty()) {
                        bypassed.add(pkg)
                    }
                }
                TunnelRoutingPlan(
                    mode = TunnelRoutingMode.BLOCK_DEFAULT_ALLOWLIST,
                    captureFullTraffic = true,
                    disallowedPackages = bypassed,
                )
            }

            DefaultPolicy.ALLOW_BY_DEFAULT -> {
                val blocked = effectiveAppActions
                    .filter { (pkg, action) -> action == RuleAction.BLOCK && pkg != selfPackage }
                    .keys
                    .toSet()

                if (blocked.isNotEmpty()) {
                    TunnelRoutingPlan(
                        mode = TunnelRoutingMode.ALLOW_DEFAULT_BLOCKLIST,
                        captureFullTraffic = true,
                        allowedPackages = blocked,
                    )
                } else {
                    TunnelRoutingPlan(
                        mode = TunnelRoutingMode.ALLOW_DEFAULT_SPLIT_DNS,
                        captureFullTraffic = false,
                        disallowedPackages = setOf(selfPackage),
                    )
                }
            }
        }
    }
}
