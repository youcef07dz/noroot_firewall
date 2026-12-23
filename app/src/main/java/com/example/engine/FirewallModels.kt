package com.example.engine

/** Action taken when a firewall rule or default policy matches a connection/packet. */
enum class RuleAction {
    ALLOW,
    BLOCK,
}

/**
 * Target selector for a firewall rule.
 * - [APP]: Matches traffic owned by a specific package name.
 * - [IP]: Matches an exact IPv4 or IPv6 destination address.
 * - [CIDR]: Matches a destination address inside an IPv4/IPv6 CIDR subnet.
 * - [DOMAIN]: Matches a DNS query name or cached resolved hostname.
 */
enum class RuleTargetType {
    APP,
    IP,
    CIDR,
    DOMAIN,
}

/** Transport or application protocol classification used by rules and logs. */
enum class FirewallProtocol(val ianaNumber: Int?) {
    ANY(null),
    TCP(6),
    UDP(17),
    DNS(17),
    ICMP(1),
    ICMPV6(58),
    OTHER(null);

    companion object {
        fun fromIpProtocol(number: Int, dstPort: Int): FirewallProtocol = when (number) {
            6 -> TCP
            17 -> if (dstPort == 53) DNS else UDP
            1 -> ICMP
            58 -> ICMPV6
            else -> OTHER
        }
    }
}

/** Fallback action applied when no enabled firewall rule matches a packet. */
enum class DefaultPolicy {
    ALLOW_BY_DEFAULT,
    BLOCK_BY_DEFAULT;

    fun toAction(): RuleAction = when (this) {
        ALLOW_BY_DEFAULT -> RuleAction.ALLOW
        BLOCK_BY_DEFAULT -> RuleAction.BLOCK
    }
}

/**
 * Immutable rule definition consumed by [RuleEngine].
 * Lower [priority] values are evaluated first (strict first-match-wins precedence).
 */
data class FirewallRule(
    val id: Long = 0L,
    val name: String,
    val targetType: RuleTargetType,
    val targetValue: String,
    val action: RuleAction,
    val enabled: Boolean = true,
    val priority: Int = 0,
    val packageName: String? = null,
    val port: Int? = null,
    val protocol: FirewallProtocol = FirewallProtocol.ANY,
    val notes: String = "",
)

/**
 * Normalized connection metadata extracted from an outbound IP packet or DNS query
 * (or supplied by the interactive rule tester).
 */
data class PacketContext(
    val packageName: String? = null,
    val appLabel: String? = null,
    val uid: Int = -1,
    val destinationIp: String? = null,
    val domain: String? = null,
    val port: Int = 0,
    val protocol: FirewallProtocol = FirewallProtocol.TCP,
    val timestampMs: Long = System.currentTimeMillis(),
)

/** Result returned by [RuleEngine.evaluate] explaining both the decision and its cause. */
data class MatchDecision(
    val action: RuleAction,
    val matchedRuleId: Long? = null,
    val matchedRuleName: String? = null,
    val reason: String,
    val isDefaultPolicy: Boolean = false,
)

/** Simple validation outcome returned by matchers for inline form validation. */
sealed class ValidationResult {
    data object Valid : ValidationResult()
    data class Invalid(val message: String) : ValidationResult()

    val isValid: Boolean get() = this is Valid
}
