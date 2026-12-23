package com.example.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RuleEnginePrecedenceTest {

    @Test
    fun `first enabled rule by ascending priority wins`() {
        val allowApi = FirewallRule(
            id = 10L,
            name = "Allow API",
            targetType = RuleTargetType.DOMAIN,
            targetValue = "api.example.com",
            action = RuleAction.ALLOW,
            priority = 0,
        )
        val blockDomain = FirewallRule(
            id = 20L,
            name = "Block Example",
            targetType = RuleTargetType.DOMAIN,
            targetValue = ".example.com",
            action = RuleAction.BLOCK,
            priority = 1,
        )
        val engine = RuleEngine(listOf(blockDomain, allowApi), DefaultPolicy.BLOCK_BY_DEFAULT)

        val decision = engine.evaluate(
            PacketContext(packageName = "com.test.app", destinationIp = "93.184.216.34", domain = "api.example.com")
        )
        assertEquals(RuleAction.ALLOW, decision.action)
        assertEquals(10L, decision.matchedRuleId)
        assertFalse(decision.isDefaultPolicy)

        // Swapping priorities flips outcome to BLOCK.
        engine.update(
            listOf(allowApi.copy(priority = 5), blockDomain.copy(priority = 1)),
            DefaultPolicy.ALLOW_BY_DEFAULT,
        )
        val afterReorder = engine.evaluate(
            PacketContext(packageName = "com.test.app", destinationIp = "93.184.216.34", domain = "api.example.com")
        )
        assertEquals(RuleAction.BLOCK, afterReorder.action)
        assertEquals(20L, afterReorder.matchedRuleId)
    }

    @Test
    fun `disabled rules are skipped and fall through to next rule or default policy`() {
        val disabledBlock = FirewallRule(
            id = 1L,
            name = "Disabled Block",
            targetType = RuleTargetType.IP,
            targetValue = "1.1.1.1",
            action = RuleAction.BLOCK,
            enabled = false,
            priority = 0,
        )
        val engine = RuleEngine(listOf(disabledBlock), DefaultPolicy.ALLOW_BY_DEFAULT)

        val allowed = engine.evaluate(PacketContext(destinationIp = "1.1.1.1", port = 443))
        assertEquals(RuleAction.ALLOW, allowed.action)
        assertTrue(allowed.isDefaultPolicy)

        engine.updateDefaultPolicy(DefaultPolicy.BLOCK_BY_DEFAULT)
        val blocked = engine.evaluate(PacketContext(destinationIp = "1.1.1.1", port = 443))
        assertEquals(RuleAction.BLOCK, blocked.action)
        assertTrue(blocked.isDefaultPolicy)
    }

    @Test
    fun `scoped rule requires matching app, port, and protocol`() {
        val scopedRule = FirewallRule(
            id = 7L,
            name = "Block Browser QUIC",
            targetType = RuleTargetType.CIDR,
            targetValue = "0.0.0.0/0",
            action = RuleAction.BLOCK,
            priority = 0,
            packageName = "com.example.browser",
            port = 443,
            protocol = FirewallProtocol.UDP,
        )
        val engine = RuleEngine(listOf(scopedRule), DefaultPolicy.ALLOW_BY_DEFAULT)

        assertEquals(
            RuleAction.BLOCK,
            engine.evaluate(
                PacketContext(
                    packageName = "com.example.browser",
                    destinationIp = "142.250.1.1",
                    port = 443,
                    protocol = FirewallProtocol.UDP,
                )
            ).action
        )
        // Different protocol (TCP) must not match.
        assertEquals(
            RuleAction.ALLOW,
            engine.evaluate(
                PacketContext(
                    packageName = "com.example.browser",
                    destinationIp = "142.250.1.1",
                    port = 443,
                    protocol = FirewallProtocol.TCP,
                )
            ).action
        )
        // Different app must not match.
        assertEquals(
            RuleAction.ALLOW,
            engine.evaluate(
                PacketContext(
                    packageName = "com.other.app",
                    destinationIp = "142.250.1.1",
                    port = 443,
                    protocol = FirewallProtocol.UDP,
                )
            ).action
        )
    }

    @Test
    fun `domain cache allows domain rules to match raw IP packets`() {
        val cache = DnsDomainCache()
        cache.put("203.0.113.55", "tracker.analytics.example", ttlSeconds = 300)
        val engine = RuleEngine(
            initialRules = listOf(
                FirewallRule(
                    id = 3L,
                    name = "Block Analytics",
                    targetType = RuleTargetType.DOMAIN,
                    targetValue = "*.analytics.example",
                    action = RuleAction.BLOCK,
                    priority = 0,
                )
            ),
            initialDefaultPolicy = DefaultPolicy.ALLOW_BY_DEFAULT,
            domainCache = cache,
        )

        val decision = engine.evaluate(PacketContext(destinationIp = "203.0.113.55", domain = null, port = 443))
        assertEquals(RuleAction.BLOCK, decision.action)
        assertEquals(3L, decision.matchedRuleId)
    }
}
