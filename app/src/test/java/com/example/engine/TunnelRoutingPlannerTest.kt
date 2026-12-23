package com.example.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TunnelRoutingPlannerTest {

    private val selfPkg = "com.aistudio.netshield.kvrzpt"

    @Test
    fun `block by default with YouTube allowed bypasses self and YouTube only`() {
        val rules = listOf(
            FirewallRule(
                id = 1L,
                name = "Allow YouTube",
                targetType = RuleTargetType.APP,
                targetValue = "com.google.android.youtube",
                action = RuleAction.ALLOW,
                enabled = true,
                priority = 0,
            ),
            FirewallRule(
                id = 2L,
                name = "Disabled Allow Chrome",
                targetType = RuleTargetType.APP,
                targetValue = "com.android.chrome",
                action = RuleAction.ALLOW,
                enabled = false,
                priority = 1,
            ),
        )

        val plan = TunnelRoutingPlanner.plan(selfPkg, rules, DefaultPolicy.BLOCK_BY_DEFAULT)
        assertEquals(TunnelRoutingMode.BLOCK_DEFAULT_ALLOWLIST, plan.mode)
        assertTrue(plan.captureFullTraffic)
        assertTrue(plan.allowedPackages.isEmpty())
        assertEquals(setOf(selfPkg, "com.google.android.youtube"), plan.disallowedPackages)
    }

    @Test
    fun `precedence determines whether an app is bypassed in block-by-default mode`() {
        val rules = listOf(
            FirewallRule(
                id = 1L,
                name = "Block YouTube Override",
                targetType = RuleTargetType.APP,
                targetValue = "com.google.android.youtube",
                action = RuleAction.BLOCK,
                priority = 0,
            ),
            FirewallRule(
                id = 2L,
                name = "Allow YouTube Lower Priority",
                targetType = RuleTargetType.APP,
                targetValue = "com.google.android.youtube",
                action = RuleAction.ALLOW,
                priority = 1,
            ),
        )

        val plan = TunnelRoutingPlanner.plan(selfPkg, rules, DefaultPolicy.BLOCK_BY_DEFAULT)
        assertEquals(setOf(selfPkg), plan.disallowedPackages)
    }

    @Test
    fun `allow by default with blocked app enters blocklist sinkhole mode`() {
        val rules = listOf(
            FirewallRule(
                id = 1L,
                name = "Block Tracker App",
                targetType = RuleTargetType.APP,
                targetValue = "com.example.noisy",
                action = RuleAction.BLOCK,
                priority = 0,
            ),
        )

        val plan = TunnelRoutingPlanner.plan(selfPkg, rules, DefaultPolicy.ALLOW_BY_DEFAULT)
        assertEquals(TunnelRoutingMode.ALLOW_DEFAULT_BLOCKLIST, plan.mode)
        assertTrue(plan.captureFullTraffic)
        assertEquals(setOf("com.example.noisy"), plan.allowedPackages)
        assertTrue(plan.disallowedPackages.isEmpty())
    }

    @Test
    fun `allow by default with zero blocked apps uses Split-DNS mode`() {
        val plan = TunnelRoutingPlanner.plan(selfPkg, emptyList(), DefaultPolicy.ALLOW_BY_DEFAULT)
        assertEquals(TunnelRoutingMode.ALLOW_DEFAULT_SPLIT_DNS, plan.mode)
        assertFalse(plan.captureFullTraffic)
        assertEquals(setOf(selfPkg), plan.disallowedPackages)
    }
}
