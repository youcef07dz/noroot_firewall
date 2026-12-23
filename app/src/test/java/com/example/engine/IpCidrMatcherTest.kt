package com.example.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class IpCidrMatcherTest {

    @Test
    fun `exact IPv4 matches and rejects mismatched addresses`() {
        assertTrue(IpCidrMatcher.matchesIp("1.1.1.1", "1.1.1.1"))
        assertTrue(IpCidrMatcher.matchesIp(" 192.168.1.5 ", "192.168.1.5"))
        assertFalse(IpCidrMatcher.matchesIp("1.1.1.1", "1.1.1.2"))
        assertFalse(IpCidrMatcher.matchesIp("10.0.0.1", "10.0.0.255"))
    }

    @Test
    fun `IPv4 CIDR matches boundaries and non-octet prefixes`() {
        assertTrue(IpCidrMatcher.matchesCidr("192.168.1.0/24", "192.168.1.0"))
        assertTrue(IpCidrMatcher.matchesCidr("192.168.1.0/24", "192.168.1.255"))
        assertFalse(IpCidrMatcher.matchesCidr("192.168.1.0/24", "192.168.2.0"))

        // Non-byte-aligned prefix /25
        assertTrue(IpCidrMatcher.matchesCidr("10.20.30.0/25", "10.20.30.127"))
        assertFalse(IpCidrMatcher.matchesCidr("10.20.30.0/25", "10.20.30.128"))

        // Host route /32 and catch-all /0
        assertTrue(IpCidrMatcher.matchesCidr("8.8.8.8/32", "8.8.8.8"))
        assertFalse(IpCidrMatcher.matchesCidr("8.8.8.8/32", "8.8.8.9"))
        assertTrue(IpCidrMatcher.matchesCidr("0.0.0.0/0", "203.0.113.42"))
    }

    @Test
    fun `IPv6 exact, compressed, CIDR, and IPv4-mapped addresses match properly`() {
        assertTrue(IpCidrMatcher.matchesIp("2001:0db8:0000:0000::1", "2001:db8::1"))
        assertTrue(IpCidrMatcher.matchesIp("::1", "0:0:0:0:0:0:0:1"))
        assertTrue(IpCidrMatcher.matchesCidr("2001:db8::/32", "2001:db8:abcd::42"))
        assertFalse(IpCidrMatcher.matchesCidr("2001:db8::/32", "2001:db9::1"))

        // IPv4-mapped IPv6 matches plain IPv4 rule and IPv4 CIDR
        assertTrue(IpCidrMatcher.matchesIp("192.0.2.10", "::ffff:192.0.2.10"))
        assertTrue(IpCidrMatcher.matchesCidr("192.0.2.0/24", "::ffff:192.0.2.99"))
    }

    @Test
    fun `invalid IP and CIDR strings fail validation`() {
        assertFalse(IpCidrMatcher.validateIp("256.1.1.1").isValid)
        assertFalse(IpCidrMatcher.validateIp("10.0.0.0/8").isValid)
        assertFalse(IpCidrMatcher.validateIp("010.0.0.1").isValid)
        assertFalse(IpCidrMatcher.validateIp("example.com").isValid)
        assertTrue(IpCidrMatcher.validateIp("2001:db8::1").isValid)

        assertFalse(IpCidrMatcher.validateCidr("10.0.0.1").isValid)
        assertFalse(IpCidrMatcher.validateCidr("10.0.0.0/33").isValid)
        assertFalse(IpCidrMatcher.validateCidr("2001:db8::/129").isValid)
        assertFalse(IpCidrMatcher.validateCidr("10.0.0.0/-1").isValid)
        assertTrue(IpCidrMatcher.validateCidr("10.0.0.0/8").isValid)
        assertTrue(IpCidrMatcher.validateCidr("fe80::/10").isValid)
    }

    @Test
    fun `canonical formatIp compresses longest zero run`() {
        val parsed = IpCidrMatcher.parseIp("2001:0db8:0000:0000:0000:0000:0000:0001")!!
        assertEquals("2001:db8::1", IpCidrMatcher.formatIp(parsed.bytes))
    }
}
