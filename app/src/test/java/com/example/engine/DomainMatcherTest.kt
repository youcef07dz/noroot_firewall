package com.example.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DomainMatcherTest {

    @Test
    fun `exact domain matches case-insensitively and ignores trailing dot`() {
        assertTrue(DomainMatcher.matches("Example.COM", "example.com."))
        assertTrue(DomainMatcher.matches("api.example.com.", "API.EXAMPLE.COM"))
        assertFalse(DomainMatcher.matches("example.com", "sub.example.com"))
        assertFalse(DomainMatcher.matches("example.com", "notexample.com"))
    }

    @Test
    fun `wildcard star-dot matches subdomains only and not apex`() {
        assertTrue(DomainMatcher.matches("*.ads.example.com", "cdn.ads.example.com"))
        assertTrue(DomainMatcher.matches("*.ads.example.com", "a.b.ads.example.com"))
        assertFalse(DomainMatcher.matches("*.ads.example.com", "ads.example.com"))
        assertFalse(DomainMatcher.matches("*.ads.example.com", "badads.example.com"))
    }

    @Test
    fun `leading-dot suffix matches both apex and nested subdomains`() {
        assertTrue(DomainMatcher.matches(".doubleclick.net", "doubleclick.net"))
        assertTrue(DomainMatcher.matches(".doubleclick.net", "ad.doubleclick.net"))
        assertTrue(DomainMatcher.matches(".doubleclick.net", "static.g.doubleclick.net"))
        assertFalse(DomainMatcher.matches(".doubleclick.net", "fakedoubleclick.net"))
    }

    @Test
    fun `domain normalization and validation reject URLs and mid-string wildcards`() {
        assertEquals("sub.example.com", DomainMatcher.normalize("  Sub.Example.COM. "))
        assertTrue(DomainMatcher.validateDomainRule("example.com").isValid)
        assertTrue(DomainMatcher.validateDomainRule("*.example.com").isValid)
        assertTrue(DomainMatcher.validateDomainRule(".example.com").isValid)

        assertFalse(DomainMatcher.validateDomainRule("").isValid)
        assertFalse(DomainMatcher.validateDomainRule("https://example.com").isValid)
        assertFalse(DomainMatcher.validateDomainRule("example.com/path").isValid)
        assertFalse(DomainMatcher.validateDomainRule("a.*.example.com").isValid)
        assertFalse(DomainMatcher.validateDomainRule("-bad.example.com").isValid)
        assertFalse(DomainMatcher.validateDomainRule("bad label.com").isValid)
    }
}
