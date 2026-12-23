package com.example.engine

/**
 * Bounded, thread-safe LRU cache mapping resolved IP addresses back to DNS hostnames.
 *
 * Because Android's VpnService sees raw IP packets on TCP/UDP connections, domain-based
 * firewall rules and log attribution rely on inspecting preceding DNS responses and
 * caching the A/AAAA answer records with a bounded TTL.
 */
class DnsDomainCache(
    private val maxEntries: Int = 2_048,
    private val clockMs: () -> Long = { System.currentTimeMillis() },
) {
    private data class CacheEntry(
        val domain: String,
        val expiresAtMs: Long,
    )

    private val map = object : LinkedHashMap<String, CacheEntry>(128, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, CacheEntry>?): Boolean {
            return size > maxEntries
        }
    }

    @Synchronized
    fun put(ip: String, domain: String, ttlSeconds: Long = 300L) {
        val normalizedIp = ip.trim().lowercase()
        val normalizedDomain = DomainMatcher.normalize(domain)
        if (normalizedIp.isEmpty() || normalizedDomain.isEmpty()) return
        val clampedTtlMs = ttlSeconds.coerceIn(30L, 86_400L) * 1_000L
        map[normalizedIp] = CacheEntry(
            domain = normalizedDomain,
            expiresAtMs = clockMs() + clampedTtlMs,
        )
    }

    @Synchronized
    fun lookup(ip: String?): String? {
        if (ip.isNullOrBlank()) return null
        val key = ip.trim().lowercase()
        val entry = map[key] ?: return null
        return if (clockMs() > entry.expiresAtMs) {
            map.remove(key)
            null
        } else {
            entry.domain
        }
    }

    @Synchronized
    fun clear() {
        map.clear()
    }

    @Synchronized
    fun size(): Int = map.size
}
