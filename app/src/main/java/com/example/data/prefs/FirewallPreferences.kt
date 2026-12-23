package com.example.data.prefs

import android.content.Context
import com.example.engine.DefaultPolicy
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/** Immutable snapshot of user-configurable firewall & log retention settings. */
data class FirewallSettings(
    val defaultPolicy: DefaultPolicy = DefaultPolicy.ALLOW_BY_DEFAULT,
    val maxLogEntries: Int = 5_000,
    val maxLogAgeDays: Int = 7,
    val dnsBlockingEnabled: Boolean = true,
    val ipv6CaptureEnabled: Boolean = true,
    val logAllowedConnections: Boolean = true,
    val upstreamDnsIp: String = "8.8.8.8",
)

/**
 * Lightweight local preference store backed by `SharedPreferences` and exposed as [StateFlow].
 * Keeps policy/retention settings reactive across both the UI and [FirewallVpnService].
 */
class FirewallPreferences(context: Context) {

    private val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    private val _settings = MutableStateFlow(readSettings())
    val settings: StateFlow<FirewallSettings> = _settings.asStateFlow()

    fun setDefaultPolicy(policy: DefaultPolicy) {
        prefs.edit().putString(KEY_DEFAULT_POLICY, policy.name).apply()
        _settings.value = readSettings()
    }

    fun setMaxLogEntries(maxEntries: Int) {
        val clamped = maxEntries.coerceIn(MIN_LOG_ENTRIES, MAX_LOG_ENTRIES)
        prefs.edit().putInt(KEY_MAX_LOG_ENTRIES, clamped).apply()
        _settings.value = readSettings()
    }

    fun setMaxLogAgeDays(days: Int) {
        val clamped = days.coerceIn(1, 90)
        prefs.edit().putInt(KEY_MAX_LOG_AGE_DAYS, clamped).apply()
        _settings.value = readSettings()
    }

    fun setDnsBlockingEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_DNS_BLOCKING, enabled).apply()
        _settings.value = readSettings()
    }

    fun setIpv6CaptureEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_IPV6_CAPTURE, enabled).apply()
        _settings.value = readSettings()
    }

    fun setLogAllowedConnections(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_LOG_ALLOWED, enabled).apply()
        _settings.value = readSettings()
    }

    fun setUpstreamDnsIp(ip: String) {
        val cleaned = ip.trim().ifEmpty { DEFAULT_UPSTREAM_DNS }
        prefs.edit().putString(KEY_UPSTREAM_DNS, cleaned).apply()
        _settings.value = readSettings()
    }

    private fun readSettings(): FirewallSettings {
        val policyName = prefs.getString(KEY_DEFAULT_POLICY, DefaultPolicy.ALLOW_BY_DEFAULT.name)
        val policy = runCatching { DefaultPolicy.valueOf(policyName.orEmpty()) }
            .getOrDefault(DefaultPolicy.ALLOW_BY_DEFAULT)
        return FirewallSettings(
            defaultPolicy = policy,
            maxLogEntries = prefs.getInt(KEY_MAX_LOG_ENTRIES, DEFAULT_MAX_LOG_ENTRIES)
                .coerceIn(MIN_LOG_ENTRIES, MAX_LOG_ENTRIES),
            maxLogAgeDays = prefs.getInt(KEY_MAX_LOG_AGE_DAYS, DEFAULT_MAX_LOG_AGE_DAYS)
                .coerceIn(1, 90),
            dnsBlockingEnabled = prefs.getBoolean(KEY_DNS_BLOCKING, true),
            ipv6CaptureEnabled = prefs.getBoolean(KEY_IPV6_CAPTURE, true),
            logAllowedConnections = prefs.getBoolean(KEY_LOG_ALLOWED, true),
            upstreamDnsIp = prefs.getString(KEY_UPSTREAM_DNS, DEFAULT_UPSTREAM_DNS)
                ?.trim()
                ?.ifEmpty { DEFAULT_UPSTREAM_DNS }
                ?: DEFAULT_UPSTREAM_DNS,
        )
    }

    companion object {
        private const val PREFS_NAME = "netshield_prefs"
        private const val KEY_DEFAULT_POLICY = "default_policy"
        private const val KEY_MAX_LOG_ENTRIES = "max_log_entries"
        private const val KEY_MAX_LOG_AGE_DAYS = "max_log_age_days"
        private const val KEY_DNS_BLOCKING = "dns_blocking"
        private const val KEY_IPV6_CAPTURE = "ipv6_capture"
        private const val KEY_LOG_ALLOWED = "log_allowed"
        private const val KEY_UPSTREAM_DNS = "upstream_dns"

        const val MIN_LOG_ENTRIES = 200
        const val MAX_LOG_ENTRIES = 25_000
        const val DEFAULT_MAX_LOG_ENTRIES = 5_000
        const val DEFAULT_MAX_LOG_AGE_DAYS = 7
        const val DEFAULT_UPSTREAM_DNS = "8.8.8.8"
    }
}
