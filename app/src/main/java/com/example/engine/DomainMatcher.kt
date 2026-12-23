package com.example.engine

/**
 * Pure-Kotlin DNS domain normalizer, validator, and matcher.
 *
 * Supported rule syntaxes:
 * - Exact domain: `example.com` (matches only `example.com`, NOT `sub.example.com` or `notexample.com`)
 * - Wildcard subdomain: `*.example.com` (matches `api.example.com` and `a.b.example.com`, NOT apex `example.com`)
 * - Leading-dot domain suffix: `.example.com` (matches BOTH `example.com` AND any subdomain `*.example.com`)
 */
object DomainMatcher {

    /** Normalizes a hostname by trimming whitespace, lowercasing, and removing trailing dot(s). */
    fun normalize(raw: String): String {
        var value = raw.trim().lowercase()
        while (value.endsWith('.')) {
            value = value.dropLast(1)
        }
        return value
    }

    /** Validates a user-entered domain rule (`example.com`, `*.example.com`, or `.example.com`). */
    fun validateDomainRule(raw: String): ValidationResult {
        val trimmed = raw.trim().lowercase().trimEnd('.')
        if (trimmed.isEmpty()) return ValidationResult.Invalid("Enter a domain (e.g. tracker.example.com or *.ads.example)")
        if (trimmed.contains("://") || trimmed.contains('/')) {
            return ValidationResult.Invalid("Enter only the hostname without http:// or paths")
        }
        if (trimmed.contains(' ')) {
            return ValidationResult.Invalid("Domains cannot contain spaces")
        }

        val core = when {
            trimmed.startsWith("*.") -> trimmed.removePrefix("*.")
            trimmed.startsWith(".") -> trimmed.removePrefix(".")
            else -> trimmed
        }

        if (core.isEmpty() || core.contains('*')) {
            return ValidationResult.Invalid("Wildcards are only supported as a leading *. prefix")
        }
        if (core.length > 253) {
            return ValidationResult.Invalid("Domain exceeds maximum DNS length of 253 characters")
        }
        val labels = core.split('.')
        if (labels.any { !isValidLabel(it) }) {
            return ValidationResult.Invalid("Invalid hostname label (use letters, digits, or hyphens)")
        }
        return ValidationResult.Valid
    }

    /** Returns true if [candidateDomain] satisfies [rulePattern]. */
    fun matches(rulePattern: String, candidateDomain: String?): Boolean {
        if (candidateDomain.isNullOrBlank()) return false
        val pattern = normalize(rulePattern)
        val candidate = normalize(candidateDomain)
        if (pattern.isEmpty() || candidate.isEmpty()) return false

        return when {
            // "*.example.com" matches strictly subdomains (e.g., "a.example.com", "x.y.example.com").
            pattern.startsWith("*.") -> {
                val base = pattern.removePrefix("*.")
                base.isNotEmpty() && candidate.endsWith(".$base")
            }
            // ".example.com" matches both the apex domain and all subdomains.
            pattern.startsWith(".") -> {
                val base = pattern.removePrefix(".")
                base.isNotEmpty() && (candidate == base || candidate.endsWith(".$base"))
            }
            // Exact hostname match.
            else -> candidate == pattern
        }
    }

    private fun isValidLabel(label: String): Boolean {
        if (label.isEmpty() || label.length > 63) return false
        if (label.startsWith('-') || label.endsWith('-')) return false
        return label.all { it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '_' }
    }
}
