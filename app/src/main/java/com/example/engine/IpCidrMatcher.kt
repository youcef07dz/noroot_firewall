package com.example.engine

/**
 * Pure-Kotlin IPv4 and IPv6 address parser and CIDR subnet matcher.
 *
 * Avoids `InetAddress.getByName()` so parsing never triggers accidental DNS lookups
 * and can run deterministically inside JVM unit tests and the packet loop.
 */
object IpCidrMatcher {

    /** Parsed address represented in big-endian unsigned bytes (4 bytes IPv4, 16 bytes IPv6). */
    data class ParsedIp(val bytes: ByteArray) {
        val isIpv4: Boolean get() = bytes.size == 4
        val isIpv6: Boolean get() = bytes.size == 16

        /** Converts IPv4-mapped IPv6 (`::ffff:a.b.c.d`) to plain 4-byte IPv4 for consistent matching. */
        fun unwrapMappedIpv4(): ParsedIp {
            if (!isIpv6) return this
            for (i in 0 until 10) {
                if (bytes[i] != 0.toByte()) return this
            }
            if (bytes[10] == 0xFF.toByte() && bytes[11] == 0xFF.toByte()) {
                return ParsedIp(bytes.copyOfRange(12, 16))
            }
            return this
        }

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is ParsedIp) return false
            return bytes.contentEquals(other.bytes)
        }

        override fun hashCode(): Int = bytes.contentHashCode()
    }

    /** Parsed CIDR block (network bytes + prefix length). */
    data class ParsedCidr(val network: ParsedIp, val prefixLength: Int) {
        private val bitCount: Int get() = network.bytes.size * 8

        /** Returns true if [candidate] falls within this CIDR range. */
        fun contains(candidate: ParsedIp): Boolean {
            val target = if (network.isIpv4) candidate.unwrapMappedIpv4() else candidate
            val net = if (target.isIpv4 && network.isIpv6) network.unwrapMappedIpv4() else network
            if (target.bytes.size != net.bytes.size) return false
            if (prefixLength == 0) return true
            if (prefixLength > bitCount) return false

            val fullBytes = prefixLength / 8
            val remainingBits = prefixLength % 8

            for (i in 0 until fullBytes) {
                if (net.bytes[i] != target.bytes[i]) return false
            }
            if (remainingBits > 0) {
                val mask = (0xFF shl (8 - remainingBits)) and 0xFF
                val netMasked = net.bytes[fullBytes].toInt() and mask
                val targetMasked = target.bytes[fullBytes].toInt() and mask
                if (netMasked != targetMasked) return false
            }
            return true
        }
    }

    /** Validates an exact IPv4 or IPv6 address (must not include a CIDR prefix). */
    fun validateIp(raw: String): ValidationResult {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return ValidationResult.Invalid("Enter an IPv4 or IPv6 address")
        if (trimmed.contains('/')) {
            return ValidationResult.Invalid("Use the CIDR rule type for subnet ranges (e.g. 10.0.0.0/8)")
        }
        return if (parseIp(trimmed) != null) {
            ValidationResult.Valid
        } else {
            ValidationResult.Invalid("Invalid IPv4 or IPv6 address")
        }
    }

    /** Validates a CIDR subnet range (IPv4 `/0`–`/32` or IPv6 `/0`–`/128`). */
    fun validateCidr(raw: String): ValidationResult {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return ValidationResult.Invalid("Enter a CIDR range (e.g. 192.168.1.0/24)")
        if (!trimmed.contains('/')) {
            return ValidationResult.Invalid("Include a prefix length such as /24 or /64")
        }
        return if (parseCidr(trimmed) != null) {
            ValidationResult.Valid
        } else {
            ValidationResult.Invalid("Invalid CIDR notation (IPv4 /0–/32 or IPv6 /0–/128)")
        }
    }

    /** Returns true if [candidateIp] equals [ruleIp] after normalizing IPv4-mapped IPv6 forms. */
    fun matchesIp(ruleIp: String, candidateIp: String): Boolean {
        val rule = parseIp(ruleIp)?.unwrapMappedIpv4() ?: return false
        val candidate = parseIp(candidateIp)?.unwrapMappedIpv4() ?: return false
        return rule == candidate
    }

    /** Returns true if [candidateIp] is inside [cidrRule]. */
    fun matchesCidr(cidrRule: String, candidateIp: String): Boolean {
        val cidr = parseCidr(cidrRule) ?: return false
        val candidate = parseIp(candidateIp) ?: return false
        return cidr.contains(candidate)
    }

    /** Parses an IPv4 or IPv6 literal string (rejects hostnames and brackets). */
    fun parseIp(raw: String): ParsedIp? {
        val value = raw.trim()
        if (value.isEmpty()) return null
        return if (value.contains(':')) parseIpv6(value) else parseIpv4(value)
    }

    /** Parses a CIDR string such as `10.0.0.0/8` or `2001:db8::/32`. */
    fun parseCidr(raw: String): ParsedCidr? {
        val value = raw.trim()
        val slashIndex = value.indexOf('/')
        if (slashIndex <= 0 || slashIndex != value.lastIndexOf('/')) return null
        val ipPart = value.substring(0, slashIndex).trim()
        val prefixPart = value.substring(slashIndex + 1).trim()
        if (prefixPart.isEmpty() || !prefixPart.all { it.isDigit() }) return null
        val ip = parseIp(ipPart) ?: return null
        val prefix = prefixPart.toIntOrNull() ?: return null
        val maxPrefix = ip.bytes.size * 8
        if (prefix !in 0..maxPrefix) return null
        return ParsedCidr(ip, prefix)
    }

    /** Formats raw IPv4/IPv6 bytes (4 or 16 bytes) to canonical dotted-quad or colon-hex string. */
    fun formatIp(bytes: ByteArray): String = when (bytes.size) {
        4 -> bytes.joinToString(".") { (it.toInt() and 0xFF).toString() }
        16 -> {
            val groups = IntArray(8) { i ->
                ((bytes[i * 2].toInt() and 0xFF) shl 8) or (bytes[i * 2 + 1].toInt() and 0xFF)
            }
            // Compress the longest contiguous run of zeros (RFC 5952 style).
            var bestStart = -1
            var bestLen = 0
            var curStart = -1
            var curLen = 0
            for (i in groups.indices) {
                if (groups[i] == 0) {
                    if (curStart == -1) {
                        curStart = i
                        curLen = 1
                    } else {
                        curLen++
                    }
                    if (curLen > bestLen) {
                        bestStart = curStart
                        bestLen = curLen
                    }
                } else {
                    curStart = -1
                    curLen = 0
                }
            }
            if (bestLen < 2) {
                groups.joinToString(":") { it.toString(16) }
            } else {
                val left = (0 until bestStart).joinToString(":") { groups[it].toString(16) }
                val right = ((bestStart + bestLen) until 8).joinToString(":") { groups[it].toString(16) }
                "$left::$right"
            }
        }
        else -> ""
    }

    private fun parseIpv4(value: String): ParsedIp? {
        val parts = value.split('.')
        if (parts.size != 4) return null
        val out = ByteArray(4)
        for (i in 0 until 4) {
            val part = parts[i]
            if (part.isEmpty() || part.length > 3 || !part.all { it.isDigit() }) return null
            // Disallow ambiguous leading zeros such as "010" (except literal "0").
            if (part.length > 1 && part[0] == '0') return null
            val num = part.toIntOrNull() ?: return null
            if (num !in 0..255) return null
            out[i] = num.toByte()
        }
        return ParsedIp(out)
    }

    private fun parseIpv6(value: String): ParsedIp? {
        // Strip optional zone id (e.g., fe80::1%wlan0) not relevant for subnet matching.
        val zoneStripped = value.substringBefore('%')
        if (zoneStripped.isEmpty()) return null
        // Reject triple colons or multiple "::" compressions.
        if (zoneStripped.contains(":::")) return null
        val doubleColonParts = zoneStripped.split("::")
        if (doubleColonParts.size > 2) return null

        val leftGroups = parseIpv6Side(doubleColonParts[0], allowEmbeddedIpv4 = doubleColonParts.size == 1)
            ?: return null
        val rightGroups = if (doubleColonParts.size == 2) {
            parseIpv6Side(doubleColonParts[1], allowEmbeddedIpv4 = true) ?: return null
        } else {
            emptyList()
        }

        val totalGroups = leftGroups.size + rightGroups.size
        if (doubleColonParts.size == 2) {
            // "::" must represent at least one missing 16-bit group.
            if (totalGroups >= 8) return null
        } else {
            if (totalGroups != 8) return null
        }

        val out = ByteArray(16)
        val missing = 8 - totalGroups
        var idx = 0
        for (group in leftGroups) {
            out[idx * 2] = ((group ushr 8) and 0xFF).toByte()
            out[idx * 2 + 1] = (group and 0xFF).toByte()
            idx++
        }
        idx += missing
        for (group in rightGroups) {
            out[idx * 2] = ((group ushr 8) and 0xFF).toByte()
            out[idx * 2 + 1] = (group and 0xFF).toByte()
            idx++
        }
        return ParsedIp(out)
    }

    private fun parseIpv6Side(side: String, allowEmbeddedIpv4: Boolean): List<Int>? {
        if (side.isEmpty()) return emptyList()
        val tokens = side.split(':')
        val groups = mutableListOf<Int>()
        for (i in tokens.indices) {
            val token = tokens[i]
            if (token.isEmpty()) return null
            if (token.contains('.')) {
                if (!allowEmbeddedIpv4 || i != tokens.lastIndex) return null
                val v4 = parseIpv4(token) ?: return null
                groups.add(((v4.bytes[0].toInt() and 0xFF) shl 8) or (v4.bytes[1].toInt() and 0xFF))
                groups.add(((v4.bytes[2].toInt() and 0xFF) shl 8) or (v4.bytes[3].toInt() and 0xFF))
            } else {
                if (token.length > 4 || !token.all { it.isHexDigit() }) return null
                groups.add(token.toInt(16))
            }
        }
        return groups
    }

    private fun Char.isHexDigit(): Boolean =
        this in '0'..'9' || this in 'a'..'f' || this in 'A'..'F'
}
