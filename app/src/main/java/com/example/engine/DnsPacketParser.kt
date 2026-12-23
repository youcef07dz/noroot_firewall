package com.example.engine

/**
 * Parsed metadata of a single IPv4/IPv6 packet captured from the TUN interface.
 */
data class ParsedIpPacket(
    val version: Int,
    val headerLengthBytes: Int,
    val totalLengthBytes: Int,
    val protocolNumber: Int,
    val srcIp: String,
    val dstIp: String,
    val srcPort: Int,
    val dstPort: Int,
    val transportHeaderOffset: Int,
    val payloadOffset: Int,
    val payloadLength: Int,
    val dnsQuery: DnsQueryInfo? = null,
    val tcpFlags: Int = 0,
    val tcpSeq: Long = 0L,
    val tcpAck: Long = 0L,
) {
    val protocol: FirewallProtocol
        get() = FirewallProtocol.fromIpProtocol(protocolNumber, dstPort)
}

/** Extracted DNS question header fields. */
data class DnsQueryInfo(
    val transactionId: Int,
    val domain: String,
    val qType: Int,
    val qClass: Int,
    val queryEndOffset: Int,
)

/** Extracted A or AAAA record from an upstream DNS response. */
data class DnsAnswerRecord(
    val domain: String,
    val ip: String,
    val ttlSeconds: Long,
)

/**
 * Pure-Kotlin IP header, UDP/TCP port, and DNS wire-format parser/builder.
 *
 * All offset calculations strictly bounds-check against `length` so malformed or
 * truncated packets from the TUN never throw `IndexOutOfBoundsException`.
 */
object DnsPacketParser {

    private const val PROTO_TCP = 6
    private const val PROTO_UDP = 17
    private const val DNS_PORT = 53
    private const val DNS_HEADER_SIZE = 12
    private const val MAX_COMPRESSION_JUMPS = 16

    /** Parses an IPv4 or IPv6 packet slice `[0, length)` into [ParsedIpPacket]. */
    fun parseIpPacket(buffer: ByteArray, length: Int): ParsedIpPacket? {
        if (length < 20 || length > buffer.size) return null
        val version = (buffer[0].toInt() and 0xF0) ushr 4
        return when (version) {
            4 -> parseIpv4(buffer, length)
            6 -> parseIpv6(buffer, length)
            else -> null
        }
    }

    private fun parseIpv4(buffer: ByteArray, length: Int): ParsedIpPacket? {
        val ihl = (buffer[0].toInt() and 0x0F) * 4
        if (ihl < 20 || ihl > length) return null
        val totalLen = u16(buffer, 2).coerceAtMost(length)
        if (totalLen < ihl) return null
        val protocol = buffer[9].toInt() and 0xFF
        val srcIp = IpCidrMatcher.formatIp(buffer.copyOfRange(12, 16))
        val dstIp = IpCidrMatcher.formatIp(buffer.copyOfRange(16, 20))
        return parseTransport(
            buffer = buffer,
            totalLen = totalLen,
            version = 4,
            ipHeaderLen = ihl,
            protocol = protocol,
            srcIp = srcIp,
            dstIp = dstIp,
        )
    }

    private fun parseIpv6(buffer: ByteArray, length: Int): ParsedIpPacket? {
        if (length < 40) return null
        val payloadLen = u16(buffer, 4)
        val totalLen = (40 + payloadLen).coerceAtMost(length)
        var nextHeader = buffer[6].toInt() and 0xFF
        var offset = 40

        // Skip common IPv6 extension headers (hop-by-hop, routing, destination opts).
        var skipped = 0
        while (nextHeader in setOf(0, 43, 60) && offset + 2 <= totalLen && skipped < 4) {
            val extHeaderLen = ((buffer[offset + 1].toInt() and 0xFF) + 1) * 8
            if (offset + extHeaderLen > totalLen) return null
            nextHeader = buffer[offset].toInt() and 0xFF
            offset += extHeaderLen
            skipped++
        }

        val srcIp = IpCidrMatcher.formatIp(buffer.copyOfRange(8, 24))
        val dstIp = IpCidrMatcher.formatIp(buffer.copyOfRange(24, 40))
        return parseTransport(
            buffer = buffer,
            totalLen = totalLen,
            version = 6,
            ipHeaderLen = offset,
            protocol = nextHeader,
            srcIp = srcIp,
            dstIp = dstIp,
        )
    }

    private fun parseTransport(
        buffer: ByteArray,
        totalLen: Int,
        version: Int,
        ipHeaderLen: Int,
        protocol: Int,
        srcIp: String,
        dstIp: String,
    ): ParsedIpPacket {
        var srcPort = 0
        var dstPort = 0
        var payloadOffset = ipHeaderLen
        var tcpFlags = 0
        var tcpSeq = 0L
        var tcpAck = 0L
        var dnsQuery: DnsQueryInfo? = null

        when (protocol) {
            PROTO_UDP -> {
                if (ipHeaderLen + 8 <= totalLen) {
                    srcPort = u16(buffer, ipHeaderLen)
                    dstPort = u16(buffer, ipHeaderLen + 2)
                    payloadOffset = ipHeaderLen + 8
                    if (dstPort == DNS_PORT && payloadOffset + DNS_HEADER_SIZE <= totalLen) {
                        dnsQuery = parseDnsQuery(buffer, payloadOffset, totalLen - payloadOffset)
                    }
                }
            }
            PROTO_TCP -> {
                if (ipHeaderLen + 20 <= totalLen) {
                    srcPort = u16(buffer, ipHeaderLen)
                    dstPort = u16(buffer, ipHeaderLen + 2)
                    tcpSeq = u32(buffer, ipHeaderLen + 4)
                    tcpAck = u32(buffer, ipHeaderLen + 8)
                    val dataOffset = ((buffer[ipHeaderLen + 12].toInt() and 0xF0) ushr 4) * 4
                    tcpFlags = buffer[ipHeaderLen + 13].toInt() and 0x3F
                    payloadOffset = (ipHeaderLen + dataOffset.coerceAtLeast(20)).coerceAtMost(totalLen)
                }
            }
        }

        return ParsedIpPacket(
            version = version,
            headerLengthBytes = ipHeaderLen,
            totalLengthBytes = totalLen,
            protocolNumber = protocol,
            srcIp = srcIp,
            dstIp = dstIp,
            srcPort = srcPort,
            dstPort = dstPort,
            transportHeaderOffset = ipHeaderLen,
            payloadOffset = payloadOffset,
            payloadLength = (totalLen - payloadOffset).coerceAtLeast(0),
            dnsQuery = dnsQuery,
            tcpFlags = tcpFlags,
            tcpSeq = tcpSeq,
            tcpAck = tcpAck,
        )
    }

    /** Parses the first DNS question from a raw UDP payload slice `[offset, offset + length)`. */
    fun parseDnsQuery(buffer: ByteArray, offset: Int, length: Int): DnsQueryInfo? {
        if (length < DNS_HEADER_SIZE || offset < 0 || offset + length > buffer.size) return null
        val txId = u16(buffer, offset)
        val flags = u16(buffer, offset + 2)
        val isResponse = (flags and 0x8000) != 0
        if (isResponse) return null
        val qdCount = u16(buffer, offset + 4)
        if (qdCount < 1) return null

        val nameResult = readDnsName(buffer, offset, offset + DNS_HEADER_SIZE, offset + length) ?: return null
        val afterName = nameResult.nextOffset
        if (afterName + 4 > offset + length) return null
        val qType = u16(buffer, afterName)
        val qClass = u16(buffer, afterName + 2)
        val domain = DomainMatcher.normalize(nameResult.name)
        if (domain.isEmpty()) return null

        return DnsQueryInfo(
            transactionId = txId,
            domain = domain,
            qType = qType,
            qClass = qClass,
            queryEndOffset = (afterName + 4) - offset,
        )
    }

    /** Parses A (IPv4) and AAAA (IPv6) answer records from a raw DNS response payload. */
    fun parseDnsResponseAnswers(buffer: ByteArray, offset: Int, length: Int): List<DnsAnswerRecord> {
        if (length < DNS_HEADER_SIZE || offset < 0 || offset + length > buffer.size) return emptyList()
        val flags = u16(buffer, offset + 2)
        val isResponse = (flags and 0x8000) != 0
        if (!isResponse) return emptyList()

        val end = offset + length
        val qdCount = u16(buffer, offset + 4)
        val anCount = u16(buffer, offset + 6)
        var cursor = offset + DNS_HEADER_SIZE

        // Skip question section and remember first queried domain as fallback attribution.
        var queriedDomain: String? = null
        repeat(qdCount) { idx ->
            val qName = readDnsName(buffer, offset, cursor, end) ?: return emptyList()
            if (idx == 0) queriedDomain = DomainMatcher.normalize(qName.name)
            cursor = qName.nextOffset + 4
            if (cursor > end) return emptyList()
        }

        val answers = mutableListOf<DnsAnswerRecord>()
        repeat(anCount) {
            val aName = readDnsName(buffer, offset, cursor, end) ?: return answers
            cursor = aName.nextOffset
            if (cursor + 10 > end) return answers
            val type = u16(buffer, cursor)
            val ttl = u32(buffer, cursor + 4)
            val rdLength = u16(buffer, cursor + 8)
            cursor += 10
            if (cursor + rdLength > end) return answers

            val recordDomain = queriedDomain?.takeIf { it.isNotEmpty() }
                ?: DomainMatcher.normalize(aName.name)
            when {
                type == 1 && rdLength == 4 -> {
                    val ip = IpCidrMatcher.formatIp(buffer.copyOfRange(cursor, cursor + 4))
                    answers.add(DnsAnswerRecord(recordDomain, ip, ttl))
                }
                type == 28 && rdLength == 16 -> {
                    val ip = IpCidrMatcher.formatIp(buffer.copyOfRange(cursor, cursor + 16))
                    answers.add(DnsAnswerRecord(recordDomain, ip, ttl))
                }
            }
            cursor += rdLength
        }
        return answers
    }

    /**
     * Synthesizes a valid DNS `REFUSED` (RCODE=5) response payload echoing the original question.
     * Clients receive an immediate block reply instead of stalling until UDP timeout.
     */
    fun buildBlockedDnsResponsePayload(
        queryBuffer: ByteArray,
        queryOffset: Int,
        queryInfo: DnsQueryInfo,
    ): ByteArray {
        val totalLen = queryInfo.queryEndOffset.coerceAtLeast(DNS_HEADER_SIZE)
        val out = ByteArray(totalLen)
        // Copy header + question section directly from the original request.
        System.arraycopy(
            queryBuffer,
            queryOffset,
            out,
            0,
            totalLen.coerceAtMost(queryBuffer.size - queryOffset),
        )
        // Flags: QR=1 (response), OPCODE=0, AA=0, TC=0, RD=original, RA=1, RCODE=5 (REFUSED).
        val origFlags = u16(out, 2)
        val rdBit = origFlags and 0x0100
        val responseFlags = 0x8000 or rdBit or 0x0080 or 0x0005
        writeU16(out, 2, responseFlags)
        // QDCOUNT = 1, ANCOUNT = 0, NSCOUNT = 0, ARCOUNT = 0
        writeU16(out, 4, 1)
        writeU16(out, 6, 0)
        writeU16(out, 8, 0)
        writeU16(out, 10, 0)
        return out
    }

    /** Wraps a UDP payload inside a fresh IPv4 + UDP packet (with valid IPv4 header checksum). */
    fun buildIpv4UdpPacket(
        srcIp: String,
        dstIp: String,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray,
    ): ByteArray? {
        val src = IpCidrMatcher.parseIp(srcIp)?.takeIf { it.isIpv4 } ?: return null
        val dst = IpCidrMatcher.parseIp(dstIp)?.takeIf { it.isIpv4 } ?: return null
        val ipHeaderLen = 20
        val udpLen = 8 + payload.size
        val totalLen = ipHeaderLen + udpLen
        val packet = ByteArray(totalLen)

        // IPv4 header
        packet[0] = 0x45.toByte() // Version 4, IHL 5 (20 bytes)
        writeU16(packet, 2, totalLen)
        packet[8] = 64.toByte() // TTL
        packet[9] = PROTO_UDP.toByte()
        System.arraycopy(src.bytes, 0, packet, 12, 4)
        System.arraycopy(dst.bytes, 0, packet, 16, 4)
        writeU16(packet, 10, computeInternetChecksum(packet, 0, ipHeaderLen))

        // UDP header
        writeU16(packet, ipHeaderLen, srcPort)
        writeU16(packet, ipHeaderLen + 2, dstPort)
        writeU16(packet, ipHeaderLen + 4, udpLen)
        // Copy payload
        System.arraycopy(payload, 0, packet, ipHeaderLen + 8, payload.size)
        // UDP checksum (IPv4 pseudo-header)
        val udpChecksum = computeTransportIpv4Checksum(
            srcIp = src.bytes,
            dstIp = dst.bytes,
            protocol = PROTO_UDP,
            packet = packet,
            transportOffset = ipHeaderLen,
            transportLength = udpLen,
        )
        writeU16(packet, ipHeaderLen + 6, if (udpChecksum == 0) 0xFFFF else udpChecksum)
        return packet
    }

    /**
     * Builds an IPv4 TCP `RST+ACK` reply to reject a blocked outbound TCP packet immediately
     * instead of letting the client stall for ~30s retrying `SYN`.
     */
    fun buildIpv4TcpResetPacket(request: ParsedIpPacket): ByteArray? {
        if (request.version != 4 || request.protocolNumber != PROTO_TCP) return null
        val tcpFlags = request.tcpFlags
        // Never reply to an incoming RST packet (prevents RST storms).
        if ((tcpFlags and 0x04) != 0) return null

        val src = IpCidrMatcher.parseIp(request.dstIp)?.takeIf { it.isIpv4 } ?: return null
        val dst = IpCidrMatcher.parseIp(request.srcIp)?.takeIf { it.isIpv4 } ?: return null
        val ipHeaderLen = 20
        val tcpHeaderLen = 20
        val totalLen = ipHeaderLen + tcpHeaderLen
        val packet = ByteArray(totalLen)

        // IPv4 header
        packet[0] = 0x45.toByte()
        writeU16(packet, 2, totalLen)
        packet[8] = 64.toByte()
        packet[9] = PROTO_TCP.toByte()
        System.arraycopy(src.bytes, 0, packet, 12, 4)
        System.arraycopy(dst.bytes, 0, packet, 16, 4)
        writeU16(packet, 10, computeInternetChecksum(packet, 0, ipHeaderLen))

        // TCP header (swap src/dst ports, RST+ACK)
        writeU16(packet, ipHeaderLen, request.dstPort)
        writeU16(packet, ipHeaderLen + 2, request.srcPort)
        val isSyn = (tcpFlags and 0x02) != 0
        val isFin = (tcpFlags and 0x01) != 0
        val ackIncrement = if (request.payloadLength > 0) request.payloadLength.toLong()
        else if (isSyn || isFin) 1L else 0L
        val hasAck = (tcpFlags and 0x10) != 0
        val seqNum = if (hasAck) request.tcpAck else 0L
        val ackNum = (request.tcpSeq + ackIncrement) and 0xFFFFFFFFL
        writeU32(packet, ipHeaderLen + 4, seqNum)
        writeU32(packet, ipHeaderLen + 8, ackNum)
        packet[ipHeaderLen + 12] = 0x50.toByte() // Data offset = 5 (20 bytes)
        packet[ipHeaderLen + 13] = 0x14.toByte() // RST (0x04) + ACK (0x10)
        writeU16(packet, ipHeaderLen + 14, 0)    // Window size 0
        val tcpChecksum = computeTransportIpv4Checksum(
            srcIp = src.bytes,
            dstIp = dst.bytes,
            protocol = PROTO_TCP,
            packet = packet,
            transportOffset = ipHeaderLen,
            transportLength = tcpHeaderLen,
        )
        writeU16(packet, ipHeaderLen + 16, tcpChecksum)
        return packet
    }

    /** Computes RFC 1071 one's-complement checksum over `[offset, offset + length)`. */
    fun computeInternetChecksum(buffer: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            sum += u16(buffer, i)
            i += 2
        }
        if (i < end) {
            sum += (buffer[i].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return sum.inv().toInt() and 0xFFFF
    }

    private fun computeTransportIpv4Checksum(
        srcIp: ByteArray,
        dstIp: ByteArray,
        protocol: Int,
        packet: ByteArray,
        transportOffset: Int,
        transportLength: Int,
    ): Int {
        val pseudo = ByteArray(12 + transportLength)
        System.arraycopy(srcIp, 0, pseudo, 0, 4)
        System.arraycopy(dstIp, 0, pseudo, 4, 4)
        pseudo[9] = protocol.toByte()
        writeU16(pseudo, 10, transportLength)
        System.arraycopy(packet, transportOffset, pseudo, 12, transportLength)
        return computeInternetChecksum(pseudo, 0, pseudo.size)
    }

    private data class NameResult(val name: String, val nextOffset: Int)

    private fun readDnsName(
        buffer: ByteArray,
        dnsStart: Int,
        startOffset: Int,
        limit: Int,
    ): NameResult? {
        val labels = mutableListOf<String>()
        var cursor = startOffset
        var nextOffset = -1
        var jumps = 0

        while (cursor < limit) {
            val len = buffer[cursor].toInt() and 0xFF
            if (len == 0) {
                if (nextOffset == -1) nextOffset = cursor + 1
                break
            }
            if ((len and 0xC0) == 0xC0) {
                // DNS name compression pointer
                if (cursor + 1 >= limit || jumps >= MAX_COMPRESSION_JUMPS) return null
                val pointer = ((len and 0x3F) shl 8) or (buffer[cursor + 1].toInt() and 0xFF)
                val target = dnsStart + pointer
                if (target >= limit || target < dnsStart) return null
                if (nextOffset == -1) nextOffset = cursor + 2
                cursor = target
                jumps++
            } else {
                cursor++
                if (cursor + len > limit) return null
                labels.add(String(buffer, cursor, len, Charsets.US_ASCII))
                cursor += len
            }
        }
        if (nextOffset == -1) return null
        return NameResult(labels.joinToString("."), nextOffset)
    }

    private fun u16(buffer: ByteArray, offset: Int): Int =
        ((buffer[offset].toInt() and 0xFF) shl 8) or (buffer[offset + 1].toInt() and 0xFF)

    private fun u32(buffer: ByteArray, offset: Int): Long =
        ((buffer[offset].toLong() and 0xFF) shl 24) or
            ((buffer[offset + 1].toLong() and 0xFF) shl 16) or
            ((buffer[offset + 2].toLong() and 0xFF) shl 8) or
            (buffer[offset + 3].toLong() and 0xFF)

    private fun writeU16(buffer: ByteArray, offset: Int, value: Int) {
        buffer[offset] = ((value ushr 8) and 0xFF).toByte()
        buffer[offset + 1] = (value and 0xFF).toByte()
    }

    private fun writeU32(buffer: ByteArray, offset: Int, value: Long) {
        buffer[offset] = ((value ushr 24) and 0xFF).toByte()
        buffer[offset + 1] = ((value ushr 16) and 0xFF).toByte()
        buffer[offset + 2] = ((value ushr 8) and 0xFF).toByte()
        buffer[offset + 3] = (value and 0xFF).toByte()
    }
}
