package com.example.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DnsPacketParserTest {

    @Test
    fun `parses IPv4 UDP DNS query and synthesizes REFUSED reply`() {
        // Minimal DNS query for "ads.example.com" (type A, class IN)
        val dnsQuery = byteArrayOf(
            0x12, 0x34, // Transaction ID = 0x1234
            0x01, 0x00, // Flags: standard query, RD=1
            0x00, 0x01, // QDCOUNT = 1
            0x00, 0x00, // ANCOUNT = 0
            0x00, 0x00, // NSCOUNT = 0
            0x00, 0x00, // ARCOUNT = 0
            3, 'a'.code.toByte(), 'd'.code.toByte(), 's'.code.toByte(),
            7, 'e'.code.toByte(), 'x'.code.toByte(), 'a'.code.toByte(), 'm'.code.toByte(),
            'p'.code.toByte(), 'l'.code.toByte(), 'e'.code.toByte(),
            3, 'c'.code.toByte(), 'o'.code.toByte(), 'm'.code.toByte(),
            0x00,
            0x00, 0x01, // QTYPE = A
            0x00, 0x01, // QCLASS = IN
        )
        val ipPacket = DnsPacketParser.buildIpv4UdpPacket(
            srcIp = "10.88.0.1",
            dstIp = "10.88.0.2",
            srcPort = 54321,
            dstPort = 53,
            payload = dnsQuery,
        )
        assertNotNull(ipPacket)

        val parsed = DnsPacketParser.parseIpPacket(ipPacket!!, ipPacket.size)
        assertNotNull(parsed)
        assertEquals(FirewallProtocol.DNS, parsed!!.protocol)
        assertEquals("10.88.0.1", parsed.srcIp)
        assertEquals("10.88.0.2", parsed.dstIp)
        assertEquals(53, parsed.dstPort)
        assertNotNull(parsed.dnsQuery)
        assertEquals("ads.example.com", parsed.dnsQuery!!.domain)
        assertEquals(0x1234, parsed.dnsQuery!!.transactionId)

        val refused = DnsPacketParser.buildBlockedDnsResponsePayload(
            queryBuffer = ipPacket,
            queryOffset = parsed.payloadOffset,
            queryInfo = parsed.dnsQuery!!,
        )
        val respFlags = ((refused[2].toInt() and 0xFF) shl 8) or (refused[3].toInt() and 0xFF)
        assertTrue((respFlags and 0x8000) != 0) // QR=1 response
        assertEquals(5, respFlags and 0x000F) // RCODE=5 REFUSED
    }

    @Test
    fun `parses A record from DNS response`() {
        val dnsResponse = byteArrayOf(
            0x44, 0x55, // Tx ID
            0x81.toByte(), 0x80.toByte(), // Response, NOERROR
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x01, // ANCOUNT=1
            0x00, 0x00, 0x00, 0x00,
            // Question: example.com
            7, 'e'.code.toByte(), 'x'.code.toByte(), 'a'.code.toByte(), 'm'.code.toByte(),
            'p'.code.toByte(), 'l'.code.toByte(), 'e'.code.toByte(),
            3, 'c'.code.toByte(), 'o'.code.toByte(), 'm'.code.toByte(),
            0x00,
            0x00, 0x01, 0x00, 0x01,
            // Answer: pointer to offset 12 (0xC00C), A record, IN, TTL=120, RDLEN=4, 93.184.216.34
            0xC0.toByte(), 0x0C,
            0x00, 0x01,
            0x00, 0x01,
            0x00, 0x00, 0x00, 0x78,
            0x00, 0x04,
            93, 184.toByte(), 216.toByte(), 34,
        )
        val answers = DnsPacketParser.parseDnsResponseAnswers(dnsResponse, 0, dnsResponse.size)
        assertEquals(1, answers.size)
        assertEquals("example.com", answers[0].domain)
        assertEquals("93.184.216.34", answers[0].ip)
        assertEquals(120L, answers[0].ttlSeconds)
    }

    @Test
    fun `synthesizes IPv4 TCP RST-ACK for blocked SYN and ignores incoming RST`() {
        val synPacket = ParsedIpPacket(
            version = 4,
            headerLengthBytes = 20,
            totalLengthBytes = 40,
            protocolNumber = 6,
            srcIp = "10.88.0.1",
            dstIp = "142.250.1.100",
            srcPort = 51234,
            dstPort = 443,
            transportHeaderOffset = 20,
            payloadOffset = 40,
            payloadLength = 0,
            tcpFlags = 0x02, // SYN
            tcpSeq = 1000L,
            tcpAck = 0L,
        )
        val rstBytes = DnsPacketParser.buildIpv4TcpResetPacket(synPacket)
        assertNotNull(rstBytes)
        val parsedRst = DnsPacketParser.parseIpPacket(rstBytes!!, rstBytes.size)
        assertNotNull(parsedRst)
        assertEquals("142.250.1.100", parsedRst!!.srcIp)
        assertEquals("10.88.0.1", parsedRst.dstIp)
        assertEquals(443, parsedRst.srcPort)
        assertEquals(51234, parsedRst.dstPort)
        assertEquals(0x14, parsedRst.tcpFlags) // RST + ACK
        assertEquals(1001L, parsedRst.tcpAck)

        // Must never reply with RST to another RST packet.
        val incomingRst = synPacket.copy(tcpFlags = 0x04)
        assertEquals(null, DnsPacketParser.buildIpv4TcpResetPacket(incomingRst))
    }
}
