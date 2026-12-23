package com.example.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import com.example.MainActivity
import com.example.NetShieldApp
import com.example.R
import com.example.data.repository.FirewallRepository
import com.example.engine.DnsPacketParser
import com.example.engine.FirewallProtocol
import com.example.engine.IpCidrMatcher
import com.example.engine.PacketContext
import com.example.engine.ParsedIpPacket
import com.example.engine.RuleAction
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.ByteBuffer

/**
 * Rootless local firewall built on Android's [VpnService] API.
 *
 * How it works:
 * 1. Creates a local TUN interface (`10.88.0.1/32` and optional `fd88::1/128`) routing default traffic
 *    into this process. Our own package is excluded via `addDisallowedApplication(packageName)` so
 *    forwarding sockets never recurse into the tunnel.
 * 2. Reads raw IPv4/IPv6 packets from the TUN file descriptor.
 * 3. Resolves owning app UID/package on API 29+ via [UidResolver] (`getConnectionOwnerUid`).
 * 4. Inspects DNS queries (UDP/53) to enforce domain rules immediately by returning a synthesized
 *    DNS `REFUSED` packet, and parses A/AAAA answers from allowed DNS replies into
 *    [com.example.engine.DnsDomainCache] so later IP packets inherit domain context.
 * 5. Evaluates every packet against [com.example.engine.RuleEngine] (hot-reloaded from Room).
 * 6. Logs every decision asynchronously through [com.example.data.logging.ConnectionLogger].
 * 7. Forwards allowed DNS and IPv4 UDP datagrams through `protect()`ed sockets.
 *
 * Explicit rootless limitations (also surfaced inside the app's Architecture & Limits sheet):
 * - Cannot inspect traffic from apps that bypass the VPN (e.g. disallowed apps or other profiles)
 *   or Encrypted DNS (DoH/DoT) payloads.
 * - Full arbitrary userspace TCP forwarding (re-assembling TCP streams, window scaling, TLS) is
 *   beyond a pure-Kotlin TUN loop without a native lwIP/`tun2socks` engine; TCP packets are
 *   accurately evaluated, logged, and dropped when blocked (allowed TCP logging notes that
 *   a full native TCP relay is required to carry arbitrary bidirectional TCP streams inside a TUN).
 * - Only one active `VpnService` can run on Android at a time.
 */
class FirewallVpnService : VpnService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var tunnelJob: Job? = null
    private var vpnInterface: ParcelFileDescriptor? = null
    private val writeLock = Any()

    private lateinit var repository: FirewallRepository
    private lateinit var uidResolver: UidResolver

    override fun onCreate() {
        super.onCreate()
        repository = (application as NetShieldApp).repository
        uidResolver = UidResolver(this, repository.appsProvider)
        ensureNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopTunnel()
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_START, null -> {
                if (tunnelJob?.isActive != true) {
                    startForegroundWithNotification()
                    startTunnel()
                }
                return START_STICKY
            }
            else -> return START_NOT_STICKY
        }
    }

    override fun onRevoke() {
        // Called by Android if the user revokes VPN consent or another VPN takes over.
        stopTunnel()
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopTunnel()
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun startForegroundWithNotification() {
        val notification = buildNotification(allowed = 0L, blocked = 0L)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceCompat.startForeground(
                this,
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun startTunnel() {
        VpnStateHolder.setStarting()
        tunnelJob = serviceScope.launch {
            try {
                val settings = repository.settings.value
                val builder = Builder()
                    .setSession(getString(R.string.app_name))
                    .setMtu(TUN_MTU)
                    .addAddress(TUN_IPV4_ADDRESS, 32)
                    .addRoute("0.0.0.0", 0)
                    .addDnsServer(TUN_DNS_SERVER)
                    .setBlocking(true)

                // Capture IPv6 default route when enabled so IPv6 rules & logs are enforced.
                if (settings.ipv6CaptureEnabled) {
                    runCatching {
                        builder.addAddress(TUN_IPV6_ADDRESS, 128)
                        builder.addRoute("::", 0)
                    }.onFailure { err ->
                        Log.w(TAG, "IPv6 tunnel setup skipped: ${err.message}")
                    }
                }

                // Prevent our own forwarding sockets from looping back through the TUN.
                runCatching {
                    builder.addDisallowedApplication(packageName)
                }.onFailure { err ->
                    Log.w(TAG, "Could not exclude self from VPN: ${err.message}")
                }

                val pfd = builder.establish()
                if (pfd == null) {
                    VpnStateHolder.setError("Android returned a null TUN interface. Ensure VPN consent is granted.")
                    stopSelf()
                    return@launch
                }

                vpnInterface = pfd
                VpnStateHolder.setRunning()
                Log.i(TAG, "Local firewall TUN established (IPv6=${settings.ipv6CaptureEnabled})")

                runPacketLoop(pfd)
            } catch (sec: SecurityException) {
                Log.e(TAG, "VPN permission missing", sec)
                VpnStateHolder.setError(sec.message ?: "VPN permission revoked")
                stopSelf()
            } catch (io: IOException) {
                Log.e(TAG, "Tunnel I/O error", io)
                if (isActive) {
                    VpnStateHolder.setError(io.message ?: "TUN I/O error")
                }
            } finally {
                closeInterface()
                if (VpnStateHolder.status.value.state == TunnelState.RUNNING ||
                    VpnStateHolder.status.value.state == TunnelState.STARTING
                ) {
                    VpnStateHolder.setStopped()
                }
            }
        }
    }

    private fun stopTunnel() {
        tunnelJob?.cancel()
        tunnelJob = null
        closeInterface()
        VpnStateHolder.setStopped()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
    }

    private fun closeInterface() {
        val current = vpnInterface
        vpnInterface = null
        runCatching { current?.close() }
    }

    private fun runPacketLoop(pfd: ParcelFileDescriptor) {
        val input = FileInputStream(pfd.fileDescriptor)
        val output = FileOutputStream(pfd.fileDescriptor)
        val buffer = ByteArray(MAX_PACKET_SIZE)
        var lastNotificationUpdateMs = 0L

        while (serviceScope.isActive) {
            val length = try {
                input.read(buffer)
            } catch (e: IOException) {
                break
            }
            if (length <= 0) continue

            val packet = DnsPacketParser.parseIpPacket(buffer, length) ?: continue
            val owner = uidResolver.resolve(packet)
            val dnsQuery = packet.dnsQuery
            val cachedDomain = dnsQuery?.domain ?: repository.domainCache.lookup(packet.dstIp)

            val context = PacketContext(
                packageName = owner.packageName,
                appLabel = owner.appLabel,
                uid = owner.uid,
                destinationIp = packet.dstIp,
                domain = cachedDomain,
                port = packet.dstPort,
                protocol = packet.protocol,
                timestampMs = System.currentTimeMillis(),
            )

            val decision = repository.evaluatePacket(context)
            val isAllowed = decision.action == RuleAction.ALLOW
            val isDns = dnsQuery != null
            val settings = repository.settings.value

            // Log blocked decisions always; respect user preference for allowed traffic volume.
            if (!isAllowed || settings.logAllowedConnections) {
                repository.logger.record(context, decision)
            }

            VpnStateHolder.recordDecision(
                allowed = isAllowed,
                isDns = isDns,
                cacheSize = repository.domainCache.size(),
            )

            when {
                // DNS query interception (UDP port 53)
                isDns && dnsQuery != null -> {
                    if (!isAllowed && settings.dnsBlockingEnabled) {
                        val refusedPayload = DnsPacketParser.buildBlockedDnsResponsePayload(
                            queryBuffer = buffer,
                            queryOffset = packet.payloadOffset,
                            queryInfo = dnsQuery,
                        )
                        if (packet.version == 4) {
                            DnsPacketParser.buildIpv4UdpPacket(
                                srcIp = packet.dstIp,
                                dstIp = packet.srcIp,
                                srcPort = packet.dstPort,
                                dstPort = packet.srcPort,
                                payload = refusedPayload,
                            )?.let { reply -> writePacket(output, reply) }
                        }
                    } else if (packet.version == 4) {
                        val queryCopy = buffer.copyOfRange(packet.payloadOffset, packet.totalLengthBytes)
                        serviceScope.launch {
                            forwardDnsQuery(
                                originalPacket = packet,
                                queryBytes = queryCopy,
                                upstreamDnsIp = settings.upstreamDnsIp,
                                output = output,
                            )
                        }
                    }
                }

                // Non-DNS UDP datagrams (IPv4)
                packet.protocol == FirewallProtocol.UDP && packet.version == 4 && isAllowed -> {
                    val payloadCopy = buffer.copyOfRange(packet.payloadOffset, packet.totalLengthBytes)
                    serviceScope.launch {
                        forwardUdpDatagram(
                            originalPacket = packet,
                            payload = payloadCopy,
                            output = output,
                        )
                    }
                }

                // Blocked packets (TCP, ICMP, UDP, IPv6) are silently dropped in the tunnel.
                // Allowed TCP streams require a userspace TCP/IP stack (e.g. lwIP/tun2socks);
                // see Architecture & Limits documentation for details.
                else -> Unit
            }

            val now = System.currentTimeMillis()
            if (now - lastNotificationUpdateMs >= 1_500L) {
                lastNotificationUpdateMs = now
                val st = VpnStateHolder.status.value
                updateNotification(st.sessionAllowed, st.sessionBlocked)
            }
        }
    }

    /**
     * Forwards an allowed DNS query through a `protect()`ed UDP socket to the upstream resolver,
     * caches returned A/AAAA records in [DnsDomainCache], and injects the reply into the TUN.
     */
    private fun forwardDnsQuery(
        originalPacket: ParsedIpPacket,
        queryBytes: ByteArray,
        upstreamDnsIp: String,
        output: FileOutputStream,
    ) {
        val targetDns = if (IpCidrMatcher.validateIp(upstreamDnsIp).isValid) {
            upstreamDnsIp
        } else {
            DEFAULT_UPSTREAM_DNS
        }

        var socket: DatagramSocket? = null
        try {
            socket = DatagramSocket()
            if (!protect(socket)) {
                Log.w(TAG, "protect() returned false for DNS socket")
                return
            }
            socket.soTimeout = 3_000
            val upstreamAddr = InetAddress.getByName(targetDns)
            socket.send(DatagramPacket(queryBytes, queryBytes.size, upstreamAddr, 53))

            val replyBuf = ByteArray(1_500)
            val replyPacket = DatagramPacket(replyBuf, replyBuf.size)
            socket.receive(replyPacket)

            val responsePayload = replyBuf.copyOf(replyPacket.length)

            // Populate IP -> domain cache so subsequent TCP/UDP connections inherit hostname attribution.
            val answers = DnsPacketParser.parseDnsResponseAnswers(responsePayload, 0, responsePayload.size)
            answers.forEach { ans ->
                repository.domainCache.put(ans.ip, ans.domain, ans.ttlSeconds)
            }

            DnsPacketParser.buildIpv4UdpPacket(
                srcIp = originalPacket.dstIp,
                dstIp = originalPacket.srcIp,
                srcPort = originalPacket.dstPort,
                dstPort = originalPacket.srcPort,
                payload = responsePayload,
            )?.let { tunReply -> writePacket(output, tunReply) }
        } catch (e: Exception) {
            Log.d(TAG, "DNS forward failed: ${e.message}")
        } finally {
            runCatching { socket?.close() }
        }
    }

    /** Forwards a single allowed IPv4 UDP datagram via a `protect()`ed socket and relays one reply. */
    private fun forwardUdpDatagram(
        originalPacket: ParsedIpPacket,
        payload: ByteArray,
        output: FileOutputStream,
    ) {
        var socket: DatagramSocket? = null
        try {
            socket = DatagramSocket()
            if (!protect(socket)) return
            socket.soTimeout = 4_000
            val remote = InetAddress.getByName(originalPacket.dstIp)
            socket.send(DatagramPacket(payload, payload.size, remote, originalPacket.dstPort))

            val replyBuf = ByteArray(1_500)
            val replyPacket = DatagramPacket(replyBuf, replyBuf.size)
            socket.receive(replyPacket)

            val responsePayload = replyBuf.copyOf(replyPacket.length)
            DnsPacketParser.buildIpv4UdpPacket(
                srcIp = originalPacket.dstIp,
                dstIp = originalPacket.srcIp,
                srcPort = originalPacket.dstPort,
                dstPort = originalPacket.srcPort,
                payload = responsePayload,
            )?.let { tunReply -> writePacket(output, tunReply) }
        } catch (_: Exception) {
            // Best-effort single-shot UDP relay timeout/unreachable.
        } finally {
            runCatching { socket?.close() }
        }
    }

    private fun writePacket(output: FileOutputStream, packet: ByteArray) {
        synchronized(writeLock) {
            runCatching {
                val bb = ByteBuffer.wrap(packet)
                output.write(bb.array(), 0, bb.limit())
            }
        }
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.vpn_notification_channel_name),
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = getString(R.string.vpn_notification_channel_desc)
                setShowBadge(false)
            }
            manager.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(allowed: Long, blocked: Long): Notification {
        val openAppIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val openPending = PendingIntent.getActivity(
            this,
            100,
            openAppIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val stopIntent = Intent(this, FirewallVpnService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPending = PendingIntent.getService(
            this,
            101,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle(getString(R.string.vpn_notification_title))
            .setContentText(getString(R.string.vpn_notification_text, allowed, blocked))
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openPending)
            .addAction(
                android.R.drawable.ic_menu_close_clear_cancel,
                getString(R.string.vpn_notification_action_stop),
                stopPending,
            )
            .build()
    }

    private fun updateNotification(allowed: Long, blocked: Long) {
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        runCatching {
            manager.notify(NOTIFICATION_ID, buildNotification(allowed, blocked))
        }
    }

    companion object {
        private const val TAG = "FirewallVpnService"
        private const val CHANNEL_ID = "netshield_vpn_status"
        private const val NOTIFICATION_ID = 4201

        private const val TUN_MTU = 1_500
        private const val MAX_PACKET_SIZE = 32_767
        private const val TUN_IPV4_ADDRESS = "10.88.0.1"
        private const val TUN_DNS_SERVER = "10.88.0.2"
        private const val TUN_IPV6_ADDRESS = "fd88::1"
        private const val DEFAULT_UPSTREAM_DNS = "8.8.8.8"

        const val ACTION_START = "com.example.vpn.ACTION_START"
        const val ACTION_STOP = "com.example.vpn.ACTION_STOP"

        fun start(context: Context) {
            val intent = Intent(context, FirewallVpnService::class.java).apply {
                action = ACTION_START
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            val intent = Intent(context, FirewallVpnService::class.java).apply {
                action = ACTION_STOP
            }
            context.startService(intent)
        }
    }
}
