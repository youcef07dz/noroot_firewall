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
import com.example.engine.TunnelRoutingMode
import com.example.engine.TunnelRoutingPlanner
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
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
 * Uses Android's kernel-level per-app VPN routing via [TunnelRoutingPlanner] so **allowed apps
 * (for example YouTube in Block-by-Default allowlist mode) bypass the TUN and keep full native
 * TCP, HTTPS, QUIC/HTTP3, and IPv6 connectivity**, instead of being blackholed by a missing
 * userspace TCP stack:
 *
 * 1. **Block-by-default (`BLOCK_DEFAULT_ALLOWLIST`)**: Routes `0.0.0.0/0` (and optional `::/0`)
 *    into the local sinkhole TUN, and calls `addDisallowedApplication()` for our own app plus
 *    every explicitly allowed app. Blocked apps fail immediately (DNS `REFUSED` + TCP `RST+ACK`)
 *    and are logged as `BLOCK`.
 * 2. **Allow-by-default with blocked apps (`ALLOW_DEFAULT_BLOCKLIST`)**: Calls
 *    `addAllowedApplication()` for ONLY the blocked apps so they are sinkholed and logged while
 *    every allowed app stays on the real kernel network stack.
 * 3. **Allow-by-default with no blocked apps (`ALLOW_DEFAULT_SPLIT_DNS`)**: Routes ONLY the
 *    virtual DNS server (`10.88.0.2/32`) into the TUN so domain rules block with `REFUSED` and
 *    DNS queries are logged while all TCP/QUIC traffic flows natively.
 */
class FirewallVpnService : VpnService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var tunnelJob: Job? = null
    private var planObserverJob: Job? = null
    private var vpnInterface: ParcelFileDescriptor? = null
    private var activeRoutingKey: Pair<com.example.engine.TunnelRoutingPlan, Boolean>? = null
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
            ACTION_RELOAD -> {
                if (tunnelJob?.isActive == true || vpnInterface != null) {
                    Log.i(TAG, "Reloading TUN routing plan after policy/app rule change")
                    startForegroundWithNotification()
                    restartTunnel()
                }
                return START_STICKY
            }
            ACTION_START, null -> {
                if (tunnelJob?.isActive != true) {
                    startForegroundWithNotification()
                    startTunnel()
                    ensurePlanObserver()
                }
                return START_STICKY
            }
            else -> return START_NOT_STICKY
        }
    }

    override fun onRevoke() {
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
        val st = VpnStateHolder.status.value
        val notification = buildNotification(
            allowed = st.sessionAllowed,
            blocked = st.sessionBlocked,
            modeSummary = st.routingSummary,
        )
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

    private fun ensurePlanObserver() {
        if (planObserverJob?.isActive == true) return
        planObserverJob = serviceScope.launch {
            combine(repository.rules, repository.settings) { entities, currentSettings ->
                val plan = TunnelRoutingPlanner.plan(
                    selfPackage = packageName,
                    rules = entities.map { it.toEngineRule() },
                    defaultPolicy = currentSettings.defaultPolicy,
                )
                plan to currentSettings.ipv6CaptureEnabled
            }
                .distinctUntilChanged()
                .collect { key ->
                    val current = activeRoutingKey
                    if (current != null && current != key && vpnInterface != null) {
                        Log.i(TAG, "Routing plan changed -> reloading TUN: ${key.first.summary()}")
                        restartTunnel(overridePlan = key.first, overrideIpv6 = key.second)
                    }
                }
        }
    }

    private fun restartTunnel(
        overridePlan: com.example.engine.TunnelRoutingPlan? = null,
        overrideIpv6: Boolean? = null,
    ) {
        val previousJob = tunnelJob
        val previousFd = vpnInterface
        vpnInterface = null
        previousJob?.cancel()
        runCatching { previousFd?.close() }
        startTunnel(overridePlan = overridePlan, overrideIpv6 = overrideIpv6)
    }

    private fun startTunnel(
        overridePlan: com.example.engine.TunnelRoutingPlan? = null,
        overrideIpv6: Boolean? = null,
    ) {
        if (VpnStateHolder.status.value.state != TunnelState.RUNNING) {
            VpnStateHolder.setStarting()
        }
        val activeJob = serviceScope.launch {
            var localPfd: ParcelFileDescriptor? = null
            try {
                val settings = repository.settings.value
                val ipv6Enabled = overrideIpv6 ?: settings.ipv6CaptureEnabled
                val routingPlan = overridePlan ?: TunnelRoutingPlanner.plan(
                    selfPackage = packageName,
                    rules = repository.ruleEngine.snapshotRules(),
                    defaultPolicy = settings.defaultPolicy,
                )
                activeRoutingKey = routingPlan to ipv6Enabled

                val builder = Builder()
                    .setSession(getString(R.string.app_name))
                    .setMtu(TUN_MTU)
                    .addAddress(TUN_IPV4_ADDRESS, 32)
                    .addDnsServer(TUN_DNS_SERVER)
                    .setBlocking(true)

                if (routingPlan.captureFullTraffic) {
                    // Full sinkhole routing for the apps entering the TUN.
                    builder.addRoute("0.0.0.0", 0)
                    if (ipv6Enabled) {
                        runCatching {
                            builder.addAddress(TUN_IPV6_ADDRESS, 128)
                            builder.addRoute("::", 0)
                        }.onFailure { err ->
                            Log.w(TAG, "IPv6 tunnel setup skipped: ${err.message}")
                        }
                    }
                } else {
                    // Split-DNS mode: route ONLY our virtual DNS server so TCP/HTTPS/QUIC
                    // stay on the native kernel stack and never get blackholed.
                    builder.addRoute(TUN_DNS_SERVER, 32)
                }

                // Apply kernel-level per-app allowlist or blocklist routing.
                // Note: Android forbids mixing addAllowedApplication and addDisallowedApplication.
                if (routingPlan.allowedPackages.isNotEmpty()) {
                    routingPlan.allowedPackages.forEach { pkg ->
                        runCatching {
                            builder.addAllowedApplication(pkg)
                        }.onFailure { err ->
                            Log.w(TAG, "Could not add blocked app $pkg to TUN: ${err.message}")
                        }
                    }
                } else {
                    routingPlan.disallowedPackages.forEach { pkg ->
                        runCatching {
                            builder.addDisallowedApplication(pkg)
                        }.onFailure { err ->
                            Log.w(TAG, "Could not exclude app $pkg from TUN: ${err.message}")
                        }
                    }
                }

                val pfd = builder.establish()
                if (pfd == null) {
                    VpnStateHolder.setError("Android returned a null TUN interface. Ensure VPN consent is granted.")
                    stopSelf()
                    return@launch
                }

                localPfd = pfd
                vpnInterface = pfd
                val summary = routingPlan.summary()
                VpnStateHolder.setRunning(routingMode = routingPlan.mode, routingSummary = summary)
                updateNotification(
                    allowed = VpnStateHolder.status.value.sessionAllowed,
                    blocked = VpnStateHolder.status.value.sessionBlocked,
                    modeSummary = summary,
                )
                Log.i(TAG, "TUN established: $summary (fullTraffic=${routingPlan.captureFullTraffic}, ipv6=${settings.ipv6CaptureEnabled})")

                runPacketLoop(pfd, routingPlan.mode)
            } catch (sec: SecurityException) {
                Log.e(TAG, "VPN permission missing", sec)
                VpnStateHolder.setError(sec.message ?: "VPN permission revoked")
                stopSelf()
            } catch (io: IOException) {
                Log.e(TAG, "Tunnel I/O error", io)
                if (isActive && vpnInterface === localPfd) {
                    VpnStateHolder.setError(io.message ?: "TUN I/O error")
                }
            } finally {
                if (localPfd != null && vpnInterface === localPfd) {
                    vpnInterface = null
                }
                runCatching { localPfd?.close() }
                if (isActive && tunnelJob?.isActive != true &&
                    (VpnStateHolder.status.value.state == TunnelState.RUNNING ||
                        VpnStateHolder.status.value.state == TunnelState.STARTING)
                ) {
                    VpnStateHolder.setStopped()
                }
            }
        }
        tunnelJob = activeJob
    }

    private fun stopTunnel() {
        planObserverJob?.cancel()
        planObserverJob = null
        activeRoutingKey = null
        tunnelJob?.cancel()
        tunnelJob = null
        val current = vpnInterface
        vpnInterface = null
        runCatching { current?.close() }
        VpnStateHolder.setStopped()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
    }

    private fun runPacketLoop(pfd: ParcelFileDescriptor, mode: TunnelRoutingMode) {
        val input = FileInputStream(pfd.fileDescriptor)
        val output = FileOutputStream(pfd.fileDescriptor)
        val buffer = ByteArray(MAX_PACKET_SIZE)
        var lastNotificationUpdateMs = 0L
        val isSinkholeMode = mode == TunnelRoutingMode.BLOCK_DEFAULT_ALLOWLIST ||
            mode == TunnelRoutingMode.ALLOW_DEFAULT_BLOCKLIST

        while (serviceScope.isActive && vpnInterface === pfd) {
            val length = try {
                input.read(buffer)
            } catch (_: IOException) {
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

            val evaluated = repository.evaluatePacket(context)
            // Any packet routed into a per-app sinkhole TUN belongs to a blocked app
            // (allowed apps are excluded at kernel level via addDisallowedApplication/addAllowedApplication).
            val isAllowed = if (isSinkholeMode) false else evaluated.action == RuleAction.ALLOW
            val decision = if (isSinkholeMode && evaluated.action == RuleAction.ALLOW) {
                evaluated.copy(
                    action = RuleAction.BLOCK,
                    reason = "Blocked by per-app sinkhole policy (${mode.name})",
                )
            } else {
                evaluated
            }

            val isDns = dnsQuery != null
            val settings = repository.settings.value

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
                    if (!isAllowed) {
                        if (packet.version == 4 && settings.dnsBlockingEnabled) {
                            val refusedPayload = DnsPacketParser.buildBlockedDnsResponsePayload(
                                queryBuffer = buffer,
                                queryOffset = packet.payloadOffset,
                                queryInfo = dnsQuery,
                            )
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

                // Blocked IPv4 TCP packet -> send immediate RST+ACK so blocked apps fail fast
                // instead of stalling on SYN retransmissions.
                !isAllowed && packet.protocol == FirewallProtocol.TCP && packet.version == 4 -> {
                    DnsPacketParser.buildIpv4TcpResetPacket(packet)?.let { rst ->
                        writePacket(output, rst)
                    }
                }

                // All other blocked packets (UDP, ICMP, IPv6) are silently dropped in the sinkhole.
                else -> Unit
            }

            val now = System.currentTimeMillis()
            if (now - lastNotificationUpdateMs >= 1_500L) {
                lastNotificationUpdateMs = now
                val st = VpnStateHolder.status.value
                updateNotification(st.sessionAllowed, st.sessionBlocked, st.routingSummary)
            }
        }
    }

    /**
     * Forwards an allowed DNS query (in Split-DNS mode) through a `protect()`ed UDP socket,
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

    private fun buildNotification(allowed: Long, blocked: Long, modeSummary: String?): Notification {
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

        val text = if (!modeSummary.isNullOrBlank()) {
            "$modeSummary · $blocked blocked"
        } else {
            getString(R.string.vpn_notification_text, allowed, blocked)
        }

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle(getString(R.string.vpn_notification_title))
            .setContentText(text)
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

    private fun updateNotification(allowed: Long, blocked: Long, modeSummary: String?) {
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        runCatching {
            manager.notify(NOTIFICATION_ID, buildNotification(allowed, blocked, modeSummary))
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
        const val ACTION_RELOAD = "com.example.vpn.ACTION_RELOAD"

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

        fun reload(context: Context) {
            if (VpnStateHolder.status.value.state != TunnelState.RUNNING) return
            val intent = Intent(context, FirewallVpnService::class.java).apply {
                action = ACTION_RELOAD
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
