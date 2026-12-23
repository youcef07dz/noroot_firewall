package com.example.vpn

import com.example.engine.TunnelRoutingMode
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

enum class TunnelState {
    STOPPED,
    STARTING,
    RUNNING,
    ERROR,
}

/** Live runtime telemetry exposed by [FirewallVpnService] to the UI layer. */
data class VpnRuntimeStatus(
    val state: TunnelState = TunnelState.STOPPED,
    val startedAtMs: Long? = null,
    val sessionAllowed: Long = 0L,
    val sessionBlocked: Long = 0L,
    val dnsQueriesInspected: Long = 0L,
    val dnsQueriesBlocked: Long = 0L,
    val cachedDomains: Int = 0,
    val routingMode: TunnelRoutingMode? = null,
    val routingSummary: String? = null,
    val lastError: String? = null,
)

/** Process-wide state holder bridging [FirewallVpnService] and Compose ViewModels. */
object VpnStateHolder {

    private val _status = MutableStateFlow(VpnRuntimeStatus())
    val status: StateFlow<VpnRuntimeStatus> = _status.asStateFlow()

    fun setStarting() {
        _status.value = VpnRuntimeStatus(state = TunnelState.STARTING)
    }

    fun setRunning(
        routingMode: TunnelRoutingMode,
        routingSummary: String,
        nowMs: Long = System.currentTimeMillis(),
    ) {
        _status.update { current ->
            current.copy(
                state = TunnelState.RUNNING,
                startedAtMs = current.startedAtMs ?: nowMs,
                routingMode = routingMode,
                routingSummary = routingSummary,
                lastError = null,
            )
        }
    }

    fun setStopped() {
        _status.value = VpnRuntimeStatus(state = TunnelState.STOPPED)
    }

    fun setError(message: String) {
        _status.value = VpnRuntimeStatus(
            state = TunnelState.ERROR,
            lastError = message,
        )
    }

    fun recordDecision(allowed: Boolean, isDns: Boolean, cacheSize: Int) {
        _status.update { current ->
            current.copy(
                sessionAllowed = if (allowed) current.sessionAllowed + 1 else current.sessionAllowed,
                sessionBlocked = if (!allowed) current.sessionBlocked + 1 else current.sessionBlocked,
                dnsQueriesInspected = if (isDns) current.dnsQueriesInspected + 1 else current.dnsQueriesInspected,
                dnsQueriesBlocked = if (isDns && !allowed) current.dnsQueriesBlocked + 1 else current.dnsQueriesBlocked,
                cachedDomains = cacheSize,
            )
        }
    }
}
