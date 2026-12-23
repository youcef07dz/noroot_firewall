package com.example.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.os.Build
import android.os.Process
import com.example.data.apps.InstalledAppsProvider
import com.example.engine.ParsedIpPacket
import java.net.InetSocketAddress

/**
 * Resolves the owning Android app UID and package name for a captured TUN packet.
 *
 * Platform limitation note:
 * - On **Android 10+ (API 29+)**, `ConnectivityManager.getConnectionOwnerUid()` is the
 *   official non-root API for resolving TCP/UDP socket owners.
 * - On **Android 8.0–9 (API 26–28)**, Android has no public API for per-packet UID lookup
 *   for arbitrary apps inside a TUN (`VpnService` does not attach UID metadata to packets).
 *   In that case, this returns `INVALID_UID` and logs the connection as unknown app unless
 *   a per-app `addAllowedApplication`/`addDisallowedApplication` tunnel split is used.
 */
class UidResolver(
    context: Context,
    private val appsProvider: InstalledAppsProvider,
) {
    private val connectivityManager =
        context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager

    data class OwnerInfo(
        val uid: Int,
        val packageName: String?,
        val appLabel: String,
    )

    fun resolve(packet: ParsedIpPacket): OwnerInfo {
        val uid = lookupUid(packet)
        if (uid == Process.INVALID_UID || uid < 0) {
            return OwnerInfo(
                uid = Process.INVALID_UID,
                packageName = null,
                appLabel = if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
                    "Unknown (API < 29)"
                } else {
                    "System / Unknown"
                },
            )
        }
        val pkg = appsProvider.resolvePackageForUid(uid)
        val label = appsProvider.resolveLabel(pkg)
        return OwnerInfo(uid = uid, packageName = pkg, appLabel = label)
    }

    private fun lookupUid(packet: ParsedIpPacket): Int {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            return Process.INVALID_UID
        }
        // ConnectivityManager.getConnectionOwnerUid supports TCP (6) and UDP (17).
        if (packet.protocolNumber != 6 && packet.protocolNumber != 17) {
            return Process.INVALID_UID
        }
        val cm = connectivityManager ?: return Process.INVALID_UID
        return runCatching {
            val local = InetSocketAddress(packet.srcIp, packet.srcPort)
            val remote = InetSocketAddress(packet.dstIp, packet.dstPort)
            cm.getConnectionOwnerUid(packet.protocolNumber, local, remote)
        }.getOrDefault(Process.INVALID_UID)
    }
}
