package com.example.data.apps

import android.Manifest
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.drawable.Drawable
import android.os.Build
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.concurrent.ConcurrentHashMap

/** Metadata describing an installed Android application for the firewall app list. */
data class InstalledAppInfo(
    val packageName: String,
    val label: String,
    val uid: Int,
    val isSystemApp: Boolean,
    val requestsInternet: Boolean,
    val isSelf: Boolean,
)

/**
 * Queries installed packages and maintains a fast UID -> package/label lookup cache
 * for attributing VPN packets to owning apps without blocking the packet thread.
 */
class InstalledAppsProvider(private val context: Context) {

    private val pm: PackageManager = context.packageManager
    private val uidToPackageCache = ConcurrentHashMap<Int, String>()
    private val packageToLabelCache = ConcurrentHashMap<String, String>()

    suspend fun loadInstalledApps(): List<InstalledAppInfo> = withContext(Dispatchers.IO) {
        val packages = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getInstalledPackages(
                    PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong())
                )
            } else {
                @Suppress("DEPRECATION")
                pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
            }
        }.getOrElse { emptyList() }

        packages.mapNotNull { pkgInfo ->
            val appInfo = pkgInfo.applicationInfo ?: return@mapNotNull null
            val label = runCatching { pm.getApplicationLabel(appInfo).toString() }
                .getOrDefault(pkgInfo.packageName)
            val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            val requestsInternet = pkgInfo.requestedPermissions
                ?.contains(Manifest.permission.INTERNET) == true
            val isSelf = pkgInfo.packageName == context.packageName

            uidToPackageCache.putIfAbsent(appInfo.uid, pkgInfo.packageName)
            packageToLabelCache[pkgInfo.packageName] = label

            InstalledAppInfo(
                packageName = pkgInfo.packageName,
                label = label,
                uid = appInfo.uid,
                isSystemApp = isSystem,
                requestsInternet = requestsInternet,
                isSelf = isSelf,
            )
        }.sortedWith(
            compareBy<InstalledAppInfo> { it.isSystemApp }
                .thenBy { it.label.lowercase() }
        )
    }

    fun loadAppIcon(packageName: String): Drawable? = runCatching {
        pm.getApplicationIcon(packageName)
    }.getOrNull()

    fun resolvePackageForUid(uid: Int): String? {
        if (uid < 0) return null
        uidToPackageCache[uid]?.let { return it }
        val resolved = runCatching { pm.getPackagesForUid(uid)?.firstOrNull() }.getOrNull()
        if (resolved != null) {
            uidToPackageCache[uid] = resolved
        }
        return resolved
    }

    fun resolveLabel(packageName: String?): String {
        if (packageName.isNullOrBlank()) return "System / Unknown"
        packageToLabelCache[packageName]?.let { return it }
        val label = runCatching {
            val appInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getApplicationInfo(packageName, PackageManager.ApplicationInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                pm.getApplicationInfo(packageName, 0)
            }
            pm.getApplicationLabel(appInfo).toString()
        }.getOrDefault(packageName.substringAfterLast('.'))
        packageToLabelCache[packageName] = label
        return label
    }
}
