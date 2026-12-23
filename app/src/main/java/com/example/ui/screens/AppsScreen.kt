package com.example.ui.screens

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Apps
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.apps.InstalledAppInfo
import com.example.data.db.FirewallRuleEntity
import com.example.engine.DefaultPolicy
import com.example.engine.RuleAction
import com.example.engine.RuleTargetType
import com.example.ui.AppFilterMode
import com.example.ui.components.EmptyStatePanel
import com.example.ui.components.openSystemAppInfo
import com.example.ui.theme.MonoDataStyle
import com.example.ui.theme.NetShieldColors

@Composable
fun AppsScreen(
    apps: List<InstalledAppInfo>,
    isLoading: Boolean,
    rules: List<FirewallRuleEntity>,
    defaultPolicy: DefaultPolicy,
    searchQuery: String,
    filterMode: AppFilterMode,
    onSearchChange: (String) -> Unit,
    onFilterChange: (AppFilterMode) -> Unit,
    onSetAppRule: (InstalledAppInfo, RuleAction?) -> Unit,
    onRefreshApps: () -> Unit,
    loadAppIcon: (String) -> Drawable?,
    onAppInfoError: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val context = LocalContext.current
    val semantic = NetShieldColors.current

    // Map packageName -> active APP rule action for instant lookup.
    val explicitAppActions = remember(rules) {
        rules
            .filter { it.enabled && it.targetType == RuleTargetType.APP.name }
            .associate { it.targetValue to runCatching { RuleAction.valueOf(it.action) }.getOrNull() }
    }

    val filteredApps = remember(apps, searchQuery, filterMode, explicitAppActions, defaultPolicy) {
        val q = searchQuery.trim().lowercase()
        apps.filter { app ->
            val explicit = explicitAppActions[app.packageName]
            val effectiveAllowed = when (explicit) {
                RuleAction.ALLOW -> true
                RuleAction.BLOCK -> false
                null -> defaultPolicy == DefaultPolicy.ALLOW_BY_DEFAULT
            }
            val matchesQuery = q.isEmpty() ||
                app.label.lowercase().contains(q) ||
                app.packageName.lowercase().contains(q)
            val matchesFilter = when (filterMode) {
                AppFilterMode.ALL -> true
                AppFilterMode.BLOCKED -> !effectiveAllowed
                AppFilterMode.ALLOWED -> effectiveAllowed
                AppFilterMode.USER -> !app.isSystemApp
                AppFilterMode.SYSTEM -> app.isSystemApp
            }
            matchesQuery && matchesFilter
        }
    }

    val blockedCount = remember(apps, explicitAppActions, defaultPolicy) {
        apps.count { app ->
            when (explicitAppActions[app.packageName]) {
                RuleAction.ALLOW -> false
                RuleAction.BLOCK -> true
                null -> defaultPolicy == DefaultPolicy.BLOCK_BY_DEFAULT
            }
        }
    }

    Column(modifier = modifier.fillMaxSize()) {
        // Header
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 12.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column {
                Text(
                    text = "Apps",
                    style = MaterialTheme.typography.headlineMedium,
                    color = MaterialTheme.colorScheme.onBackground,
                )
                Text(
                    text = "${apps.size} installed · $blockedCount blocked",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            IconButton(
                onClick = onRefreshApps,
                modifier = Modifier.testTag("apps_refresh_button"),
            ) {
                Icon(
                    imageVector = Icons.Outlined.Refresh,
                    contentDescription = "Refresh installed apps",
                )
            }
        }

        // Search input
        OutlinedTextField(
            value = searchQuery,
            onValueChange = onSearchChange,
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp)
                .testTag("apps_search_input"),
            placeholder = { Text("Search apps or package name") },
            leadingIcon = { Icon(Icons.Outlined.Search, contentDescription = null) },
            trailingIcon = {
                if (searchQuery.isNotEmpty()) {
                    IconButton(onClick = { onSearchChange("") }) {
                        Icon(Icons.Outlined.Close, contentDescription = "Clear search")
                    }
                }
            },
            singleLine = true,
            shape = RoundedCornerShape(14.dp),
        )

        Spacer(Modifier.height(10.dp))

        // Filter chips
        LazyRow(
            contentPadding = PaddingValues(horizontal = 16.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            items(AppFilterMode.entries) { mode ->
                FilterChip(
                    selected = filterMode == mode,
                    onClick = { onFilterChange(mode) },
                    label = { Text(mode.label) },
                )
            }
        }

        Spacer(Modifier.height(8.dp))

        when {
            isLoading -> {
                Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator()
                }
            }
            filteredApps.isEmpty() -> {
                EmptyStatePanel(
                    icon = Icons.Outlined.Apps,
                    title = "No matching apps",
                    body = "Try clearing the search query or switching to the All filter.",
                )
            }
            else -> {
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    items(filteredApps, key = { it.packageName }) { app ->
                        val explicit = explicitAppActions[app.packageName]
                        val isAllowed = when (explicit) {
                            RuleAction.ALLOW -> true
                            RuleAction.BLOCK -> false
                            null -> defaultPolicy == DefaultPolicy.ALLOW_BY_DEFAULT
                        }

                        AppRowCard(
                            app = app,
                            isAllowed = isAllowed,
                            hasExplicitRule = explicit != null,
                            loadAppIcon = loadAppIcon,
                            onToggleAllowed = { allow ->
                                val targetAction = if (allow) {
                                    if (defaultPolicy == DefaultPolicy.ALLOW_BY_DEFAULT) null else RuleAction.ALLOW
                                } else {
                                    if (defaultPolicy == DefaultPolicy.BLOCK_BY_DEFAULT) null else RuleAction.BLOCK
                                }
                                onSetAppRule(app, targetAction)
                            },
                            onOpenInfo = {
                                val ok = openSystemAppInfo(context, app.packageName)
                                if (!ok) {
                                    onAppInfoError("Unable to open system App Info for ${app.packageName}")
                                }
                            },
                            allowColor = semantic.allow,
                            blockColor = semantic.block,
                        )
                    }
                    item { Spacer(Modifier.height(12.dp)) }
                }
            }
        }
    }
}

@Composable
private fun AppRowCard(
    app: InstalledAppInfo,
    isAllowed: Boolean,
    hasExplicitRule: Boolean,
    loadAppIcon: (String) -> Drawable?,
    onToggleAllowed: (Boolean) -> Unit,
    onOpenInfo: () -> Unit,
    allowColor: androidx.compose.ui.graphics.Color,
    blockColor: androidx.compose.ui.graphics.Color,
) {
    val iconBitmap: ImageBitmap? = remember(app.packageName) {
        loadAppIcon(app.packageName)?.toSafeImageBitmap(96)
    }

    Surface(
        color = MaterialTheme.colorScheme.surfaceContainer,
        shape = RoundedCornerShape(16.dp),
        border = BorderStroke(
            width = 1.dp,
            color = if (!isAllowed && !app.isSelf) {
                blockColor.copy(alpha = 0.35f)
            } else {
                MaterialTheme.colorScheme.outlineVariant
            },
        ),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = 12.dp, end = 6.dp, top = 10.dp, bottom = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            if (iconBitmap != null) {
                Image(
                    bitmap = iconBitmap,
                    contentDescription = "${app.label} icon",
                    modifier = Modifier
                        .size(40.dp)
                        .clip(RoundedCornerShape(10.dp)),
                )
            } else {
                Box(
                    modifier = Modifier
                        .size(40.dp)
                        .clip(RoundedCornerShape(10.dp))
                        .background(MaterialTheme.colorScheme.surfaceContainerHigh),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        imageVector = Icons.Outlined.Apps,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(2.dp),
            ) {
                Text(
                    text = app.label,
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = app.packageName,
                    style = MonoDataStyle.copy(fontSize = MaterialTheme.typography.labelSmall.fontSize),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Row(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    val tag = when {
                        app.isSelf -> "Self (excluded)"
                        hasExplicitRule && isAllowed -> "Explicit Allow"
                        hasExplicitRule && !isAllowed -> "Explicit Block"
                        app.isSystemApp -> "System"
                        !app.requestsInternet -> "No INTERNET perm"
                        else -> "Default policy"
                    }
                    Text(
                        text = tag,
                        style = MaterialTheme.typography.labelSmall,
                        color = when {
                            app.isSelf -> MaterialTheme.colorScheme.primary
                            hasExplicitRule && !isAllowed -> blockColor
                            hasExplicitRule && isAllowed -> allowColor
                            else -> MaterialTheme.colorScheme.onSurfaceVariant
                        },
                    )
                }
            }

            // Opens Settings.ACTION_APPLICATION_DETAILS_SETTINGS with package: URI
            IconButton(
                onClick = onOpenInfo,
                modifier = Modifier.testTag("app_info_${app.packageName}"),
            ) {
                Icon(
                    imageVector = Icons.Outlined.Info,
                    contentDescription = "Open App Info for ${app.label}",
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(20.dp),
                )
            }

            Switch(
                checked = if (app.isSelf) true else isAllowed,
                onCheckedChange = onToggleAllowed,
                enabled = !app.isSelf,
                modifier = Modifier.testTag("app_toggle_${app.packageName}"),
                colors = SwitchDefaults.colors(
                    checkedTrackColor = allowColor.copy(alpha = 0.25f),
                    checkedThumbColor = allowColor,
                    uncheckedTrackColor = blockColor.copy(alpha = 0.25f),
                    uncheckedThumbColor = blockColor,
                ),
            )
        }
    }
}

private fun Drawable.toSafeImageBitmap(sizePx: Int): ImageBitmap? = runCatching {
    if (this is BitmapDrawable && bitmap != null && !bitmap.isRecycled) {
        bitmap.asImageBitmap()
    } else {
        val bmp = Bitmap.createBitmap(sizePx, sizePx, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(bmp)
        setBounds(0, 0, sizePx, sizePx)
        draw(canvas)
        bmp.asImageBitmap()
    }
}.getOrNull()
