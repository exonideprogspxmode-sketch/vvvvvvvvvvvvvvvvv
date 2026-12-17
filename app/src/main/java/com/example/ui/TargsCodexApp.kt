package com.example.ui

import android.Manifest
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBars
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Dashboard
import androidx.compose.material.icons.filled.NetworkCheck
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Terminal
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.NavigationRailItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.VerticalDivider
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.NavDestination.Companion.hierarchy
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import com.example.R
import com.example.ui.components.AppBrandLogo
import com.example.ui.components.StatusPill
import com.example.ui.components.TargsAnimatedToastBanner
import com.example.ui.screens.DashboardScreen
import com.example.ui.screens.DecodersScreen
import com.example.ui.screens.LogsAlertsScreen
import com.example.ui.screens.PacketsScreen
import com.example.ui.screens.SettingsScreen
import com.example.ui.theme.AmberContainer
import com.example.ui.theme.AmberWarning
import com.example.ui.theme.GoldContainer
import com.example.ui.theme.GoldPrimary
import com.example.ui.theme.GoldSoft
import com.example.ui.theme.GreenContainer
import com.example.ui.theme.GreenLive
import com.example.ui.theme.ObsidianBg
import com.example.ui.theme.ObsidianOutline
import com.example.ui.theme.ObsidianSurface
import com.example.ui.theme.RedContainer
import com.example.ui.theme.RedStop
import com.example.ui.theme.TerminalCyan
import com.example.ui.theme.TerminalCyanContainer
import com.example.ui.theme.TerminalCyanSoft
import com.example.ui.theme.TextMuted
import com.example.ui.theme.TextPrimary
import com.example.ui.theme.TextSecondary
import kotlinx.coroutines.delay

private data class NavDestinationItem(
    val route: String,
    val labelRes: Int,
    val icon: ImageVector,
    val tag: String
)

private val navItems = listOf(
    NavDestinationItem("route_dashboard", R.string.nav_dashboard, Icons.Default.Dashboard, "nav_dashboard"),
    NavDestinationItem("route_packets", R.string.nav_packets, Icons.Default.NetworkCheck, "nav_packets"),
    NavDestinationItem("route_logs", R.string.nav_logs, Icons.Default.Terminal, "nav_logs"),
    NavDestinationItem("route_decoders", R.string.nav_decoders, Icons.Default.Tune, "nav_decoders"),
    NavDestinationItem("route_hud_export", R.string.nav_hud_export, Icons.Default.Settings, "nav_hud_export")
)

@Composable
fun TargsCodexApp(viewModel: TargsViewModel) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val navController = rememberNavController()
    val backStackEntry by navController.currentBackStackEntryAsState()
    val currentDest = backStackEntry?.destination
    val micPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { granted ->
        viewModel.onMicPermissionResult(granted)
    }

    val navigateToTab: (String) -> Unit = { route ->
        navController.navigate(route) {
            popUpTo(navController.graph.findStartDestination().id) {
                saveState = true
            }
            launchSingleTop = true
            restoreState = true
        }
    }

    LaunchedEffect(state.statusBanner) {
        if (!state.statusBanner.isNullOrBlank()) {
            delay(2800L)
            viewModel.dismissBanner()
        }
    }

    LaunchedEffect(state.requestedTabRoute) {
        val targetRoute = state.requestedTabRoute
        if (!targetRoute.isNullOrBlank()) {
            if (navItems.any { it.route == targetRoute }) {
                navigateToTab(targetRoute)
            }
            viewModel.requestRouteNavigation(null)
        }
    }

    BoxWithConstraints(
        modifier = Modifier
            .fillMaxSize()
            .drawWithCache {
                val emeraldGlow = Brush.radialGradient(
                    colors = listOf(GoldSoft.copy(alpha = 0.14f), Color.Transparent),
                    center = Offset(size.width * 0.14f, size.height * 0.05f),
                    radius = size.maxDimension * 0.56f
                )
                val cyanGlow = Brush.radialGradient(
                    colors = listOf(TerminalCyanSoft.copy(alpha = 0.12f), Color.Transparent),
                    center = Offset(size.width * 0.88f, size.height * 0.12f),
                    radius = size.maxDimension * 0.52f
                )
                onDrawBehind {
                    drawRect(color = ObsidianBg)
                    drawRect(brush = emeraldGlow)
                    drawRect(brush = cyanGlow)
                }
            }
    ) {
        val useRail = maxWidth >= 600.dp

        Scaffold(
            containerColor = Color.Transparent,
            contentColor = MaterialTheme.colorScheme.onBackground,
            contentWindowInsets = WindowInsets.safeDrawing,
            topBar = {
                TargsTopHeaderBar(
                    isRoot = state.rootStatus.isRootAvailable,
                    hasTcpdump = state.rootStatus.hasTcpdump,
                    isProbingRoot = state.isProbingRoot,
                    isCapturing = state.isCapturingPackets,
                    captureModeLabel = state.captureModeLabel,
                    hasError = state.captureError != null,
                    isNetworkOffline = !state.deviceNetworkStatus.isConnected &&
                        state.deviceNetworkStatus.transportLabel == "Offline",
                    overlayActive = state.hudSettings.overlayActive,
                    onStatusPillClick = { navigateToTab("route_packets") }
                )
            },
            bottomBar = {
                if (!useRail) {
                    Column(modifier = Modifier.fillMaxWidth()) {
                        HorizontalDivider(thickness = 1.dp, color = ObsidianOutline)
                        NavigationBar(
                            containerColor = ObsidianSurface,
                            tonalElevation = 0.dp,
                            windowInsets = WindowInsets.navigationBars
                        ) {
                            val itemColors = NavigationBarItemDefaults.colors(
                                selectedIconColor = GoldPrimary,
                                selectedTextColor = GoldPrimary,
                                indicatorColor = GoldContainer,
                                unselectedIconColor = TextMuted,
                                unselectedTextColor = TextMuted
                            )
                            navItems.forEach { item ->
                                val selected = currentDest?.hierarchy?.any { it.route == item.route } == true
                                NavigationBarItem(
                                    selected = selected,
                                    onClick = { navigateToTab(item.route) },
                                    colors = itemColors,
                                    icon = {
                                        Icon(
                                            imageVector = item.icon,
                                            contentDescription = stringResource(item.labelRes)
                                        )
                                    },
                                    label = {
                                        Text(
                                            text = stringResource(item.labelRes),
                                            maxLines = 1,
                                            softWrap = false,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    },
                                    modifier = Modifier.testTag(item.tag)
                                )
                            }
                        }
                    }
                }
            }
        ) { innerPadding ->
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
                    .imePadding()
            ) {
                Row(modifier = Modifier.fillMaxSize()) {
                    if (useRail) {
                        NavigationRail(
                            containerColor = ObsidianSurface
                        ) {
                            val railColors = NavigationRailItemDefaults.colors(
                                selectedIconColor = GoldPrimary,
                                selectedTextColor = GoldPrimary,
                                indicatorColor = GoldContainer,
                                unselectedIconColor = TextMuted,
                                unselectedTextColor = TextMuted
                            )
                            navItems.forEach { item ->
                                val selected = currentDest?.hierarchy?.any { it.route == item.route } == true
                                NavigationRailItem(
                                    selected = selected,
                                    onClick = { navigateToTab(item.route) },
                                    colors = railColors,
                                    icon = {
                                        Icon(
                                            imageVector = item.icon,
                                            contentDescription = stringResource(item.labelRes)
                                        )
                                    },
                                    label = {
                                        Text(
                                            text = stringResource(item.labelRes),
                                            maxLines = 1,
                                            softWrap = false,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    },
                                    modifier = Modifier.testTag(item.tag)
                                )
                            }
                        }
                        VerticalDivider(
                            modifier = Modifier.fillMaxHeight(),
                            thickness = 1.dp,
                            color = ObsidianOutline
                        )
                    }

                    NavHost(
                        navController = navController,
                        startDestination = "route_dashboard",
                        modifier = Modifier.weight(1f)
                    ) {
                        composable("route_dashboard") {
                            DashboardScreen(
                                state = state,
                                onReprobeRoot = { viewModel.probeRootAndTarget() },
                                onInstallTcpdump = { viewModel.installTcpdumpNow() },
                                onOpenRootManager = { viewModel.openRootManager() },
                                onRefreshInstalledApps = { viewModel.refreshInstalledApps() },
                                onSelectTargetApps = { packages, startNow ->
                                    viewModel.selectTargetApps(packages, startNow)
                                },
                                onToggleCapture = { viewModel.togglePacketCapture() },
                                onStopCapture = { viewModel.stopPacketCapture() },
                                onRetryCapture = { viewModel.retryCapture() },
                                onUpdateTargetConfig = { pkg, mux, ports ->
                                    viewModel.updateTargetPackageConfig(pkg, mux, ports)
                                },
                                onToggleHudOverlay = { viewModel.toggleFloatingHudOverlay() },
                                onOpenOverlaySettings = { viewModel.openOverlayPermissionSettings() },
                                onRequestBatteryOptimization = { viewModel.requestIgnoreBatteryOptimization() },
                                onOpenSettingsTab = { navigateToTab("route_hud_export") },
                                onOpenPacketsTab = { navigateToTab("route_packets") },
                                onUpdateEndpointHost = { viewModel.updateLocalEndpointHost(it) },
                                onUpdateEndpointPort = { viewModel.updateLocalEndpointPort(it) },
                                onCheckEndpointNow = { viewModel.checkLocalEndpointNow() },
                                onToggleEndpointAutoRefresh = { viewModel.setLocalEndpointAutoRefresh(it) },
                                onAcknowledgeAlerts = { viewModel.acknowledgeAllAlerts() }
                            )
                        }
                        composable("route_packets") {
                            PacketsScreen(
                                state = state,
                                onToggleCapture = { viewModel.togglePacketCapture() },
                                onStopCapture = { viewModel.stopPacketCapture() },
                                onRetryCapture = { viewModel.retryCapture() },
                                onSelectProtocolFilter = { viewModel.setProtocolFilter(it) },
                                onSelectDirectionFilter = { viewModel.setDirectionFilter(it) },
                                onToggleHideEmpty = { viewModel.setHideEmptyPackets(it) },
                                onLoadMorePackets = { viewModel.loadMorePackets() },
                                onFollowStream = { viewModel.followPacketStream(it) },
                                onTogglePauseInbound = { viewModel.togglePauseInbound() },
                                onTogglePauseOutbound = { viewModel.togglePauseOutbound() },
                                onUpdateSearchQuery = { viewModel.updateSearchQuery(it) },
                                onAddBlacklistRule = { viewModel.addBlacklistRule(it) },
                                onRemoveBlacklistRule = { viewModel.removeBlacklistRule(it) },
                                onAddWhitelistRule = { viewModel.addWhitelistRule(it) },
                                onRemoveWhitelistRule = { viewModel.removeWhitelistRule(it) },
                                onToggleStarPacket = { viewModel.toggleStarPacket(it) },
                                onToggleAutoSave = { viewModel.setAutoSaveEnabled(it) },
                                onUpdateBpf = { viewModel.updateBpfFilter(it) },
                                onImportUri = { uri, name -> viewModel.importPacketFile(uri, name) },
                                onSelectPacket = { viewModel.selectPacket(it) },
                                onClearPackets = { includeSaved -> viewModel.clearPackets(includeSaved) },
                                onClearAndRestart = { viewModel.clearAndRestartCapture() },
                                onSetMagicMode = { viewModel.setMagicMode(it) },
                                onSelectMagicCategory = { viewModel.selectMagicCategory(it) },
                                onSendToDecoder = { pkt ->
                                    viewModel.loadPacketIntoScratchpad(pkt)
                                    navigateToTab("route_decoders")
                                },
                                onSendReplay = { proto, host, port, payload, isHex ->
                                    viewModel.sendReplayPacket(proto, host, port, payload, isHex)
                                },
                                onOpenFloatingPayload = { pkt ->
                                    viewModel.openFloatingPayloadInspector(pkt)
                                }
                            )
                        }
                        composable("route_logs") {
                            LogsAlertsScreen(
                                state = state,
                                onStartLogs = { viewModel.startLogStream() },
                                onStopLogs = { viewModel.stopLogStream() },
                                onClearLogs = { viewModel.clearLogs() },
                                onUpdateLogFilters = { sev, tgt, q ->
                                    viewModel.updateLogFilters(sev, tgt, q)
                                },
                                onToggleAlertRule = { viewModel.toggleAlertRule(it) },
                                onUpdateAlertRule = { viewModel.updateAlertRule(it) },
                                onAcknowledgeAll = { viewModel.acknowledgeAllAlerts() },
                                onToggleAlertNotifications = { viewModel.setAlertNotificationsEnabled(it) }
                            )
                        }
                        composable("route_decoders") {
                            DecodersScreen(
                                state = state,
                                onSelectDecoder = { viewModel.selectActiveDecoder(it) },
                                onSaveDecoder = { viewModel.saveOrUpdateDecoder(it) },
                                onDeleteDecoder = { viewModel.deleteDecoder(it) },
                                onAddField = { viewModel.addFieldToActiveDecoder(it) },
                                onRemoveField = { viewModel.removeFieldFromActiveDecoder(it) },
                                onUpdateScratchpadHex = { viewModel.updateScratchpadHex(it) },
                                onSetSessionAesKey = { k, iv -> viewModel.setSessionAesKey(k, iv) },
                                onClearSessionAesKey = { viewModel.clearSessionAesKey() }
                            )
                        }
                        composable("route_hud_export") {
                            SettingsScreen(
                                state = state,
                                onReprobeRoot = { viewModel.probeRootAndTarget() },
                                onInstallTcpdump = { viewModel.installTcpdumpNow() },
                                onOpenRootManager = { viewModel.openRootManager() },
                                onImportModule = { uri, pass -> viewModel.importModuleFromUri(uri, pass) },
                                onUnlockStoredModule = { pass -> viewModel.unlockPersistedModule(pass) },
                                onLoadBundledModule = { viewModel.loadBundledAssetModule() },
                                onClearModule = { viewModel.clearImportedModule() },
                                onExportModuleTemplate = { uri, name, ver, pass ->
                                    viewModel.exportModuleTemplateTgcx(uri, name, ver, pass)
                                },
                                onToggleHudOverlay = { viewModel.toggleFloatingHudOverlay() },
                                onOpenOverlaySettings = { viewModel.openOverlayPermissionSettings() },
                                onUpdateHudSettings = { viewModel.updateHudSettings(it) },
                                onRequestBatteryOptimization = { viewModel.requestIgnoreBatteryOptimization() },
                                onToggleAutoStartOnBoot = { viewModel.setAutoStartOnBoot(it) },
                                onToggleTtsAlerts = { viewModel.setTtsAlertsEnabled(it) },
                                onToggleVoiceCommands = { viewModel.setVoiceCommandsEnabled(it) },
                                onRequestMicPermission = { viewModel.requestMicPermissionPrompt(true) },
                                onSelectRecentTarget = { pkg -> viewModel.selectTargetApps(setOf(pkg), false) },
                                onToggleAutoSave = { viewModel.setAutoSaveEnabled(it) },
                                onUpdateBufferPrefs = { buf, scroll, filter ->
                                    viewModel.updateBufferAndUiPrefs(buf, scroll, filter)
                                },
                                onRenameSession = { oldName, newName ->
                                    viewModel.renameSavedSession(oldName, newName)
                                },
                                onShareSession = { fileName, fmt ->
                                    viewModel.shareSavedSession(fileName, fmt)
                                },
                                onLoadSavedSession = { viewModel.loadSavedSession(it) },
                                onDeleteSavedSession = { viewModel.deleteSavedSession(it) },
                                onDeleteAllSavedSessions = { viewModel.deleteAllSavedSessions() },
                                onExportFormatted = { uri, fmt, pass ->
                                    viewModel.exportPacketsFormatted(uri, fmt, pass)
                                },
                                onVerifyTgcx = { uri, pass ->
                                    viewModel.verifyTgcxContainer(uri, pass)
                                }
                            )
                        }
                    }
                }
                TargsAnimatedToastBanner(
                    message = state.statusBanner,
                    onDismiss = { viewModel.dismissBanner() },
                    modifier = Modifier
                        .align(Alignment.BottomCenter)
                        .padding(bottom = 12.dp)
                )
            }
        }
    }

    if (state.showMicPermissionRationale) {
        AlertDialog(
            onDismissRequest = { viewModel.requestMicPermissionPrompt(false) },
            containerColor = ObsidianSurface,
            titleContentColor = GoldPrimary,
            textContentColor = TextPrimary,
            title = {
                Text(
                    text = "Microphone Permission",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold
                )
            },
            text = {
                Text(
                    text = "Allow microphone access so the floating Voice AI Command Orb can recognize short on-device commands (such as open packets, stop capture, or clear packets) whenever Voice AI is enabled. Floating overlays remain open, and listening enters standby automatically after 120 seconds of inactivity.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = TextSecondary
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        viewModel.requestMicPermissionPrompt(false)
                        micPermissionLauncher.launch(Manifest.permission.RECORD_AUDIO)
                    },
                    modifier = Modifier.testTag("mic_rationale_allow_button")
                ) {
                    Text("Allow", color = GoldPrimary, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(
                    onClick = { viewModel.requestMicPermissionPrompt(false) },
                    modifier = Modifier.testTag("mic_rationale_dismiss_button")
                ) {
                    Text("Not Now", color = TextSecondary)
                }
            }
        )
    }
}

@Composable
private fun TargsTopHeaderBar(
    isRoot: Boolean,
    hasTcpdump: Boolean,
    isProbingRoot: Boolean,
    isCapturing: Boolean,
    captureModeLabel: String,
    hasError: Boolean,
    isNetworkOffline: Boolean,
    overlayActive: Boolean,
    onStatusPillClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    Column(
        modifier = modifier
            .fillMaxWidth()
            .background(ObsidianSurface)
            .windowInsetsPadding(WindowInsets.statusBars)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 10.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.weight(1f)
            ) {
                AppBrandLogo(size = 36.dp)
                Spacer(modifier = Modifier.width(10.dp))
                Column {
                    Text(
                        text = stringResource(R.string.brand_header),
                        style = MaterialTheme.typography.titleLarge,
                        color = GoldPrimary,
                        maxLines = 1,
                        softWrap = false,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = stringResource(R.string.brand_subtitle),
                        style = MaterialTheme.typography.labelSmall,
                        color = TextSecondary,
                        maxLines = 1,
                        softWrap = false,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
            Row(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                val (statusLabel, statusAccent, statusBg) = when {
                    captureModeLabel.equals("RECOVERING", ignoreCase = true) ->
                        Triple("SYNC", AmberWarning, AmberContainer)
                    isCapturing -> Triple("LIVE", GreenLive, GreenContainer)
                    hasError -> Triple("ERROR", RedStop, RedContainer)
                    isNetworkOffline -> Triple("OFFLINE", RedStop, RedContainer)
                    else -> Triple("READY", TerminalCyan, TerminalCyanContainer)
                }
                Row(
                    modifier = Modifier
                        .minimumInteractiveComponentSize()
                        .heightIn(min = 32.dp)
                        .clip(RoundedCornerShape(10.dp))
                        .background(statusBg)
                        .border(1.dp, statusAccent.copy(alpha = 0.6f), RoundedCornerShape(10.dp))
                        .clickable(onClick = onStatusPillClick)
                        .padding(horizontal = 8.dp, vertical = 4.dp)
                        .testTag("header_engine_status_pill"),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Box(
                        modifier = Modifier
                            .size(6.dp)
                            .clip(CircleShape)
                            .background(statusAccent)
                    )
                    Spacer(modifier = Modifier.width(5.dp))
                    Text(
                        text = statusLabel,
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.Bold,
                        color = statusAccent,
                        maxLines = 1,
                        softWrap = false
                    )
                }
                if (overlayActive) {
                    StatusPill(text = "HUD", accentColor = TerminalCyan)
                }
                val (rootLabel, rootAccent) = when {
                    isProbingRoot -> "CHECK" to TerminalCyan
                    isRoot && hasTcpdump -> "ROOT" to GreenLive
                    isRoot -> "NO BIN" to AmberWarning
                    else -> "NO ROOT" to RedStop
                }
                StatusPill(text = rootLabel, accentColor = rootAccent)
            }
        }
        HorizontalDivider(thickness = 1.dp, color = ObsidianOutline)
    }
}
