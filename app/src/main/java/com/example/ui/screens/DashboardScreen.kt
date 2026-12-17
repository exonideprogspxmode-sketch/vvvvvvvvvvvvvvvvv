package com.example.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.BatteryAlert
import androidx.compose.material.icons.filled.BatteryChargingFull
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.ErrorOutline
import androidx.compose.material.icons.filled.Extension
import androidx.compose.material.icons.filled.Layers
import androidx.compose.material.icons.filled.NotificationsNone
import androidx.compose.material.icons.filled.OpenInNew
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedIconButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.core.PacketRingBuffer
import com.example.model.AlertSeverity
import com.example.ui.TargsUiState
import com.example.ui.components.ConnectionStatusCard
import com.example.ui.components.CoreLoadBarsGrid
import com.example.ui.components.MetricStatBox
import com.example.ui.components.PasteableOutlinedTextField
import com.example.ui.components.PrimaryButton
import com.example.ui.components.SecondaryButton
import com.example.ui.components.StatusPill
import com.example.ui.components.TacticalActionButton
import com.example.ui.components.TacticalCard
import com.example.ui.components.TargsStateCard
import com.example.ui.components.TargetGameLogo
import com.example.ui.components.TelemetryOscilloscopeChart
import com.example.ui.components.targsCheckboxColors
import com.example.ui.components.targsFilterChipBorder
import com.example.ui.components.targsFilterChipColors
import com.example.ui.components.targsSwitchColors
import com.example.ui.theme.AmberContainer
import com.example.ui.theme.AmberWarning
import com.example.ui.theme.GoldContainer
import com.example.ui.theme.GoldMuted
import com.example.ui.theme.GoldPrimary
import com.example.ui.theme.GoldStroke
import com.example.ui.theme.GreenLive
import com.example.ui.theme.ObsidianElevated
import com.example.ui.theme.ObsidianOutline
import com.example.ui.theme.ObsidianSurface
import com.example.ui.theme.RedContainer
import com.example.ui.theme.RedStop
import com.example.ui.theme.TextMuted
import com.example.ui.theme.TextPrimary
import com.example.ui.theme.TextSecondary

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun DashboardScreen(
    state: TargsUiState,
    onReprobeRoot: () -> Unit,
    onInstallTcpdump: () -> Unit,
    onOpenRootManager: () -> Unit,
    onRefreshInstalledApps: () -> Unit,
    onSelectTargetApps: (Set<String>, Boolean) -> Unit,
    onToggleCapture: () -> Unit,
    onStopCapture: () -> Unit,
    onRetryCapture: () -> Unit,
    onUpdateTargetConfig: (String, Boolean, String) -> Unit,
    onToggleHudOverlay: () -> Unit,
    onOpenOverlaySettings: () -> Unit,
    onRequestBatteryOptimization: () -> Unit,
    onOpenSettingsTab: () -> Unit,
    onOpenPacketsTab: () -> Unit,
    onUpdateEndpointHost: (String) -> Unit,
    onUpdateEndpointPort: (String) -> Unit,
    onCheckEndpointNow: () -> Unit,
    onToggleEndpointAutoRefresh: (Boolean) -> Unit,
    onAcknowledgeAlerts: () -> Unit,
    modifier: Modifier = Modifier
) {
    var editingTarget by remember { mutableStateOf(false) }
    var showAppPicker by remember { mutableStateOf(false) }
    var appFilterQuery by remember { mutableStateOf("") }
    var pendingSelectedPackages by remember(state.targetApp.selectedPackages) {
        mutableStateOf(state.targetApp.selectedPackages)
    }
    var pkgInput by remember(state.targetApp.packageName) { mutableStateOf(state.targetApp.packageName) }
    var portsInput by remember(state.customPortsText) { mutableStateOf(state.customPortsText) }

    val filteredInstalledApps = remember(state.installedApps, appFilterQuery) {
        val q = appFilterQuery.trim().lowercase()
        if (q.isBlank()) {
            state.installedApps
        } else {
            state.installedApps.filter {
                it.displayName.lowercase().contains(q) || it.packageName.lowercase().contains(q)
            }
        }
    }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // 1. Prominent Top Root & Capture Engine Status Card
        item(key = "dash_root", contentType = "root_card") {
            val root = state.rootStatus
            val (headline, pillText, accent, icon) = when {
                state.isProbingRoot -> Quad(
                    "Probing Root...",
                    "CHECKING",
                    GoldPrimary,
                    Icons.Default.Security
                )
                root.isRootAvailable && root.hasTcpdump -> Quad(
                    "Root Available + tcpdump Ready",
                    "READY",
                    GreenLive,
                    Icons.Default.CheckCircle
                )
                root.isRootAvailable && !root.hasTcpdump -> Quad(
                    "Root Available + tcpdump Missing",
                    "MISSING",
                    AmberWarning,
                    Icons.Default.Warning
                )
                else -> Quad(
                    "Root Denied / Not Granted",
                    "NO ROOT",
                    RedStop,
                    Icons.Default.ErrorOutline
                )
            }

            TacticalCard(borderColor = accent.copy(alpha = 0.65f)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.weight(1f)
                    ) {
                        if (state.isProbingRoot) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(20.dp),
                                strokeWidth = 2.dp,
                                color = GoldPrimary
                            )
                        } else {
                            Icon(
                                imageVector = icon,
                                contentDescription = "Root engine status",
                                tint = accent,
                                modifier = Modifier.size(22.dp)
                            )
                        }
                        Spacer(modifier = Modifier.width(10.dp))
                        Column {
                            Text(
                                text = "ROOT & ENGINE STATUS",
                                style = MaterialTheme.typography.labelSmall,
                                color = GoldPrimary,
                                maxLines = 1,
                                softWrap = false
                            )
                            Text(
                                text = headline,
                                style = MaterialTheme.typography.titleSmall,
                                color = accent,
                                fontWeight = FontWeight.Bold,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                    Spacer(modifier = Modifier.width(8.dp))
                    StatusPill(text = pillText, accentColor = accent)
                }

                Spacer(modifier = Modifier.height(10.dp))
                Text(
                    text = if (root.isRootAvailable && root.hasTcpdump) {
                        "Manager: ${root.rootManagerName} • ${root.tcpdumpPath ?: "tcpdump verified"}"
                    } else {
                        root.diagnosticNote
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = TextSecondary
                )

                val metaParts = listOfNotNull(
                    root.uidOutput.takeIf { it.isNotBlank() && it != "Checking..." },
                    root.kernelRelease.takeIf { it.isNotBlank() }?.let { "Ker:$it" },
                    root.selinuxMode.takeIf { it.isNotBlank() }?.let { "SE:$it" },
                    state.captureModeLabel.takeIf { it.isNotBlank() }
                ).joinToString(" • ")
                if (metaParts.isNotBlank()) {
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = metaParts,
                        style = MaterialTheme.typography.labelSmall,
                        color = TextMuted,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                }

                // Contextual action row for Missing tcpdump or Root Denied
                if (!state.isProbingRoot && !root.isRootAvailable) {
                    if (root.troubleshootingGuide.isNotBlank()) {
                        Spacer(modifier = Modifier.height(10.dp))
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(12.dp))
                                .background(RedContainer.copy(alpha = 0.55f))
                                .border(1.dp, RedStop.copy(alpha = 0.45f), RoundedCornerShape(12.dp))
                                .padding(12.dp)
                        ) {
                            Text(
                                text = "HOW TO GRANT ROOT",
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.Bold,
                                color = RedStop
                            )
                            Spacer(modifier = Modifier.height(4.dp))
                            Text(
                                text = root.troubleshootingGuide,
                                style = MaterialTheme.typography.bodySmall,
                                color = TextPrimary
                            )
                        }
                    }
                    Spacer(modifier = Modifier.height(10.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        PrimaryButton(
                            text = "Open KernelSU / Magisk",
                            icon = Icons.Default.OpenInNew,
                            onClick = onOpenRootManager,
                            modifier = Modifier
                                .weight(1.4f)
                                .testTag("dashboard_open_root_manager_button")
                        )
                        SecondaryButton(
                            text = "Re-Probe",
                            icon = Icons.Default.Refresh,
                            onClick = onReprobeRoot,
                            modifier = Modifier
                                .weight(1f)
                                .testTag("dashboard_reprobe_root_secondary_button")
                        )
                    }
                } else if (!state.isProbingRoot && root.isRootAvailable && !root.hasTcpdump) {
                    Spacer(modifier = Modifier.height(10.dp))
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(12.dp))
                            .background(AmberContainer.copy(alpha = 0.65f))
                            .border(1.dp, AmberWarning.copy(alpha = 0.5f), RoundedCornerShape(12.dp))
                            .padding(12.dp)
                    ) {
                        Text(
                            text = "Raw packet capture needs a local tcpdump binary (Magisk/KernelSU module, Termux, or /data/local/tmp/tcpdump).",
                            style = MaterialTheme.typography.bodySmall,
                            color = TextPrimary
                        )
                    }
                    Spacer(modifier = Modifier.height(10.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        TacticalActionButton(
                            text = if (state.isInstallingTcpdump) "Installing..." else "Install",
                            icon = Icons.Default.Download,
                            accent = GoldPrimary,
                            filled = true,
                            isLoading = state.isInstallingTcpdump,
                            onClick = onInstallTcpdump,
                            modifier = Modifier
                                .weight(1f)
                                .testTag("dashboard_install_tcpdump_button")
                        )
                        SecondaryButton(
                            text = "Re-Probe",
                            icon = Icons.Default.Refresh,
                            onClick = onReprobeRoot,
                            modifier = Modifier
                                .weight(1f)
                                .testTag("dashboard_reprobe_tcpdump_button")
                        )
                    }
                }

                // Battery Optimization compact banner when restricted
                if (!state.isBatteryOptimizationIgnored) {
                    Spacer(modifier = Modifier.height(10.dp))
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(12.dp))
                            .background(ObsidianElevated)
                            .border(1.dp, AmberWarning.copy(alpha = 0.45f), RoundedCornerShape(12.dp))
                            .padding(horizontal = 12.dp, vertical = 10.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(
                            modifier = Modifier.weight(1f),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Icon(
                                imageVector = Icons.Default.BatteryAlert,
                                contentDescription = "Battery optimization",
                                tint = AmberWarning,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Column {
                                Text(
                                    text = "Battery Optimization Active",
                                    style = MaterialTheme.typography.labelLarge,
                                    color = TextPrimary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    text = "Exempt to keep HUD alive in background",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = TextSecondary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                        Spacer(modifier = Modifier.width(8.dp))
                        TacticalActionButton(
                            text = "Allow",
                            accent = AmberWarning,
                            filled = true,
                            onClick = onRequestBatteryOptimization,
                            modifier = Modifier.testTag("dashboard_battery_opt_button")
                        )
                    }
                } else {
                    Spacer(modifier = Modifier.height(8.dp))
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            imageVector = Icons.Default.BatteryChargingFull,
                            contentDescription = null,
                            tint = GreenLive,
                            modifier = Modifier.size(15.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = "Background Doze Exempt • Auto-save ${if (state.autoSaveEnabled) "ON" else "OFF"}",
                            style = MaterialTheme.typography.labelSmall,
                            color = TextSecondary
                        )
                    }
                }

                // Persistent capture error banner
                state.captureError?.let { err ->
                    Spacer(modifier = Modifier.height(10.dp))
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(12.dp))
                            .background(RedContainer)
                            .border(1.dp, RedStop.copy(alpha = 0.65f), RoundedCornerShape(12.dp))
                            .padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            text = err,
                            style = MaterialTheme.typography.bodySmall,
                            color = TextPrimary
                        )
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            TacticalActionButton(
                                text = "Retry",
                                icon = Icons.Default.Refresh,
                                accent = RedStop,
                                filled = true,
                                onClick = onRetryCapture,
                                modifier = Modifier
                                    .weight(1f)
                                    .testTag("dashboard_retry_capture_button")
                            )
                            if (!root.isRootAvailable) {
                                SecondaryButton(
                                    text = "Root Manager",
                                    onClick = onOpenRootManager,
                                    modifier = Modifier.weight(1f)
                                )
                            } else if (!root.hasTcpdump) {
                                PrimaryButton(
                                    text = "Install",
                                    onClick = onInstallTcpdump,
                                    modifier = Modifier.weight(1f)
                                )
                            }
                        }
                    }
                }

                // Primary Console Controls
                Spacer(modifier = Modifier.height(12.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    TacticalActionButton(
                        text = if (state.isCapturingPackets) "Stop" else "Play",
                        icon = if (state.isCapturingPackets) Icons.Default.Stop else Icons.Default.PlayArrow,
                        accent = if (state.isCapturingPackets) RedStop else GreenLive,
                        filled = true,
                        onClick = {
                            if (state.isCapturingPackets) onStopCapture() else onToggleCapture()
                        },
                        modifier = Modifier
                            .weight(1f)
                            .testTag("dashboard_play_capture_button")
                    )
                    TacticalActionButton(
                        text = when {
                            !state.hasOverlayPermission -> "Allow HUD"
                            state.hudSettings.overlayActive -> "Stop HUD"
                            else -> "Start HUD"
                        },
                        icon = Icons.Default.Layers,
                        accent = if (state.hudSettings.overlayActive) RedStop else GoldPrimary,
                        filled = true,
                        onClick = {
                            if (state.hasOverlayPermission) {
                                onToggleHudOverlay()
                            } else {
                                onOpenOverlaySettings()
                            }
                        },
                        modifier = Modifier
                            .weight(1f)
                            .testTag("dashboard_hud_toggle_button")
                    )
                    OutlinedIconButton(
                        onClick = onReprobeRoot,
                        shape = RoundedCornerShape(12.dp),
                        border = BorderStroke(1.dp, GoldStroke),
                        modifier = Modifier
                            .size(48.dp)
                            .testTag("reprobe_root_button")
                    ) {
                        Icon(
                            imageVector = Icons.Default.Refresh,
                            contentDescription = "Re-probe root",
                            tint = GoldPrimary
                        )
                    }
                }
            }
        }

        // 1b. Unified Connection & Status Overview Card (read-only)
        item(key = "dash_connection", contentType = "connection_card") {
            ConnectionStatusCard(
                networkStatus = state.deviceNetworkStatus,
                endpointStatus = state.localEndpointStatus,
                isCapturing = state.isCapturingPackets,
                hasCaptureError = state.captureError != null,
                captureModeLabel = state.captureModeLabel,
                bufferedPacketCount = state.totalPacketCount.coerceAtLeast(state.packets.size),
                latencyMs = state.networkThroughput.latencyMs,
                overlayActive = state.hudSettings.overlayActive,
                hasOverlayPermission = state.hasOverlayPermission,
                onUpdateEndpointHost = onUpdateEndpointHost,
                onUpdateEndpointPort = onUpdateEndpointPort,
                onCheckEndpointNow = onCheckEndpointNow,
                onToggleAutoRefresh = onToggleEndpointAutoRefresh,
                onOpenPacketsTab = onOpenPacketsTab,
                onToggleHudOrPermission = {
                    if (state.hasOverlayPermission) {
                        onToggleHudOverlay()
                    } else {
                        onOpenOverlaySettings()
                    }
                }
            )
        }

        // 2. Target App Picker, Multi-Select, Recent Chips & Direct Play Card
        item(key = "dash_target", contentType = "tactical_card") {
            TacticalCard(borderColor = GoldStroke) {
                Text(
                    text = "TARGET APPLICATION",
                    style = MaterialTheme.typography.labelSmall,
                    color = GoldPrimary
                )
                Spacer(modifier = Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(
                        modifier = Modifier.weight(1f),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        TargetGameLogo(
                            installedIcon = state.targetAppIcon,
                            isInstalled = state.targetApp.isInstalled,
                            size = 48.dp
                        )
                        Spacer(modifier = Modifier.width(12.dp))
                        Column {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                Text(
                                    text = state.targetApp.displayName.uppercase(),
                                    style = MaterialTheme.typography.titleMedium,
                                    color = TextPrimary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f, fill = false)
                                )
                                if (state.targetApp.selectedPackages.size > 1) {
                                    StatusPill(
                                        text = "${state.targetApp.selectedPackages.size} APPS",
                                        accentColor = GoldPrimary
                                    )
                                }
                            }
                            Text(
                                text = state.targetApp.selectedPackages.joinToString(", "),
                                style = MaterialTheme.typography.labelSmall,
                                color = TextSecondary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                text = if (state.targetApp.isInstalled) {
                                    val uidList = state.targetApp.targetUids.takeIf { it.isNotEmpty() }
                                        ?.joinToString(",")
                                        ?: state.targetApp.uid?.toString().orEmpty()
                                    val pidPart = state.targetApp.pid?.let { " • PID $it" } ?: ""
                                    "UID $uidList$pidPart"
                                } else {
                                    "Not installed • Port filter ready"
                                },
                                style = MaterialTheme.typography.labelSmall,
                                color = if (state.targetApp.isInstalled) GreenLive else AmberWarning,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                    Spacer(modifier = Modifier.width(8.dp))
                    Switch(
                        checked = state.targetApp.muxFilterEnabled,
                        onCheckedChange = { checked ->
                            onUpdateTargetConfig(state.targetApp.packageName, checked, state.customPortsText)
                        },
                        colors = targsSwitchColors(),
                        modifier = Modifier.testTag("freefire_mux_filter_switch")
                    )
                }

                if (state.recentTargetPackages.isNotEmpty()) {
                    Spacer(modifier = Modifier.height(10.dp))
                    FlowRow(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        state.recentTargetPackages.take(4).forEach { pkg ->
                            val shortLabel = pkg.substringAfterLast('.')
                            val isSelected = pkg in state.targetApp.selectedPackages
                            FilterChip(
                                selected = isSelected,
                                onClick = { onSelectTargetApps(setOf(pkg), false) },
                                colors = targsFilterChipColors(),
                                border = targsFilterChipBorder(selected = isSelected),
                                shape = RoundedCornerShape(12.dp),
                                label = {
                                    Text(
                                        text = shortLabel,
                                        maxLines = 1,
                                        softWrap = false,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                            )
                        }
                    }
                }

                Spacer(modifier = Modifier.height(8.dp))
                Text(
                    text = "PORTS: ${state.customPortsText}",
                    style = MaterialTheme.typography.bodySmall,
                    color = TextSecondary,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )

                Spacer(modifier = Modifier.height(12.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    TacticalActionButton(
                        text = if (state.isCapturingPackets) "Stop" else "Direct Play",
                        icon = if (state.isCapturingPackets) Icons.Default.Stop else Icons.Default.PlayArrow,
                        accent = if (state.isCapturingPackets) RedStop else GreenLive,
                        filled = true,
                        onClick = {
                            if (state.isCapturingPackets) {
                                onStopCapture()
                            } else {
                                onSelectTargetApps(state.targetApp.selectedPackages, true)
                            }
                        },
                        modifier = Modifier
                            .weight(1.1f)
                            .testTag("dashboard_direct_play_button")
                    )
                    SecondaryButton(
                        text = if (showAppPicker) "Hide Apps" else "Select Apps",
                        icon = Icons.Default.Apps,
                        onClick = { showAppPicker = !showAppPicker },
                        modifier = Modifier
                            .weight(1f)
                            .testTag("dashboard_choose_apps_button")
                    )
                    OutlinedIconButton(
                        onClick = { editingTarget = !editingTarget },
                        shape = RoundedCornerShape(12.dp),
                        border = BorderStroke(1.dp, GoldStroke),
                        modifier = Modifier
                            .size(48.dp)
                            .testTag("edit_target_profile_button")
                    ) {
                        Icon(Icons.Default.Tune, contentDescription = "Edit Target Ports", tint = GoldPrimary)
                    }
                }

                // Multi-Select Installed App Picker Drawer
                if (showAppPicker) {
                    Spacer(modifier = Modifier.height(12.dp))
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(14.dp))
                            .background(ObsidianSurface)
                            .border(1.dp, GoldMuted, RoundedCornerShape(14.dp))
                            .padding(12.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            PasteableOutlinedTextField(
                                value = appFilterQuery,
                                onValueChange = { appFilterQuery = it },
                                label = "Filter installed apps",
                                modifier = Modifier
                                    .weight(1f)
                                    .testTag("dashboard_app_filter_input")
                            )
                            OutlinedIconButton(
                                onClick = onRefreshInstalledApps,
                                shape = RoundedCornerShape(12.dp),
                                border = BorderStroke(1.dp, GoldStroke),
                                modifier = Modifier
                                    .size(48.dp)
                                    .testTag("dashboard_refresh_apps_button")
                            ) {
                                Icon(Icons.Default.Refresh, contentDescription = "Refresh Apps", tint = GoldPrimary)
                            }
                        }
                        Spacer(modifier = Modifier.height(10.dp))

                        when {
                            state.isLoadingApps -> {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(vertical = 14.dp),
                                    horizontalArrangement = Arrangement.Center,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    CircularProgressIndicator(
                                        modifier = Modifier.size(18.dp),
                                        strokeWidth = 2.dp,
                                        color = GoldPrimary
                                    )
                                    Spacer(modifier = Modifier.width(8.dp))
                                    Text(
                                        text = "Scanning installed apps...",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = TextSecondary
                                    )
                                }
                            }
                            filteredInstalledApps.isEmpty() -> {
                                Column(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(vertical = 12.dp),
                                    horizontalAlignment = Alignment.CenterHorizontally
                                ) {
                                    Text(
                                        text = "No matching installed apps found.",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = AmberWarning
                                    )
                                    Spacer(modifier = Modifier.height(8.dp))
                                    SecondaryButton(
                                        text = "Rescan Apps",
                                        icon = Icons.Default.Refresh,
                                        onClick = onRefreshInstalledApps
                                    )
                                }
                            }
                            else -> {
                                LazyColumn(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .height(260.dp),
                                    verticalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    items(filteredInstalledApps, key = { it.packageName }) { app ->
                                        val isChecked = app.packageName in pendingSelectedPackages
                                        Row(
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .clip(RoundedCornerShape(12.dp))
                                                .background(if (isChecked) GoldContainer else ObsidianElevated)
                                                .border(
                                                    1.dp,
                                                    if (isChecked) GoldStroke else ObsidianOutline,
                                                    RoundedCornerShape(12.dp)
                                                )
                                                .clickable {
                                                    pendingSelectedPackages = if (isChecked) {
                                                        (pendingSelectedPackages - app.packageName).ifEmpty {
                                                            setOf(app.packageName)
                                                        }
                                                    } else {
                                                        pendingSelectedPackages + app.packageName
                                                    }
                                                }
                                                .padding(horizontal = 8.dp, vertical = 6.dp),
                                            verticalAlignment = Alignment.CenterVertically
                                        ) {
                                            Checkbox(
                                                checked = isChecked,
                                                colors = targsCheckboxColors(),
                                                onCheckedChange = { checked ->
                                                    pendingSelectedPackages = if (checked) {
                                                        pendingSelectedPackages + app.packageName
                                                    } else {
                                                        (pendingSelectedPackages - app.packageName).ifEmpty {
                                                            setOf(app.packageName)
                                                        }
                                                    }
                                                }
                                            )
                                            Column(modifier = Modifier.weight(1f)) {
                                                Row(
                                                    verticalAlignment = Alignment.CenterVertically,
                                                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                                                ) {
                                                    Text(
                                                        text = app.displayName,
                                                        style = MaterialTheme.typography.bodySmall,
                                                        fontWeight = FontWeight.SemiBold,
                                                        color = TextPrimary,
                                                        maxLines = 1,
                                                        overflow = TextOverflow.Ellipsis,
                                                        modifier = Modifier.weight(1f, fill = false)
                                                    )
                                                    if (app.isGame) {
                                                        StatusPill(text = "GAME", accentColor = GoldPrimary)
                                                    }
                                                }
                                                Text(
                                                    text = "${app.packageName} • UID ${app.uid}",
                                                    style = MaterialTheme.typography.labelSmall,
                                                    color = TextSecondary,
                                                    maxLines = 1,
                                                    overflow = TextOverflow.Ellipsis
                                                )
                                            }
                                            Spacer(modifier = Modifier.width(6.dp))
                                            TacticalActionButton(
                                                text = "Play",
                                                icon = Icons.Default.PlayArrow,
                                                accent = GreenLive,
                                                filled = true,
                                                onClick = {
                                                    pendingSelectedPackages = setOf(app.packageName)
                                                    showAppPicker = false
                                                    onSelectTargetApps(setOf(app.packageName), true)
                                                }
                                            )
                                        }
                                    }
                                }
                            }
                        }

                        Spacer(modifier = Modifier.height(10.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            SecondaryButton(
                                text = "Apply (${pendingSelectedPackages.size})",
                                onClick = {
                                    onSelectTargetApps(pendingSelectedPackages, false)
                                    showAppPicker = false
                                },
                                modifier = Modifier
                                    .weight(1f)
                                    .testTag("dashboard_apply_targets_button")
                            )
                            TacticalActionButton(
                                text = "Play Selected",
                                icon = Icons.Default.PlayArrow,
                                accent = GreenLive,
                                filled = true,
                                onClick = {
                                    onSelectTargetApps(pendingSelectedPackages, true)
                                    showAppPicker = false
                                },
                                modifier = Modifier
                                    .weight(1f)
                                    .testTag("dashboard_play_selected_targets_button")
                            )
                        }
                    }
                }

                if (editingTarget) {
                    Spacer(modifier = Modifier.height(12.dp))
                    PasteableOutlinedTextField(
                        value = pkgInput,
                        onValueChange = { pkgInput = it },
                        label = "Package Name",
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    PasteableOutlinedTextField(
                        value = portsInput,
                        onValueChange = { portsInput = it },
                        label = "Mux Ports CSV",
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    PrimaryButton(
                        text = "Save Target",
                        onClick = {
                            onUpdateTargetConfig(pkgInput, state.targetApp.muxFilterEnabled, portsInput)
                            editingTarget = false
                        },
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("save_target_profile_button")
                    )
                }
            }
        }

        // 3. KPI Metrics Grid
        item(key = "dash_kpi", contentType = "kpi_grid") {
            val rxKb = state.networkThroughput.rxBytesPerSec / 1024f
            val txKb = state.networkThroughput.txBytesPerSec / 1024f
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    MetricStatBox(
                        label = "LATENCY / SOCKS",
                        value = "${state.networkThroughput.latencyMs} ms",
                        subValue = "${state.networkThroughput.targetSocketCount}/${state.networkThroughput.activeSocketCount} Active",
                        accent = if (state.networkThroughput.latencyMs > 120) AmberWarning else GreenLive,
                        modifier = Modifier.weight(1f)
                    )
                    MetricStatBox(
                        label = "DOWN / UPLINK",
                        value = "↓ ${"%.1f".format(rxKb)}K",
                        subValue = "↑ ${"%.1f".format(txKb)} KB/s",
                        accent = GoldPrimary,
                        modifier = Modifier.weight(1f)
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    MetricStatBox(
                        label = "CPU / TEMP",
                        value = "${state.cpuSnapshot.totalUsagePercent.toInt()}%",
                        subValue = "${state.cpuSnapshot.ramUsedMb}/${state.cpuSnapshot.ramTotalMb}M • ${"%.1f".format(state.cpuSnapshot.batteryTempC)}C",
                        accent = if (state.cpuSnapshot.totalUsagePercent > 80f) RedStop else GoldPrimary,
                        modifier = Modifier.weight(1f)
                    )
                    val bufferedCount = state.totalPacketCount.coerceAtLeast(state.packets.size)
                    MetricStatBox(
                        label = "RING BUFFER",
                        value = "$bufferedCount",
                        subValue = "Cap ${PacketRingBuffer.normalizeCapacity(state.maxBufferLimit)} pkts",
                        accent = TextPrimary,
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }

        // 4. Telemetry Scope + Core Bars
        item(key = "dash_scope", contentType = "telemetry_scope") {
            TelemetryOscilloscopeChart(history = state.telemetryHistory)
        }
        item(key = "dash_cores", contentType = "core_bars") {
            CoreLoadBarsGrid(
                coreUsages = state.cpuSnapshot.coreUsages,
                coreFreqsMhz = state.cpuSnapshot.coreFrequenciesMhz
            )
        }

        // 5. Optional External Decoder Module (.tgcx) Status Card (non-blocking)
        item(key = "dash_module", contentType = "tactical_card") {
            val loaded = state.moduleInfo.isLoaded
            TacticalCard(borderColor = if (loaded) GreenLive.copy(alpha = 0.5f) else ObsidianOutline) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(
                        modifier = Modifier.weight(1f),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(
                            imageVector = Icons.Default.Extension,
                            contentDescription = "Optional decoder module",
                            tint = if (loaded) GreenLive else GoldPrimary
                        )
                        Spacer(modifier = Modifier.width(10.dp))
                        Column {
                            Text(
                                text = "OPTIONAL MODULE (.TGCX)",
                                style = MaterialTheme.typography.titleSmall,
                                color = TextPrimary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                text = if (loaded) {
                                    "${state.moduleInfo.name} v${state.moduleInfo.version}"
                                } else {
                                    "Optional • Core capture works without it"
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = if (loaded) GreenLive else TextSecondary
                            )
                        }
                    }
                    Spacer(modifier = Modifier.width(8.dp))
                    StatusPill(
                        text = if (loaded) "ACTIVE" else "OPTIONAL",
                        accentColor = if (loaded) GreenLive else GoldPrimary
                    )
                }
                if (loaded) {
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = "SHA256 ${state.moduleInfo.sha256Short} • ${state.moduleInfo.decoderCount} decoders • ${state.moduleInfo.fileSizeBytes} B",
                        style = MaterialTheme.typography.labelSmall,
                        color = TextMuted
                    )
                } else {
                    Spacer(modifier = Modifier.height(10.dp))
                    SecondaryButton(
                        text = "Manage in Settings",
                        icon = Icons.Default.Settings,
                        onClick = onOpenSettingsTab,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("dashboard_import_module_button")
                    )
                }
            }
        }

        // 6. Real-Time Alerts Feed Preview
        item(key = "dash_alerts", contentType = "tactical_card") {
            val unacked = state.alerts.count { !it.acknowledged }
            if (state.alerts.isEmpty()) {
                TargsStateCard(
                    title = "NO ACTIVE ALERTS",
                    subtitle = "Telemetry and packet monitors are nominal.",
                    icon = Icons.Default.NotificationsNone,
                    accent = GreenLive
                )
            } else {
                TacticalCard(
                    borderColor = if (unacked > 0) RedStop.copy(alpha = 0.65f) else GoldMuted
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                imageVector = Icons.Default.Warning,
                                contentDescription = "Alerts",
                                tint = if (unacked > 0) RedStop else GoldPrimary
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(
                                text = "ALERTS ($unacked UNREAD)",
                                style = MaterialTheme.typography.titleSmall,
                                color = TextPrimary
                            )
                        }
                        if (unacked > 0) {
                            TacticalActionButton(
                                text = "Ack All",
                                accent = AmberWarning,
                                onClick = onAcknowledgeAlerts,
                                modifier = Modifier.testTag("ack_alerts_dashboard_button")
                            )
                        }
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                    state.alerts.take(4).forEach { alert ->
                        val color = when (alert.severity) {
                            AlertSeverity.CRITICAL -> RedStop
                            AlertSeverity.WARNING -> AmberWarning
                            AlertSeverity.INFO -> GoldPrimary
                        }
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 4.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = alert.title,
                                    style = MaterialTheme.typography.bodyMedium,
                                    fontWeight = FontWeight.SemiBold,
                                    color = color
                                )
                                Text(
                                    text = alert.detail,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = TextSecondary
                                )
                            }
                            if (!alert.acknowledged) {
                                Spacer(modifier = Modifier.width(8.dp))
                                StatusPill(text = "NEW", accentColor = color)
                            }
                        }
                    }
                }
            }
        }
    }
}

private data class Quad<A, B, C, D>(
    val first: A,
    val second: B,
    val third: C,
    val fourth: D
)
