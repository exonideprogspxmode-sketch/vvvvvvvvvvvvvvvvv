package com.example.ui.screens

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AddCircleOutline
import androidx.compose.material.icons.filled.BatteryChargingFull
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.ErrorOutline
import androidx.compose.material.icons.filled.Extension
import androidx.compose.material.icons.filled.FileOpen
import androidx.compose.material.icons.filled.Layers
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.LockOpen
import androidx.compose.material.icons.filled.OpenInNew
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Restore
import androidx.compose.material.icons.filled.Save
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Slider
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.core.SavedCaptureSession
import com.example.model.HudMode
import com.example.model.HudSettings
import com.example.model.ProtocolFilter
import com.example.ui.TargsUiState
import com.example.ui.components.DangerButton
import com.example.ui.components.InteractiveMiniHudPreview
import com.example.ui.components.PasteableOutlinedTextField
import com.example.ui.components.PrimaryButton
import com.example.ui.components.SecondaryButton
import com.example.ui.components.StatusPill
import com.example.ui.components.TacticalActionButton
import com.example.ui.components.TacticalCard
import com.example.ui.components.TargsStateCard
import com.example.ui.components.targsFilterChipBorder
import com.example.ui.components.targsFilterChipColors
import com.example.ui.components.targsSliderColors
import com.example.ui.components.targsSwitchColors
import com.example.ui.theme.AmberWarning
import com.example.ui.theme.GoldMuted
import com.example.ui.theme.GoldPrimary
import com.example.ui.theme.GoldStroke
import com.example.ui.theme.GreenLive
import com.example.ui.theme.ObsidianElevated
import com.example.ui.theme.ObsidianOutline
import com.example.ui.theme.ObsidianSurface
import com.example.ui.theme.RedStop
import com.example.ui.theme.TextMuted
import com.example.ui.theme.TextPrimary
import com.example.ui.theme.TextSecondary
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private val SettingsChipShape = RoundedCornerShape(12.dp)

private data class RootSummarySpec(
    val headline: String,
    val pillText: String,
    val accent: androidx.compose.ui.graphics.Color,
    val icon: androidx.compose.ui.graphics.vector.ImageVector
)

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SettingsScreen(
    state: TargsUiState,
    onReprobeRoot: () -> Unit,
    onInstallTcpdump: () -> Unit,
    onOpenRootManager: () -> Unit,
    onImportModule: (Uri, String?) -> Unit,
    onUnlockStoredModule: (String) -> Unit,
    onLoadBundledModule: () -> Unit,
    onClearModule: () -> Unit,
    onExportModuleTemplate: (Uri, String, String, String?) -> Unit,
    onToggleHudOverlay: () -> Unit,
    onOpenOverlaySettings: () -> Unit,
    onUpdateHudSettings: (HudSettings) -> Unit,
    onRequestBatteryOptimization: () -> Unit,
    onToggleAutoStartOnBoot: (Boolean) -> Unit,
    onToggleTtsAlerts: (Boolean) -> Unit,
    onToggleVoiceCommands: (Boolean) -> Unit = {},
    onRequestMicPermission: () -> Unit = {},
    onSelectRecentTarget: (String) -> Unit,
    onToggleAutoSave: (Boolean) -> Unit,
    onUpdateBufferPrefs: (Int, Boolean, ProtocolFilter) -> Unit,
    onRenameSession: (String, String) -> Unit,
    onShareSession: (String, String) -> Unit,
    onLoadSavedSession: (String) -> Unit = {},
    onDeleteSavedSession: (String) -> Unit,
    onDeleteAllSavedSessions: () -> Unit = {},
    onExportFormatted: (Uri, String, String) -> Unit,
    onVerifyTgcx: (Uri, String) -> Unit,
    modifier: Modifier = Modifier
) {
    var modulePassphrase by remember { mutableStateOf("") }
    var moduleGenName by remember { mutableStateOf("Targs Code Capture Module") }
    var moduleGenVer by remember { mutableStateOf("1.2.0") }
    var showGenerateDialog by remember { mutableStateOf(false) }

    var exportPassphrase by remember { mutableStateOf("") }
    var pendingExportFormat by remember { mutableStateOf("tgcx") }

    var renamingSession by remember { mutableStateOf<SavedCaptureSession?>(null) }
    var renameText by remember { mutableStateOf("") }
    var sharingSession by remember { mutableStateOf<SavedCaptureSession?>(null) }
    var showClearSessionsDialog by remember { mutableStateOf(false) }

    val hud = state.hudSettings
    val safeOpacity = hud.opacity.coerceIn(0.55f, 1.0f)
    val safeWidthDp = hud.widthDp.coerceIn(280, 520)
    val safeHeightDp = hud.heightDp.coerceIn(260, 640)
    var sliderBufferLimit by remember(state.maxBufferLimit) {
        mutableIntStateOf(state.maxBufferLimit.coerceIn(500, 15_000))
    }

    val moduleImportLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        uri?.let { onImportModule(it, modulePassphrase.takeIf { p -> p.isNotBlank() }) }
    }

    val moduleCreateLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        uri?.let {
            onExportModuleTemplate(
                it,
                moduleGenName,
                moduleGenVer,
                modulePassphrase.takeIf { p -> p.isNotBlank() }
            )
        }
    }

    val exportCreateLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("*/*")
    ) { uri ->
        uri?.let { onExportFormatted(it, pendingExportFormat, exportPassphrase) }
    }

    val verifyTgcxLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        uri?.let { onVerifyTgcx(it, exportPassphrase) }
    }

    val tsFormatter = remember { SimpleDateFormat("MM-dd HH:mm", Locale.US) }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // 0. Root & Permissions Summary Card
        item(key = "settings_root_permissions") {
            val root = state.rootStatus
            val spec = when {
                state.isProbingRoot -> RootSummarySpec(
                    headline = "Probing Root...",
                    pillText = "CHECKING",
                    accent = GoldPrimary,
                    icon = Icons.Default.Security
                )
                root.isRootAvailable && root.hasTcpdump -> RootSummarySpec(
                    headline = "Root Available + tcpdump Ready",
                    pillText = "READY",
                    accent = GreenLive,
                    icon = Icons.Default.CheckCircle
                )
                root.isRootAvailable -> RootSummarySpec(
                    headline = "Root Available + tcpdump Missing",
                    pillText = "MISSING",
                    accent = AmberWarning,
                    icon = Icons.Default.Warning
                )
                else -> RootSummarySpec(
                    headline = "Root Denied / Not Granted",
                    pillText = "NO ROOT",
                    accent = RedStop,
                    icon = Icons.Default.ErrorOutline
                )
            }

            TacticalCard(borderColor = spec.accent.copy(alpha = 0.65f)) {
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
                                imageVector = spec.icon,
                                contentDescription = "Root and permissions status",
                                tint = spec.accent,
                                modifier = Modifier.size(22.dp)
                            )
                        }
                        Spacer(modifier = Modifier.width(10.dp))
                        Column {
                            Text(
                                text = "ROOT & PERMISSIONS",
                                style = MaterialTheme.typography.labelSmall,
                                color = GoldPrimary,
                                maxLines = 1,
                                softWrap = false,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                text = spec.headline,
                                style = MaterialTheme.typography.titleSmall,
                                color = spec.accent,
                                fontWeight = FontWeight.Bold,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                    Spacer(modifier = Modifier.width(8.dp))
                    StatusPill(text = spec.pillText, accentColor = spec.accent)
                }

                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = if (root.isRootAvailable && root.hasTcpdump) {
                        "${root.rootManagerName} | ${root.tcpdumpPath ?: "tcpdump verified"}"
                    } else {
                        root.diagnosticNote
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = TextSecondary
                )

                Spacer(modifier = Modifier.height(10.dp))
                when {
                    state.isProbingRoot -> {
                        TacticalActionButton(
                            text = "Re-Probing...",
                            icon = Icons.Default.Refresh,
                            accent = GoldPrimary,
                            filled = false,
                            enabled = false,
                            isLoading = true,
                            onClick = {},
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("settings_reprobe_root_button")
                        )
                    }
                    root.isRootAvailable && root.hasTcpdump -> {
                        SecondaryButton(
                            text = "Re-Probe",
                            icon = Icons.Default.Refresh,
                            onClick = onReprobeRoot,
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("settings_reprobe_root_button")
                        )
                    }
                    root.isRootAvailable -> {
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
                                    .testTag("settings_install_tcpdump_button")
                            )
                            SecondaryButton(
                                text = "Re-Probe",
                                icon = Icons.Default.Refresh,
                                onClick = onReprobeRoot,
                                modifier = Modifier
                                    .weight(1f)
                                    .testTag("settings_reprobe_root_button")
                            )
                        }
                    }
                    else -> {
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            PrimaryButton(
                                text = "Open KernelSU / Magisk",
                                icon = Icons.Default.OpenInNew,
                                onClick = onOpenRootManager,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .testTag("settings_open_root_manager_button")
                            )
                            SecondaryButton(
                                text = "Re-Probe",
                                icon = Icons.Default.Refresh,
                                onClick = onReprobeRoot,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .testTag("settings_reprobe_root_button")
                            )
                        }
                    }
                }

                Spacer(modifier = Modifier.height(12.dp))
                HorizontalDivider(thickness = 1.dp, color = ObsidianOutline)
                Spacer(modifier = Modifier.height(10.dp))

                PermissionStatusRow(
                    title = "Overlay Permission",
                    subtitle = if (state.hasOverlayPermission) {
                        "Floating HUD can draw over other apps"
                    } else {
                        "Required to display the Floating HUD"
                    },
                    pillText = if (state.hasOverlayPermission) "GRANTED" else "REQUIRED",
                    pillAccent = if (state.hasOverlayPermission) GreenLive else RedStop,
                    actionLabel = if (state.hasOverlayPermission) null else "Grant",
                    onAction = onOpenOverlaySettings,
                    actionTestTag = "settings_perm_overlay_button"
                )

                Spacer(modifier = Modifier.height(10.dp))
                HorizontalDivider(thickness = 1.dp, color = ObsidianOutline)
                Spacer(modifier = Modifier.height(10.dp))

                PermissionStatusRow(
                    title = "Battery Optimization",
                    subtitle = if (state.isBatteryOptimizationIgnored) {
                        "Unrestricted background capture active"
                    } else {
                        "Allow unrestricted run to stop Doze kills"
                    },
                    pillText = if (state.isBatteryOptimizationIgnored) "EXEMPT" else "RESTRICTED",
                    pillAccent = if (state.isBatteryOptimizationIgnored) GreenLive else AmberWarning,
                    actionLabel = if (state.isBatteryOptimizationIgnored) null else "Allow",
                    onAction = onRequestBatteryOptimization,
                    actionTestTag = "settings_perm_battery_button"
                )

                Spacer(modifier = Modifier.height(10.dp))
                HorizontalDivider(thickness = 1.dp, color = ObsidianOutline)
                Spacer(modifier = Modifier.height(10.dp))

                PermissionStatusRow(
                    title = "Microphone (Voice AI)",
                    subtitle = if (state.hasMicPermission) {
                        "On-device voice commands ready while capturing"
                    } else {
                        "Optional: enables the floating Voice AI Command Orb"
                    },
                    pillText = if (state.hasMicPermission) "GRANTED" else "OPTIONAL",
                    pillAccent = if (state.hasMicPermission) GreenLive else GoldPrimary,
                    actionLabel = if (state.hasMicPermission) null else "Allow",
                    onAction = onRequestMicPermission,
                    actionTestTag = "settings_perm_mic_button"
                )
            }
        }

        // 1. Dynamic External Module (.tgcx) & Assets Activation Card
        item(key = "settings_module") {
            val mod = state.moduleInfo
            val loaded = mod.isLoaded
            TacticalCard(
                borderColor = if (loaded) GreenLive.copy(alpha = 0.55f) else GoldMuted
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.weight(1f)) {
                        Icon(
                            imageVector = Icons.Default.Extension,
                            contentDescription = "Capture Module",
                            tint = GoldPrimary
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Column {
                            Text(
                                text = "OPTIONAL MODULE (.TGCX)",
                                style = MaterialTheme.typography.titleSmall,
                                color = TextPrimary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                text = if (loaded) "${mod.name} v${mod.version}" else "Optional override profile (never blocks Play)",
                                style = MaterialTheme.typography.bodySmall,
                                color = if (loaded) GreenLive else TextSecondary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                    Spacer(modifier = Modifier.width(8.dp))
                    StatusPill(
                        text = if (loaded) "ACTIVE" else "OPTIONAL",
                        accentColor = if (loaded) GreenLive else GoldPrimary
                    )
                }

                Spacer(modifier = Modifier.height(8.dp))
                Text(
                    text = if (loaded) {
                        "ID: ${mod.moduleId} | Pkg: ${mod.targetPackage}\nPorts: ${mod.targetPorts.joinToString(",")} | SHA: ${mod.sha256Short}"
                    } else {
                        mod.statusMessage
                    },
                    style = MaterialTheme.typography.labelSmall,
                    color = TextSecondary
                )

                Spacer(modifier = Modifier.height(10.dp))
                PasteableOutlinedTextField(
                    value = modulePassphrase,
                    onValueChange = { modulePassphrase = it },
                    label = "Optional .tgcx Passphrase",
                    visualTransformation = PasswordVisualTransformation(),
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("module_passphrase_input")
                )

                Spacer(modifier = Modifier.height(10.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    PrimaryButton(
                        text = if (loaded) "Replace .tgcx" else "Import .tgcx",
                        icon = Icons.Default.FileOpen,
                        onClick = { moduleImportLauncher.launch(arrayOf("*/*")) },
                        modifier = Modifier
                            .weight(1f)
                            .testTag("import_tgcx_module_button")
                    )
                    SecondaryButton(
                        text = "Load Assets",
                        icon = Icons.Default.Restore,
                        onClick = onLoadBundledModule,
                        modifier = Modifier
                            .weight(1f)
                            .testTag("load_bundled_assets_module_button")
                    )
                }

                Spacer(modifier = Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    if (!loaded && modulePassphrase.isNotBlank()) {
                        TacticalActionButton(
                            text = "Unlock Stored",
                            icon = Icons.Default.LockOpen,
                            accent = AmberWarning,
                            filled = true,
                            onClick = { onUnlockStoredModule(modulePassphrase) },
                            modifier = Modifier
                                .weight(1f)
                                .testTag("unlock_tgcx_module_button")
                        )
                    } else {
                        SecondaryButton(
                            text = "Save New .tgcx",
                            icon = Icons.Default.AddCircleOutline,
                            onClick = { showGenerateDialog = true },
                            modifier = Modifier
                                .weight(1f)
                                .testTag("generate_tgcx_module_button")
                        )
                    }
                    DangerButton(
                        text = "Clear Module",
                        icon = Icons.Default.Delete,
                        enabled = loaded,
                        onClick = onClearModule,
                        modifier = Modifier
                            .weight(1f)
                            .testTag("clear_tgcx_module_button")
                    )
                }
            }
        }

        // 2. Floating HUD Window Settings & Gesture Sandbox
        item(key = "settings_hud") {
            TacticalCard(borderColor = GoldStroke) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.weight(1f)) {
                        Icon(
                            imageVector = Icons.Default.Layers,
                            contentDescription = "Floating HUD",
                            tint = GoldPrimary
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = "FLOATING HUD OVERLAY",
                            style = MaterialTheme.typography.titleSmall,
                            color = TextPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    Spacer(modifier = Modifier.width(8.dp))
                    StatusPill(
                        text = if (hud.overlayActive) "LIVE" else "OFF",
                        accentColor = if (hud.overlayActive) GreenLive else GoldPrimary
                    )
                }

                Spacer(modifier = Modifier.height(10.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    TacticalActionButton(
                        text = when {
                            !state.hasOverlayPermission -> "Grant Overlay"
                            hud.overlayActive -> "Stop HUD"
                            else -> "Launch HUD"
                        },
                        icon = Icons.Default.Layers,
                        accent = when {
                            !state.hasOverlayPermission -> GoldPrimary
                            hud.overlayActive -> RedStop
                            else -> GreenLive
                        },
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
                            .testTag("settings_hud_launch_button")
                    )
                    SecondaryButton(
                        text = if (hud.mode == HudMode.EXPANDED_CONSOLE) "Mode: Full" else "Mode: Pill",
                        onClick = {
                            val next = if (hud.mode == HudMode.EXPANDED_CONSOLE) {
                                HudMode.COMPACT_PILL
                            } else {
                                HudMode.EXPANDED_CONSOLE
                            }
                            onUpdateHudSettings(hud.copy(mode = next))
                        },
                        modifier = Modifier
                            .weight(1f)
                            .testTag("settings_hud_mode_button")
                    )
                }

                Spacer(modifier = Modifier.height(12.dp))
                Text(
                    text = "Opacity: ${(safeOpacity * 100).toInt()}%",
                    style = MaterialTheme.typography.labelMedium,
                    color = GoldPrimary
                )
                Slider(
                    value = safeOpacity,
                    onValueChange = { onUpdateHudSettings(hud.copy(opacity = it.coerceIn(0.55f, 1.0f))) },
                    valueRange = 0.55f..1.0f,
                    colors = targsSliderColors(),
                    modifier = Modifier.testTag("settings_hud_opacity_slider")
                )

                Text(
                    text = "Control HUD Size: ${safeWidthDp}dp x ${safeHeightDp}dp",
                    style = MaterialTheme.typography.labelMedium,
                    color = TextPrimary
                )
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Width ($safeWidthDp dp)",
                            style = MaterialTheme.typography.labelSmall,
                            color = TextSecondary
                        )
                        Slider(
                            value = safeWidthDp.toFloat(),
                            onValueChange = { onUpdateHudSettings(hud.copy(widthDp = it.toInt().coerceIn(280, 520))) },
                            valueRange = 280f..520f,
                            colors = targsSliderColors()
                        )
                    }
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Height ($safeHeightDp dp)",
                            style = MaterialTheme.typography.labelSmall,
                            color = TextSecondary
                        )
                        Slider(
                            value = safeHeightDp.toFloat(),
                            onValueChange = { onUpdateHudSettings(hud.copy(heightDp = it.toInt().coerceIn(260, 640))) },
                            valueRange = 260f..640f,
                            colors = targsSliderColors()
                        )
                    }
                }

                SettingsToggleRow(
                    title = "Edge-Snap Magnet",
                    subtitle = "ON snaps to side edge; OFF allows free-float anywhere",
                    checked = hud.edgeSnap,
                    onCheckedChange = { onUpdateHudSettings(hud.copy(edgeSnap = it)) }
                )
                SettingsToggleRow(
                    title = "Auto-Open Packet Viewer on Play",
                    subtitle = "Open independent floating Packet Viewer when capture starts",
                    checked = hud.packetViewerOnPlay,
                    onCheckedChange = { onUpdateHudSettings(hud.copy(packetViewerOnPlay = it)) },
                    testTag = "settings_hud_viewer_on_play_switch"
                )
                SettingsToggleRow(
                    title = "Voice AI Command Orb",
                    subtitle = "Floating mic orb shown whenever enabled (auto-standby after 120s)",
                    checked = state.voiceCommandsEnabled,
                    onCheckedChange = onToggleVoiceCommands,
                    testTag = "settings_voice_ai_switch"
                )
                SettingsToggleRow(
                    title = "Dual Payload Window on Play",
                    subtitle = "Open independent floating Payload Inspector alongside main HUD",
                    checked = hud.dualWindowOnPlay,
                    onCheckedChange = { onUpdateHudSettings(hud.copy(dualWindowOnPlay = it)) },
                    testTag = "settings_hud_dual_on_play_switch"
                )
                SettingsToggleRow(
                    title = "Lock Overlay Drag",
                    subtitle = "Prevent accidental movement during gameplay",
                    checked = hud.positionLocked,
                    onCheckedChange = { onUpdateHudSettings(hud.copy(positionLocked = it)) }
                )

                Spacer(modifier = Modifier.height(8.dp))
                InteractiveMiniHudPreview(
                    hudSettings = hud,
                    cpu = state.cpuSnapshot,
                    net = state.networkThroughput,
                    isCapturing = state.isCapturingPackets,
                    protocolLabel = state.protocolFilter.label,
                    onUpdateHud = onUpdateHudSettings
                )
            }
        }

        // 3. System, Audio (TTS) & Background Power Controls
        item(key = "settings_system_power") {
            TacticalCard(borderColor = GoldMuted) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.weight(1f)) {
                        Icon(
                            imageVector = Icons.Default.BatteryChargingFull,
                            contentDescription = "System Power and Audio",
                            tint = GoldPrimary
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = "SYSTEM, POWER & VOICE ALERTS",
                            style = MaterialTheme.typography.titleSmall,
                            color = TextPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    Spacer(modifier = Modifier.width(8.dp))
                    StatusPill(
                        text = if (state.isBatteryOptimizationIgnored) "EXEMPT" else "RESTRICTED",
                        accentColor = if (state.isBatteryOptimizationIgnored) GreenLive else AmberWarning
                    )
                }

                Spacer(modifier = Modifier.height(8.dp))
                Text(
                    text = if (state.isBatteryOptimizationIgnored) {
                        "Battery optimization is exempted so Android Doze will not kill the Floating HUD."
                    } else {
                        "Exempt Targs Code from Battery Optimization to keep the Floating HUD alive in background."
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = TextSecondary
                )

                if (!state.isBatteryOptimizationIgnored) {
                    Spacer(modifier = Modifier.height(10.dp))
                    TacticalActionButton(
                        text = "Exempt from Battery Optimization",
                        icon = Icons.Default.BatteryChargingFull,
                        accent = AmberWarning,
                        filled = true,
                        onClick = onRequestBatteryOptimization,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("settings_battery_opt_button")
                    )
                }

                Spacer(modifier = Modifier.height(8.dp))
                SettingsToggleRow(
                    title = "Auto-Start HUD on Boot",
                    subtitle = "Only runs when enabled and permitted; Android 12+ may restrict background starts",
                    checked = state.autoStartOnBoot,
                    onCheckedChange = onToggleAutoStartOnBoot,
                    testTag = "settings_boot_autostart_switch"
                )
                SettingsToggleRow(
                    title = "Official Voice Alerts (Android TTS)",
                    subtitle = "Speak critical diagnostic alerts via TextToSpeech",
                    checked = state.ttsAlertsEnabled,
                    onCheckedChange = onToggleTtsAlerts,
                    testTag = "settings_tts_alerts_switch"
                )

                if (state.recentTargetPackages.isNotEmpty()) {
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        text = "Recent Target App History",
                        style = MaterialTheme.typography.labelMedium,
                        color = TextSecondary
                    )
                    Spacer(modifier = Modifier.height(6.dp))
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        state.recentTargetPackages.forEach { pkg ->
                            val selected = pkg in state.targetApp.selectedPackages
                            FilterChip(
                                selected = selected,
                                onClick = { onSelectRecentTarget(pkg) },
                                colors = targsFilterChipColors(),
                                border = targsFilterChipBorder(selected = selected),
                                shape = SettingsChipShape,
                                label = {
                                    Text(
                                        text = pkg,
                                        maxLines = 1,
                                        softWrap = false,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                            )
                        }
                    }
                }
            }
        }

        // 4. Buffer & Capture Preferences
        item(key = "settings_buffer") {
            TacticalCard(borderColor = GoldMuted) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = Icons.Default.Tune,
                        contentDescription = "Buffer Preferences",
                        tint = GoldPrimary
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = "BUFFER & CAPTURE PREFERENCES",
                        style = MaterialTheme.typography.titleSmall,
                        color = TextPrimary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }

                Spacer(modifier = Modifier.height(10.dp))
                Text(
                    text = "Ring Buffer Limit: $sliderBufferLimit packets",
                    style = MaterialTheme.typography.labelMedium,
                    color = GoldPrimary
                )
                Spacer(modifier = Modifier.height(6.dp))
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    val defaultSelected = sliderBufferLimit == 5_000
                    FilterChip(
                        selected = defaultSelected,
                        onClick = {
                            sliderBufferLimit = 5_000
                            onUpdateBufferPrefs(5_000, state.autoScrollEnabled, state.defaultProtocolFilter)
                        },
                        colors = targsFilterChipColors(),
                        border = targsFilterChipBorder(selected = defaultSelected),
                        shape = SettingsChipShape,
                        label = { Text("5,000 Default", maxLines = 1, softWrap = false, overflow = TextOverflow.Ellipsis) },
                        modifier = Modifier.testTag("buffer_default_chip")
                    )
                    val maxSelected = sliderBufferLimit == 15_000
                    FilterChip(
                        selected = maxSelected,
                        onClick = {
                            sliderBufferLimit = 15_000
                            onUpdateBufferPrefs(15_000, state.autoScrollEnabled, state.defaultProtocolFilter)
                        },
                        colors = targsFilterChipColors(),
                        border = targsFilterChipBorder(selected = maxSelected),
                        shape = SettingsChipShape,
                        label = { Text("15,000 Max", maxLines = 1, softWrap = false, overflow = TextOverflow.Ellipsis) },
                        modifier = Modifier.testTag("buffer_max_chip")
                    )
                }
                Slider(
                    value = sliderBufferLimit.coerceIn(500, 15_000).toFloat(),
                    onValueChange = { raw ->
                        sliderBufferLimit = ((raw.toInt() + 250) / 500 * 500).coerceIn(500, 15_000)
                    },
                    onValueChangeFinished = {
                        onUpdateBufferPrefs(
                            sliderBufferLimit.coerceIn(500, 15_000),
                            state.autoScrollEnabled,
                            state.defaultProtocolFilter
                        )
                    },
                    valueRange = 500f..15000f,
                    colors = targsSliderColors(),
                    modifier = Modifier.testTag("buffer_limit_slider")
                )
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = "Bounded in-RAM buffer prevents out-of-memory crashes; Auto-Save archives older packets to .tgxs on disk.",
                    style = MaterialTheme.typography.bodySmall,
                    color = TextSecondary
                )

                SettingsToggleRow(
                    title = "Auto-Scroll Live Packets",
                    subtitle = "Jump to newest captured frame automatically",
                    checked = state.autoScrollEnabled,
                    onCheckedChange = { checked ->
                        onUpdateBufferPrefs(state.maxBufferLimit, checked, state.defaultProtocolFilter)
                    },
                    testTag = "auto_scroll_switch"
                )
                SettingsToggleRow(
                    title = "Auto-Save .TGXS Sessions",
                    subtitle = "Continuously persist captured sessions in private storage",
                    checked = state.autoSaveEnabled,
                    onCheckedChange = onToggleAutoSave,
                    testTag = "auto_save_switch"
                )

                Spacer(modifier = Modifier.height(8.dp))
                Text(
                    text = "Default Startup Filter",
                    style = MaterialTheme.typography.labelMedium,
                    color = TextSecondary
                )
                Spacer(modifier = Modifier.height(6.dp))
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    ProtocolFilter.entries.forEach { proto ->
                        val selected = state.defaultProtocolFilter == proto
                        FilterChip(
                            selected = selected,
                            onClick = {
                                onUpdateBufferPrefs(state.maxBufferLimit, state.autoScrollEnabled, proto)
                            },
                            colors = targsFilterChipColors(),
                            border = targsFilterChipBorder(selected = selected),
                            shape = SettingsChipShape,
                            label = {
                                Text(
                                    text = proto.label,
                                    maxLines = 1,
                                    softWrap = false,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        )
                    }
                }
            }
        }

        // 5. Export & .tgcx Verification Card (Clean 2x2 grid, zero mid-word wrap)
        item(key = "settings_export") {
            TacticalCard(borderColor = GoldStroke) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = Icons.Default.Lock,
                        contentDescription = "Export and Verification",
                        tint = GoldPrimary
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = "EXPORT & .TGCX VERIFICATION",
                        style = MaterialTheme.typography.titleSmall,
                        color = TextPrimary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }

                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = "Encrypted .tgcx (PBKDF2-SHA256 + AES-256-GCM + HMAC-SHA256) or raw .pcap / .json / .txt",
                    style = MaterialTheme.typography.bodySmall,
                    color = TextSecondary
                )

                Spacer(modifier = Modifier.height(10.dp))
                PasteableOutlinedTextField(
                    value = exportPassphrase,
                    onValueChange = { exportPassphrase = it },
                    label = "Optional .tgcx Passphrase",
                    visualTransformation = PasswordVisualTransformation(),
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("export_passphrase_input")
                )

                Spacer(modifier = Modifier.height(10.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    PrimaryButton(
                        text = ".TGCX",
                        icon = Icons.Default.Download,
                        onClick = {
                            pendingExportFormat = "tgcx"
                            exportCreateLauncher.launch("targs_capture_${System.currentTimeMillis()}.tgcx")
                        },
                        modifier = Modifier
                            .weight(1f)
                            .testTag("export_tgcx_button")
                    )
                    PrimaryButton(
                        text = ".PCAP",
                        icon = Icons.Default.Download,
                        onClick = {
                            pendingExportFormat = "pcap"
                            exportCreateLauncher.launch("targs_capture_${System.currentTimeMillis()}.pcap")
                        },
                        modifier = Modifier
                            .weight(1f)
                            .testTag("export_pcap_button")
                    )
                }
                Spacer(modifier = Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    SecondaryButton(
                        text = ".JSON",
                        icon = Icons.Default.Download,
                        onClick = {
                            pendingExportFormat = "json"
                            exportCreateLauncher.launch("targs_capture_${System.currentTimeMillis()}.json")
                        },
                        modifier = Modifier
                            .weight(1f)
                            .testTag("export_json_button")
                    )
                    SecondaryButton(
                        text = ".TXT",
                        icon = Icons.Default.Download,
                        onClick = {
                            pendingExportFormat = "txt"
                            exportCreateLauncher.launch("targs_capture_${System.currentTimeMillis()}.txt")
                        },
                        modifier = Modifier
                            .weight(1f)
                            .testTag("export_txt_button")
                    )
                }

                Spacer(modifier = Modifier.height(10.dp))
                SecondaryButton(
                    text = "Verify & Inspect .tgcx Container",
                    icon = Icons.Default.VerifiedUser,
                    onClick = { verifyTgcxLauncher.launch(arrayOf("*/*")) },
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("verify_tgcx_button")
                )

                state.lastTgcxVerify?.let { res ->
                    val verifyAccent = if (res.success) GreenLive else RedStop
                    Spacer(modifier = Modifier.height(10.dp))
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(SettingsChipShape)
                            .background(ObsidianElevated)
                            .border(1.dp, verifyAccent.copy(alpha = 0.7f), SettingsChipShape)
                            .padding(12.dp)
                    ) {
                        Column {
                            Text(
                                text = if (res.success) {
                                    "VERIFIED: ${res.payloadType?.name} | SHA256 ${res.sha256Hex.take(16)}"
                                } else {
                                    "REJECTED: ${res.error}"
                                },
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.Bold,
                                color = verifyAccent
                            )
                            if (res.success && res.jsonText.isNotBlank()) {
                                Spacer(modifier = Modifier.height(4.dp))
                                Text(
                                    text = res.jsonText.take(360),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = TextPrimary
                                )
                            }
                        }
                    }
                }
            }
        }

        // 6. Auto-Saved Session History
        item(key = "settings_sessions_header") {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 4.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(
                    modifier = Modifier.weight(1f),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(
                        imageVector = Icons.Default.Save,
                        contentDescription = "Session History",
                        tint = GoldPrimary,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = "SESSION HISTORY",
                        style = MaterialTheme.typography.labelMedium,
                        color = TextPrimary,
                        fontWeight = FontWeight.Bold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    if (state.savedSessions.isNotEmpty()) {
                        TextButton(
                            onClick = { showClearSessionsDialog = true },
                            modifier = Modifier.testTag("settings_clear_all_sessions_button")
                        ) {
                            Text("Clear All", color = RedStop, fontWeight = FontWeight.Bold)
                        }
                    }
                    StatusPill(
                        text = "${state.savedSessions.size}",
                        accentColor = if (state.savedSessions.isEmpty()) TextMuted else GoldPrimary
                    )
                }
            }
        }

        if (state.savedSessions.isEmpty()) {
            item(key = "settings_sessions_empty") {
                TargsStateCard(
                    title = "No Saved Sessions",
                    subtitle = "Enable auto-save and start capturing to archive .tgxs session files here.",
                    icon = Icons.Default.Save,
                    accent = GoldPrimary
                )
            }
        } else {
            items(state.savedSessions, key = { it.fileName }) { session ->
                TacticalCard(borderColor = GoldMuted) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = session.fileName,
                                style = MaterialTheme.typography.labelLarge,
                                color = TextPrimary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                text = "${session.packetCount} pkts | ${session.sizeBytes} B | ${tsFormatter.format(Date(session.modifiedAtMs))}",
                                style = MaterialTheme.typography.labelSmall,
                                color = TextSecondary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        Row {
                            IconButton(
                                onClick = { onLoadSavedSession(session.fileName) },
                                modifier = Modifier.testTag("load_session_${session.fileName}")
                            ) {
                                Icon(
                                    Icons.Default.FileOpen,
                                    contentDescription = "Load session ${session.fileName}",
                                    tint = GreenLive
                                )
                            }
                            IconButton(onClick = {
                                renamingSession = session
                                renameText = session.fileName
                                    .removeSuffix(".tgxs")
                                    .removeSuffix(".jsonl")
                            }) {
                                Icon(Icons.Default.Edit, contentDescription = "Rename session", tint = GoldPrimary)
                            }
                            IconButton(onClick = { sharingSession = session }) {
                                Icon(Icons.Default.Share, contentDescription = "Share session", tint = TextPrimary)
                            }
                            IconButton(onClick = { onDeleteSavedSession(session.fileName) }) {
                                Icon(Icons.Default.Delete, contentDescription = "Delete session", tint = RedStop)
                            }
                        }
                    }
                }
            }
        }
    }

    if (showGenerateDialog) {
        AlertDialog(
            onDismissRequest = { showGenerateDialog = false },
            containerColor = ObsidianSurface,
            titleContentColor = GoldPrimary,
            textContentColor = TextSecondary,
            title = {
                Text(
                    text = "Generate .tgcx Module",
                    color = GoldPrimary
                )
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = "Packages your active target profile, Mux ports, custom decoders, and alert rules into an encrypted .tgcx binary container.",
                        style = MaterialTheme.typography.bodySmall,
                        color = TextSecondary
                    )
                    PasteableOutlinedTextField(
                        value = moduleGenName,
                        onValueChange = { moduleGenName = it },
                        label = "Module Name",
                        modifier = Modifier.fillMaxWidth()
                    )
                    PasteableOutlinedTextField(
                        value = moduleGenVer,
                        onValueChange = { moduleGenVer = it },
                        label = "Version",
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        showGenerateDialog = false
                        val safe = moduleGenName.lowercase().replace(Regex("[^a-z0-9]+"), "_").trim('_')
                        moduleCreateLauncher.launch("${safe.ifBlank { "targs_module" }}.tgcx")
                    }
                ) {
                    Text("Save .tgcx", color = GoldPrimary, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = { showGenerateDialog = false }) {
                    Text("Cancel", color = TextSecondary)
                }
            }
        )
    }

    renamingSession?.let { target ->
        AlertDialog(
            onDismissRequest = { renamingSession = null },
            containerColor = ObsidianSurface,
            titleContentColor = GoldPrimary,
            textContentColor = TextSecondary,
            title = { Text("Rename Session", color = GoldPrimary) },
            text = {
                PasteableOutlinedTextField(
                    value = renameText,
                    onValueChange = { renameText = it },
                    label = "Session Base Name",
                    modifier = Modifier.fillMaxWidth()
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        onRenameSession(target.fileName, renameText)
                        renamingSession = null
                    }
                ) {
                    Text("Rename", color = GoldPrimary, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = { renamingSession = null }) {
                    Text("Cancel", color = TextSecondary)
                }
            }
        )
    }

    sharingSession?.let { target ->
        AlertDialog(
            onDismissRequest = { sharingSession = null },
            containerColor = ObsidianSurface,
            titleContentColor = GoldPrimary,
            textContentColor = TextSecondary,
            title = {
                Text(
                    text = "Share ${target.fileName}",
                    color = GoldPrimary,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            },
            text = {
                Text(
                    text = "Select export format for sharing:",
                    style = MaterialTheme.typography.bodySmall,
                    color = TextSecondary
                )
            },
            confirmButton = {
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf("pcap", "json", "txt").forEach { fmt ->
                        TextButton(
                            onClick = {
                                onShareSession(target.fileName, fmt)
                                sharingSession = null
                            }
                        ) {
                            Text(".${fmt.uppercase()}", color = GoldPrimary, fontWeight = FontWeight.Bold)
                        }
                    }
                }
            },
            dismissButton = {
                TextButton(onClick = { sharingSession = null }) {
                    Text("Close", color = TextSecondary)
                }
            }
        )
    }

    if (showClearSessionsDialog) {
        AlertDialog(
            onDismissRequest = { showClearSessionsDialog = false },
            containerColor = ObsidianSurface,
            titleContentColor = GoldPrimary,
            textContentColor = TextSecondary,
            title = { Text("Delete All Saved Sessions?", color = GoldPrimary) },
            text = {
                Text(
                    text = "Permanently delete all ${state.savedSessions.size} saved .tgxs session files from private storage?",
                    style = MaterialTheme.typography.bodySmall,
                    color = TextSecondary
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        showClearSessionsDialog = false
                        onDeleteAllSavedSessions()
                    },
                    modifier = Modifier.testTag("settings_confirm_clear_all_sessions_button")
                ) {
                    Text("Delete All", color = RedStop, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = { showClearSessionsDialog = false }) {
                    Text("Cancel", color = TextSecondary)
                }
            }
        )
    }
}

@Composable
private fun PermissionStatusRow(
    title: String,
    subtitle: String,
    pillText: String,
    pillAccent: androidx.compose.ui.graphics.Color,
    actionLabel: String?,
    onAction: () -> Unit,
    actionTestTag: String
) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = TextPrimary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = TextSecondary
                )
            }
            Spacer(modifier = Modifier.width(8.dp))
            StatusPill(text = pillText, accentColor = pillAccent)
        }
        if (actionLabel != null) {
            SecondaryButton(
                text = actionLabel,
                onClick = onAction,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag(actionTestTag)
            )
        }
    }
}

@Composable
private fun SettingsToggleRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    testTag: String? = null
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 6.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.SemiBold,
                color = TextPrimary
            )
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = TextSecondary
            )
        }
        Spacer(modifier = Modifier.width(12.dp))
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            colors = targsSwitchColors(),
            modifier = if (testTag != null) Modifier.testTag(testTag) else Modifier
        )
    }
}
