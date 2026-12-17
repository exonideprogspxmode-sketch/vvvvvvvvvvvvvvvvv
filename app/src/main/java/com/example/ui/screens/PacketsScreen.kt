package com.example.ui.screens

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material.icons.filled.ErrorOutline
import androidx.compose.material.icons.filled.FileOpen
import androidx.compose.material.icons.filled.NetworkCheck
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Replay
import androidx.compose.material.icons.filled.Save
import androidx.compose.material.icons.filled.Send
import androidx.compose.material.icons.filled.Star
import androidx.compose.material.icons.filled.StarBorder
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.InputChip
import androidx.compose.material3.InputChipDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.core.MagicCategory
import com.example.core.MuxDecoderEngine
import com.example.core.PacketCaptureManager
import com.example.core.SyntaxHighlighter
import com.example.core.TcpStreamReassembler
import com.example.model.CapturedPacket
import com.example.model.DirectionFilter
import com.example.model.ProtocolFilter
import com.example.ui.TargsUiState
import com.example.ui.components.CopyActionChip
import com.example.ui.components.DangerButton
import com.example.ui.components.PacketInspectorSheet
import com.example.ui.components.PasteableOutlinedTextField
import com.example.ui.components.PrimaryButton
import com.example.ui.components.SecondaryButton
import com.example.ui.components.StatusPill
import com.example.ui.components.TacticalActionButton
import com.example.ui.components.TacticalCard
import com.example.ui.components.TargsStateCard
import com.example.ui.components.TargetGameLogo
import com.example.ui.components.targsCheckboxColors
import com.example.ui.components.targsFilterChipBorder
import com.example.ui.components.targsFilterChipColors
import com.example.ui.components.targsInputChipColors
import com.example.ui.components.targsSwitchColors
import com.example.ui.theme.AmberWarning
import com.example.ui.theme.GoldContainer
import com.example.ui.theme.GoldMuted
import com.example.ui.theme.GoldPrimary
import com.example.ui.theme.GoldStroke
import com.example.ui.theme.GreenLive
import com.example.ui.theme.ObsidianCard
import com.example.ui.theme.ObsidianOutline
import com.example.ui.theme.ObsidianSurface
import com.example.ui.theme.RedContainer
import com.example.ui.theme.RedStop
import com.example.ui.theme.TextMuted
import com.example.ui.theme.TextPrimary
import com.example.ui.theme.TextSecondary

private val PacketRowShape14 = RoundedCornerShape(14.dp)
private val ChipShape12 = RoundedCornerShape(12.dp)

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun PacketsScreen(
    state: TargsUiState,
    onToggleCapture: () -> Unit,
    onStopCapture: () -> Unit,
    onRetryCapture: () -> Unit,
    onSelectProtocolFilter: (ProtocolFilter) -> Unit,
    onSelectDirectionFilter: (DirectionFilter) -> Unit = {},
    onToggleHideEmpty: (Boolean) -> Unit = {},
    onLoadMorePackets: () -> Unit = {},
    onFollowStream: ((CapturedPacket) -> TcpStreamReassembler.Companion.FollowedStream)? = null,
    onTogglePauseInbound: () -> Unit,
    onTogglePauseOutbound: () -> Unit,
    onUpdateSearchQuery: (String) -> Unit,
    onAddBlacklistRule: (String) -> Unit,
    onRemoveBlacklistRule: (String) -> Unit,
    onAddWhitelistRule: (String) -> Unit,
    onRemoveWhitelistRule: (String) -> Unit,
    onToggleStarPacket: (Long) -> Unit,
    onToggleAutoSave: (Boolean) -> Unit,
    onUpdateBpf: (String) -> Unit,
    onImportUri: (android.net.Uri, String) -> Unit,
    onSelectPacket: (CapturedPacket?) -> Unit,
    onClearPackets: (Boolean) -> Unit,
    onClearAndRestart: () -> Unit = {},
    onSetMagicMode: (Boolean) -> Unit = {},
    onSelectMagicCategory: (MagicCategory?) -> Unit = {},
    onSendToDecoder: (CapturedPacket) -> Unit,
    onSendReplay: (protocol: String, host: String, port: Int, payload: String, isHex: Boolean) -> Unit,
    onOpenFloatingPayload: ((CapturedPacket) -> Unit)? = null,
    modifier: Modifier = Modifier
) {
    var showSocketsTab by remember { mutableStateOf(false) }
    var showRulesPanel by remember { mutableStateOf(false) }
    var showReplayPanel by remember { mutableStateOf(false) }
    var showClearDialog by remember { mutableStateOf(false) }
    var clearIncludeSaved by remember { mutableStateOf(false) }

    var ruleInput by remember { mutableStateOf("") }
    var replayProtocol by remember { mutableStateOf("UDP") }
    var replayHost by remember { mutableStateOf("1.1.1.1") }
    var replayPortText by remember { mutableStateOf("10001") }
    var replayPayload by remember { mutableStateOf("00 1A 00 04 50 49 4E 47") }
    var replayIsHex by remember { mutableStateOf(true) }

    val listState = rememberLazyListState()
    val chipColors = targsFilterChipColors()

    val importLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            val name = uri.lastPathSegment?.substringAfterLast('/') ?: "capture.pcap"
            onImportUri(uri, name)
        }
    }

    val visiblePackets = state.packets
    val visibleSockets = remember(state.sockets, state.protocolFilter) {
        state.sockets.filter { PacketCaptureManager.matchesSocketProtocol(it, state.protocolFilter) }
    }

    LaunchedEffect(
        state.protocolFilter,
        state.directionFilter,
        state.hideEmptyPackets,
        state.magicModeEnabled,
        state.selectedMagicCategory,
        showSocketsTab
    ) {
        listState.scrollToItem(0)
    }

    LaunchedEffect(visiblePackets.firstOrNull()?.id, state.autoScrollEnabled, showSocketsTab) {
        if (!showSocketsTab && state.autoScrollEnabled && visiblePackets.isNotEmpty() && listState.firstVisibleItemIndex <= 1) {
            listState.scrollToItem(0)
        }
    }

    LazyColumn(
        state = listState,
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item(key = "packets_header_card", contentType = "capture_header") {
            TacticalCard(borderColor = GoldStroke) {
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
                            size = 40.dp
                        )
                        Spacer(modifier = Modifier.width(10.dp))
                        Column {
                            Text(
                                text = "PACKET CAPTURE",
                                style = MaterialTheme.typography.titleSmall,
                                color = GoldPrimary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                text = "${state.captureModeLabel} • ${state.targetApp.displayName}",
                                style = MaterialTheme.typography.bodySmall,
                                color = TextSecondary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                    Spacer(modifier = Modifier.width(8.dp))
                    val isRecovering = state.captureModeLabel == "RECOVERING"
                    StatusPill(
                        text = when {
                            isRecovering -> "RETRY"
                            state.isCapturingPackets -> "LIVE"
                            state.captureError != null -> "ERROR"
                            else -> "IDLE"
                        },
                        accentColor = when {
                            isRecovering -> AmberWarning
                            state.isCapturingPackets -> GreenLive
                            state.captureError != null -> RedStop
                            else -> GoldPrimary
                        }
                    )
                }

                Spacer(modifier = Modifier.height(10.dp))
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    StatusPill(text = "MAGIC ${state.magicPacketCount}", accentColor = GoldPrimary)
                    StatusPill(text = "REASM ${state.reassembledCount}", accentColor = GreenLive)
                    StatusPill(text = "STREAMS ${state.activeStreamCount}", accentColor = AmberWarning)
                    StatusPill(text = "DROP-UID ${state.otherUidDroppedCount}", accentColor = TextSecondary)
                }

                Spacer(modifier = Modifier.height(10.dp))
                PasteableOutlinedTextField(
                    value = state.trafficRules.searchQuery,
                    onValueChange = onUpdateSearchQuery,
                    label = "Search IP, port, SNI, hex, #id",
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("packet_search_input")
                )
                Spacer(modifier = Modifier.height(8.dp))
                PasteableOutlinedTextField(
                    value = state.bpfFilterOverride,
                    onValueChange = onUpdateBpf,
                    label = "BPF Filter (blank = default)",
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("bpf_filter_input")
                )
                Spacer(modifier = Modifier.height(10.dp))

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    TacticalActionButton(
                        text = if (state.isCapturingPackets) "Stop" else "Start",
                        icon = if (state.isCapturingPackets) Icons.Default.Stop else Icons.Default.PlayArrow,
                        accent = if (state.isCapturingPackets) RedStop else GreenLive,
                        filled = true,
                        onClick = {
                            if (state.isCapturingPackets) onStopCapture() else onToggleCapture()
                        },
                        modifier = Modifier
                            .weight(1f)
                            .testTag("toggle_root_capture_button")
                    )
                    SecondaryButton(
                        text = "Import PCAP",
                        icon = Icons.Default.FileOpen,
                        onClick = { importLauncher.launch(arrayOf("*/*")) },
                        modifier = Modifier
                            .weight(1f)
                            .testTag("import_pcap_button")
                    )
                }

                state.captureError?.let { err ->
                    Spacer(modifier = Modifier.height(10.dp))
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(12.dp))
                            .background(RedContainer)
                            .border(1.dp, RedStop.copy(alpha = 0.65f), RoundedCornerShape(12.dp))
                            .padding(12.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = err,
                            style = MaterialTheme.typography.bodySmall,
                            color = TextPrimary,
                            modifier = Modifier.weight(1f)
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        TacticalActionButton(
                            text = "Retry",
                            icon = Icons.Default.Refresh,
                            accent = RedStop,
                            filled = true,
                            onClick = onRetryCapture,
                            modifier = Modifier.testTag("packets_retry_capture_button")
                        )
                    }
                }

                Spacer(modifier = Modifier.height(10.dp))
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    ProtocolFilter.entries.forEach { proto ->
                        val selected = state.protocolFilter == proto
                        FilterChip(
                            selected = selected,
                            onClick = { onSelectProtocolFilter(proto) },
                            colors = chipColors,
                            border = targsFilterChipBorder(selected = selected),
                            shape = ChipShape12,
                            label = { Text(proto.label, maxLines = 1, softWrap = false, overflow = TextOverflow.Ellipsis) },
                            modifier = Modifier.testTag("protocol_chip_${proto.name.lowercase()}")
                        )
                    }
                }

                Spacer(modifier = Modifier.height(4.dp))
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    DirectionFilter.entries.forEach { dir ->
                        val selected = state.directionFilter == dir
                        FilterChip(
                            selected = selected,
                            onClick = { onSelectDirectionFilter(dir) },
                            colors = chipColors,
                            border = targsFilterChipBorder(selected = selected),
                            shape = ChipShape12,
                            label = { Text(dir.label, maxLines = 1, softWrap = false) },
                            modifier = Modifier.testTag("dir_chip_${dir.name.lowercase()}")
                        )
                    }
                    FilterChip(
                        selected = state.hideEmptyPackets,
                        onClick = { onToggleHideEmpty(!state.hideEmptyPackets) },
                        colors = chipColors,
                        border = targsFilterChipBorder(selected = state.hideEmptyPackets),
                        shape = ChipShape12,
                        label = { Text("NO 0B", maxLines = 1, softWrap = false) },
                        modifier = Modifier.testTag("hide_empty_chip")
                    )
                    FilterChip(
                        selected = state.magicModeEnabled,
                        onClick = { onSetMagicMode(!state.magicModeEnabled) },
                        colors = chipColors,
                        border = targsFilterChipBorder(selected = state.magicModeEnabled),
                        shape = ChipShape12,
                        label = { Text(if (state.magicModeEnabled) "MAGIC: ON" else "MAGIC", maxLines = 1, softWrap = false) },
                        modifier = Modifier.testTag("magic_mode_chip")
                    )
                    FilterChip(
                        selected = state.trafficRules.pauseInbound,
                        onClick = onTogglePauseInbound,
                        colors = chipColors,
                        border = targsFilterChipBorder(selected = state.trafficRules.pauseInbound),
                        shape = ChipShape12,
                        label = { Text(if (state.trafficRules.pauseInbound) "IN PAUSED" else "PAUSE IN", maxLines = 1, softWrap = false) }
                    )
                    FilterChip(
                        selected = state.trafficRules.pauseOutbound,
                        onClick = onTogglePauseOutbound,
                        colors = chipColors,
                        border = targsFilterChipBorder(selected = state.trafficRules.pauseOutbound),
                        shape = ChipShape12,
                        label = { Text(if (state.trafficRules.pauseOutbound) "OUT PAUSED" else "PAUSE OUT", maxLines = 1, softWrap = false) }
                    )
                    FilterChip(
                        selected = showRulesPanel,
                        onClick = { showRulesPanel = !showRulesPanel },
                        colors = chipColors,
                        border = targsFilterChipBorder(selected = showRulesPanel),
                        shape = ChipShape12,
                        leadingIcon = { Icon(Icons.Default.Block, contentDescription = null, modifier = Modifier.size(16.dp)) },
                        label = { Text("Rules (${state.trafficRules.blacklist.size + state.trafficRules.whitelist.size})", maxLines = 1, softWrap = false) }
                    )
                    FilterChip(
                        selected = showReplayPanel,
                        onClick = { showReplayPanel = !showReplayPanel },
                        colors = chipColors,
                        border = targsFilterChipBorder(selected = showReplayPanel),
                        shape = ChipShape12,
                        leadingIcon = { Icon(Icons.Default.Replay, contentDescription = null, modifier = Modifier.size(16.dp)) },
                        label = { Text("Replay", maxLines = 1, softWrap = false) }
                    )
                    FilterChip(
                        selected = state.autoSaveEnabled,
                        onClick = { onToggleAutoSave(!state.autoSaveEnabled) },
                        colors = chipColors,
                        border = targsFilterChipBorder(selected = state.autoSaveEnabled),
                        shape = ChipShape12,
                        leadingIcon = { Icon(Icons.Default.Save, contentDescription = null, modifier = Modifier.size(16.dp)) },
                        label = { Text("Auto-Save", maxLines = 1, softWrap = false) }
                    )
                }

                if (state.magicModeEnabled) {
                    Spacer(modifier = Modifier.height(6.dp))
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        val allSelected = state.selectedMagicCategory == null
                        FilterChip(
                            selected = allSelected,
                            onClick = { onSelectMagicCategory(null) },
                            colors = chipColors,
                            border = targsFilterChipBorder(selected = allSelected),
                            shape = ChipShape12,
                            label = { Text("ALL MAGIC", maxLines = 1, softWrap = false) }
                        )
                        MagicCategory.DISPLAY_ORDER.forEach { cat ->
                            val selected = state.selectedMagicCategory == cat
                            val catAccent = SyntaxHighlighter.magicCategoryColorCompose(cat)
                            FilterChip(
                                selected = selected,
                                onClick = { onSelectMagicCategory(cat) },
                                colors = chipColors,
                                border = targsFilterChipBorder(
                                    selected = selected,
                                    accent = catAccent
                                ),
                                shape = ChipShape12,
                                label = {
                                    Text(
                                        text = cat.label,
                                        color = if (!selected) catAccent else Color.Unspecified,
                                        maxLines = 1,
                                        softWrap = false
                                    )
                                }
                            )
                        }
                    }
                }

                Spacer(modifier = Modifier.height(8.dp))
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    val totalShown = state.totalPacketCount.coerceAtLeast(state.packets.size)
                    val matched = state.matchedPacketCount.coerceAtLeast(visiblePackets.size).coerceAtMost(totalShown)
                    val packetsLabel = if (matched < totalShown) {
                        "Packets (${visiblePackets.size}/$matched of $totalShown)"
                    } else {
                        "Packets (${visiblePackets.size}/$totalShown)"
                    }
                    FilterChip(
                        selected = !showSocketsTab,
                        onClick = { showSocketsTab = false },
                        colors = chipColors,
                        border = targsFilterChipBorder(selected = !showSocketsTab),
                        shape = ChipShape12,
                        label = { Text(packetsLabel, maxLines = 1, softWrap = false) },
                        modifier = Modifier.testTag("tab_packets_chip")
                    )
                    FilterChip(
                        selected = showSocketsTab,
                        onClick = { showSocketsTab = true },
                        colors = chipColors,
                        border = targsFilterChipBorder(selected = showSocketsTab),
                        shape = ChipShape12,
                        label = { Text("Sockets (${visibleSockets.size})", maxLines = 1, softWrap = false) },
                        modifier = Modifier.testTag("tab_sockets_chip")
                    )
                    if (!showSocketsTab && (state.packets.isNotEmpty() || state.isCapturingPackets)) {
                        DangerButton(
                            text = "CLR+RST",
                            onClick = onClearAndRestart,
                            modifier = Modifier.testTag("packets_clear_restart_button")
                        )
                    }
                    if (!showSocketsTab && (totalShown > 0 || state.savedSessions.isNotEmpty())) {
                        DangerButton(
                            text = "CLEAR ALL",
                            icon = Icons.Default.DeleteSweep,
                            onClick = {
                                clearIncludeSaved = false
                                showClearDialog = true
                            },
                            modifier = Modifier.testTag("clear_all_packets_button")
                        )
                    }
                }
            }
        }

        // Collapsible IP/Domain Blacklist & Whitelist Manager
        if (showRulesPanel) {
            item(key = "packets_rules_panel") {
                TacticalCard(borderColor = AmberWarning.copy(alpha = 0.55f)) {
                    Text(
                        text = "IP / DOMAIN RULES",
                        style = MaterialTheme.typography.labelMedium,
                        color = GoldPrimary
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    PasteableOutlinedTextField(
                        value = ruleInput,
                        onValueChange = { ruleInput = it },
                        label = "IP, Port, or Domain",
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        DangerButton(
                            text = "Block",
                            icon = Icons.Default.Block,
                            filled = true,
                            onClick = {
                                if (ruleInput.isNotBlank()) {
                                    onAddBlacklistRule(ruleInput)
                                    ruleInput = ""
                                }
                            },
                            modifier = Modifier.weight(1f)
                        )
                        SecondaryButton(
                            text = "Whitelist",
                            icon = Icons.Default.Add,
                            onClick = {
                                if (ruleInput.isNotBlank()) {
                                    onAddWhitelistRule(ruleInput)
                                    ruleInput = ""
                                }
                            },
                            modifier = Modifier.weight(1f)
                        )
                    }
                    if (state.trafficRules.blacklist.isNotEmpty()) {
                        Spacer(modifier = Modifier.height(10.dp))
                        Text("Blocked (tap to remove):", style = MaterialTheme.typography.labelSmall, color = RedStop)
                        Row(
                            modifier = Modifier.horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            state.trafficRules.blacklist.forEach { rule ->
                                InputChip(
                                    selected = true,
                                    onClick = { onRemoveBlacklistRule(rule) },
                                    colors = targsInputChipColors(RedStop),
                                    border = InputChipDefaults.inputChipBorder(
                                        enabled = true,
                                        selected = true,
                                        selectedBorderColor = RedStop.copy(alpha = 0.6f)
                                    ),
                                    shape = ChipShape12,
                                    label = { Text(rule, maxLines = 1, softWrap = false) }
                                )
                            }
                        }
                    }
                    if (state.trafficRules.whitelist.isNotEmpty()) {
                        Spacer(modifier = Modifier.height(8.dp))
                        Text("Whitelist Only (tap to remove):", style = MaterialTheme.typography.labelSmall, color = GreenLive)
                        Row(
                            modifier = Modifier.horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            state.trafficRules.whitelist.forEach { rule ->
                                InputChip(
                                    selected = true,
                                    onClick = { onRemoveWhitelistRule(rule) },
                                    colors = targsInputChipColors(GreenLive),
                                    border = InputChipDefaults.inputChipBorder(
                                        enabled = true,
                                        selected = true,
                                        selectedBorderColor = GreenLive.copy(alpha = 0.6f)
                                    ),
                                    shape = ChipShape12,
                                    label = { Text(rule, maxLines = 1, softWrap = false) }
                                )
                            }
                        }
                    }
                }
            }
        }

        // Collapsible Packet Replay / Custom Sender Tool
        if (showReplayPanel) {
            item(key = "packets_replay_panel") {
                TacticalCard(borderColor = GoldStroke) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "PACKET REPLAY & SENDER",
                            style = MaterialTheme.typography.labelMedium,
                            color = GoldPrimary
                        )
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Text("HEX", style = MaterialTheme.typography.labelSmall, color = TextPrimary)
                            Switch(
                                checked = replayIsHex,
                                onCheckedChange = { replayIsHex = it },
                                colors = targsSwitchColors()
                            )
                        }
                    }
                    Spacer(modifier = Modifier.height(6.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf("UDP", "TCP", "HTTP").forEach { proto ->
                            val selected = replayProtocol == proto
                            FilterChip(
                                selected = selected,
                                onClick = { replayProtocol = proto },
                                colors = chipColors,
                                border = targsFilterChipBorder(selected = selected),
                                shape = ChipShape12,
                                label = { Text(proto, maxLines = 1, softWrap = false) }
                            )
                        }
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        PasteableOutlinedTextField(
                            value = replayHost,
                            onValueChange = { replayHost = it },
                            label = "Target Host / IP",
                            modifier = Modifier.weight(1.6f)
                        )
                        PasteableOutlinedTextField(
                            value = replayPortText,
                            onValueChange = { replayPortText = it },
                            label = "Port",
                            modifier = Modifier.weight(0.9f)
                        )
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                    PasteableOutlinedTextField(
                        value = replayPayload,
                        onValueChange = { replayPayload = it },
                        label = if (replayIsHex) "Hex Payload" else "UTF-8 Text Payload",
                        singleLine = false,
                        minLines = 2,
                        maxLines = 4,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    PrimaryButton(
                        text = "Send Test Packet",
                        icon = Icons.Default.Send,
                        onClick = {
                            val port = replayPortText.toIntOrNull() ?: 80
                            onSendReplay(replayProtocol, replayHost, port, replayPayload, replayIsHex)
                        },
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("send_replay_packet_button")
                    )
                    state.lastReplayResult?.let { res ->
                        Spacer(modifier = Modifier.height(8.dp))
                        Text(
                            text = res.message,
                            style = MaterialTheme.typography.bodySmall,
                            color = if (res.success) GreenLive else RedStop
                        )
                        if (res.responseBytes.isNotEmpty()) {
                            val respHex = MuxDecoderEngine.toHex(res.responseBytes)
                            Spacer(modifier = Modifier.height(6.dp))
                            CopyActionChip(label = "Copy Response Hex", textToCopy = respHex, accent = GoldPrimary)
                        }
                    }
                }
            }
        }

        if (!showSocketsTab) {
            if (visiblePackets.isEmpty()) {
                item(key = "packets_empty", contentType = "empty_state") {
                    when {
                        state.isProbingRoot || state.isInstallingTcpdump -> {
                            TargsStateCard(
                                title = if (state.isInstallingTcpdump) "STAGING TCPDUMP..." else "PROBING ROOT...",
                                subtitle = "Preparing packet capture engine.",
                                isLoading = true,
                                accent = GoldPrimary
                            )
                        }
                        state.captureError != null -> {
                            TargsStateCard(
                                title = "CAPTURE ERROR",
                                subtitle = state.captureError,
                                icon = Icons.Default.ErrorOutline,
                                accent = RedStop,
                                actionLabel = "Retry Capture",
                                onAction = onRetryCapture
                            )
                        }
                        state.captureModeLabel == "RECOVERING" -> {
                            TargsStateCard(
                                title = "RECOVERING CAPTURE...",
                                subtitle = "Reconnecting tcpdump stream — buffered packets are preserved.",
                                isLoading = true,
                                accent = AmberWarning
                            )
                        }
                        state.isCapturingPackets -> {
                            val magicTag = if (state.magicModeEnabled) {
                                " • MAGIC:${state.selectedMagicCategory?.label ?: "ALL"}"
                            } else ""
                            val hasFilter = state.protocolFilter != ProtocolFilter.ALL ||
                                state.directionFilter != DirectionFilter.ALL ||
                                state.hideEmptyPackets ||
                                state.magicModeEnabled ||
                                state.trafficRules.searchQuery.isNotBlank()
                            TargsStateCard(
                                title = if (state.magicModeEnabled) {
                                    "LISTENING • MAGIC:ON (0 MATCH)"
                                } else {
                                    "LISTENING (${state.captureModeLabel})"
                                },
                                subtitle = if (state.totalPacketCount > 0 && hasFilter) {
                                    "${state.totalPacketCount} buffered packets hidden by ${state.protocolFilter.label}$magicTag — capture is still running."
                                } else if (state.magicModeEnabled) {
                                    "Capture is active for ${state.targetApp.displayName}. Waiting for matching$magicTag packets..."
                                } else {
                                    "Waiting for ${state.targetApp.displayName} traffic..."
                                },
                                isLoading = true,
                                accent = GreenLive,
                                actionLabel = if (hasFilter) "Reset Filter" else null,
                                actionFilled = false,
                                onAction = if (hasFilter) {
                                    {
                                        onUpdateSearchQuery("")
                                        onSetMagicMode(false)
                                        onSelectProtocolFilter(ProtocolFilter.ALL)
                                        onSelectDirectionFilter(DirectionFilter.ALL)
                                        onToggleHideEmpty(false)
                                    }
                                } else null
                            )
                        }
                        state.totalPacketCount > 0 -> {
                            TargsStateCard(
                                title = "NO MATCHING PACKETS",
                                subtitle = "Clear your search query or select ALL to view ${state.totalPacketCount} buffered packets.",
                                icon = Icons.Default.NetworkCheck,
                                accent = GoldPrimary,
                                actionLabel = "Reset Filter",
                                actionFilled = false,
                                onAction = {
                                    onUpdateSearchQuery("")
                                    onSetMagicMode(false)
                                    onSelectProtocolFilter(ProtocolFilter.ALL)
                                    onSelectDirectionFilter(DirectionFilter.ALL)
                                    onToggleHideEmpty(false)
                                }
                            )
                        }
                        else -> {
                            TargsStateCard(
                                title = "BUFFER EMPTY",
                                subtitle = "Tap Start for live capture, or import a .pcap / hex dump.",
                                icon = Icons.Default.NetworkCheck,
                                accent = GoldPrimary,
                                actionLabel = "Start Capture",
                                onAction = onToggleCapture
                            )
                        }
                    }
                }
            } else {
                itemsIndexed(
                    items = visiblePackets,
                    key = { _, pkt -> pkt.id },
                    contentType = { _, _ -> "packet_row" }
                ) { idx, pkt ->
                    PacketRowCard(
                        packet = pkt,
                        serial = idx + 1,
                        magicModeEnabled = state.magicModeEnabled,
                        onClick = { onSelectPacket(pkt) },
                        onToggleStar = { onToggleStarPacket(pkt.id) }
                    )
                }
                if (state.matchedPacketCount > visiblePackets.size) {
                    item(key = "packets_load_more", contentType = "load_more") {
                        SecondaryButton(
                            text = "Load More (${visiblePackets.size} / ${state.matchedPacketCount})",
                            onClick = onLoadMorePackets,
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("load_more_packets_button")
                        )
                    }
                }
            }
        } else {
            if (visibleSockets.isEmpty()) {
                item(key = "sockets_empty", contentType = "empty_state") {
                    TargsStateCard(
                        title = "NO ACTIVE SOCKETS (${state.protocolFilter.label})",
                        subtitle = "Switch protocol filter to ALL or start target traffic.",
                        icon = Icons.Default.NetworkCheck,
                        accent = GoldPrimary,
                        actionLabel = if (state.protocolFilter != ProtocolFilter.ALL) "Show ALL" else null,
                        actionFilled = false,
                        onAction = { onSelectProtocolFilter(ProtocolFilter.ALL) }
                    )
                }
            } else {
                itemsIndexed(
                    items = visibleSockets,
                    key = { idx, s -> "${s.protocol}_${s.uid}_${s.localPort}_${s.remoteAddress}_${s.remotePort}_$idx" },
                    contentType = { _, _ -> "socket_row" }
                ) { _, sock ->
                    val protoColor = SyntaxHighlighter.protocolColorCompose(
                        sock.protocol,
                        sock.localPort,
                        sock.remotePort
                    )
                    TacticalCard(
                        borderColor = if (sock.matchesTarget) GoldStroke else ObsidianOutline
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            StatusPill(text = "${sock.protocol} • ${sock.state}", accentColor = protoColor)
                            Text(
                                text = "UID ${sock.uid}",
                                style = MaterialTheme.typography.labelSmall,
                                color = TextSecondary
                            )
                        }
                        Spacer(modifier = Modifier.height(6.dp))
                        Text(
                            text = "${sock.localAddress}:${sock.localPort} -> ${sock.remoteAddress}:${sock.remotePort}",
                            style = MaterialTheme.typography.bodySmall,
                            color = TextPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }
        }
    }

    state.selectedPacket?.let { pkt ->
        PacketInspectorSheet(
            packet = pkt,
            decodeOutput = state.selectedPacketDecode,
            magicDecode = state.selectedPacketMagicDecode,
            onDismiss = { onSelectPacket(null) },
            onSendToScratchpad = onSendToDecoder,
            onLoadIntoReplay = { target ->
                replayProtocol = when {
                    target.protocol.startsWith("UDP", ignoreCase = true) ||
                        target.protocol.equals("QUIC", ignoreCase = true) -> "UDP"
                    target.protocol.equals("HTTP", ignoreCase = true) -> "HTTP"
                    else -> "TCP"
                }
                replayHost = target.remoteIp
                replayPortText = target.remotePort.toString()
                replayPayload = MuxDecoderEngine.toHex(target.rawBytes)
                replayIsHex = true
                showReplayPanel = true
            },
            onOpenFloatingPayload = onOpenFloatingPayload,
            onBlockIp = onAddBlacklistRule,
            onFollowStream = onFollowStream
        )
    }

    if (showClearDialog) {
        AlertDialog(
            onDismissRequest = { showClearDialog = false },
            containerColor = ObsidianSurface,
            titleContentColor = RedStop,
            textContentColor = TextPrimary,
            title = {
                Text(
                    text = "Clear All Packets?",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold
                )
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        text = "This removes all ${state.totalPacketCount} packets from the live buffer. Active capture will keep running unless stopped.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = TextSecondary
                    )
                    if (state.savedSessions.isNotEmpty()) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(10.dp))
                                .clickable { clearIncludeSaved = !clearIncludeSaved }
                                .padding(vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Checkbox(
                                checked = clearIncludeSaved,
                                onCheckedChange = { clearIncludeSaved = it },
                                colors = targsCheckboxColors(),
                                modifier = Modifier.testTag("clear_include_saved_checkbox")
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(
                                text = "Also delete saved auto-save sessions (${state.savedSessions.size})",
                                style = MaterialTheme.typography.bodySmall,
                                color = TextPrimary
                            )
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        showClearDialog = false
                        onClearPackets(clearIncludeSaved)
                    },
                    modifier = Modifier.testTag("confirm_clear_all_packets_button")
                ) {
                    Text("Clear All", color = RedStop, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = { showClearDialog = false }) {
                    Text("Cancel", color = TextSecondary)
                }
            }
        )
    }
}

@Composable
private fun PacketRowCard(
    packet: CapturedPacket,
    serial: Int,
    magicModeEnabled: Boolean,
    onClick: () -> Unit,
    onToggleStar: () -> Unit
) {
    val cat = packet.magicCategory
    val isInvite = cat == MagicCategory.INVITE
    val isDanger = cat == MagicCategory.COMBAT || cat == MagicCategory.ANTI_CHEAT
    val protoAccent = if (isInvite) {
        AmberWarning
    } else {
        SyntaxHighlighter.protocolColorCompose(packet.protocol, packet.sourcePort, packet.destPort)
    }
    val rowBg = when {
        isDanger -> RedContainer.copy(alpha = 0.45f)
        isInvite -> GoldContainer.copy(alpha = 0.55f)
        else -> ObsidianCard
    }
    val rowBorder = when {
        isDanger -> RedStop.copy(alpha = 0.72f)
        isInvite -> AmberWarning.copy(alpha = 0.72f)
        cat == MagicCategory.TEAM -> GreenLive.copy(alpha = 0.55f)
        cat == MagicCategory.MATCH || cat == MagicCategory.ROOM -> AmberWarning.copy(alpha = 0.50f)
        cat == MagicCategory.LOGIN -> GoldPrimary.copy(alpha = 0.65f)
        packet.matchesTargetFilter -> GoldStroke
        else -> GoldMuted
    }
    val hexPreview = remember(packet.id) {
        packet.dnsSummary?.takeIf { it.isNotBlank() }
            ?: MuxDecoderEngine.toHex(packet.rawBytes.take(12).toByteArray()).ifBlank { packet.summary }
    }
    val hasMagic = packet.magicKeyHex != null ||
        !packet.magicName.isNullOrBlank() ||
        cat != null ||
        packet.cmdId != null ||
        !packet.cmdName.isNullOrBlank()
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(PacketRowShape14)
            .background(rowBg)
            .border(1.dp, rowBorder, PacketRowShape14)
            .clickable(onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 10.dp)
            .testTag("packet_item_${packet.id}"),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f)) {
            if (magicModeEnabled || hasMagic) {
                if (hasMagic) {
                    val catColor = SyntaxHighlighter.magicCategoryColorCompose(cat)
                    val catLabel = cat?.label ?: "MAGIC"
                    val humanName = packet.magicName?.takeIf { it.isNotBlank() }
                        ?: packet.cmdName?.takeIf { it.isNotBlank() }
                        ?: packet.magicKeyHex
                        ?: "Magic"
                    val keyPart = packet.magicKeyHex ?: packet.cmdId?.let { "CMD $it" } ?: ""
                    val pillShape = RoundedCornerShape(6.dp)
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Text(
                            text = catLabel,
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.Bold,
                            color = catColor,
                            maxLines = 1,
                            softWrap = false,
                            modifier = Modifier
                                .clip(pillShape)
                                .background(catColor.copy(alpha = 0.16f))
                                .border(1.dp, catColor.copy(alpha = 0.65f), pillShape)
                                .padding(horizontal = 6.dp, vertical = 1.dp)
                        )
                        Text(
                            text = humanName,
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.Bold,
                            color = catColor,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f, fill = false)
                        )
                        if (keyPart.isNotEmpty() && !keyPart.equals(humanName, ignoreCase = true)) {
                            Text(
                                text = keyPart,
                                style = MaterialTheme.typography.labelSmall,
                                color = TextSecondary,
                                maxLines = 1,
                                softWrap = false
                            )
                        }
                    }
                } else {
                    Text(
                        text = "#$serial • RAW ${packet.protocol}",
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.Bold,
                        color = TextMuted,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                Spacer(modifier = Modifier.height(4.dp))
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "${packet.direction.arrow} ${packet.protocol} • ${packet.remoteHost}:${packet.remotePort}",
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.Bold,
                    color = protoAccent,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f, fill = false)
                )
                Spacer(modifier = Modifier.width(6.dp))
                val metaSuffix = buildString {
                    if (packet.isReassembled) append("REASM • ")
                    if (packet.tcpFlagsLabel.isNotBlank()) append("[${packet.tcpFlagsLabel}] • ")
                    append("${packet.lengthBytes}B • ${packet.timestampText}")
                }
                Text(
                    text = metaSuffix,
                    style = MaterialTheme.typography.labelSmall,
                    color = TextMuted,
                    maxLines = 1,
                    softWrap = false
                )
            }
            Spacer(modifier = Modifier.height(3.dp))
            Text(
                text = "${packet.sourceIp}:${packet.sourcePort} -> ${packet.destIp}:${packet.destPort}",
                style = MaterialTheme.typography.bodySmall,
                color = TextPrimary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(modifier = Modifier.height(3.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = hexPreview,
                    style = MaterialTheme.typography.labelSmall,
                    color = TextSecondary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f, fill = false)
                )
                packet.muxChannelId?.let { ch ->
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(
                        text = "MUX 0x${"%04X".format(ch)}",
                        style = MaterialTheme.typography.labelSmall,
                        color = GoldPrimary,
                        maxLines = 1,
                        softWrap = false
                    )
                }
            }
        }
        IconButton(onClick = onToggleStar) {
            Icon(
                imageVector = if (packet.isStarred) Icons.Default.Star else Icons.Default.StarBorder,
                contentDescription = if (packet.isStarred) "Unstar packet" else "Star packet",
                tint = if (packet.isStarred) GoldPrimary else TextMuted
            )
        }
    }
}
