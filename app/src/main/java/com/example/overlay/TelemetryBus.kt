package com.example.overlay

import com.example.core.MagicCategory
import com.example.core.PacketRingBuffer
import com.example.model.CapturedPacket
import com.example.model.CpuSnapshot
import com.example.model.DiagnosticAlert
import com.example.model.ExternalModuleInfo
import com.example.model.HudSettings
import com.example.model.InstalledAppEntry
import com.example.model.LogEntry
import com.example.model.NetworkThroughput
import com.example.model.ProtocolFilter
import com.example.model.RootStatus
import com.example.model.SocketEntry
import com.example.model.TargetAppInfo
import com.example.model.TrafficFilterRules
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

sealed class HudCommand {
    data object StartCapture : HudCommand()
    data object ToggleCapture : HudCommand()
    data object StopCapture : HudCommand()
    data object ClearAndRestartCapture : HudCommand()
    data object QuickExportSession : HudCommand()
    data class ClearPackets(val includeSaved: Boolean = false) : HudCommand()
    data object AcknowledgeAlerts : HudCommand()
    data object TogglePauseInbound : HudCommand()
    data object TogglePauseOutbound : HudCommand()
    data object ToggleTtsAlerts : HudCommand()
    data object ToggleVoiceCommands : HudCommand()
    data class SetVoiceCommandsEnabled(val enabled: Boolean) : HudCommand()
    data object InstallTcpdump : HudCommand()
    data object ProbeRoot : HudCommand()
    data class SpeakNotice(val message: String) : HudCommand()
    data class SelectProtocolFilter(val filter: ProtocolFilter) : HudCommand()
    data class SetMagicMode(val enabled: Boolean) : HudCommand()
    data class SelectMagicCategory(val category: MagicCategory?) : HudCommand()
    data class BlockIpOrHost(val entry: String) : HudCommand()
    data class UpdateSearchQuery(val query: String) : HudCommand()
    data class UpdateViewerSearchQuery(val query: String) : HudCommand()
    data class ToggleStarPacket(val packetId: Long) : HudCommand()
    data class UpdateHudSettings(val settings: HudSettings) : HudCommand()
    data class SelectTargetApps(val packages: Set<String>, val startNow: Boolean) : HudCommand()
    data object RefreshApps : HudCommand()
}

data class HudLiveSnapshot(
    val moduleInfo: ExternalModuleInfo = ExternalModuleInfo(),
    val trafficRules: TrafficFilterRules = TrafficFilterRules(),
    val rootStatus: RootStatus = RootStatus(),
    val isProbingRoot: Boolean = false,
    val isInstallingTcpdump: Boolean = false,
    val targetApp: TargetAppInfo = TargetAppInfo(),
    val installedApps: List<InstalledAppEntry> = emptyList(),
    val cpu: CpuSnapshot = CpuSnapshot(),
    val network: NetworkThroughput = NetworkThroughput(),
    val latestPackets: List<CapturedPacket> = emptyList(),
    val packetRevision: Long = 0L,
    val totalPacketCount: Int = 0,
    val activeSockets: List<SocketEntry> = emptyList(),
    val latestLogs: List<LogEntry> = emptyList(),
    val activeAlerts: List<DiagnosticAlert> = emptyList(),
    val isCapturingPackets: Boolean = false,
    val captureModeLabel: String = "READY",
    val captureError: String? = null,
    val statusNotice: String? = null,
    val protocolFilter: ProtocolFilter = ProtocolFilter.ALL,
    val magicModeEnabled: Boolean = false,
    val selectedMagicCategory: MagicCategory? = null,
    val hudSettings: HudSettings = HudSettings(),
    val ttsAlertsEnabled: Boolean = true,
    val voiceCommandsEnabled: Boolean = false,
    val bufferLimit: Int = PacketRingBuffer.DEFAULT_BUFFER_LIMIT,
    val magicPacketCount: Int = 0,
    val reassembledCount: Int = 0,
    val otherUidDroppedCount: Long = 0L,
    val activeStreamCount: Int = 0,
    val decodeVersion: Long = 0L
)

object TelemetryBus {
    private val _snapshot = MutableStateFlow(HudLiveSnapshot())
    val snapshot = _snapshot.asStateFlow()

    private val _commands = MutableSharedFlow<HudCommand>(extraBufferCapacity = 64)
    val commands = _commands.asSharedFlow()

    fun publishSnapshot(transform: (HudLiveSnapshot) -> HudLiveSnapshot) {
        _snapshot.update(transform)
    }

    fun sendCommand(command: HudCommand) {
        _commands.tryEmit(command)
    }
}
