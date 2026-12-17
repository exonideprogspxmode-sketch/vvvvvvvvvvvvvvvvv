package com.example.ui

import android.Manifest
import android.app.Application
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.OpenableColumns
import android.provider.Settings
import androidx.compose.ui.graphics.ImageBitmap
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.core.ConnectionStatusMonitor
import com.example.core.DecryptedBundleResult
import com.example.core.DeviceNetworkStatus
import com.example.core.DiagnosticsEngineHolder
import com.example.core.EndpointCheckPhase
import com.example.core.LocalEndpointStatus
import com.example.core.MagicCategory
import com.example.core.MagicPacketDecodeResult
import com.example.core.MuxDecoderEngine
import com.example.core.PacketCaptureManager
import com.example.core.PacketRingBuffer
import com.example.core.ProtoWireDecoder
import com.example.core.ReplayResult
import com.example.core.RootDiagnosticsEngine
import com.example.core.SavedCaptureSession
import com.example.core.TcpStreamReassembler
import com.example.core.TgcxBinaryCodec
import com.example.core.TgcxDecodedContainer
import com.example.core.TgcxPayloadType
import com.example.core.defaultAlertRules
import com.example.model.AlertRule
import com.example.model.CapturedPacket
import com.example.model.CpuSnapshot
import com.example.model.DecoderFieldRule
import com.example.model.DecoderProfile
import com.example.model.DiagnosticAlert
import com.example.model.DirectionFilter
import com.example.model.ExternalModuleInfo
import com.example.model.HudSettings
import com.example.model.InstalledAppEntry
import com.example.model.LogEntry
import com.example.model.LogSeverity
import com.example.model.MuxDecodeOutput
import com.example.model.NetworkThroughput
import com.example.model.ProtocolFilter
import com.example.model.RootStatus
import com.example.model.SocketEntry
import com.example.model.TargetAppInfo
import com.example.model.TelemetryHistoryPoint
import com.example.model.TrafficFilterRules
import com.example.overlay.FloatingHudService
import com.example.overlay.TelemetryBus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.ByteArrayOutputStream

data class TargsUiState(
    val moduleInfo: ExternalModuleInfo = ExternalModuleInfo(),
    val trafficRules: TrafficFilterRules = TrafficFilterRules(),
    val rootStatus: RootStatus = RootStatus(),
    val isProbingRoot: Boolean = true,
    val isInstallingTcpdump: Boolean = false,
    val targetApp: TargetAppInfo = TargetAppInfo(),
    val targetAppIcon: ImageBitmap? = null,
    val installedApps: List<InstalledAppEntry> = emptyList(),
    val isLoadingApps: Boolean = true,
    val recentTargetPackages: List<String> = listOf("com.dts.freefireth"),
    val customPortsText: String = "39698,39700,39800,10001,443,80",
    val cpuSnapshot: CpuSnapshot = CpuSnapshot(),
    val networkThroughput: NetworkThroughput = NetworkThroughput(),
    val telemetryHistory: List<TelemetryHistoryPoint> = emptyList(),
    val sockets: List<SocketEntry> = emptyList(),
    val packets: List<CapturedPacket> = emptyList(),
    val totalPacketCount: Int = 0,
    val selectedPacket: CapturedPacket? = null,
    val selectedPacketDecode: MuxDecodeOutput? = null,
    val selectedPacketMagicDecode: MagicPacketDecodeResult? = null,
    val maxBufferLimit: Int = PacketRingBuffer.DEFAULT_BUFFER_LIMIT,
    val autoScrollEnabled: Boolean = true,
    val defaultProtocolFilter: ProtocolFilter = ProtocolFilter.ALL,
    val isCapturingPackets: Boolean = false,
    val captureModeLabel: String = "READY",
    val captureError: String? = null,
    val protocolFilter: ProtocolFilter = ProtocolFilter.ALL,
    val directionFilter: DirectionFilter = DirectionFilter.ALL,
    val hideEmptyPackets: Boolean = false,
    val matchedPacketCount: Int = 0,
    val magicPacketCount: Int = 0,
    val reassembledCount: Int = 0,
    val otherUidDroppedCount: Long = 0L,
    val activeStreamCount: Int = 0,
    val decodeVersion: Long = 0L,
    val sessionAesSource: String = "STATIC",
    val sessionAesKeyHex: String = "",
    val sessionAesIvHex: String = "",
    val magicModeEnabled: Boolean = false,
    val selectedMagicCategory: MagicCategory? = null,
    val bpfFilterOverride: String = "",
    val logs: List<LogEntry> = emptyList(),
    val isStreamingLogs: Boolean = false,
    val logSeverityFilter: LogSeverity? = null,
    val logTargetOnly: Boolean = false,
    val logSearchQuery: String = "",
    val alertRules: List<AlertRule> = defaultAlertRules(),
    val alerts: List<DiagnosticAlert> = emptyList(),
    val alertNotificationsEnabled: Boolean = false,
    val ttsAlertsEnabled: Boolean = true,
    val voiceCommandsEnabled: Boolean = false,
    val hasMicPermission: Boolean = false,
    val showMicPermissionRationale: Boolean = false,
    val isBatteryOptimizationIgnored: Boolean = false,
    val autoStartOnBoot: Boolean = false,
    val decoders: List<DecoderProfile> = MuxDecoderEngine.defaultProfiles(),
    val activeDecoderId: String = "auto_magic_protobuf",
    val scratchpadHex: String = "05 02 00 00 00 08 08 9A B2 C1 04 10 01 18 02",
    val scratchpadDecode: MuxDecodeOutput? = null,
    val scratchpadMagicDecode: MagicPacketDecodeResult? = null,
    val hudSettings: HudSettings = HudSettings(),
    val hasOverlayPermission: Boolean = false,
    val autoSaveEnabled: Boolean = true,
    val savedSessions: List<SavedCaptureSession> = emptyList(),
    val lastReplayResult: ReplayResult? = null,
    val lastTgcxVerify: TgcxDecodedContainer? = null,
    val lastDecryptResult: DecryptedBundleResult? = null,
    val requestedTabRoute: String? = null,
    val statusBanner: String? = null,
    val deviceNetworkStatus: DeviceNetworkStatus = DeviceNetworkStatus(),
    val localEndpointStatus: LocalEndpointStatus = LocalEndpointStatus()
)

private data class LocalViewSelection(
    val selectedPacketId: Long? = null,
    val logSeverityFilter: LogSeverity? = null,
    val logTargetOnly: Boolean = false,
    val logSearchQuery: String = "",
    val scratchpadHex: String = "05 02 00 00 00 08 08 9A B2 C1 04 10 01 18 02",
    val hasOverlayPermission: Boolean = false,
    val hasMicPermission: Boolean = false,
    val showMicPermissionRationale: Boolean = false,
    val lastReplayResult: ReplayResult? = null,
    val lastTgcxVerify: TgcxDecodedContainer? = null,
    val lastDecryptResult: DecryptedBundleResult? = null,
    val requestedTabRoute: String? = null
)

class TargsViewModel(application: Application) : AndroidViewModel(application) {

    private val appContext = application.applicationContext
    private val engine = DiagnosticsEngineHolder.getInstance(appContext)
    private val localSelection = MutableStateFlow(
        LocalViewSelection(
            hasOverlayPermission = Settings.canDrawOverlays(appContext),
            hasMicPermission = checkMicPermission()
        )
    )

    @Volatile
    private var cachedScratchKey: String = ""
    @Volatile
    private var cachedScratchDecode: MuxDecodeOutput? = null
    @Volatile
    private var cachedScratchMagicKey: String = ""
    @Volatile
    private var cachedScratchMagicDecode: MagicPacketDecodeResult? = null
    @Volatile
    private var cachedScratchBytesHex: String = ""
    @Volatile
    private var cachedScratchBytes: ByteArray = ByteArray(0)
    @Volatile
    private var cachedPktKey: String = ""
    @Volatile
    private var cachedPktDecode: MuxDecodeOutput? = null
    @Volatile
    private var cachedPktMagicKey: String = ""
    @Volatile
    private var cachedPktMagicDecode: MagicPacketDecodeResult? = null

    private val overlayActiveFlow = TelemetryBus.snapshot
        .map { it.hudSettings.overlayActive }
        .distinctUntilChanged()

    private val deviceNetworkFlow = ConnectionStatusMonitor.observeDeviceNetwork(appContext)
    private val localEndpointFlow = MutableStateFlow(LocalEndpointStatus())
    private var endpointCheckJob: Job? = null
    private var endpointAutoRefreshJob: Job? = null

    val uiState: StateFlow<TargsUiState> = combine(
        engine.state,
        localSelection,
        overlayActiveFlow,
        deviceNetworkFlow,
        localEndpointFlow
    ) { eng, loc, overlayActive, deviceNet, localEp ->
        val activeDecoder = eng.decoders.firstOrNull { it.id == eng.activeDecoderId }
            ?: eng.decoders.firstOrNull()
            ?: MuxDecoderEngine.defaultProfiles().first()
        val scratchBytes = if (loc.scratchpadHex == cachedScratchBytesHex) {
            cachedScratchBytes
        } else {
            PacketCaptureManager.hexToBytes(loc.scratchpadHex).also {
                cachedScratchBytesHex = loc.scratchpadHex
                cachedScratchBytes = it
            }
        }
        val scratchKey = "${loc.scratchpadHex}|${activeDecoder.hashCode()}"
        val scratchDecode = if (scratchKey == cachedScratchKey && cachedScratchDecode != null) {
            cachedScratchDecode
        } else {
            engine.decoderEngine.decode(scratchBytes, activeDecoder).also {
                cachedScratchKey = scratchKey
                cachedScratchDecode = it
            }
        }
        val scratchMagicKey = "${loc.scratchpadHex}|${eng.decodeVersion}"
        val scratchMagicDecode = if (scratchMagicKey == cachedScratchMagicKey && cachedScratchMagicDecode != null) {
            cachedScratchMagicDecode
        } else {
            ProtoWireDecoder.decodeRawBytes(scratchBytes, protocol = "TCP").also {
                cachedScratchMagicKey = scratchMagicKey
                cachedScratchMagicDecode = it
            }
        }
        val selectedPkt = loc.selectedPacketId?.let { id ->
            eng.packets.firstOrNull { it.id == id } ?: engine.findPacketById(id)
        }
        val pktDecode = selectedPkt?.let { pkt ->
            val pktKey = "${pkt.id}|${activeDecoder.hashCode()}"
            if (pktKey == cachedPktKey && cachedPktDecode != null) {
                cachedPktDecode
            } else {
                engine.decoderEngine.decode(pkt.rawBytes, activeDecoder).also {
                    cachedPktKey = pktKey
                    cachedPktDecode = it
                }
            }
        }
        val pktMagicDecode = selectedPkt?.let { pkt ->
            val magicKey = "${pkt.id}|${eng.decodeVersion}"
            if (magicKey == cachedPktMagicKey && cachedPktMagicDecode != null) {
                cachedPktMagicDecode
            } else {
                ProtoWireDecoder.decodePacket(pkt).also {
                    cachedPktMagicKey = magicKey
                    cachedPktMagicDecode = it
                }
            }
        }
        TargsUiState(
            moduleInfo = eng.moduleInfo,
            trafficRules = eng.trafficRules,
            rootStatus = eng.rootStatus,
            isProbingRoot = eng.isProbingRoot,
            isInstallingTcpdump = eng.isInstallingTcpdump,
            targetApp = eng.targetApp,
            targetAppIcon = eng.targetAppIcon,
            installedApps = eng.installedApps,
            isLoadingApps = eng.isLoadingApps,
            recentTargetPackages = eng.recentTargetPackages,
            customPortsText = eng.customPortsText,
            cpuSnapshot = eng.cpuSnapshot,
            networkThroughput = eng.networkThroughput,
            telemetryHistory = eng.telemetryHistory,
            sockets = eng.sockets,
            packets = eng.packets,
            totalPacketCount = eng.totalPacketCount,
            selectedPacket = selectedPkt,
            selectedPacketDecode = pktDecode,
            selectedPacketMagicDecode = pktMagicDecode,
            maxBufferLimit = eng.maxBufferLimit,
            autoScrollEnabled = eng.autoScrollEnabled,
            defaultProtocolFilter = eng.defaultProtocolFilter,
            isCapturingPackets = eng.isCapturingPackets,
            captureModeLabel = eng.captureModeLabel,
            captureError = eng.captureError,
            protocolFilter = eng.protocolFilter,
            directionFilter = eng.directionFilter,
            hideEmptyPackets = eng.hideEmptyPackets,
            matchedPacketCount = eng.matchedPacketCount,
            magicPacketCount = eng.magicPacketCount,
            reassembledCount = eng.reassembledCount,
            otherUidDroppedCount = eng.otherUidDroppedCount,
            activeStreamCount = eng.activeStreamCount,
            decodeVersion = eng.decodeVersion,
            sessionAesSource = eng.sessionAesSource,
            sessionAesKeyHex = eng.sessionAesKeyHex,
            sessionAesIvHex = eng.sessionAesIvHex,
            magicModeEnabled = eng.magicModeEnabled,
            selectedMagicCategory = eng.selectedMagicCategory,
            bpfFilterOverride = eng.bpfFilterOverride,
            logs = eng.logs,
            isStreamingLogs = eng.isStreamingLogs,
            logSeverityFilter = loc.logSeverityFilter,
            logTargetOnly = loc.logTargetOnly,
            logSearchQuery = loc.logSearchQuery,
            alertRules = eng.alertRules,
            alerts = eng.alerts,
            alertNotificationsEnabled = eng.alertNotificationsEnabled,
            ttsAlertsEnabled = eng.ttsAlertsEnabled,
            voiceCommandsEnabled = eng.voiceCommandsEnabled,
            hasMicPermission = loc.hasMicPermission,
            showMicPermissionRationale = loc.showMicPermissionRationale,
            isBatteryOptimizationIgnored = eng.isBatteryOptimizationIgnored,
            autoStartOnBoot = eng.autoStartOnBoot,
            decoders = eng.decoders,
            activeDecoderId = activeDecoder.id,
            scratchpadHex = loc.scratchpadHex,
            scratchpadDecode = scratchDecode,
            scratchpadMagicDecode = scratchMagicDecode,
            hudSettings = eng.hudSettings.copy(overlayActive = overlayActive),
            hasOverlayPermission = loc.hasOverlayPermission,
            autoSaveEnabled = eng.autoSaveEnabled,
            savedSessions = eng.savedSessions,
            lastReplayResult = loc.lastReplayResult,
            lastTgcxVerify = loc.lastTgcxVerify,
            lastDecryptResult = loc.lastDecryptResult,
            requestedTabRoute = loc.requestedTabRoute,
            statusBanner = eng.statusBanner,
            deviceNetworkStatus = deviceNet,
            localEndpointStatus = localEp
        )
    }.flowOn(Dispatchers.Default).stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000L),
        initialValue = TargsUiState(
            hasOverlayPermission = Settings.canDrawOverlays(appContext),
            hasMicPermission = checkMicPermission()
        )
    )

    fun probeRootAndTarget() = engine.probeRootAndTarget()
    fun installTcpdumpNow() = engine.installTcpdumpNow()
    fun openRootManager() {
        val opened = RootDiagnosticsEngine.openRootManager(appContext)
        if (!opened) {
            engine.setBanner("No root manager app found. If Magisk is hidden, open it manually and grant root to Targs Code.")
        }
    }
    fun refreshInstalledApps() = engine.refreshInstalledApps()

    fun selectTargetApps(packages: Set<String>, startNow: Boolean) {
        engine.selectTargetApps(packages, startNow)
        if (startNow) {
            val hud = engine.state.value.hudSettings
            launchHudOverlayIfPermitted(
                openDualPayload = hud.dualWindowOnPlay,
                openPacketViewer = hud.packetViewerOnPlay
            )
        }
    }

    fun refreshOverlayAndBatteryPermissions() {
        localSelection.update {
            it.copy(
                hasOverlayPermission = Settings.canDrawOverlays(appContext),
                hasMicPermission = checkMicPermission()
            )
        }
        engine.refreshBatteryOptimizationStatus()
    }

    private fun checkMicPermission(): Boolean =
        ContextCompat.checkSelfPermission(appContext, Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED

    fun requestRouteNavigation(route: String?) {
        localSelection.update { it.copy(requestedTabRoute = route) }
    }

    // External .tgcx module management
    fun importModuleFromUri(uri: Uri, passphrase: String?) {
        viewModelScope.launch(Dispatchers.IO) {
            val raw = readUriBytesCapped(uri)
            if (raw == null) {
                engine.setBanner("Unable to read .tgcx file (or file exceeds 25 MB limit)")
                return@launch
            }
            if (raw.isEmpty()) {
                engine.setBanner("Selected .tgcx file is empty")
                return@launch
            }
            engine.importExternalModule(raw, passphrase?.takeIf { it.isNotBlank() })
        }
    }

    fun unlockPersistedModule(passphrase: String) = engine.unlockPersistedModule(passphrase)
    fun loadBundledAssetModule() = engine.loadBundledAssetModule()
    fun clearImportedModule() = engine.clearImportedModule()

    fun exportModuleTemplateTgcx(uri: Uri, moduleName: String, version: String, passphrase: String?) {
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val bytes = engine.buildCurrentModuleContainerBytes(moduleName, version, passphrase)
                appContext.contentResolver.openOutputStream(uri)?.use { it.write(bytes) }
                engine.setBanner("Generated .tgcx module (${bytes.size} bytes)")
            } catch (t: Throwable) {
                engine.setBanner("Generate failed: ${t.message}")
            }
        }
    }

    // Logs & Alerts
    fun startLogStream() = engine.startLogStream()
    fun stopLogStream() = engine.stopLogStream()
    fun clearLogs() = engine.clearLogs()

    fun updateLogFilters(severity: LogSeverity?, targetOnly: Boolean, query: String) {
        localSelection.update {
            it.copy(logSeverityFilter = severity, logTargetOnly = targetOnly, logSearchQuery = query)
        }
    }

    // Capture, filtering, rules & starring
    fun togglePacketCapture() {
        val wasCapturing = engine.state.value.isCapturingPackets
        engine.togglePacketCapture()
        if (!wasCapturing) {
            val hud = engine.state.value.hudSettings
            launchHudOverlayIfPermitted(
                openDualPayload = hud.dualWindowOnPlay,
                openPacketViewer = hud.packetViewerOnPlay
            )
        }
    }

    fun stopPacketCapture() = engine.stopPacketCapture()
    fun retryCapture() {
        engine.retryCapture()
        val hud = engine.state.value.hudSettings
        launchHudOverlayIfPermitted(
            openDualPayload = hud.dualWindowOnPlay,
            openPacketViewer = hud.packetViewerOnPlay
        )
    }
    fun setProtocolFilter(filter: ProtocolFilter) = engine.setProtocolFilter(filter)
    fun setDirectionFilter(filter: DirectionFilter) = engine.setDirectionFilter(filter)
    fun setHideEmptyPackets(hide: Boolean) = engine.setHideEmptyPackets(hide)
    fun loadMorePackets() = engine.loadMorePackets()
    fun setMagicMode(enabled: Boolean) = engine.setMagicMode(enabled)
    fun selectMagicCategory(category: MagicCategory?) = engine.selectMagicCategory(category)
    fun clearAndRestartCapture() {
        localSelection.update { it.copy(selectedPacketId = null) }
        engine.clearAndRestartCapture()
    }
    fun togglePauseInbound() = engine.togglePauseInbound()
    fun togglePauseOutbound() = engine.togglePauseOutbound()
    fun updateSearchQuery(query: String) = engine.updateSearchQuery(query)
    fun addBlacklistRule(entry: String) = engine.addBlacklistRule(entry)
    fun removeBlacklistRule(entry: String) = engine.removeBlacklistRule(entry)
    fun addWhitelistRule(entry: String) = engine.addWhitelistRule(entry)
    fun removeWhitelistRule(entry: String) = engine.removeWhitelistRule(entry)
    fun toggleStarPacket(packetId: Long) = engine.toggleStarPacket(packetId)
    fun updateBpfFilter(bpf: String) = engine.updateBpfFilter(bpf)

    fun clearPackets(includeSaved: Boolean = false) {
        localSelection.update { it.copy(selectedPacketId = null) }
        engine.clearPackets(includeSaved)
    }

    fun selectPacket(packet: CapturedPacket?) {
        localSelection.update { it.copy(selectedPacketId = packet?.id) }
    }

    fun importPacketFile(uri: Uri, displayName: String) {
        viewModelScope.launch(Dispatchers.IO) {
            val resolvedName = resolveDisplayName(uri, displayName)
            val target = engine.state.value.targetApp
            val imported = try {
                appContext.contentResolver.openInputStream(uri)?.use { stream ->
                    engine.packetManager.parseImportedStream(stream, resolvedName, target)
                } ?: emptyList()
            } catch (t: Throwable) {
                engine.setBanner("Import failed: ${t.message}")
                return@launch
            }
            engine.appendImportedPackets(imported, resolvedName)
        }
    }

    fun sendReplayPacket(protocol: String, host: String, port: Int, hexOrText: String, isHex: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            val bytes = if (isHex) {
                PacketCaptureManager.hexToBytes(hexOrText)
            } else {
                hexOrText.toByteArray(Charsets.UTF_8)
            }
            val result = engine.sendReplayPacket(protocol, host, port, bytes)
            localSelection.update { it.copy(lastReplayResult = result) }
        }
    }

    fun updateTargetPackageConfig(packageName: String, muxOnly: Boolean, portsCsv: String) {
        engine.updateTargetConfig(packageName, muxOnly, portsCsv)
    }

    fun selectActiveDecoder(decoderId: String) = engine.selectActiveDecoder(decoderId)
    fun saveOrUpdateDecoder(profile: DecoderProfile) = engine.saveOrUpdateDecoder(profile)
    fun deleteDecoder(decoderId: String) = engine.deleteDecoder(decoderId)
    fun addFieldToActiveDecoder(field: DecoderFieldRule) = engine.addFieldToActiveDecoder(field)
    fun removeFieldFromActiveDecoder(fieldId: String) = engine.removeFieldFromActiveDecoder(fieldId)

    fun updateScratchpadHex(hex: String) {
        localSelection.update { it.copy(scratchpadHex = hex) }
    }

    fun loadPacketIntoScratchpad(packet: CapturedPacket) {
        updateScratchpadHex(MuxDecoderEngine.toHex(packet.rawBytes))
    }

    fun toggleAlertRule(ruleId: String) = engine.toggleAlertRule(ruleId)
    fun updateAlertRule(rule: AlertRule) = engine.updateAlertRule(rule)
    fun acknowledgeAllAlerts() = engine.acknowledgeAllAlerts()
    fun setAlertNotificationsEnabled(enabled: Boolean) = engine.setAlertNotificationsEnabled(enabled)
    fun setTtsAlertsEnabled(enabled: Boolean) = engine.setTtsAlertsEnabled(enabled)
    fun setVoiceCommandsEnabled(enabled: Boolean) {
        val hasMic = checkMicPermission()
        localSelection.update { it.copy(hasMicPermission = hasMic) }
        if (enabled && !hasMic) {
            localSelection.update { it.copy(showMicPermissionRationale = true) }
            return
        }
        engine.setVoiceCommandsEnabled(enabled)
    }

    fun requestMicPermissionPrompt(show: Boolean) {
        localSelection.update { it.copy(showMicPermissionRationale = show) }
    }

    fun onMicPermissionResult(granted: Boolean) {
        localSelection.update {
            it.copy(hasMicPermission = granted, showMicPermissionRationale = false)
        }
        if (granted) {
            engine.setVoiceCommandsEnabled(true)
        } else {
            engine.setBanner("Microphone permission denied — Voice AI Orb requires mic access")
        }
    }

    fun setAutoStartOnBoot(enabled: Boolean) = engine.setAutoStartOnBoot(enabled)
    fun updateHudSettings(newSettings: HudSettings) = engine.updateHudSettings(newSettings)
    fun setAutoSaveEnabled(enabled: Boolean) = engine.setAutoSaveEnabled(enabled)
    fun updateBufferAndUiPrefs(maxBuffer: Int, autoScroll: Boolean, defaultFilter: ProtocolFilter) =
        engine.updateBufferAndUiPrefs(maxBuffer, autoScroll, defaultFilter)

    fun renameSavedSession(oldName: String, newName: String) = engine.renameSavedSession(oldName, newName)
    fun loadSavedSession(fileName: String) = engine.loadSavedSession(fileName)
    fun deleteSavedSession(fileName: String) = engine.deleteSavedSession(fileName)
    fun deleteAllSavedSessions() = engine.deleteAllSavedSessions()
    fun setSessionAesKey(keyHex: String, ivHex: String): String? = engine.setSessionAesKey(keyHex, ivHex)
    fun clearSessionAesKey() = engine.clearSessionAesKey()
    fun followPacketStream(packet: CapturedPacket): TcpStreamReassembler.Companion.FollowedStream =
        engine.getBufferedPacketsForStream(packet)

    fun shareSavedSession(fileName: String, formatExt: String) {
        viewModelScope.launch(Dispatchers.IO) {
            runCatching {
                val file = engine.prepareShareSessionFile(fileName, formatExt)
                val uri = FileProvider.getUriForFile(
                    appContext,
                    "${appContext.packageName}.fileprovider",
                    file
                )
                val mime = when (formatExt.lowercase()) {
                    "json" -> "application/json"
                    "txt" -> "text/plain"
                    else -> "application/octet-stream"
                }
                val share = Intent(Intent.ACTION_SEND).apply {
                    type = mime
                    putExtra(Intent.EXTRA_STREAM, uri)
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                val cleanBase = fileName.removeSuffix(".tgxs").removeSuffix(".jsonl")
                val chooser = Intent.createChooser(share, "Share $cleanBase.$formatExt")
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                appContext.startActivity(chooser)
            }.onFailure {
                engine.setBanner("Share failed: ${it.message}")
            }
        }
    }

    fun exportPacketsFormatted(uri: Uri, formatExt: String, passphrase: String) {
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val packets = engine.packetRingBuffer.snapshotAll()
                val bytes = when (formatExt.lowercase()) {
                    "tgcx" -> {
                        val json = engine.autoSaveManager.buildPacketsJsonReport(packets)
                        TgcxBinaryCodec.encode(
                            jsonPayload = json,
                            payloadType = TgcxPayloadType.SESSION_ARCHIVE,
                            passphrase = passphrase.takeIf { it.isNotBlank() }
                        )
                    }
                    "pcap" -> PacketCaptureManager.buildPcapBytes(packets)
                    "json" -> engine.autoSaveManager.buildPacketsJsonReport(packets).toByteArray(Charsets.UTF_8)
                    else -> engine.autoSaveManager.buildPacketsTextReport(packets).toByteArray(Charsets.UTF_8)
                }
                appContext.contentResolver.openOutputStream(uri)?.use { it.write(bytes) }
                engine.setBanner("Exported .$formatExt (${bytes.size} bytes)")
            } catch (t: Throwable) {
                engine.setBanner("Export failed: ${t.message}")
            }
        }
    }

    fun verifyTgcxContainer(uri: Uri, passphrase: String) {
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val raw = readUriBytesCapped(uri)
                if (raw == null) {
                    val msg = "Unable to read file (or exceeds 25 MB limit)"
                    localSelection.update { it.copy(lastTgcxVerify = TgcxDecodedContainer(false, error = msg)) }
                    engine.setBanner(msg)
                    return@launch
                }
                val res = TgcxBinaryCodec.decode(raw, passphrase.takeIf { it.isNotBlank() })
                localSelection.update { it.copy(lastTgcxVerify = res) }
                engine.setBanner(
                    if (res.success) "Verified .tgcx (${res.payloadType?.name}, SHA ${res.sha256Hex.take(8)})"
                    else res.error
                )
            } catch (t: Throwable) {
                localSelection.update {
                    it.copy(lastTgcxVerify = TgcxDecodedContainer(false, error = t.message))
                }
            }
        }
    }

    fun launchHudOverlayIfPermitted(
        openDualPayload: Boolean = false,
        openPacketViewer: Boolean = false
    ) {
        val granted = Settings.canDrawOverlays(appContext)
        localSelection.update { it.copy(hasOverlayPermission = granted) }
        if (!granted) return
        val curState = engine.state.value
        val overlayActive = TelemetryBus.snapshot.value.hudSettings.overlayActive
        if (overlayActive && !openDualPayload && !openPacketViewer) return
        engine.syncTelemetryBus()
        val intent = Intent(appContext, FloatingHudService::class.java).apply {
            putExtra(FloatingHudService.EXTRA_TARGET_NAME, curState.targetApp.displayName)
            curState.targetApp.uid?.let { putExtra(FloatingHudService.EXTRA_TARGET_UID, it) }
            putExtra(FloatingHudService.EXTRA_OPEN_DUAL_PAYLOAD, openDualPayload)
            putExtra(FloatingHudService.EXTRA_OPEN_PACKET_VIEWER, openPacketViewer)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            appContext.startForegroundService(intent)
        } else {
            appContext.startService(intent)
        }
    }

    fun openFloatingPayloadInspector(packet: CapturedPacket) {
        val granted = Settings.canDrawOverlays(appContext)
        localSelection.update { it.copy(hasOverlayPermission = granted) }
        if (!granted) {
            openOverlayPermissionSettings()
            return
        }
        engine.syncTelemetryBus()
        val intent = Intent(appContext, FloatingHudService::class.java).apply {
            action = FloatingHudService.ACTION_OPEN_PAYLOAD_WINDOW
            putExtra(FloatingHudService.EXTRA_PAYLOAD_PACKET_ID, packet.id)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            appContext.startForegroundService(intent)
        } else {
            appContext.startService(intent)
        }
    }

    fun toggleFloatingHudOverlay(autoStartCapture: Boolean = false): Boolean {
        val granted = Settings.canDrawOverlays(appContext)
        localSelection.update { it.copy(hasOverlayPermission = granted) }
        if (!granted) return false

        val curState = uiState.value
        val isActiveNow = curState.hudSettings.overlayActive
        val intent = Intent(appContext, FloatingHudService::class.java)
        if (isActiveNow) {
            intent.action = FloatingHudService.ACTION_STOP
            appContext.startService(intent)
        } else {
            engine.syncTelemetryBus()
            intent.putExtra(FloatingHudService.EXTRA_TARGET_NAME, curState.targetApp.displayName)
            curState.targetApp.uid?.let { intent.putExtra(FloatingHudService.EXTRA_TARGET_UID, it) }
            intent.putExtra(FloatingHudService.EXTRA_AUTO_START_CAPTURE, autoStartCapture)
            intent.putExtra(FloatingHudService.EXTRA_OPEN_DUAL_PAYLOAD, curState.hudSettings.dualWindowOnPlay)
            intent.putExtra(FloatingHudService.EXTRA_OPEN_PACKET_VIEWER, curState.hudSettings.packetViewerOnPlay)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                appContext.startForegroundService(intent)
            } else {
                appContext.startService(intent)
            }
        }
        return true
    }

    fun openOverlayPermissionSettings() {
        val intent = Intent(
            Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
            Uri.parse("package:${appContext.packageName}")
        ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        runCatching { appContext.startActivity(intent) }
            .onFailure {
                runCatching {
                    appContext.startActivity(
                        Intent(
                            Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                            Uri.parse("package:${appContext.packageName}")
                        ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    )
                }
            }
    }

    fun requestIgnoreBatteryOptimization() {
        val intent = Intent(
            Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
            Uri.parse("package:${appContext.packageName}")
        ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        runCatching { appContext.startActivity(intent) }
            .onFailure {
                runCatching {
                    appContext.startActivity(
                        Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
                            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    )
                }
            }
    }

    fun dismissBanner() = engine.setBanner(null)

    fun updateLocalEndpointHost(host: String) {
        val trimmed = host.take(64)
        endpointCheckJob?.cancel()
        localEndpointFlow.update { cur ->
            if (cur.host == trimmed) cur
            else cur.copy(
                host = trimmed,
                phase = EndpointCheckPhase.IDLE,
                latencyMs = null,
                statusMessage = "Tap Check Status to test a local or LAN port"
            )
        }
    }

    fun updateLocalEndpointPort(portText: String) {
        val digits = portText.filter(Char::isDigit).take(5)
        endpointCheckJob?.cancel()
        localEndpointFlow.update { cur ->
            if (cur.portText == digits) cur
            else cur.copy(
                portText = digits,
                phase = EndpointCheckPhase.IDLE,
                latencyMs = null,
                statusMessage = "Tap Check Status to test a local or LAN port"
            )
        }
    }

    fun checkLocalEndpointNow() {
        val snapshot = localEndpointFlow.value
        endpointCheckJob?.cancel()
        localEndpointFlow.update {
            it.copy(
                phase = EndpointCheckPhase.CHECKING,
                latencyMs = null,
                statusMessage = "Checking ${it.host.trim()}:${it.portText.trim()}..."
            )
        }
        endpointCheckJob = viewModelScope.launch {
            val result = ConnectionStatusMonitor.checkTcpReachability(
                hostRaw = snapshot.host,
                portRaw = snapshot.portText,
                autoRefresh = localEndpointFlow.value.autoRefresh
            )
            localEndpointFlow.update { cur ->
                if (cur.host.trim() == snapshot.host.trim() && cur.portText.trim() == snapshot.portText.trim()) {
                    result.copy(autoRefresh = cur.autoRefresh && result.phase != EndpointCheckPhase.INVALID)
                } else {
                    cur
                }
            }
            if (result.phase == EndpointCheckPhase.INVALID) {
                endpointAutoRefreshJob?.cancel()
                endpointAutoRefreshJob = null
            }
        }
    }

    fun setLocalEndpointAutoRefresh(enabled: Boolean) {
        endpointAutoRefreshJob?.cancel()
        endpointAutoRefreshJob = null
        localEndpointFlow.update { it.copy(autoRefresh = enabled) }
        if (enabled) {
            endpointAutoRefreshJob = viewModelScope.launch {
                while (isActive && localEndpointFlow.value.autoRefresh) {
                    val cur = localEndpointFlow.value
                    val result = ConnectionStatusMonitor.checkTcpReachability(
                        hostRaw = cur.host,
                        portRaw = cur.portText,
                        autoRefresh = true
                    )
                    var shouldStop = false
                    localEndpointFlow.update { latest ->
                        if (!latest.autoRefresh) {
                            shouldStop = true
                            latest
                        } else if (latest.host.trim() == cur.host.trim() && latest.portText.trim() == cur.portText.trim()) {
                            shouldStop = result.phase == EndpointCheckPhase.INVALID
                            result.copy(autoRefresh = !shouldStop)
                        } else {
                            latest
                        }
                    }
                    if (shouldStop) break
                    delay(10_000L)
                }
            }
        }
    }

    override fun onCleared() {
        endpointCheckJob?.cancel()
        endpointAutoRefreshJob?.cancel()
        super.onCleared()
    }

    private fun readUriBytesCapped(uri: Uri, maxBytes: Int = 25 * 1024 * 1024): ByteArray? {
        return runCatching {
            appContext.contentResolver.openInputStream(uri)?.use { input ->
                val out = ByteArrayOutputStream()
                val buf = ByteArray(16_384)
                var total = 0
                while (true) {
                    val read = input.read(buf)
                    if (read <= 0) break
                    total += read
                    if (total > maxBytes) return@runCatching null
                    out.write(buf, 0, read)
                }
                out.toByteArray()
            }
        }.getOrNull()
    }

    private fun resolveDisplayName(uri: Uri, fallback: String): String {
        val queried = runCatching {
            appContext.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                val idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (idx >= 0 && c.moveToFirst()) c.getString(idx) else null
            }
        }.getOrNull()
        return queried?.trim()?.takeIf { it.isNotEmpty() } ?: fallback
    }
}
