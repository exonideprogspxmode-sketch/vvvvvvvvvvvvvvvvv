package com.example.core

import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.os.Build
import android.os.PowerManager
import android.util.Log
import androidx.compose.ui.graphics.ImageBitmap
import androidx.core.app.NotificationCompat
import com.example.R
import com.example.model.AlertRule
import com.example.model.AlertSeverity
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
import com.example.model.NetworkThroughput
import com.example.model.PacketDirection
import com.example.model.ProtocolFilter
import com.example.model.RootStatus
import com.example.model.SocketEntry
import com.example.model.TargetAppInfo
import com.example.model.TelemetryHistoryPoint
import com.example.model.TrafficFilterRules
import com.example.overlay.HudCommand
import com.example.overlay.TelemetryBus
import com.example.model.RootAvailabilityStatus
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

data class EngineSnapshotState(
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
    val packetRevision: Long = 0L,
    val totalPacketCount: Int = 0,
    val maxBufferLimit: Int = PacketRingBuffer.DEFAULT_BUFFER_LIMIT,
    val autoScrollEnabled: Boolean = true,
    val defaultProtocolFilter: ProtocolFilter = ProtocolFilter.ALL,
    val isCapturingPackets: Boolean = false,
    val captureModeLabel: String = "READY",
    val captureError: String? = null,
    val protocolFilter: ProtocolFilter = ProtocolFilter.ALL,
    val directionFilter: DirectionFilter = DirectionFilter.ALL,
    val hideEmptyPackets: Boolean = false,
    val packetDisplayLimit: Int = 1_500,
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
    val alertRules: List<AlertRule> = defaultAlertRules(),
    val alerts: List<DiagnosticAlert> = emptyList(),
    val alertNotificationsEnabled: Boolean = false,
    val ttsAlertsEnabled: Boolean = true,
    val voiceCommandsEnabled: Boolean = false,
    val isBatteryOptimizationIgnored: Boolean = false,
    val autoStartOnBoot: Boolean = false,
    val decoders: List<DecoderProfile> = MuxDecoderEngine.defaultProfiles(),
    val activeDecoderId: String = "auto_magic_protobuf",
    val hudSettings: HudSettings = HudSettings(),
    val autoSaveEnabled: Boolean = true,
    val savedSessions: List<SavedCaptureSession> = emptyList(),
    val statusBanner: String? = null
)

/**
 * Process-scoped background diagnostics engine with libsu root support,
 * TcpdumpInstaller, UidSocketTracker, FirewallController, bounded PacketRingBuffer,
 * and zero-block immediate capture start.
 */
class DiagnosticsEngineHolder private constructor(private val appContext: Context) {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    val rootEngine = RootDiagnosticsEngine()
    val uidSocketTracker = UidSocketTracker()
    val tcpdumpInstaller = TcpdumpInstaller(appContext, rootEngine)
    val firewallController = FirewallController(rootEngine)
    val procReader = ProcTelemetryReader(appContext, rootEngine)
    val packetManager = PacketCaptureManager(rootEngine, uidSocketTracker)
    val moduleManager = ModuleManager(appContext)
    val replayManager = PacketReplayManager()
    val logcatMonitor = LogcatMonitor(rootEngine)
    val decoderEngine = MuxDecoderEngine()
    val exportManager = EncryptedExportManager()
    val alertEvaluator = AlertEvaluator()
    val dataStore = TargsDataStore(appContext)
    val autoSaveManager = AutoSaveManager(appContext)
    val packetRingBuffer = PacketRingBuffer(PacketRingBuffer.DEFAULT_BUFFER_LIMIT)
    val ttsAnnouncer = TtsDiagnosticAnnouncer(appContext)

    private val _state = MutableStateFlow(EngineSnapshotState())
    val state: StateFlow<EngineSnapshotState> = _state.asStateFlow()

    private var packetJob: Job? = null
    private var logJob: Job? = null
    private var hudSettingsSaveJob: Job? = null
    private val hudSettingsSeq = AtomicLong(0L)
    @Volatile
    private var pendingHudSettings: HudSettings? = null
    private val voiceCommandsSeq = AtomicLong(0L)
    @Volatile
    private var pendingVoiceCommands: Boolean? = null
    private var lastResolvedTargetKey: String = ""
    private var lastLoadedIconPkg: String? = null
    private val captureSessionSeq = AtomicLong(0L)
    private val packetRevisionSeq = AtomicLong(0L)
    private val lastOnDemandSocketRefreshMs = AtomicLong(0L)
    private val socketRefreshLock = Any()
    @Volatile
    private var wasTargetRunningDuringCapture = false
    @Volatile
    private var missingTargetPidTicks = 0
    @Volatile
    private var notifiedTargetMissingPid = false
    private val seenSocketKeys = HashSet<String>()
    private val seenSocketsLock = Any()
    private val pendingAutoSave = mutableListOf<CapturedPacket>()
    private val autoSaveLock = Any()
    private val clearEpoch = AtomicLong(0L)
    private val clearLock = Any()
    private val otherUidDroppedCounter = AtomicLong(0L)
    private val decodeVersionSeq = AtomicLong(0L)
    private val tcpStreamReassembler = TcpStreamReassembler()
    private val uidRefreshInFlight = AtomicBoolean(false)
    private val pendingUidQueue = ArrayDeque<Pair<Long, CapturedPacket>>(MAX_PENDING_UID_QUEUE)
    private val pendingUidLock = Any()
    private var defaultFilterApplied = false
    private var triedAutoAssetLoad = false

    init {
        createAlertNotificationChannel()
        refreshBatteryOptimizationStatus()
        observeDataStore()
        observeHudCommands()
        loadInitialModuleAndSessions()
        refreshInstalledApps()
        probeRootAndTarget()
        startTelemetryAndAutoSaveLoop()
        startLogStream()
    }

    fun refreshBatteryOptimizationStatus() {
        val ignored = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            val pm = appContext.getSystemService(Context.POWER_SERVICE) as? PowerManager
            pm?.isIgnoringBatteryOptimizations(appContext.packageName) ?: true
        } else {
            true
        }
        _state.update { it.copy(isBatteryOptimizationIgnored = ignored) }
    }

    fun refreshInstalledApps() {
        scope.launch(Dispatchers.IO) {
            _state.update { it.copy(isLoadingApps = true) }
            val apps = procReader.queryInstalledLauncherApps()
            _state.update { it.copy(installedApps = apps, isLoadingApps = false) }
            syncTelemetryBus()
        }
    }

    private fun loadInitialModuleAndSessions() {
        scope.launch(Dispatchers.IO) {
            val initialCfg = runCatching { dataStore.configFlow.first() }.getOrNull()
            val capacity = PacketRingBuffer.normalizeCapacity(
                initialCfg?.maxBufferLimit ?: PacketRingBuffer.DEFAULT_BUFFER_LIMIT
            )
            packetRingBuffer.setMaxCapacity(capacity)

            val sessions = autoSaveManager.listSavedSessions()
            val restoredPackets = if ((initialCfg?.autoSaveEnabled != false) && sessions.isNotEmpty()) {
                autoSaveManager.loadLatestSessionPackets(capacity)
            } else {
                emptyList()
            }
            if (restoredPackets.isNotEmpty()) {
                val maxId = restoredPackets.maxOf { it.id }
                packetManager.ensureNextIdAbove(maxId)
                if (packetRingBuffer.restoreNewestFirstIfEmpty(restoredPackets)) {
                    _state.update { s ->
                        applySnapshotRefresh(
                            s.copy(
                                savedSessions = sessions,
                                statusBanner = "Restored ${restoredPackets.size} saved packets"
                            )
                        )
                    }
                }
            }

            val outcome = moduleManager.loadPersistedModule()
            if (outcome.success && outcome.payload != null) {
                applyLoadedModule(outcome.payload, banner = null, applyTargetAndDefaults = false)
                _state.update { it.copy(savedSessions = sessions) }
            } else if (!moduleManager.hasPersistedFile()) {
                triedAutoAssetLoad = true
                val assetOutcome = moduleManager.loadBundledAssetModule()
                if (assetOutcome.success && assetOutcome.payload != null) {
                    applyLoadedModule(assetOutcome.payload, banner = null, applyTargetAndDefaults = false)
                    _state.update { it.copy(savedSessions = sessions) }
                } else {
                    _state.update {
                        it.copy(
                            moduleInfo = ExternalModuleInfo(
                                isLoaded = false,
                                statusMessage = "Basic capture active (optional .tgcx module can be imported in Settings)"
                            ),
                            captureModeLabel = if (it.isCapturingPackets) it.captureModeLabel else "READY",
                            savedSessions = sessions
                        )
                    }
                }
            } else {
                _state.update {
                    it.copy(
                        moduleInfo = ExternalModuleInfo(
                            isLoaded = false,
                            statusMessage = "Encrypted module stored - basic capture stays unlocked"
                        ),
                        captureModeLabel = if (it.isCapturingPackets) it.captureModeLabel else "READY",
                        savedSessions = sessions
                    )
                }
            }
            syncTelemetryBus()
        }
    }

    private suspend fun applyLoadedModule(
        payload: LoadedModulePayload,
        banner: String?,
        applyTargetAndDefaults: Boolean = true
    ) {
        val info = payload.info
        if (!applyTargetAndDefaults) {
            _state.update { cur ->
                cur.copy(
                    moduleInfo = info,
                    captureModeLabel = if (cur.isCapturingPackets) cur.captureModeLabel else "READY",
                    captureError = null,
                    statusBanner = banner ?: cur.statusBanner
                )
            }
            syncTelemetryBus()
            return
        }
        val ports = info.targetPorts.ifEmpty { listOf(39698, 39700, 39800, 10001, 443, 80) }
        val portsCsv = ports.joinToString(",")
        dataStore.saveTargetConfig(info.targetPackage, true, portsCsv)
        if (payload.decoders.isNotEmpty()) {
            dataStore.saveDecoders(payload.decoders, payload.decoders.first().id)
        }
        if (payload.alertRules.isNotEmpty()) {
            dataStore.saveAlertRules(payload.alertRules)
        }
        val targetInfo = withContext(Dispatchers.IO) {
            procReader.resolveTargetApp(info.targetPackage, ports, true)
        }
        val icon = withContext(Dispatchers.IO) {
            procReader.loadTargetAppIcon(targetInfo.packageName)
        }
        _state.update { cur ->
            cur.copy(
                moduleInfo = info,
                targetApp = targetInfo.copy(pid = cur.targetApp.pid),
                targetAppIcon = icon,
                customPortsText = portsCsv,
                captureModeLabel = if (cur.isCapturingPackets) cur.captureModeLabel else "READY",
                captureError = null,
                statusBanner = banner
            )
        }
        syncTelemetryBus()
    }

    fun importExternalModule(rawBytes: ByteArray, passphrase: String?) {
        scope.launch {
            val outcome = moduleManager.importModuleBytes(rawBytes, passphrase)
            if (outcome.success && outcome.payload != null) {
                applyLoadedModule(
                    outcome.payload,
                    banner = "Module activated: ${outcome.payload.info.name} v${outcome.payload.info.version}"
                )
            } else {
                _state.update {
                    it.copy(statusBanner = outcome.error ?: "Failed to verify .tgcx module")
                }
            }
        }
    }

    fun unlockPersistedModule(passphrase: String) {
        scope.launch {
            val outcome = moduleManager.loadPersistedModule(passphrase)
            if (outcome.success && outcome.payload != null) {
                applyLoadedModule(outcome.payload, banner = "Module unlocked & activated")
            } else {
                _state.update {
                    it.copy(statusBanner = outcome.error ?: "Invalid passphrase or corrupted module")
                }
            }
        }
    }

    fun loadBundledAssetModule() {
        scope.launch {
            val outcome = withContext(Dispatchers.IO) { moduleManager.loadBundledAssetModule() }
            if (outcome.success && outcome.payload != null) {
                applyLoadedModule(
                    outcome.payload,
                    banner = "Loaded assets module: ${outcome.payload.info.name} v${outcome.payload.info.version}"
                )
            } else {
                _state.update {
                    it.copy(statusBanner = outcome.error ?: "Failed to load bundled assets/main_module.tgcx")
                }
            }
        }
    }

    fun clearImportedModule() {
        scope.launch {
            moduleManager.clearModule()
            _state.update {
                it.copy(
                    moduleInfo = ExternalModuleInfo(
                        isLoaded = false,
                        statusMessage = "Basic capture ready (optional .tgcx decoder cleared)"
                    ),
                    captureModeLabel = if (it.isCapturingPackets) it.captureModeLabel else "READY",
                    statusBanner = "Custom module cleared; basic capture stays ready"
                )
            }
            syncTelemetryBus()
        }
    }

    fun buildCurrentModuleContainerBytes(
        moduleName: String,
        version: String,
        passphrase: String?
    ): ByteArray {
        val cur = _state.value
        return moduleManager.buildModuleContainerBytes(
            moduleId = "tgcx_${System.currentTimeMillis()}",
            name = moduleName.ifBlank { "Targs Code Capture Module" },
            version = version.ifBlank { "1.0" },
            author = "Targs Code",
            targetPackage = cur.targetApp.packageName,
            targetPorts = cur.targetApp.customPorts,
            decoders = cur.decoders,
            alertRules = cur.alertRules,
            passphrase = passphrase?.takeIf { it.isNotBlank() }
        )
    }

    private fun observeDataStore() {
        scope.launch {
            dataStore.configFlow.collect { cfg ->
                packetRingBuffer.setMaxCapacity(cfg.maxBufferLimit)
                val targetKey = "${cfg.selectedTargetPackages.sorted().joinToString(",")}|" +
                    "${cfg.targetPackage}|${cfg.customPortsCsv}|${cfg.muxFilterEnabled}"
                val targetInfo = if (targetKey == lastResolvedTargetKey && lastResolvedTargetKey.isNotEmpty()) {
                    _state.value.targetApp
                } else {
                    val ports = parsePortsCsv(cfg.customPortsCsv)
                    withContext(Dispatchers.IO) {
                        procReader.resolveTargetApps(
                            selectedPackages = cfg.selectedTargetPackages,
                            fallbackPackage = cfg.targetPackage,
                            customPorts = ports,
                            muxEnabled = cfg.muxFilterEnabled
                        )
                    }.also { lastResolvedTargetKey = targetKey }
                }
                val icon = if (targetInfo.packageName == lastLoadedIconPkg) {
                    _state.value.targetAppIcon
                } else {
                    withContext(Dispatchers.IO) {
                        procReader.loadTargetAppIcon(targetInfo.packageName)
                    }.also { lastLoadedIconPkg = targetInfo.packageName }
                }
                if (cfg.ttsAlertsEnabled) {
                    ttsAnnouncer.ensureInitialized()
                }
                val effectiveHudSettings = pendingHudSettings ?: cfg.hudSettings
                val effectiveVoiceCommands = pendingVoiceCommands ?: cfg.voiceCommandsEnabled
                _state.update { cur ->
                    val safeDecoders = cfg.decoders.ifEmpty { MuxDecoderEngine.defaultProfiles() }
                    val activeId = safeDecoders.firstOrNull { it.id == cfg.activeDecoderId }?.id
                        ?: safeDecoders.first().id
                    val nextProto = if (!defaultFilterApplied) {
                        defaultFilterApplied = true
                        cfg.defaultProtocolFilter
                    } else cur.protocolFilter
                    val rulesChanged = cur.trafficRules.blacklist != cfg.blacklistRules ||
                        cur.trafficRules.whitelist != cfg.whitelistRules ||
                        nextProto != cur.protocolFilter
                    val updated = cur.copy(
                        targetApp = targetInfo.copy(pid = cur.targetApp.pid),
                        targetAppIcon = icon,
                        recentTargetPackages = cfg.recentTargetPackages,
                        customPortsText = cfg.customPortsCsv,
                        decoders = safeDecoders,
                        activeDecoderId = activeId,
                        alertRules = cfg.alertRules,
                        hudSettings = effectiveHudSettings.copy(
                            overlayActive = cur.hudSettings.overlayActive,
                            voiceCommandsEnabled = effectiveVoiceCommands
                        ),
                        autoSaveEnabled = cfg.autoSaveEnabled,
                        autoStartOnBoot = cfg.autoStartOnBoot,
                        ttsAlertsEnabled = cfg.ttsAlertsEnabled,
                        voiceCommandsEnabled = effectiveVoiceCommands,
                        maxBufferLimit = cfg.maxBufferLimit,
                        autoScrollEnabled = cfg.autoScrollEnabled,
                        defaultProtocolFilter = cfg.defaultProtocolFilter,
                        protocolFilter = nextProto,
                        trafficRules = cur.trafficRules.copy(
                            blacklist = cfg.blacklistRules,
                            whitelist = cfg.whitelistRules
                        )
                    )
                    if (rulesChanged) applySnapshotRefresh(updated) else updated
                }
                syncTelemetryBus()
            }
        }
    }

    private fun observeHudCommands() {
        scope.launch {
            TelemetryBus.commands.collect { cmd ->
                when (cmd) {
                    HudCommand.StartCapture -> startPacketCaptureImmediate()
                    HudCommand.ToggleCapture -> togglePacketCapture()
                    HudCommand.StopCapture -> stopPacketCapture()
                    HudCommand.ClearAndRestartCapture -> clearAndRestartCapture()
                    HudCommand.QuickExportSession -> quickExportSessionSnapshot()
                    is HudCommand.ClearPackets -> clearPackets(cmd.includeSaved)
                    HudCommand.AcknowledgeAlerts -> acknowledgeAllAlerts()
                    HudCommand.TogglePauseInbound -> togglePauseInbound()
                    HudCommand.TogglePauseOutbound -> togglePauseOutbound()
                    HudCommand.ToggleTtsAlerts -> setTtsAlertsEnabled(!_state.value.ttsAlertsEnabled)
                    HudCommand.ToggleVoiceCommands -> setVoiceCommandsEnabled(!_state.value.voiceCommandsEnabled)
                    is HudCommand.SetVoiceCommandsEnabled -> setVoiceCommandsEnabled(cmd.enabled)
                    HudCommand.InstallTcpdump -> installTcpdumpNow()
                    HudCommand.ProbeRoot -> probeRootAndTarget()
                    is HudCommand.SpeakNotice -> speakActionIfEnabled(cmd.message)
                    is HudCommand.SelectProtocolFilter -> setProtocolFilter(cmd.filter)
                    is HudCommand.SetMagicMode -> setMagicMode(cmd.enabled)
                    is HudCommand.SelectMagicCategory -> selectMagicCategory(cmd.category)
                    is HudCommand.BlockIpOrHost -> addBlacklistRule(cmd.entry)
                    is HudCommand.UpdateSearchQuery -> updateSearchQuery(cmd.query)
                    is HudCommand.UpdateViewerSearchQuery -> Unit
                    is HudCommand.ToggleStarPacket -> toggleStarPacket(cmd.packetId)
                    is HudCommand.UpdateHudSettings -> updateHudSettings(cmd.settings)
                    is HudCommand.SelectTargetApps -> selectTargetApps(cmd.packages, cmd.startNow)
                    HudCommand.RefreshApps -> refreshInstalledApps()
                }
            }
        }
    }

    fun speakActionIfEnabled(message: String) {
        if (_state.value.ttsAlertsEnabled) {
            ttsAnnouncer.speakAction(message)
        }
    }

    fun probeRootAndTarget() {
        scope.launch {
            _state.update { it.copy(isProbingRoot = true) }
            syncTelemetryBus()
            val wasRoot = _state.value.rootStatus.isRootAvailable
            val root = rootEngine.probeRootEnvironment(appContext.applicationInfo.nativeLibraryDir)
            val cur = _state.value
            val (target, icon) = withContext(Dispatchers.IO) {
                val info = procReader.resolveTargetApps(
                    cur.targetApp.selectedPackages,
                    cur.targetApp.packageName,
                    cur.targetApp.customPorts,
                    cur.targetApp.muxFilterEnabled
                )
                val pid = procReader.resolveTargetPid(info.packageName, root.isRootAvailable)
                info.copy(pid = pid) to procReader.loadTargetAppIcon(info.packageName)
            }
            _state.update {
                it.copy(
                    rootStatus = root,
                    isProbingRoot = false,
                    targetApp = target,
                    targetAppIcon = icon
                )
            }
            if (!wasRoot && root.isRootAvailable) {
                startLogStream()
            }
            if (root.isRootAvailable && root.hasTcpdump) {
                _state.update { s ->
                    if (s.captureModeLabel == "NO ROOT" || s.captureError?.contains("Root", true) == true) {
                        s.copy(captureError = null, captureModeLabel = if (s.isCapturingPackets) s.captureModeLabel else "READY")
                    } else s
                }
            }
            syncTelemetryBus()
        }
    }

    fun installTcpdumpNow() {
        if (_state.value.isInstallingTcpdump) return
        scope.launch {
            _state.update { it.copy(isInstallingTcpdump = true, statusBanner = "Checking & staging tcpdump...") }
            syncTelemetryBus()
            var root = _state.value.rootStatus
            if (!root.isRootAvailable) {
                root = rootEngine.probeRootEnvironment(appContext.applicationInfo.nativeLibraryDir)
                _state.update { it.copy(rootStatus = root, isProbingRoot = false) }
            }
            val result = tcpdumpInstaller.ensureTcpdumpReady(root.isRootAvailable)
            when (result) {
                is TcpdumpInstallResult.Ready -> {
                    _state.update { s ->
                        s.copy(
                            isInstallingTcpdump = false,
                            rootStatus = s.rootStatus.copy(
                                hasTcpdump = true,
                                tcpdumpPath = result.path,
                                diagnosticNote = "${s.rootStatus.rootManagerName} uid=0 - tcpdump raw capture ready"
                            ),
                            captureError = null,
                            statusBanner = "tcpdump ready (${result.source})"
                        )
                    }
                    speakActionIfEnabled("tcpdump ready")
                }
                is TcpdumpInstallResult.Missing -> {
                    _state.update { s ->
                        s.copy(
                            isInstallingTcpdump = false,
                            rootStatus = s.rootStatus.copy(hasTcpdump = false, tcpdumpPath = null),
                            captureError = result.reason,
                            statusBanner = "tcpdump not found on device"
                        )
                    }
                }
            }
            syncTelemetryBus()
        }
    }

    fun selectTargetApps(packages: Set<String>, startCaptureImmediately: Boolean) {
        val clean = packages.map { it.trim() }.filter { it.isNotEmpty() }.toSet()
        if (clean.isEmpty()) return
        scope.launch {
            val cur = _state.value
            dataStore.saveSelectedTargetApps(clean, cur.targetApp.muxFilterEnabled, cur.customPortsText)
            val resolved = withContext(Dispatchers.IO) {
                procReader.resolveTargetApps(
                    selectedPackages = clean,
                    fallbackPackage = clean.first(),
                    customPorts = cur.targetApp.customPorts,
                    muxEnabled = cur.targetApp.muxFilterEnabled
                )
            }
            val icon = withContext(Dispatchers.IO) {
                procReader.loadTargetAppIcon(resolved.packageName)
            }
            val pid = withContext(Dispatchers.IO) {
                procReader.resolveTargetPid(resolved.packageName, cur.rootStatus.isRootAvailable)
            }
            _state.update {
                it.copy(
                    targetApp = resolved.copy(pid = pid),
                    targetAppIcon = icon,
                    statusBanner = "Target active: ${resolved.displayName}"
                )
            }
            if (!startCaptureImmediately) {
                speakActionIfEnabled("Target set to ${resolved.displayName}")
            }
            syncTelemetryBus()
            if (startCaptureImmediately) {
                if (!_state.value.isCapturingPackets) {
                    startPacketCaptureInternal()
                } else {
                    // Restart capture cleanly for newly selected target
                    stopPacketCapture()
                    delay(120L)
                    startPacketCaptureInternal()
                }
            }
        }
    }

    private fun startTelemetryAndAutoSaveLoop() {
        scope.launch(Dispatchers.IO) {
            var tick = 0
            while (isActive) {
                try {
                val cur = _state.value
                val cpu = procReader.readCpuSnapshot(cur.rootStatus.isRootAvailable)
                val sockets = procReader.readActiveSockets(cur.rootStatus.isRootAvailable, cur.targetApp)
                val uidSnap = uidSocketTracker.updateFromSockets(cur.targetApp, sockets)
                val updatedTarget = cur.targetApp.copy(trackedUidPorts = uidSnap.activeLocalPorts)
                val net = procReader.readNetworkThroughput(updatedTarget.uid, sockets)

                val rxKbps = (net.rxBytesPerSec * 8f) / 1000f
                val txKbps = (net.txBytesPerSec * 8f) / 1000f
                val point = TelemetryHistoryPoint(
                    timestampMs = cpu.timestampMs,
                    cpuPercent = cpu.totalUsagePercent,
                    rxKbps = rxKbps,
                    txKbps = txKbps
                )

                val latestState = _state.value
                val targetUids = buildSet {
                    addAll(latestState.targetApp.targetUids)
                    latestState.targetApp.uid?.let { add(it) }
                }.filter { it >= 0 }.toSet()

                val inSocketMode = latestState.isCapturingPackets &&
                    (latestState.captureModeLabel == "ROOT SOCKETS" || latestState.captureModeLabel == "KERNEL SOCKETS")
                val socketFlowPackets = if (inSocketMode && targetUids.isNotEmpty()) {
                    val fresh = mutableListOf<CapturedPacket>()
                    synchronized(seenSocketsLock) {
                        for (s in sockets) {
                            // Strict UID-only isolation: never ingest other apps' sockets
                            if (s.uid !in targetUids) continue
                            val key = "${s.protocol}:${s.localAddress}:${s.localPort}->${s.remoteAddress}:${s.remotePort}:${s.state}"
                            if (seenSocketKeys.add(key) || tick % 4 == 0) {
                                val pkt = packetManager.socketToCapturedPacket(s, net.latencyMs.takeIf { it > 0 })
                                if (PacketCaptureManager.shouldIngestPacket(pkt, latestState.trafficRules)) {
                                    fresh.add(pkt)
                                }
                            }
                        }
                        if (seenSocketKeys.size > 800) seenSocketKeys.clear()
                    }
                    fresh
                } else {
                    emptyList()
                }

                // Track target PID transitions without killing capture (keeps tcpdump ready across app restarts/backgrounding)
                var liveTargetPid = latestState.targetApp.pid
                var pidStatusNotice: String? = null
                if (latestState.isCapturingPackets && latestState.rootStatus.isRootAvailable && tick % 2 == 0) {
                    val runningPid = runCatching {
                        procReader.isAnyTargetRunning(latestState.targetApp.selectedPackages, true)
                    }.getOrNull()
                    liveTargetPid = runningPid
                    if (runningPid != null) {
                        if (notifiedTargetMissingPid) {
                            pidStatusNotice = "${latestState.targetApp.displayName} active — capturing"
                        }
                        wasTargetRunningDuringCapture = true
                        missingTargetPidTicks = 0
                        notifiedTargetMissingPid = false
                    } else {
                        missingTargetPidTicks++
                        if (wasTargetRunningDuringCapture && missingTargetPidTicks >= 2 && !notifiedTargetMissingPid) {
                            notifiedTargetMissingPid = true
                            pidStatusNotice = "${latestState.targetApp.displayName} not running — waiting to capture..."
                        }
                    }
                }

                val tickEpoch = clearEpoch.get()
                val hasNewSocketPackets = socketFlowPackets.isNotEmpty() && synchronized(clearLock) {
                    if (tickEpoch == clearEpoch.get()) {
                        packetRingBuffer.pushAllNewest(socketFlowPackets)
                        true
                    } else {
                        false
                    }
                }
                if (hasNewSocketPackets && latestState.autoSaveEnabled) {
                    enqueueAutoSave(socketFlowPackets)
                }

                val triggered = alertEvaluator.evaluateTelemetry(latestState.alertRules, cpu, net)
                triggered.forEach { notifyAlertIfEnabled(it) }

                val refreshed = if (hasNewSocketPackets) snapshotUiPacketsWithCount(_state.value) else null
                val nextRev = if (hasNewSocketPackets) packetRevisionSeq.incrementAndGet() else null
                val (totalCount, magicCount, reasmCount) = packetRingBuffer.countStats()
                val activeStreams = tcpStreamReassembler.activeStreamCount()
                val droppedOther = otherUidDroppedCounter.get()

                _state.update { s ->
                    val newHistory = (s.telemetryHistory + point).takeLast(45)
                    val mergedAlerts = if (triggered.isNotEmpty()) {
                        (triggered + s.alerts).take(60)
                    } else s.alerts
                    s.copy(
                        targetApp = s.targetApp.copy(trackedUidPorts = uidSnap.activeLocalPorts, pid = liveTargetPid),
                        cpuSnapshot = cpu,
                        networkThroughput = net,
                        sockets = sockets,
                        // Preserve live ROOT TCPDUMP packets — never overwrite with stale pre-IO snapshot
                        packets = refreshed?.first ?: s.packets,
                        matchedPacketCount = refreshed?.second ?: s.matchedPacketCount,
                        packetRevision = nextRev ?: s.packetRevision,
                        totalPacketCount = totalCount,
                        magicPacketCount = magicCount,
                        reassembledCount = reasmCount,
                        otherUidDroppedCount = droppedOther,
                        activeStreamCount = activeStreams,
                        telemetryHistory = newHistory,
                        alerts = mergedAlerts,
                        statusBanner = pidStatusNotice ?: s.statusBanner
                    )
                }

                if (tick % 3 == 0) {
                    flushAutoSave()
                }
                if (isOverlayActive()) syncTelemetryBus()
                } catch (e: CancellationException) {
                    throw e
                } catch (t: Throwable) {
                    Log.w("TargsEngine", "telemetry tick error", t)
                }
                tick++
                delay(1000L)
            }
        }
    }

    fun startLogStream() {
        logJob?.cancel()
        logJob = scope.launch {
            withContext(Dispatchers.IO) { logcatMonitor.stop() }
            _state.update { it.copy(isStreamingLogs = true) }
            val snap = _state.value
            val batch = mutableListOf<LogEntry>()
            var lastFlushMs = System.currentTimeMillis()
            try {
                logcatMonitor.streamSystemLogs(
                    snap.rootStatus.isRootAvailable,
                    snap.targetApp,
                    snap.targetApp.selectedPackages
                )
                    .collect { entry ->
                        val alert = alertEvaluator.evaluateLogEntry(_state.value.alertRules, entry)
                        alert?.let { notifyAlertIfEnabled(it) }
                        batch.add(0, entry)
                        val now = System.currentTimeMillis()
                        if (batch.size >= 40 || now - lastFlushMs >= 400L || alert != null) {
                            val toCommit = batch.toList()
                            batch.clear()
                            lastFlushMs = now
                            _state.update { cur ->
                                cur.copy(
                                    logs = (toCommit + cur.logs).take(300),
                                    alerts = if (alert != null) (listOf(alert) + cur.alerts).take(60) else cur.alerts
                                )
                            }
                            if (alert != null && isOverlayActive()) syncTelemetryBus()
                        }
                    }
            } finally {
                if (batch.isNotEmpty()) {
                    val toCommit = batch.toList()
                    _state.update { cur -> cur.copy(logs = (toCommit + cur.logs).take(300)) }
                }
                _state.update { it.copy(isStreamingLogs = false) }
            }
        }
    }

    fun stopLogStream() {
        logJob?.cancel()
        scope.launch(Dispatchers.IO) { logcatMonitor.stop() }
        _state.update { it.copy(isStreamingLogs = false) }
    }

    fun clearLogs() {
        _state.update { it.copy(logs = emptyList()) }
    }

    fun togglePacketCapture() {
        if (_state.value.isCapturingPackets) {
            stopPacketCapture()
        } else {
            startPacketCaptureInternal()
        }
    }

    fun startPacketCaptureImmediate() {
        if (!_state.value.isCapturingPackets) {
            startPacketCaptureInternal()
        }
    }

    fun stopPacketCapture(reason: String? = null) {
        val stopSeq = captureSessionSeq.incrementAndGet()
        wasTargetRunningDuringCapture = false
        missingTargetPidTicks = 0
        notifiedTargetMissingPid = false
        packetJob?.cancel()
        val curSnap = _state.value
        val wasRoot = curSnap.rootStatus.isRootAvailable
        val targetName = curSnap.targetApp.displayName
        scope.launch(Dispatchers.IO) {
            if (captureSessionSeq.get() == stopSeq) {
                packetManager.stopCapture(isRootActive = wasRoot)
            }
            if (wasRoot) {
                firewallController.clearAllRules()
            }
            flushAutoSave()
            val sessions = autoSaveManager.listSavedSessions()
            _state.update { it.copy(savedSessions = sessions) }
        }
        val banner = reason ?: "Capture stopped ($targetName)"
        _state.update {
            it.copy(
                isCapturingPackets = false,
                captureModeLabel = "IDLE",
                captureError = null,
                trafficRules = it.trafficRules.copy(pauseInbound = false, pauseOutbound = false),
                statusBanner = banner
            )
        }
        speakActionIfEnabled(banner)
        syncTelemetryBus()
    }

    fun retryCapture() {
        _state.update { it.copy(captureError = null) }
        startPacketCaptureInternal()
    }

    private fun startPacketCaptureInternal() {
        val sessionId = captureSessionSeq.incrementAndGet()
        packetJob?.cancel()
        synchronized(seenSocketsLock) { seenSocketKeys.clear() }

        _state.update {
            it.copy(
                captureModeLabel = "STARTING",
                captureError = null,
                statusBanner = "Starting capture (${it.targetApp.displayName})..."
            )
        }
        syncTelemetryBus()

        packetJob = scope.launch {
            try {
            var cur = _state.value

            // Optional .tgcx module auto-load; never blocks Play
            if (!cur.moduleInfo.isLoaded && !triedAutoAssetLoad) {
                triedAutoAssetLoad = true
                val outcome = withContext(Dispatchers.IO) { moduleManager.loadBundledAssetModule() }
                if (outcome.success && outcome.payload != null) {
                    applyLoadedModule(outcome.payload, banner = null, applyTargetAndDefaults = false)
                    cur = _state.value
                }
            }

            // Validate target app UID on every start (strict UID-only capture)
            val myUid = android.os.Process.myUid()
            val resolvedTarget = withContext(Dispatchers.IO) {
                procReader.resolveTargetApps(
                    selectedPackages = cur.targetApp.selectedPackages,
                    fallbackPackage = cur.targetApp.packageName,
                    customPorts = cur.targetApp.customPorts,
                    muxEnabled = cur.targetApp.muxFilterEnabled
                )
            }
            val validUids = buildSet {
                addAll(resolvedTarget.targetUids)
                resolvedTarget.uid?.let { add(it) }
            }.filter { it >= 0 && it != myUid }.toSet()

            if (validUids.isEmpty()) {
                _state.update {
                    it.copy(
                        isCapturingPackets = false,
                        captureModeLabel = "NO TARGET",
                        captureError = "Selected target (${resolvedTarget.displayName}) is not installed or has no valid UID. Select an installed app first.",
                        statusBanner = "Target app not installed"
                    )
                }
                syncTelemetryBus()
                return@launch
            }

            // Re-probe root if not yet available or still probing (picks up newly granted KernelSU/Magisk)
            if (!cur.rootStatus.isRootAvailable || cur.isProbingRoot) {
                _state.update { it.copy(isProbingRoot = true) }
                syncTelemetryBus()
                val freshRoot = rootEngine.probeRootEnvironment(appContext.applicationInfo.nativeLibraryDir)
                _state.update { it.copy(rootStatus = freshRoot, isProbingRoot = false) }
                cur = _state.value
            }

            if (captureSessionSeq.get() != sessionId) return@launch

            val initialPid = withContext(Dispatchers.IO) {
                autoSaveManager.startNewSessionFile()
                packetManager.stopCapture(isRootActive = cur.rootStatus.isRootAvailable)
                uidSocketTracker.clear()
                uidSocketTracker.refreshInterfaceLocalIps()
                tcpStreamReassembler.reset()
                synchronized(pendingUidLock) { pendingUidQueue.clear() }
                otherUidDroppedCounter.set(0L)
                procReader.isAnyTargetRunning(resolvedTarget.selectedPackages, cur.rootStatus.isRootAvailable)
            }
            wasTargetRunningDuringCapture = initialPid != null
            missingTargetPidTicks = 0
            notifiedTargetMissingPid = false

            val validatedTarget = resolvedTarget.copy(
                targetUids = validUids,
                uid = resolvedTarget.uid?.takeIf { it in validUids } ?: validUids.first(),
                pid = initialPid
            )

            // Refresh socket tracker immediately so UID local ports are correlated
            val freshSockets = withContext(Dispatchers.IO) {
                procReader.readActiveSockets(cur.rootStatus.isRootAvailable, validatedTarget)
            }
            val uidSnap = uidSocketTracker.updateFromSockets(validatedTarget, freshSockets)
            lastOnDemandSocketRefreshMs.set(System.currentTimeMillis())
            val targetWithPorts = validatedTarget.copy(trackedUidPorts = uidSnap.activeLocalPorts)
            _state.update { it.copy(targetApp = targetWithPorts, sockets = freshSockets) }

            if (captureSessionSeq.get() != sessionId) return@launch

            // Ensure executable tcpdump binary via TcpdumpInstaller when root is available
            var resolvedTcpdumpPath: String? = null
            var tcpdumpMissingReason: String? = null
            if (cur.rootStatus.isRootAvailable) {
                when (val inst = tcpdumpInstaller.ensureTcpdumpReady(true)) {
                    is TcpdumpInstallResult.Ready -> {
                        resolvedTcpdumpPath = inst.path
                        _state.update {
                            it.copy(
                                rootStatus = it.rootStatus.copy(
                                    hasTcpdump = true,
                                    tcpdumpPath = inst.path,
                                    diagnosticNote = "${it.rootStatus.rootManagerName} uid=0 - tcpdump raw capture ready"
                                )
                            )
                        }
                    }
                    is TcpdumpInstallResult.Missing -> {
                        resolvedTcpdumpPath = null
                        tcpdumpMissingReason = inst.reason
                        _state.update {
                            it.copy(
                                rootStatus = it.rootStatus.copy(
                                    hasTcpdump = false,
                                    tcpdumpPath = null,
                                    diagnosticNote = "${it.rootStatus.rootManagerName} uid=0 - tcpdump missing (tap Install)"
                                )
                            )
                        }
                    }
                }
            }

            if (captureSessionSeq.get() != sessionId) return@launch

            if (cur.rootStatus.isRootAvailable && resolvedTcpdumpPath != null) {
                _state.update {
                    it.copy(
                        isCapturingPackets = true,
                        captureModeLabel = "ROOT TCPDUMP",
                        captureError = null,
                        statusBanner = "Root capture active (${targetWithPorts.displayName} • UID ${validUids.joinToString(",")})"
                    )
                }
                speakActionIfEnabled("Root capture started for ${targetWithPorts.displayName}")
                syncTelemetryBus()

                val batch = mutableListOf<CapturedPacket>()
                val batchLock = Any()
                var batchEpoch = clearEpoch.get()
                var lastFlushMs = System.currentTimeMillis()
                val awaitingRestoreBanner = AtomicBoolean(false)

                fun flushBatch(alert: DiagnosticAlert?) {
                    val (commit, commitEpoch) = synchronized(batchLock) {
                        if (batch.isEmpty() && alert == null) return
                        lastFlushMs = System.currentTimeMillis()
                        val items = batch.toList()
                        val ep = batchEpoch
                        batch.clear()
                        items to ep
                    }
                    val committed = if (commit.isNotEmpty()) {
                        synchronized(clearLock) {
                            if (commitEpoch == clearEpoch.get()) {
                                packetRingBuffer.pushAllNewest(commit)
                                true
                            } else {
                                false
                            }
                        }
                    } else {
                        false
                    }
                    if (!committed && alert == null) return
                    val curState = _state.value
                    val refreshed = if (committed) snapshotUiPacketsWithCount(curState) else null
                    val (totalCount, magicCount, reasmCount) = packetRingBuffer.countStats()
                    val rev = if (committed) packetRevisionSeq.incrementAndGet() else null
                    val activeStreams = tcpStreamReassembler.activeStreamCount()
                    val droppedOther = otherUidDroppedCounter.get()
                    _state.update { s ->
                        s.copy(
                            packets = refreshed?.first ?: s.packets,
                            matchedPacketCount = refreshed?.second ?: s.matchedPacketCount,
                            packetRevision = rev ?: s.packetRevision,
                            totalPacketCount = totalCount,
                            magicPacketCount = magicCount,
                            reassembledCount = reasmCount,
                            otherUidDroppedCount = droppedOther,
                            activeStreamCount = activeStreams,
                            alerts = if (alert != null) (listOf(alert) + s.alerts).take(60) else s.alerts
                        )
                    }
                    if (isOverlayActive()) syncTelemetryBus()
                }

                fun tryAutoExtractSessionKey(pkt: CapturedPacket) {
                    if (ProtoWireDecoder.hasSessionAesKey()) return
                    val label = pkt.magicName ?: pkt.cmdName ?: return
                    if (!label.contains("login", ignoreCase = true) && !label.contains("auth", ignoreCase = true)) return
                    val pair = runCatching {
                        ProtoWireDecoder.tryExtractSessionAesKey(ProtoWireDecoder.decodePacket(pkt))
                    }.getOrNull() ?: return
                    applySessionAesKeyBytes(pair.first, pair.second, "AUTO")
                }

                fun ingestPacket(pkt: CapturedPacket) {
                    val curSnap = _state.value
                    val rules = curSnap.trafficRules
                    if (!PacketCaptureManager.shouldIngestPacket(pkt, rules)) return
                    val toAdd = ArrayList<CapturedPacket>(2)
                    toAdd.add(pkt)
                    tryAutoExtractSessionKey(pkt)
                    if (!pkt.isReassembled) {
                        val frames = runCatching { tcpStreamReassembler.offerTcpSegment(pkt) }.getOrNull().orEmpty()
                        for (frame in frames) {
                            val reasm = packetManager.createReassembledPacket(
                                anchor = pkt,
                                payload = frame.payload,
                                protocolHint = frame.protocolHint,
                                segmentCount = frame.segmentCount,
                                flowKey = frame.flowKey
                            )
                            if (PacketCaptureManager.shouldIngestPacket(reasm, rules)) {
                                toAdd.add(reasm)
                                tryAutoExtractSessionKey(reasm)
                            }
                        }
                    }
                    val alert = runCatching {
                        alertEvaluator.evaluatePacket(curSnap.alertRules, pkt)
                    }.getOrNull()
                    alert?.let { runCatching { notifyAlertIfEnabled(it) } }
                    if (curSnap.autoSaveEnabled) {
                        runCatching { enqueueAutoSave(toAdd) }
                    }
                    val shouldFlushNow = synchronized(batchLock) {
                        val nowEpoch = clearEpoch.get()
                        if (batch.isEmpty()) {
                            batchEpoch = nowEpoch
                        } else if (batchEpoch != nowEpoch) {
                            batch.clear()
                            batchEpoch = nowEpoch
                        }
                        batch.addAll(toAdd)
                        val now = System.currentTimeMillis()
                        batch.size >= 150 || now - lastFlushMs >= 200L || alert != null
                    }
                    if (shouldFlushNow) {
                        flushBatch(alert)
                    }
                }

                // Periodic flusher so small bursts never sit stranded
                val flusher = launch {
                    while (isActive && captureSessionSeq.get() == sessionId) {
                        delay(220L)
                        flushBatch(null)
                    }
                }

                // Fast socket-table refresher so newly opened ephemeral target ports are tracked rapidly
                val socketPoller = launch(Dispatchers.IO) {
                    while (isActive && captureSessionSeq.get() == sessionId) {
                        delay(400L)
                        refreshSocketsDebounced(targetWithPorts, isRoot = true, minIntervalMs = 350L)
                    }
                }

                val retryBackoffsMs = longArrayOf(1_000L, 2_000L, 3_500L)
                var consecutiveRetries = 0
                try {
                    while (isActive && captureSessionSeq.get() == sessionId) {
                        val attemptStartMs = System.currentTimeMillis()
                        var emittedInAttempt = false
                        val restoreWatcher = if (awaitingRestoreBanner.get()) {
                            launch {
                                delay(2_500L)
                                if (captureSessionSeq.get() == sessionId && awaitingRestoreBanner.compareAndSet(true, false)) {
                                    _state.update {
                                        it.copy(
                                            isCapturingPackets = true,
                                            captureModeLabel = "ROOT TCPDUMP",
                                            statusBanner = "Capture restored (${targetWithPorts.displayName})"
                                        )
                                    }
                                    syncTelemetryBus()
                                }
                            }
                        } else null
                        try {
                            packetManager.startRootTcpdumpCapture(
                                tcpdumpPath = resolvedTcpdumpPath,
                                targetApp = targetWithPorts,
                                bpfOverride = _state.value.bpfFilterOverride,
                                onUidCacheMiss = {
                                    if (uidRefreshInFlight.compareAndSet(false, true)) {
                                        scope.launch(Dispatchers.IO) {
                                            try {
                                                refreshSocketsDebounced(
                                                    targetWithPorts,
                                                    isRoot = true,
                                                    minIntervalMs = 150L,
                                                    timeoutMs = 650L
                                                )
                                                val cutoff = System.currentTimeMillis() - PENDING_UID_TTL_MS
                                                val candidates = synchronized(pendingUidLock) {
                                                    while (pendingUidQueue.isNotEmpty() && pendingUidQueue.first().first < cutoff) {
                                                        pendingUidQueue.removeFirst()
                                                    }
                                                    pendingUidQueue.toList().also { pendingUidQueue.clear() }
                                                }
                                                val stillPending = mutableListOf<Pair<Long, CapturedPacket>>()
                                                for (entry in candidates) {
                                                    val resolved = packetManager.recheckUnresolvedPacket(entry.second, targetWithPorts)
                                                    if (resolved != null) {
                                                        ingestPacket(resolved)
                                                    } else if (System.currentTimeMillis() - entry.first < PENDING_UID_TTL_MS) {
                                                        stillPending.add(entry)
                                                    }
                                                }
                                                if (stillPending.isNotEmpty()) {
                                                    synchronized(pendingUidLock) {
                                                        for (entry in stillPending) {
                                                            if (pendingUidQueue.size >= MAX_PENDING_UID_QUEUE) {
                                                                pendingUidQueue.removeFirst()
                                                            }
                                                            pendingUidQueue.addLast(entry)
                                                        }
                                                    }
                                                }
                                            } finally {
                                                uidRefreshInFlight.set(false)
                                            }
                                        }
                                    }
                                },
                                onOtherUidDropped = {
                                    otherUidDroppedCounter.incrementAndGet()
                                },
                                onUnresolvedUidPacket = { unresolved ->
                                    val now = System.currentTimeMillis()
                                    val cutoff = now - PENDING_UID_TTL_MS
                                    synchronized(pendingUidLock) {
                                        while (pendingUidQueue.isNotEmpty() && pendingUidQueue.first().first < cutoff) {
                                            pendingUidQueue.removeFirst()
                                        }
                                        if (pendingUidQueue.size >= MAX_PENDING_UID_QUEUE) {
                                            pendingUidQueue.removeFirst()
                                        }
                                        pendingUidQueue.addLast(now to unresolved)
                                    }
                                }
                            ).collect { pkt ->
                                emittedInAttempt = true
                                if (awaitingRestoreBanner.compareAndSet(true, false)) {
                                    restoreWatcher?.cancel()
                                    _state.update {
                                        it.copy(
                                            isCapturingPackets = true,
                                            captureModeLabel = "ROOT TCPDUMP",
                                            statusBanner = "Capture restored (${targetWithPorts.displayName})"
                                        )
                                    }
                                    syncTelemetryBus()
                                }
                                if (consecutiveRetries > 0 && System.currentTimeMillis() - attemptStartMs >= 5_000L) {
                                    consecutiveRetries = 0
                                }
                                ingestPacket(pkt)
                            }
                            if (captureSessionSeq.get() != sessionId) break
                            throw java.io.IOException("tcpdump stream closed unexpectedly.")
                        } catch (e: CancellationException) {
                            throw e
                        } catch (t: Throwable) {
                            restoreWatcher?.cancel()
                            if (captureSessionSeq.get() != sessionId) break
                            val elapsed = System.currentTimeMillis() - attemptStartMs
                            if (elapsed >= 15_000L || (emittedInAttempt && elapsed >= 5_000L)) {
                                consecutiveRetries = 0
                            }
                            // Re-probe root to detect mid-capture root revocation cleanly (D6)
                            val freshRoot = runCatching {
                                rootEngine.probeRootEnvironment(appContext.applicationInfo.nativeLibraryDir)
                            }.getOrNull()
                            if (freshRoot != null && !freshRoot.isRootAvailable) {
                                _state.update {
                                    it.copy(
                                        rootStatus = freshRoot,
                                        captureModeLabel = "NO ROOT",
                                        captureError = "Root access lost mid-capture. Re-grant in KernelSU / Magisk and tap RETRY.",
                                        statusBanner = "Root access lost mid-capture"
                                    )
                                }
                                break
                            }
                            val msg = t.message?.takeIf { it.isNotBlank() } ?: "stream interrupted"
                            if (consecutiveRetries < retryBackoffsMs.size) {
                                val delayMs = retryBackoffsMs[consecutiveRetries]
                                consecutiveRetries++
                                Log.w("TargsEngine", "tcpdump interrupted ($msg); retrying $consecutiveRetries/${retryBackoffsMs.size} in ${delayMs}ms")
                                _state.update {
                                    it.copy(
                                        isCapturingPackets = true,
                                        captureModeLabel = "RECOVERING",
                                        captureError = null,
                                        statusBanner = "Capture interrupted — retrying ($consecutiveRetries/${retryBackoffsMs.size})..."
                                    )
                                }
                                syncTelemetryBus()
                                withContext(Dispatchers.IO) {
                                    runCatching { packetManager.stopCapture(isRootActive = true) }
                                }
                                delay(delayMs)
                                if (captureSessionSeq.get() != sessionId) break
                                awaitingRestoreBanner.set(true)
                                _state.update {
                                    it.copy(
                                        isCapturingPackets = true,
                                        captureModeLabel = "RECOVERING",
                                        statusBanner = "Reconnecting capture (${targetWithPorts.displayName})..."
                                    )
                                }
                                syncTelemetryBus()
                            } else {
                                _state.update {
                                    it.copy(
                                        captureError = "Capture stopped after ${retryBackoffsMs.size} retries: $msg",
                                        captureModeLabel = "ERROR",
                                        statusBanner = "Capture error — check banner"
                                    )
                                }
                                break
                            }
                        }
                    }
                } finally {
                    flusher.cancel()
                    socketPoller.cancel()
                    flushBatch(null)
                    if (captureSessionSeq.get() == sessionId) {
                        _state.update { s ->
                            s.copy(
                                isCapturingPackets = false,
                                captureModeLabel = when {
                                    s.captureModeLabel == "NO ROOT" -> "NO ROOT"
                                    s.captureError != null -> "ERROR"
                                    else -> "IDLE"
                                }
                            )
                        }
                        syncTelemetryBus()
                    }
                }
            } else if (cur.rootStatus.isRootAvailable) {
                // Root granted, but tcpdump is missing or not executable — strict UID-only sockets
                val targetOnlySockets = freshSockets.filter { it.uid in validUids }
                val initialSockets = targetOnlySockets
                    .map { packetManager.socketToCapturedPacket(it, cur.networkThroughput.latencyMs.takeIf { l -> l > 0 }) }
                    .filter { PacketCaptureManager.shouldIngestPacket(it, cur.trafficRules) }
                if (initialSockets.isNotEmpty()) {
                    synchronized(seenSocketsLock) {
                        targetOnlySockets.forEach { s ->
                            seenSocketKeys.add("${s.protocol}:${s.localAddress}:${s.localPort}->${s.remoteAddress}:${s.remotePort}:${s.state}")
                        }
                    }
                    packetRingBuffer.pushAllNewest(initialSockets)
                    if (cur.autoSaveEnabled) {
                        withContext(Dispatchers.IO) {
                            enqueueAutoSave(initialSockets)
                            flushAutoSave()
                        }
                    }
                    _state.update { s ->
                        applySnapshotRefresh(
                            s.copy(
                                isCapturingPackets = true,
                                captureModeLabel = "ROOT SOCKETS",
                                captureError = "tcpdump missing — socket metadata only (UID-filtered). Tap INSTALL to stage tcpdump for raw payloads.",
                                statusBanner = "Root sockets active (tcpdump missing)"
                            )
                        )
                    }
                    speakActionIfEnabled("Socket capture started, tcpdump missing")
                } else {
                    _state.update { s ->
                        s.copy(
                            isCapturingPackets = false,
                            captureModeLabel = "ERROR",
                            captureError = tcpdumpMissingReason
                                ?: "Root granted, but tcpdump binary is missing. Tap INSTALL to scan and stage tcpdump.",
                            statusBanner = "tcpdump missing — tap Install"
                        )
                    }
                }
                syncTelemetryBus()
            } else {
                // Root unavailable or denied — strict UID-only socket flows if readable
                val rootErr = when (cur.rootStatus.availability) {
                    RootAvailabilityStatus.PERMISSION_DENIED ->
                        "Root permission denied for Targs Code. Open KernelSU / Magisk and grant Superuser access, then tap RETRY."
                    else ->
                        "Root access not detected (su missing or hidden by DenyList). Open KernelSU / Magisk or disable DenyList, then tap RETRY."
                }
                val targetOnlySockets = freshSockets.filter { it.uid in validUids }
                val initialSockets = targetOnlySockets
                    .map { packetManager.socketToCapturedPacket(it, cur.networkThroughput.latencyMs.takeIf { l -> l > 0 }) }
                    .filter { PacketCaptureManager.shouldIngestPacket(it, cur.trafficRules) }
                if (initialSockets.isNotEmpty()) {
                    synchronized(seenSocketsLock) {
                        targetOnlySockets.forEach { s ->
                            seenSocketKeys.add("${s.protocol}:${s.localAddress}:${s.localPort}->${s.remoteAddress}:${s.remotePort}:${s.state}")
                        }
                    }
                    packetRingBuffer.pushAllNewest(initialSockets)
                    _state.update { s ->
                        applySnapshotRefresh(
                            s.copy(
                                isCapturingPackets = true,
                                captureModeLabel = "KERNEL SOCKETS",
                                captureError = "$rootErr Showing target UID socket flows only.",
                                statusBanner = "Root required for raw capture (socket flows active)"
                            )
                        )
                    }
                } else {
                    _state.update { s ->
                        s.copy(
                            isCapturingPackets = false,
                            captureModeLabel = "NO ROOT",
                            captureError = rootErr,
                            statusBanner = "Root required — tap Open KernelSU / Magisk"
                        )
                    }
                }
                syncTelemetryBus()
            }
            } catch (e: CancellationException) {
                throw e
            } catch (t: Throwable) {
                Log.e("TargsEngine", "startPacketCaptureInternal failed", t)
                if (captureSessionSeq.get() == sessionId) {
                    val msg = t.message?.takeIf { it.isNotBlank() } ?: t.javaClass.simpleName
                    _state.update {
                        it.copy(
                            isCapturingPackets = false,
                            captureModeLabel = "ERROR",
                            captureError = "Capture failed to start: $msg",
                            statusBanner = "Capture failed to start"
                        )
                    }
                    syncTelemetryBus()
                }
            }
        }
    }

    private fun refreshSocketsDebounced(
        targetApp: TargetAppInfo,
        isRoot: Boolean,
        minIntervalMs: Long,
        timeoutMs: Long = 2500L
    ) {
        val now = System.currentTimeMillis()
        val prev = lastOnDemandSocketRefreshMs.get()
        if (now - prev < minIntervalMs) return
        synchronized(socketRefreshLock) {
            val recheck = System.currentTimeMillis()
            if (recheck - lastOnDemandSocketRefreshMs.get() < minIntervalMs) return
            lastOnDemandSocketRefreshMs.set(recheck)
            runCatching {
                val sockets = procReader.readActiveSockets(isRoot, targetApp, timeoutMs = timeoutMs)
                uidSocketTracker.updateFromSockets(targetApp, sockets)
            }
        }
    }

    private fun quickExportSessionSnapshot() {
        scope.launch(Dispatchers.IO) {
            runCatching {
                flushAutoSave()
                val cur = _state.value
                val pkts = packetRingBuffer.snapshotAll()
                val targetSlug = cur.targetApp.displayName
                    .lowercase()
                    .replace(Regex("[^a-z0-9]+"), "_")
                    .trim('_')
                    .ifBlank { "target" }
                val exportDir = File(appContext.filesDir, "exports").apply { mkdirs() }
                val file = File(exportDir, "tgx_vault_${targetSlug}_${System.currentTimeMillis()}.tgcx")
                val jsonPayload = autoSaveManager.buildPacketsJsonReport(pkts)
                val tgcxBytes = TgcxBinaryCodec.encode(
                    jsonPayload = jsonPayload,
                    payloadType = TgcxPayloadType.SESSION_ARCHIVE,
                    passphrase = null
                )
                file.writeBytes(tgcxBytes)
                val sessions = autoSaveManager.listSavedSessions()
                _state.update {
                    it.copy(
                        savedSessions = sessions,
                        statusBanner = "Saved encrypted .tgcx vault (${pkts.size} pkts): ${file.name}"
                    )
                }
                speakActionIfEnabled("Encrypted vault saved, ${pkts.size} packets")
            }.onFailure { err ->
                _state.update { it.copy(statusBanner = "Vault save failed: ${err.message}") }
            }
        }
    }

    fun setProtocolFilter(filter: ProtocolFilter) {
        _state.update { s ->
            applySnapshotRefresh(
                s.copy(
                    protocolFilter = filter,
                    packetDisplayLimit = DEFAULT_DISPLAY_LIMIT,
                    statusBanner = "Protocol filter: ${filter.label}"
                )
            )
        }
        speakActionIfEnabled("Filter ${filter.label}")
        syncTelemetryBus()
    }

    fun setDirectionFilter(filter: DirectionFilter) {
        _state.update { s ->
            applySnapshotRefresh(
                s.copy(
                    directionFilter = filter,
                    packetDisplayLimit = DEFAULT_DISPLAY_LIMIT,
                    statusBanner = "Direction filter: ${filter.label}"
                )
            )
        }
        syncTelemetryBus()
    }

    fun setHideEmptyPackets(hide: Boolean) {
        _state.update { s ->
            applySnapshotRefresh(
                s.copy(
                    hideEmptyPackets = hide,
                    packetDisplayLimit = DEFAULT_DISPLAY_LIMIT,
                    statusBanner = if (hide) "Hiding 0-byte control packets" else "Showing all packet sizes"
                )
            )
        }
        syncTelemetryBus()
    }

    fun loadMorePackets(step: Int = 2_000) {
        _state.update { s ->
            val cap = s.maxBufferLimit.coerceAtLeast(100_000)
            val nextLimit = (s.packetDisplayLimit + step.coerceAtLeast(500)).coerceAtMost(cap)
            if (nextLimit == s.packetDisplayLimit) s else applySnapshotRefresh(s.copy(packetDisplayLimit = nextLimit))
        }
    }

    fun setMagicMode(enabled: Boolean) {
        _state.update { s ->
            applySnapshotRefresh(
                s.copy(
                    magicModeEnabled = enabled,
                    selectedMagicCategory = if (enabled) s.selectedMagicCategory else null,
                    packetDisplayLimit = DEFAULT_DISPLAY_LIMIT,
                    statusBanner = if (enabled) "Magic Byte mode ON" else "Magic Byte mode OFF"
                )
            )
        }
        speakActionIfEnabled(if (enabled) "Magic mode active" else "All packets view")
        syncTelemetryBus()
    }

    fun selectMagicCategory(category: MagicCategory?) {
        _state.update { s ->
            applySnapshotRefresh(
                s.copy(
                    magicModeEnabled = true,
                    selectedMagicCategory = category,
                    packetDisplayLimit = DEFAULT_DISPLAY_LIMIT,
                    statusBanner = "Magic filter: ${category?.label ?: "ALL MAGIC"}"
                )
            )
        }
        syncTelemetryBus()
    }

    fun clearAndRestartCapture() {
        scope.launch {
            captureSessionSeq.incrementAndGet()
            packetJob?.cancel()
            val cur = _state.value
            val wasRoot = cur.rootStatus.isRootAvailable
            synchronized(clearLock) {
                clearEpoch.incrementAndGet()
                packetRingBuffer.clear()
            }
            tcpStreamReassembler.reset()
            otherUidDroppedCounter.set(0L)
            synchronized(pendingUidLock) { pendingUidQueue.clear() }
            synchronized(seenSocketsLock) { seenSocketKeys.clear() }
            synchronized(autoSaveLock) { pendingAutoSave.clear() }
            withContext(Dispatchers.IO) {
                packetManager.stopCapture(isRootActive = wasRoot)
                if (wasRoot) {
                    firewallController.clearAllRules()
                }
                autoSaveManager.startNewSessionFile()
            }
            _state.update {
                it.copy(
                    packets = emptyList(),
                    matchedPacketCount = 0,
                    magicPacketCount = 0,
                    reassembledCount = 0,
                    otherUidDroppedCount = 0L,
                    activeStreamCount = 0,
                    packetDisplayLimit = DEFAULT_DISPLAY_LIMIT,
                    packetRevision = packetRevisionSeq.incrementAndGet(),
                    totalPacketCount = 0,
                    isCapturingPackets = false,
                    captureModeLabel = "RESTARTING",
                    captureError = null,
                    statusBanner = "Cleared & restarting capture..."
                )
            }
            syncTelemetryBus()
            delay(100L)
            startPacketCaptureInternal()
        }
    }

    fun togglePauseInbound() {
        val cur = _state.value
        val next = !cur.trafficRules.pauseInbound
        _state.update {
            it.copy(
                trafficRules = it.trafficRules.copy(pauseInbound = next),
                statusBanner = if (next) "Inbound paused (UID firewall)" else "Inbound resumed"
            )
        }
        speakActionIfEnabled(if (next) "Inbound traffic paused" else "Inbound traffic resumed")
        syncTelemetryBus()
        if (cur.rootStatus.isRootAvailable) {
            scope.launch(Dispatchers.IO) {
                val uids = cur.targetApp.targetUids.ifEmpty { setOfNotNull(cur.targetApp.uid) }
                firewallController.setPauseIncoming(
                    uids = uids,
                    trackedPorts = cur.targetApp.trackedUidPorts,
                    enabled = next
                )
            }
        }
    }

    fun togglePauseOutbound() {
        val cur = _state.value
        val next = !cur.trafficRules.pauseOutbound
        _state.update {
            it.copy(
                trafficRules = it.trafficRules.copy(pauseOutbound = next),
                statusBanner = if (next) "Outbound paused (UID firewall)" else "Outbound resumed"
            )
        }
        speakActionIfEnabled(if (next) "Outbound traffic paused" else "Outbound traffic resumed")
        syncTelemetryBus()
        if (cur.rootStatus.isRootAvailable) {
            scope.launch(Dispatchers.IO) {
                val uids = cur.targetApp.targetUids.ifEmpty { setOfNotNull(cur.targetApp.uid) }
                firewallController.setPauseOutgoing(
                    uids = uids,
                    enabled = next
                )
            }
        }
    }

    fun updateSearchQuery(query: String) {
        _state.update { cur ->
            applySnapshotRefresh(
                cur.copy(
                    trafficRules = cur.trafficRules.copy(searchQuery = query),
                    packetDisplayLimit = DEFAULT_DISPLAY_LIMIT
                )
            )
        }
        syncTelemetryBus()
    }

    fun addBlacklistRule(entry: String) {
        val clean = entry.trim()
        if (clean.isEmpty()) return
        scope.launch {
            val next = _state.value.trafficRules.blacklist + clean
            dataStore.saveTrafficRuleSets(next, _state.value.trafficRules.whitelist)
            if (_state.value.rootStatus.isRootAvailable) {
                firewallController.setBlockedIp(clean, true)
            }
            _state.update { it.copy(statusBanner = "Blocked: $clean") }
            speakActionIfEnabled("Blocked $clean")
        }
    }

    fun removeBlacklistRule(entry: String) {
        scope.launch {
            val next = _state.value.trafficRules.blacklist - entry
            dataStore.saveTrafficRuleSets(next, _state.value.trafficRules.whitelist)
            if (_state.value.rootStatus.isRootAvailable) {
                firewallController.setBlockedIp(entry, false)
            }
        }
    }

    fun addWhitelistRule(entry: String) {
        val clean = entry.trim()
        if (clean.isEmpty()) return
        scope.launch {
            val next = _state.value.trafficRules.whitelist + clean
            dataStore.saveTrafficRuleSets(_state.value.trafficRules.blacklist, next)
            _state.update { it.copy(statusBanner = "Whitelisted: $clean") }
        }
    }

    fun removeWhitelistRule(entry: String) {
        scope.launch {
            val next = _state.value.trafficRules.whitelist - entry
            dataStore.saveTrafficRuleSets(_state.value.trafficRules.blacklist, next)
        }
    }

    fun toggleStarPacket(packetId: Long) {
        packetRingBuffer.toggleStar(packetId)
        _state.update { applySnapshotRefresh(it) }
        syncTelemetryBus()
    }

    fun updateBpfFilter(bpf: String) {
        _state.update { it.copy(bpfFilterOverride = bpf) }
    }

    fun clearPackets(includeSaved: Boolean = false) {
        synchronized(clearLock) {
            clearEpoch.incrementAndGet()
            packetRingBuffer.clear()
        }
        tcpStreamReassembler.reset()
        otherUidDroppedCounter.set(0L)
        synchronized(pendingUidLock) { pendingUidQueue.clear() }
        synchronized(seenSocketsLock) { seenSocketKeys.clear() }
        synchronized(autoSaveLock) { pendingAutoSave.clear() }
        _state.update {
            it.copy(
                packets = emptyList(),
                matchedPacketCount = 0,
                magicPacketCount = 0,
                reassembledCount = 0,
                otherUidDroppedCount = 0L,
                activeStreamCount = 0,
                packetDisplayLimit = DEFAULT_DISPLAY_LIMIT,
                packetRevision = packetRevisionSeq.incrementAndGet(),
                totalPacketCount = 0,
                statusBanner = if (includeSaved) "Cleared live & saved packet sessions" else "Cleared live packet buffer"
            )
        }
        syncTelemetryBus()
        scope.launch(Dispatchers.IO) {
            if (includeSaved) {
                autoSaveManager.deleteAllSessions()
            } else {
                autoSaveManager.clearCurrentSessionAndRotate()
            }
            val sessions = autoSaveManager.listSavedSessions()
            _state.update { it.copy(savedSessions = sessions) }
        }
    }

    fun deleteAllSavedSessions() {
        scope.launch(Dispatchers.IO) {
            val count = autoSaveManager.deleteAllSessions()
            val sessions = autoSaveManager.listSavedSessions()
            _state.update {
                it.copy(
                    savedSessions = sessions,
                    statusBanner = if (count > 0) "Deleted $count saved sessions" else "No saved sessions to delete"
                )
            }
        }
    }

    fun appendImportedPackets(imported: List<CapturedPacket>, sourceName: String) {
        if (imported.isNotEmpty()) {
            packetRingBuffer.pushAllNewest(imported)
            if (_state.value.autoSaveEnabled) {
                scope.launch(Dispatchers.IO) {
                    enqueueAutoSave(imported)
                    flushAutoSave()
                }
            }
        }
        _state.update { cur ->
            applySnapshotRefresh(
                cur.copy(
                    statusBanner = if (imported.isNotEmpty()) {
                        "Loaded ${imported.size} packets from $sourceName"
                    } else {
                        "No valid frames in $sourceName"
                    }
                )
            )
        }
        syncTelemetryBus()
    }

    suspend fun sendReplayPacket(
        protocol: String,
        host: String,
        port: Int,
        payloadBytes: ByteArray
    ): ReplayResult {
        val result = replayManager.sendTestPacket(protocol, host, port, payloadBytes)
        if (result.success) {
            val outPkt = packetManager.createReplayPacket(
                protocol = protocol,
                host = host,
                port = port,
                payload = payloadBytes,
                rttMs = result.rttMs,
                direction = PacketDirection.OUTBOUND
            )
            packetRingBuffer.pushNewest(outPkt)
            if (result.responseBytes.isNotEmpty()) {
                val inPkt = packetManager.createReplayPacket(
                    protocol = protocol,
                    host = host,
                    port = port,
                    payload = result.responseBytes,
                    rttMs = result.rttMs,
                    direction = PacketDirection.INBOUND
                )
                packetRingBuffer.pushNewest(inPkt)
            }
            _state.update { applySnapshotRefresh(it.copy(statusBanner = result.message)) }
            syncTelemetryBus()
        } else {
            _state.update { it.copy(statusBanner = result.message) }
        }
        return result
    }

    fun setAutoSaveEnabled(enabled: Boolean) {
        scope.launch { dataStore.saveAutoSaveEnabled(enabled) }
    }

    fun setAutoStartOnBoot(enabled: Boolean) {
        scope.launch {
            dataStore.saveAutoStartOnBoot(enabled)
            _state.update {
                it.copy(
                    statusBanner = if (enabled) "Auto-start HUD on boot enabled" else "Auto-start on boot disabled"
                )
            }
        }
    }

    fun setTtsAlertsEnabled(enabled: Boolean) {
        scope.launch {
            dataStore.saveTtsAlertsEnabled(enabled)
            if (enabled) {
                ttsAnnouncer.ensureInitialized()
                ttsAnnouncer.speakAction("Voice announcements enabled")
            }
            _state.update {
                it.copy(
                    ttsAlertsEnabled = enabled,
                    statusBanner = if (enabled) "Voice Announcements ON" else "Voice Announcements OFF"
                )
            }
            syncTelemetryBus()
        }
    }

    fun setVoiceCommandsEnabled(enabled: Boolean) {
        val seq = voiceCommandsSeq.incrementAndGet()
        pendingVoiceCommands = enabled
        _state.update {
            it.copy(
                voiceCommandsEnabled = enabled,
                hudSettings = it.hudSettings.copy(voiceCommandsEnabled = enabled),
                statusBanner = if (enabled) "Voice AI Orb enabled" else "Voice AI Orb disabled"
            )
        }
        syncTelemetryBus()
        scope.launch {
            runCatching { dataStore.saveVoiceCommandsEnabled(enabled) }
            if (voiceCommandsSeq.get() == seq) {
                pendingVoiceCommands = null
            }
        }
    }

    fun updateBufferAndUiPrefs(maxBuffer: Int, autoScroll: Boolean, defaultFilter: ProtocolFilter) {
        val normalized = PacketRingBuffer.normalizeCapacity(maxBuffer)
        scope.launch {
            dataStore.saveBufferAndUiPrefs(normalized, autoScroll, defaultFilter)
            _state.update { it.copy(statusBanner = "Preferences saved (Buffer: $normalized pkts)") }
        }
    }

    fun refreshSessions() {
        scope.launch(Dispatchers.IO) {
            val sessions = autoSaveManager.listSavedSessions()
            _state.update { it.copy(savedSessions = sessions) }
        }
    }

    fun renameSavedSession(oldName: String, newBaseName: String) {
        scope.launch(Dispatchers.IO) {
            val ok = autoSaveManager.renameSession(oldName, newBaseName)
            val sessions = autoSaveManager.listSavedSessions()
            _state.update {
                it.copy(
                    savedSessions = sessions,
                    statusBanner = if (ok) "Session renamed" else "Rename failed (duplicate or invalid name)"
                )
            }
        }
    }

    fun deleteSavedSession(fileName: String) {
        scope.launch(Dispatchers.IO) {
            autoSaveManager.deleteSession(fileName)
            val sessions = autoSaveManager.listSavedSessions()
            _state.update { it.copy(savedSessions = sessions, statusBanner = "Deleted $fileName") }
        }
    }

    suspend fun prepareShareSessionFile(fileName: String, formatExt: String): File {
        val packets = if (fileName != "live_buffer" && fileName.isNotBlank()) {
            autoSaveManager.readSessionPackets(fileName)
        } else {
            packetRingBuffer.snapshotAll()
        }
        return autoSaveManager.prepareShareFile(fileName, formatExt, packets)
    }

    fun loadSavedSession(fileName: String) {
        scope.launch(Dispatchers.IO) {
            val loaded = runCatching { autoSaveManager.readSessionPackets(fileName) }.getOrDefault(emptyList())
            if (loaded.isEmpty()) {
                _state.update { it.copy(statusBanner = "Session is empty or unreadable: $fileName") }
                return@launch
            }
            val maxId = loaded.maxOf { it.id }
            packetManager.ensureNextIdAbove(maxId)
            synchronized(clearLock) {
                clearEpoch.incrementAndGet()
                packetRingBuffer.replaceAllNewestFirst(loaded)
            }
            tcpStreamReassembler.reset()
            synchronized(pendingUidLock) { pendingUidQueue.clear() }
            otherUidDroppedCounter.set(0L)
            _state.update { s ->
                applySnapshotRefresh(
                    s.copy(
                        packetDisplayLimit = DEFAULT_DISPLAY_LIMIT,
                        statusBanner = "Loaded ${loaded.size} packets from $fileName"
                    )
                )
            }
            syncTelemetryBus()
        }
    }

    fun setSessionAesKey(keyHex: String, ivHex: String): String? {
        val cleanKey = keyHex.replace(NON_HEX_REGEX, "")
        val cleanIv = ivHex.replace(NON_HEX_REGEX, "")
        if (cleanKey.length !in setOf(32, 48, 64)) {
            return "AES key must be 32, 48, or 64 hex chars (got ${cleanKey.length})"
        }
        if (cleanIv.length != 32) {
            return "AES IV must be 32 hex chars (got ${cleanIv.length})"
        }
        val keyBytes = PacketCaptureManager.hexToBytes(cleanKey)
        val ivBytes = PacketCaptureManager.hexToBytes(cleanIv)
        if (!applySessionAesKeyBytes(keyBytes, ivBytes, "MANUAL")) {
            return "Invalid AES key or IV length"
        }
        _state.update { it.copy(statusBanner = "Session AES-${keyBytes.size * 8} key applied") }
        syncTelemetryBus()
        return null
    }

    fun clearSessionAesKey() {
        ProtoWireDecoder.clearSessionAesKey()
        val ver = decodeVersionSeq.incrementAndGet()
        _state.update {
            it.copy(
                decodeVersion = ver,
                sessionAesSource = "STATIC",
                sessionAesKeyHex = "",
                sessionAesIvHex = "",
                statusBanner = "Reverted to static default AES key"
            )
        }
        syncTelemetryBus()
    }

    private fun applySessionAesKeyBytes(key: ByteArray, iv: ByteArray, source: String): Boolean {
        if (!ProtoWireDecoder.setSessionAesKey(key, iv, source)) return false
        val ver = decodeVersionSeq.incrementAndGet()
        _state.update {
            it.copy(
                decodeVersion = ver,
                sessionAesSource = source,
                sessionAesKeyHex = ProtoWireDecoder.getSessionKeyHex(),
                sessionAesIvHex = ProtoWireDecoder.getSessionIvHex(),
                statusBanner = if (source == "AUTO") "Auto-detected session AES key from login packet" else it.statusBanner
            )
        }
        if (source == "AUTO" && isOverlayActive()) syncTelemetryBus()
        return true
    }

    fun getBufferedPacketsForStream(anchor: CapturedPacket): TcpStreamReassembler.Companion.FollowedStream {
        return TcpStreamReassembler.followStream(packetRingBuffer.snapshotAll(), anchor)
    }

    fun updateTargetConfig(packageName: String, muxOnly: Boolean, portsCsv: String) {
        scope.launch {
            dataStore.saveTargetConfig(packageName.trim(), muxOnly, portsCsv)
            _state.update { it.copy(statusBanner = "Target updated: $packageName") }
        }
    }

    fun selectActiveDecoder(decoderId: String) {
        scope.launch {
            dataStore.saveDecoders(_state.value.decoders, decoderId)
            bumpDecodeVersion()
        }
    }

    fun saveOrUpdateDecoder(profile: DecoderProfile) {
        scope.launch {
            val cur = _state.value
            val updated = if (cur.decoders.any { it.id == profile.id }) {
                cur.decoders.map { if (it.id == profile.id) profile else it }
            } else {
                cur.decoders + profile
            }
            dataStore.saveDecoders(updated, profile.id)
            val ver = decodeVersionSeq.incrementAndGet()
            _state.update { it.copy(decodeVersion = ver, statusBanner = "Saved ${profile.name}") }
            if (isOverlayActive()) syncTelemetryBus()
        }
    }

    fun deleteDecoder(decoderId: String) {
        scope.launch {
            val cur = _state.value
            if (cur.decoders.size <= 1) return@launch
            val remaining = cur.decoders.filterNot { it.id == decoderId }
            val nextId = if (cur.activeDecoderId == decoderId) remaining.first().id else cur.activeDecoderId
            dataStore.saveDecoders(remaining, nextId)
            bumpDecodeVersion()
        }
    }

    private fun bumpDecodeVersion() {
        val ver = decodeVersionSeq.incrementAndGet()
        _state.update { it.copy(decodeVersion = ver) }
        if (isOverlayActive()) syncTelemetryBus()
    }

    fun addFieldToActiveDecoder(field: DecoderFieldRule) {
        val active = getActiveDecoder()
        saveOrUpdateDecoder(active.copy(fields = active.fields + field))
    }

    fun removeFieldFromActiveDecoder(fieldId: String) {
        val active = getActiveDecoder()
        saveOrUpdateDecoder(active.copy(fields = active.fields.filterNot { it.id == fieldId }))
    }

    fun getActiveDecoder(): DecoderProfile {
        val s = _state.value
        return s.decoders.firstOrNull { it.id == s.activeDecoderId }
            ?: s.decoders.firstOrNull()
            ?: MuxDecoderEngine.defaultProfiles().first()
    }

    fun toggleAlertRule(ruleId: String) {
        scope.launch {
            val updated = _state.value.alertRules.map {
                if (it.id == ruleId) it.copy(enabled = !it.enabled) else it
            }
            dataStore.saveAlertRules(updated)
        }
    }

    fun updateAlertRule(rule: AlertRule) {
        scope.launch {
            val updated = _state.value.alertRules.map {
                if (it.id == rule.id) rule else it
            }
            dataStore.saveAlertRules(updated)
        }
    }

    fun acknowledgeAllAlerts() {
        _state.update { cur -> cur.copy(alerts = cur.alerts.map { it.copy(acknowledged = true) }) }
        syncTelemetryBus()
    }

    fun setAlertNotificationsEnabled(enabled: Boolean) {
        _state.update { it.copy(alertNotificationsEnabled = enabled) }
    }

    fun updateHudSettings(newSettings: HudSettings) {
        val merged = newSettings.copy(overlayActive = _state.value.hudSettings.overlayActive)
        val seq = hudSettingsSeq.incrementAndGet()
        pendingHudSettings = merged
        _state.update { cur ->
            cur.copy(hudSettings = merged.copy(overlayActive = cur.hudSettings.overlayActive))
        }
        TelemetryBus.publishSnapshot { cur ->
            cur.copy(hudSettings = merged.copy(overlayActive = cur.hudSettings.overlayActive))
        }
        hudSettingsSaveJob?.cancel()
        hudSettingsSaveJob = scope.launch(Dispatchers.IO) {
            delay(250L)
            dataStore.saveHudSettings(merged)
            if (hudSettingsSeq.get() == seq) {
                pendingHudSettings = null
            }
        }
    }

    fun setOverlayActiveFlag(active: Boolean) {
        _state.update { cur ->
            cur.copy(hudSettings = cur.hudSettings.copy(overlayActive = active))
        }
        if (active) syncTelemetryBus()
    }

    private fun isOverlayActive(): Boolean =
        _state.value.hudSettings.overlayActive || TelemetryBus.snapshot.value.hudSettings.overlayActive

    fun setBanner(msg: String?) {
        _state.update { it.copy(statusBanner = msg) }
    }

    private fun enqueueAutoSave(packets: List<CapturedPacket>) {
        synchronized(autoSaveLock) {
            pendingAutoSave.addAll(packets)
            if (pendingAutoSave.size > MAX_PENDING_AUTOSAVE) {
                pendingAutoSave.subList(0, pendingAutoSave.size - MAX_PENDING_AUTOSAVE).clear()
            }
        }
    }

    private suspend fun flushAutoSave() {
        val toWrite = synchronized(autoSaveLock) {
            if (pendingAutoSave.isEmpty()) return
            pendingAutoSave.toList().also { pendingAutoSave.clear() }
        }
        autoSaveManager.appendPackets(toWrite)
        val sessions = autoSaveManager.listSavedSessions()
        _state.update { it.copy(savedSessions = sessions) }
    }

    private fun snapshotUiPacketsWithCount(s: EngineSnapshotState): Pair<List<CapturedPacket>, Int> {
        val limit = s.packetDisplayLimit.coerceAtLeast(DEFAULT_DISPLAY_LIMIT)
        val needsFullScan = s.magicModeEnabled ||
            s.protocolFilter != ProtocolFilter.ALL ||
            s.directionFilter != DirectionFilter.ALL ||
            s.hideEmptyPackets ||
            s.trafficRules.searchQuery.isNotBlank() ||
            s.trafficRules.blacklist.isNotEmpty() ||
            s.trafficRules.whitelist.isNotEmpty()
        return if (needsFullScan) {
            packetRingBuffer.snapshotMatchingWithCount(limit = limit) { pkt ->
                PacketCaptureManager.matchesProtocolFilter(pkt, s.protocolFilter) &&
                    PacketCaptureManager.matchesMagicFilter(pkt, s.magicModeEnabled, s.selectedMagicCategory) &&
                    PacketCaptureManager.matchesDirectionAndSize(pkt, s.directionFilter, s.hideEmptyPackets) &&
                    PacketCaptureManager.matchesTrafficQuery(pkt, s.trafficRules)
            }
        } else {
            packetRingBuffer.snapshot(limit) to packetRingBuffer.size()
        }
    }

    private fun applySnapshotRefresh(s: EngineSnapshotState): EngineSnapshotState {
        val (list, matched) = snapshotUiPacketsWithCount(s)
        val (total, magic, reasm) = packetRingBuffer.countStats()
        return s.copy(
            packets = list,
            matchedPacketCount = matched,
            packetRevision = packetRevisionSeq.incrementAndGet(),
            totalPacketCount = total,
            magicPacketCount = magic,
            reassembledCount = reasm,
            otherUidDroppedCount = otherUidDroppedCounter.get(),
            activeStreamCount = tcpStreamReassembler.activeStreamCount()
        )
    }

    fun findPacketById(packetId: Long): CapturedPacket? = packetRingBuffer.findById(packetId)

    /**
     * Lock-safe query used by the independent Floating Packet Viewer window so
     * protocol/magic/direction/search filter switches refresh without restarting capture.
     */
    fun queryBufferedPackets(
        protocol: ProtocolFilter,
        magicMode: Boolean,
        magicCategory: MagicCategory?,
        searchQuery: String,
        limit: Int = 500,
        directionFilter: DirectionFilter = DirectionFilter.ALL,
        hideEmptyPayloads: Boolean = false
    ): Pair<List<CapturedPacket>, Int> {
        val baseRules = _state.value.trafficRules
        val viewerRules = baseRules.copy(searchQuery = searchQuery)
        val hasAnyFilter = magicMode ||
            protocol != ProtocolFilter.ALL ||
            directionFilter != DirectionFilter.ALL ||
            hideEmptyPayloads ||
            searchQuery.isNotBlank() ||
            viewerRules.blacklist.isNotEmpty() ||
            viewerRules.whitelist.isNotEmpty()
        if (!hasAnyFilter) {
            return packetRingBuffer.snapshot(limit) to packetRingBuffer.size()
        }
        return packetRingBuffer.snapshotMatchingWithCount(limit) { pkt ->
            PacketCaptureManager.matchesProtocolFilter(pkt, protocol) &&
                PacketCaptureManager.matchesMagicFilter(pkt, magicMode, magicCategory) &&
                PacketCaptureManager.matchesDirectionAndSize(pkt, directionFilter, hideEmptyPayloads) &&
                PacketCaptureManager.matchesTrafficQuery(pkt, viewerRules)
        }
    }

    fun syncTelemetryBus() {
        val s = _state.value
        val matchingPackets = s.packets.take(150)

        TelemetryBus.publishSnapshot { cur ->
            cur.copy(
                moduleInfo = s.moduleInfo,
                trafficRules = s.trafficRules,
                rootStatus = s.rootStatus,
                isProbingRoot = s.isProbingRoot,
                isInstallingTcpdump = s.isInstallingTcpdump,
                targetApp = s.targetApp,
                installedApps = s.installedApps,
                cpu = s.cpuSnapshot,
                network = s.networkThroughput,
                latestPackets = matchingPackets,
                packetRevision = s.packetRevision,
                totalPacketCount = s.totalPacketCount,
                magicPacketCount = s.magicPacketCount,
                reassembledCount = s.reassembledCount,
                otherUidDroppedCount = s.otherUidDroppedCount,
                activeStreamCount = s.activeStreamCount,
                decodeVersion = s.decodeVersion,
                activeSockets = s.sockets,
                latestLogs = s.logs.take(30),
                activeAlerts = s.alerts.take(20),
                isCapturingPackets = s.isCapturingPackets,
                captureModeLabel = s.captureModeLabel,
                captureError = s.captureError,
                statusNotice = s.statusBanner,
                protocolFilter = s.protocolFilter,
                magicModeEnabled = s.magicModeEnabled,
                selectedMagicCategory = s.selectedMagicCategory,
                hudSettings = s.hudSettings.copy(overlayActive = cur.hudSettings.overlayActive),
                ttsAlertsEnabled = s.ttsAlertsEnabled,
                voiceCommandsEnabled = s.voiceCommandsEnabled,
                bufferLimit = s.maxBufferLimit
            )
        }
    }

    private fun parsePortsCsv(csv: String): List<Int> {
        return csv.split(",")
            .mapNotNull { it.trim().toIntOrNull() }
            .filter { it in 1..65535 }
    }

    private fun createAlertNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = appContext.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val channel = NotificationChannel(
                ALERT_CHANNEL_ID,
                appContext.getString(R.string.alerts_notification_channel_name),
                NotificationManager.IMPORTANCE_HIGH
            )
            nm.createNotificationChannel(channel)
        }
    }

    private fun notifyAlertIfEnabled(alert: DiagnosticAlert) {
        if (_state.value.ttsAlertsEnabled && alert.severity == AlertSeverity.CRITICAL) {
            ttsAnnouncer.speak(alert.title)
        }
        if (!_state.value.alertNotificationsEnabled) return
        val nm = appContext.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val notification = NotificationCompat.Builder(appContext, ALERT_CHANNEL_ID)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle("TARGS CODE: ${alert.title}")
            .setContentText(alert.detail)
            .setPriority(
                if (alert.severity == AlertSeverity.CRITICAL) NotificationCompat.PRIORITY_HIGH
                else NotificationCompat.PRIORITY_DEFAULT
            )
            .setAutoCancel(true)
            .build()
        nm.notify(alert.id.toInt(), notification)
    }

    companion object {
        private const val ALERT_CHANNEL_ID = "targs_code_alerts_channel"
        private const val DEFAULT_DISPLAY_LIMIT = 1_500
        private const val MAX_PENDING_AUTOSAVE = 10_000
        private const val MAX_PENDING_UID_QUEUE = 32
        private const val PENDING_UID_TTL_MS = 800L
        private val NON_HEX_REGEX = Regex("[^0-9a-fA-F]")

        @Volatile
        private var INSTANCE: DiagnosticsEngineHolder? = null

        fun getInstance(context: Context): DiagnosticsEngineHolder {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: DiagnosticsEngineHolder(context.applicationContext).also { INSTANCE = it }
            }
        }
    }
}
