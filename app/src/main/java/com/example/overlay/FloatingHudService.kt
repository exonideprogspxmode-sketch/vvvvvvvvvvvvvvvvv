package com.example.overlay

import android.Manifest
import android.animation.ValueAnimator
import android.annotation.SuppressLint
import android.app.ActivityManager
import android.app.AlarmManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.content.res.ColorStateList
import android.content.res.Configuration
import android.graphics.Color
import android.graphics.PixelFormat
import android.graphics.Typeface
import android.graphics.drawable.Drawable
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.SystemClock
import android.provider.Settings
import android.text.TextUtils
import android.util.Log
import android.util.TypedValue
import android.view.Gravity
import android.view.LayoutInflater
import android.view.MotionEvent
import android.view.View
import android.view.WindowManager
import android.view.animation.DecelerateInterpolator
import android.widget.LinearLayout
import android.widget.SeekBar
import android.widget.TextView
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import androidx.core.widget.ImageViewCompat
import com.example.MainActivity
import com.example.R
import com.example.core.DiagnosticsEngineHolder
import com.example.core.RootDiagnosticsEngine
import com.example.databinding.OverlayFloatingHudBinding
import com.example.databinding.OverlayVoiceOrbBinding
import com.example.model.HudMode
import com.example.model.InstalledAppEntry
import com.example.model.RootAvailabilityStatus
import com.example.overlay.OverlayWindowHelper.COLOR_AMBER
import com.example.overlay.OverlayWindowHelper.COLOR_AMBER_BORDER
import com.example.overlay.OverlayWindowHelper.COLOR_AMBER_CONTAINER
import com.example.overlay.OverlayWindowHelper.COLOR_CHIP_IDLE_BG
import com.example.overlay.OverlayWindowHelper.COLOR_CYAN
import com.example.overlay.OverlayWindowHelper.COLOR_GOLD
import com.example.overlay.OverlayWindowHelper.COLOR_GOLD_CONTAINER
import com.example.overlay.OverlayWindowHelper.COLOR_GOLD_STROKE
import com.example.overlay.OverlayWindowHelper.COLOR_GREEN
import com.example.overlay.OverlayWindowHelper.COLOR_OUTLINE
import com.example.overlay.OverlayWindowHelper.COLOR_RED
import com.example.overlay.OverlayWindowHelper.COLOR_TEXT
import com.example.overlay.OverlayWindowHelper.COLOR_TEXT_DARK
import com.example.overlay.OverlayWindowHelper.COLOR_TEXT_HINT
import com.example.overlay.OverlayWindowHelper.COLOR_TEXT_MUTED
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlin.math.abs

/**
 * Multi-Window Floating HUD Overlay Service:
 * - Window 1: Main Control Window (controls + status only) <-> Glowing Pill Bubble
 * - Window 2: Independent Packet Viewer (managed by PacketViewerController)
 * - Window 3: Independent Payload Inspector (managed by PayloadWindowController)
 * - Window 4: Floating Voice AI Command Orb (on-device SpeechRecognizer via VoiceCommandController)
 */
class FloatingHudService : Service() {

    private val mainHandler = Handler(Looper.getMainLooper())
    private val exceptionHandler = CoroutineExceptionHandler { _, throwable ->
        runCatching { showInlineNotice("HUD recovered: ${throwable.message?.take(42) ?: "error"}") }
    }
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate + exceptionHandler)

    private var collectJob: Job? = null
    private var commandJob: Job? = null
    private var watchdogJob: Job? = null
    private var noticeClearJob: Job? = null
    private var voicePillHideJob: Job? = null

    private lateinit var windowManager: WindowManager
    private lateinit var packetViewer: PacketViewerController
    private lateinit var payloadWindow: PayloadWindowController
    private lateinit var voiceController: VoiceCommandController

    // Window 1: Main Control HUD
    private var binding: OverlayFloatingHudBinding? = null
    private var layoutParams: WindowManager.LayoutParams? = null
    private var isResizingControl = false
    private var manuallyStopped = false
    private var showTargetDrawer = false
    private var pendingTargetSelection = mutableSetOf<String>()

    // Window 4: Voice AI Command Orb
    private var voiceBinding: OverlayVoiceOrbBinding? = null
    private var voiceParams: WindowManager.LayoutParams? = null
    private var voiceOrbVisible = false
    private var isInForeground = false
    private var foregroundIncludesMic = false
    private var consecutiveOverlayPermFalse = 0
    private var lastVoiceOrbW = -1
    private var voiceOrbPrePillX: Int? = null
    private var voiceOrbShiftedX: Int? = null
    private var centerAnimator: ValueAnimator? = null

    // Diff-tracking fields to avoid redundant view work
    private var lastMode: HudMode? = null
    private var lastWidthDp = -1
    private var lastHeightDp = -1
    private var lastAppliedAlpha = -1f
    private var lastIconPackage = ""
    private var lastStatusNotice: String? = null
    private var lastDrawerAppsKey = ""
    private var lastCapturing = false
    private var lastBubbleDotColor = 0
    private var lastBubbleCapturing: Boolean? = null
    private var lastBubbleSizeKey = ""
    private var lastRootBadgeKey = ""
    private var lastPlayCapturing: Boolean? = null
    private var lastBannerKey = ""
    private var lastHeaderDotColor = 0
    private var lastSyncDotColor = 0
    private var lastToggleAllKey = ""
    private val toggleStateCache = mutableMapOf<Int, String>()
    private var lastNotifCoreKey = ""
    private var lastNotifStateKey = ""
    private var lastNotifUpdateMs = 0L

    private val notificationManager: NotificationManager by lazy {
        getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
    }
    private val noticeBgDrawable: GradientDrawable by lazy {
        GradientDrawable().apply { cornerRadius = dp(10).toFloat() }
    }

    private val uiTypeface: Typeface by lazy { OverlayWindowHelper.loadUiTypeface(this) }
    private val chipIdleDrawable: Drawable by lazy {
        OverlayWindowHelper.makeChipDrawable(this, COLOR_CHIP_IDLE_BG, COLOR_OUTLINE)
    }
    private val chipGoldSelectedDrawable: Drawable by lazy {
        OverlayWindowHelper.makeChipDrawable(this, COLOR_GOLD, COLOR_GOLD)
    }
    private val chipInviteSelectedDrawable: Drawable by lazy {
        OverlayWindowHelper.makeChipDrawable(this, COLOR_AMBER, COLOR_AMBER)
    }
    private val chipInviteIdleDrawable: Drawable by lazy {
        OverlayWindowHelper.makeChipDrawable(this, COLOR_AMBER_CONTAINER, COLOR_AMBER_BORDER)
    }

    private val delayedReclampRunnable = Runnable {
        recalculateAllWindowBounds(resources.configuration.orientation)
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        windowManager = getSystemService(Context.WINDOW_SERVICE) as WindowManager
        createNotificationChannel()
        promoteToForeground(TelemetryBus.snapshot.value, includeMic = false, forceStartCall = true)

        if (!Settings.canDrawOverlays(this)) {
            manuallyStopped = true
            stopSelf()
            return
        }

        DiagnosticsEngineHolder.getInstance(applicationContext).setOverlayActiveFlag(true)

        payloadWindow = PayloadWindowController(
            context = this,
            windowManager = windowManager,
            uiTypeface = uiTypeface,
            chipIdleDrawable = OverlayWindowHelper.cloneDrawable(chipIdleDrawable),
            chipGoldSelectedDrawable = OverlayWindowHelper.cloneDrawable(chipGoldSelectedDrawable),
            getPacketList = { packetViewer.visiblePackets },
            onNotice = { msg, speak -> showInlineNotice(msg, speak) },
            onVisibilityChanged = { syncControlToggleStyles() }
        )

        packetViewer = PacketViewerController(
            context = this,
            windowManager = windowManager,
            scope = serviceScope,
            uiTypeface = uiTypeface,
            chipIdleDrawable = OverlayWindowHelper.cloneDrawable(chipIdleDrawable),
            chipGoldSelectedDrawable = OverlayWindowHelper.cloneDrawable(chipGoldSelectedDrawable),
            chipInviteSelectedDrawable = OverlayWindowHelper.cloneDrawable(chipInviteSelectedDrawable),
            chipInviteIdleDrawable = OverlayWindowHelper.cloneDrawable(chipInviteIdleDrawable),
            onPacketTap = { pkt ->
                payloadWindow.open(pkt)
                payloadWindow.setAlpha(currentAlpha())
            },
            onClearConfirmed = { includeSaved -> performClearPackets(includeSaved) },
            onClearAndRestart = { performClearAndRestart() },
            onNotice = { msg, speak -> showInlineNotice(msg, speak) },
            onVisibilityChanged = { syncControlToggleStyles() }
        )

        voiceController = VoiceCommandController(
            context = this,
            onStateChanged = { state, label ->
                runCatching { renderVoiceOrbState(state, label) }
                    .onFailure { Log.w(TAG, "renderVoiceOrbState error", it) }
            },
            onRmsChanged = { rms ->
                runCatching {
                    voiceBinding?.voiceOrbGlow?.setVoiceMode(
                        listening = voiceController.isActive(),
                        rmsNormalized = rms
                    )
                }.onFailure { Log.w(TAG, "voiceOrbGlow RMS error", it) }
            },
            onCommandMatched = { cmd, utterance ->
                runCatching { dispatchVoiceCommand(cmd, utterance) }
                    .onFailure { Log.w(TAG, "dispatchVoiceCommand error", it) }
            }
        )

        val inflated = runCatching { setupControlWindow() }.getOrDefault(false)
        if (!inflated) {
            manuallyStopped = true
            stopSelf()
            return
        }

        TelemetryBus.publishSnapshot {
            it.copy(hudSettings = it.hudSettings.copy(overlayActive = true))
        }

        collectJob = serviceScope.launch {
            TelemetryBus.snapshot.collect { snap ->
                try {
                    renderSnapshotImmediate(snap)
                } catch (e: CancellationException) {
                    throw e
                } catch (t: Throwable) {
                    Log.e(TAG, "renderSnapshotImmediate error", t)
                }
            }
        }
        commandJob = serviceScope.launch {
            TelemetryBus.commands.collect { cmd ->
                if (cmd is HudCommand.UpdateViewerSearchQuery) {
                    packetViewer.updateSearchQuery(cmd.query)
                }
            }
        }
        // Periodic 2s overlay & microphone permission watchdog (D9)
        watchdogJob = serviceScope.launch {
            while (isActive) {
                delay(2_000L)
                val canDraw = runCatching { Settings.canDrawOverlays(this@FloatingHudService) }.getOrDefault(true)
                if (!canDraw) {
                    // OEM ROMs (MIUI/ColorOS/Samsung) can transiently return false during permission dialogs
                    consecutiveOverlayPermFalse++
                    if (consecutiveOverlayPermFalse >= 3) {
                        Log.w(TAG, "Overlay permission revoked (3 consecutive checks); stopping service")
                        manuallyStopped = true
                        stopSelf()
                        return@launch
                    }
                    continue
                } else {
                    consecutiveOverlayPermFalse = 0
                }
                if (voiceOrbVisible && ::voiceController.isInitialized) {
                    val hasMic = hasMicPermission()
                    if (!hasMic && voiceController.isActive()) {
                        voiceController.markNoPermission("MIC?")
                        promoteToForeground(TelemetryBus.snapshot.value, includeMic = false)
                        syncControlToggleStyles()
                    } else if (hasMic && voiceController.currentState() == VoiceCommandController.VoiceState.NO_PERMISSION) {
                        voiceController.enterStandby("Tap mic")
                        syncControlToggleStyles()
                    }
                }
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val snap = TelemetryBus.snapshot.value
        val keepMic = voiceOrbVisible && ::voiceController.isInitialized && voiceController.isActive()
        promoteToForeground(snap, includeMic = keepMic, forceStartCall = true)

        val canDraw = runCatching { Settings.canDrawOverlays(this) }.getOrDefault(binding != null)
        if (!canDraw && binding == null) {
            manuallyStopped = true
            stopSelf()
            return START_NOT_STICKY
        }

        if (binding == null) {
            if (!runCatching { setupControlWindow() }.getOrDefault(false)) {
                manuallyStopped = true
                stopSelf()
                return START_NOT_STICKY
            }
        }

        when (intent?.action) {
            ACTION_STOP -> {
                manuallyStopped = true
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_TOGGLE_CAPTURE -> {
                TelemetryBus.sendCommand(HudCommand.ToggleCapture)
            }
            ACTION_STOP_CAPTURE -> {
                TelemetryBus.sendCommand(HudCommand.StopCapture)
            }
            ACTION_TOGGLE_PACKET_VIEWER -> {
                if (packetViewer.isVisible) {
                    packetViewer.close()
                } else {
                    packetViewer.open()
                    packetViewer.setAlpha(currentAlpha(snap))
                }
                syncControlToggleStyles()
            }
            ACTION_OPEN_PAYLOAD_WINDOW -> {
                val pktId = intent.getLongExtra(EXTRA_PAYLOAD_PACKET_ID, -1L)
                val pkt = if (pktId > 0L) {
                    snap.latestPackets.firstOrNull { it.id == pktId }
                        ?: DiagnosticsEngineHolder.getInstance(applicationContext).findPacketById(pktId)
                } else {
                    packetViewer.visiblePackets.firstOrNull() ?: snap.latestPackets.firstOrNull()
                }
                payloadWindow.open(pkt)
                payloadWindow.setAlpha(currentAlpha(snap))
            }
            else -> {
                val targetPkg = intent?.getStringExtra(EXTRA_TARGET_PACKAGE)?.trim()
                val autoStart = intent?.getBooleanExtra(EXTRA_AUTO_START_CAPTURE, false) == true
                val openViewer = intent?.getBooleanExtra(EXTRA_OPEN_PACKET_VIEWER, false) == true
                val openDual = intent?.getBooleanExtra(EXTRA_OPEN_DUAL_PAYLOAD, false) == true

                if (!targetPkg.isNullOrEmpty()) {
                    DiagnosticsEngineHolder.getInstance(applicationContext)
                        .selectTargetApps(setOf(targetPkg), startCaptureImmediately = autoStart)
                } else if (autoStart) {
                    TelemetryBus.sendCommand(HudCommand.StartCapture)
                }
                if (openViewer && !packetViewer.isVisible) {
                    packetViewer.open()
                    packetViewer.setAlpha(currentAlpha(snap))
                }
                if (openDual) {
                    payloadWindow.open(
                        packetViewer.visiblePackets.firstOrNull() ?: snap.latestPackets.firstOrNull()
                    )
                    payloadWindow.setAlpha(currentAlpha(snap))
                }
                syncControlToggleStyles()
            }
        }
        return START_STICKY
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        super.onTaskRemoved(rootIntent)
        val keepAlive = TelemetryBus.snapshot.value.hudSettings.keepAlivePriority
        if (!manuallyStopped && keepAlive && Settings.canDrawOverlays(this)) {
            val restartIntent = Intent(applicationContext, FloatingHudService::class.java)
            val pendingFlags = PendingIntent.FLAG_ONE_SHOT or PendingIntent.FLAG_IMMUTABLE
            val pending = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                PendingIntent.getForegroundService(applicationContext, 99, restartIntent, pendingFlags)
            } else {
                PendingIntent.getService(applicationContext, 99, restartIntent, pendingFlags)
            }
            val am = getSystemService(Context.ALARM_SERVICE) as? AlarmManager
            runCatching {
                am?.set(AlarmManager.ELAPSED_REALTIME, SystemClock.elapsedRealtime() + 800L, pending)
            }
        }
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        recalculateAllWindowBounds(newConfig.orientation)
        mainHandler.removeCallbacks(delayedReclampRunnable)
        mainHandler.postDelayed(delayedReclampRunnable, 150L)
    }

    override fun onDestroy() {
        mainHandler.removeCallbacks(delayedReclampRunnable)
        centerAnimator?.cancel()
        centerAnimator = null
        watchdogJob?.cancel()
        noticeClearJob?.cancel()
        voicePillHideJob?.cancel()
        commandJob?.cancel()
        collectJob?.cancel()
        serviceScope.cancel()
        if (::voiceController.isInitialized) voiceController.stopAndRelease()
        hideVoiceOrb(updateForeground = false)
        if (::payloadWindow.isInitialized) payloadWindow.close()
        if (::packetViewer.isInitialized) packetViewer.close()
        OverlayWindowHelper.safeRemoveView(windowManager, binding?.hudRootContainer)
        binding = null
        layoutParams = null
        isInForeground = false
        foregroundIncludesMic = false
        DiagnosticsEngineHolder.getInstance(applicationContext).setOverlayActiveFlag(false)
        TelemetryBus.publishSnapshot {
            it.copy(hudSettings = it.hudSettings.copy(overlayActive = false))
        }
        super.onDestroy()
    }

    // ==================== WINDOW 1: MAIN CONTROL HUD ====================

    @SuppressLint("ClickableViewAccessibility")
    private fun setupControlWindow(): Boolean {
        // Duplicate-window guard (D2)
        if (binding != null && layoutParams != null) return true

        val b = OverlayFloatingHudBinding.inflate(LayoutInflater.from(this))
        binding = b

        b.bubbleGlowBorder.setCornerRadiusDp(999f)
        b.windowGlowBorder.setCornerRadiusDp(16f)
        b.bubbleGlowBorder.setAnimateWhenIdle(true)
        b.windowGlowBorder.setAnimateWhenIdle(false)
        b.bubbleTargetLabel.maxWidth = dp(78)

        // Reset view diff caches for fresh inflation
        lastAppliedAlpha = -1f
        lastIconPackage = ""
        lastBubbleDotColor = 0
        lastBubbleCapturing = null
        lastBubbleSizeKey = ""
        lastRootBadgeKey = ""
        lastPlayCapturing = null
        lastBannerKey = ""
        lastHeaderDotColor = 0
        lastSyncDotColor = 0
        lastToggleAllKey = ""
        toggleStateCache.clear()

        val snap = TelemetryBus.snapshot.value
        val settings = snap.hudSettings
        val bounds = OverlayWindowHelper.computeOverlayBounds(this, windowManager)
        val isCompact = settings.mode == HudMode.COMPACT_PILL

        // Set initial visibility and populate bubble content BEFORE measuring/addView
        b.bubbleContainer.visibility = if (isCompact) View.VISIBLE else View.GONE
        b.expandedContainer.visibility = if (isCompact) View.GONE else View.VISIBLE
        if (isCompact) {
            bindCompactBubbleContent(b, snap)
        }

        val availW = (bounds.usableW - dp(16)).coerceAtLeast(dp(240))
        val availH = (bounds.usableH - dp(24)).coerceAtLeast(dp(240))
        val initialW = dp(settings.widthDp).coerceIn(dp(280).coerceAtMost(availW), availW)
        val initialH = dp(settings.heightDp).coerceIn(dp(260).coerceAtMost(availH), availH)

        val params = WindowManager.LayoutParams(
            initialW,
            initialH,
            OverlayWindowHelper.overlayWindowType(),
            OverlayWindowHelper.overlayWindowFlags(),
            PixelFormat.TRANSLUCENT
        ).apply {
            gravity = Gravity.TOP or Gravity.START
            x = (bounds.minX + dp(10)).coerceIn(bounds.minX, bounds.maxX)
            y = (bounds.minY + dp(32)).coerceIn(bounds.minY, bounds.maxY)
            OverlayWindowHelper.applyCutoutMode(this)
        }
        if (isCompact) {
            OverlayWindowHelper.measureAndApplyExactBubbleSize(
                context = this,
                bubbleContainer = b.bubbleContainer,
                bubbleContent = b.bubbleContent,
                params = params,
                bounds = bounds,
                minWidthDp = 168,
                maxWidthDp = 248,
                heightDp = 48
            )
            OverlayWindowHelper.clampPosition(params, b.hudRootContainer, bounds, dp(168), dp(48))
        } else {
            OverlayWindowHelper.clampPosition(params, b.hudRootContainer, bounds, initialW, initialH)
        }
        layoutParams = params
        lastMode = settings.mode
        lastWidthDp = settings.widthDp
        lastHeightDp = settings.heightDp

        // Drag on minimized pill (single-tap restores expanded window)
        OverlayWindowHelper.attachDragTouchListener(
            context = this,
            windowManager = windowManager,
            handle = b.bubbleContainer,
            container = b.hudRootContainer,
            params = params,
            isLocked = { TelemetryBus.snapshot.value.hudSettings.positionLocked },
            shouldEdgeSnap = { TelemetryBus.snapshot.value.hudSettings.edgeSnap },
            onSingleTap = { expandFromBubble() },
            onLongPress = { togglePositionLock() }
        )

        // Drag on expanded header
        OverlayWindowHelper.attachDragTouchListener(
            context = this,
            windowManager = windowManager,
            handle = b.headerDragBar,
            container = b.hudRootContainer,
            params = params,
            isLocked = { TelemetryBus.snapshot.value.hudSettings.positionLocked },
            shouldEdgeSnap = { TelemetryBus.snapshot.value.hudSettings.edgeSnap },
            onDoubleTap = { minimizeToBubble() },
            onLongPress = { togglePositionLock() }
        )

        // Header buttons
        b.btnMinimize.setOnClickListener { minimizeToBubble() }
        b.btnClose.setOnClickListener {
            manuallyStopped = true
            stopSelf()
        }

        // Persistent banner actions
        b.btnPersistentAlertAction.setOnClickListener {
            handleSmartStatusAction(TelemetryBus.snapshot.value)
        }
        b.btnPersistentRetry.setOnClickListener {
            TelemetryBus.sendCommand(HudCommand.ProbeRoot)
            TelemetryBus.sendCommand(HudCommand.StartCapture)
            showInlineNotice("Re-probing root & retrying capture...")
        }

        // Primary & window controls
        b.btnPlayStop.setOnClickListener {
            TelemetryBus.sendCommand(HudCommand.ToggleCapture)
        }
        b.targetDrawerScroll.setOnTouchListener { v, event ->
            v.parent?.requestDisallowInterceptTouchEvent(
                event.actionMasked != MotionEvent.ACTION_UP &&
                    event.actionMasked != MotionEvent.ACTION_CANCEL
            )
            false
        }
        b.btnTargetDrawer.setOnClickListener {
            showTargetDrawer = !showTargetDrawer
            b.targetDrawerCard.visibility = if (showTargetDrawer) View.VISIBLE else View.GONE
            OverlayWindowHelper.setTextIfChanged(b.btnTargetDrawer, if (showTargetDrawer) "HIDE APPS" else "TARGET")
            if (showTargetDrawer) {
                val cur = TelemetryBus.snapshot.value
                pendingTargetSelection = cur.targetApp.selectedPackages.toMutableSet()
                if (cur.installedApps.isEmpty()) {
                    TelemetryBus.sendCommand(HudCommand.RefreshApps)
                }
                rebuildTargetDrawerList(cur.installedApps)
            }
        }
        b.btnRefreshApps.setOnClickListener {
            TelemetryBus.sendCommand(HudCommand.RefreshApps)
            showInlineNotice("Refreshing installed apps...")
        }
        b.btnHideTargetDrawer.setOnClickListener {
            showTargetDrawer = false
            b.targetDrawerCard.visibility = View.GONE
            OverlayWindowHelper.setTextIfChanged(b.btnTargetDrawer, "TARGET")
        }
        b.btnPlaySelectedApps.setOnClickListener {
            if (pendingTargetSelection.isNotEmpty()) {
                TelemetryBus.sendCommand(
                    HudCommand.SelectTargetApps(pendingTargetSelection.toSet(), startNow = true)
                )
                showTargetDrawer = false
                b.targetDrawerCard.visibility = View.GONE
                OverlayWindowHelper.setTextIfChanged(b.btnTargetDrawer, "TARGET")
            } else {
                showInlineNotice("Select at least one target app")
            }
        }

        b.btnToggleAllWindows.setOnClickListener {
            val openCount = (if (::packetViewer.isInitialized && packetViewer.isVisible) 1 else 0) +
                (if (::payloadWindow.isInitialized && payloadWindow.isVisible) 1 else 0) +
                (if (voiceOrbVisible) 1 else 0)
            if (openCount > 0) {
                if (::packetViewer.isInitialized && packetViewer.isVisible) packetViewer.close()
                if (::payloadWindow.isInitialized && payloadWindow.isVisible) payloadWindow.close()
                if (voiceOrbVisible) {
                    hideVoiceOrb(updateForeground = true)
                    TelemetryBus.publishSnapshot {
                        it.copy(
                            voiceCommandsEnabled = false,
                            hudSettings = it.hudSettings.copy(voiceCommandsEnabled = false)
                        )
                    }
                    TelemetryBus.sendCommand(HudCommand.SetVoiceCommandsEnabled(false))
                }
                showInlineNotice("All sub-windows hidden")
            } else {
                val cur = TelemetryBus.snapshot.value
                val alphaNow = currentAlpha(cur)
                packetViewer.open()
                packetViewer.setAlpha(alphaNow)
                payloadWindow.open(
                    packetViewer.visiblePackets.firstOrNull() ?: cur.latestPackets.firstOrNull()
                )
                payloadWindow.setAlpha(alphaNow)
                showInlineNotice("Viewer & Payload opened")
            }
            syncControlToggleStyles()
        }

        b.btnTogglePacketViewer.setOnClickListener {
            if (packetViewer.isVisible) {
                packetViewer.close()
                showInlineNotice("Packet Viewer closed")
            } else {
                packetViewer.open()
                packetViewer.setAlpha(currentAlpha())
                showInlineNotice("Packet Viewer opened")
            }
            syncControlToggleStyles()
        }
        b.btnVoiceAi.setOnClickListener {
            handleVoiceToggleButton()
        }
        b.btnPauseIn.setOnClickListener { TelemetryBus.sendCommand(HudCommand.TogglePauseInbound) }
        b.btnPauseOut.setOnClickListener { TelemetryBus.sendCommand(HudCommand.TogglePauseOutbound) }
        b.btnDualPayload.setOnClickListener {
            if (payloadWindow.isVisible) {
                payloadWindow.close()
                showInlineNotice("Payload window closed")
            } else {
                payloadWindow.open(
                    packetViewer.visiblePackets.firstOrNull()
                        ?: TelemetryBus.snapshot.value.latestPackets.firstOrNull()
                )
                payloadWindow.setAlpha(currentAlpha())
                showInlineNotice("Payload window opened")
            }
            syncControlToggleStyles()
        }

        b.btnLock.setOnClickListener { togglePositionLock() }
        b.btnFreeFloat.setOnClickListener {
            val cur = TelemetryBus.snapshot.value.hudSettings
            val nextSnap = !cur.edgeSnap
            val updated = cur.copy(edgeSnap = nextSnap)
            TelemetryBus.publishSnapshot { it.copy(hudSettings = it.hudSettings.copy(edgeSnap = nextSnap)) }
            TelemetryBus.sendCommand(HudCommand.UpdateHudSettings(updated))
            showInlineNotice(if (nextSnap) "Edge-Snap ON" else "Free-Float ON")
        }
        b.btnCenterHud.setOnClickListener { centerControlWindow() }
        b.btnVoiceToggle.setOnClickListener { TelemetryBus.sendCommand(HudCommand.ToggleTtsAlerts) }
        b.btnSettings.setOnClickListener { openSettingsScreen() }
        b.btnOpenApp.setOnClickListener { openMainApp() }

        // Opacity slider (55% - 100%)
        val initPct = (settings.opacity * 100).toInt().coerceIn(55, 100)
        b.alphaSeekBar.max = 45
        b.alphaSeekBar.progress = initPct - 55
        b.alphaPercentText.text = "$initPct%"
        b.alphaSeekBar.setOnSeekBarChangeListener(object : SeekBar.OnSeekBarChangeListener {
            override fun onProgressChanged(sb: SeekBar?, progress: Int, fromUser: Boolean) {
                if (!fromUser) return
                val pct = (55 + progress).coerceIn(55, 100)
                val alpha = pct / 100f
                applyAlphaToAllWindows(alpha)
                OverlayWindowHelper.setTextIfChanged(b.alphaPercentText, "$pct%")
            }
            override fun onStartTrackingTouch(sb: SeekBar?) = Unit
            override fun onStopTrackingTouch(sb: SeekBar?) {
                val pct = (55 + (sb?.progress ?: 0)).coerceIn(55, 100)
                val alpha = pct / 100f
                val cur = TelemetryBus.snapshot.value.hudSettings
                if (abs(cur.opacity - alpha) >= 0.005f) {
                    val updated = cur.copy(opacity = alpha)
                    TelemetryBus.publishSnapshot { it.copy(hudSettings = it.hudSettings.copy(opacity = alpha)) }
                    TelemetryBus.sendCommand(HudCommand.UpdateHudSettings(updated))
                }
            }
        })

        // Resize grip
        OverlayWindowHelper.attachResizeListener(
            context = this,
            windowManager = windowManager,
            handle = b.resizeCornerHandle,
            container = b.hudRootContainer,
            params = params,
            minWidthDp = 280,
            minHeightDp = 260,
            maxWidthDpCap = 520,
            maxHeightDpCap = 640,
            onResizingChanged = { isResizingControl = it },
            onResizeCommitted = { w, h ->
                val cur = TelemetryBus.snapshot.value.hudSettings
                val updated = cur.copy(widthDp = w, heightDp = h)
                TelemetryBus.publishSnapshot { it.copy(hudSettings = it.hudSettings.copy(widthDp = w, heightDp = h)) }
                TelemetryBus.sendCommand(HudCommand.UpdateHudSettings(updated))
            }
        )

        applyAlphaToAllWindows(settings.opacity)
        updateHeaderStatusDot(b, snap)
        syncControlToggleStyles(snap)

        return runCatching {
            windowManager.addView(b.hudRootContainer, params)
            true
        }.onFailure {
            binding = null
            layoutParams = null
        }.getOrDefault(false)
    }

    private fun renderSnapshotImmediate(snap: HudLiveSnapshot) {
        val b = binding ?: return
        val hud = snap.hudSettings
        val alpha = hud.opacity.coerceIn(0.55f, 1.0f)
        applyAlphaToAllWindows(alpha)

        // Update animated glow borders on all active windows
        b.bubbleGlowBorder.setCaptureActive(snap.isCapturingPackets)
        b.windowGlowBorder.setCaptureActive(snap.isCapturingPackets)
        payloadWindow.setCaptureActive(snap.isCapturingPackets)

        // Auto-open Packet Viewer when capture transitions false -> true
        if (snap.isCapturingPackets && !lastCapturing && hud.packetViewerOnPlay && !packetViewer.isVisible) {
            packetViewer.open()
            packetViewer.setAlpha(currentAlpha(snap))
            syncControlToggleStyles(snap)
        }
        lastCapturing = snap.isCapturingPackets

        // Keep Window 2 (Packet Viewer) & Window 4 (Voice Orb) updated even when Control is minimized
        packetViewer.onSnapshot(snap)
        payloadWindow.onDecodeVersion(snap.decodeVersion)
        payloadWindow.updateIfEmpty(packetViewer.visiblePackets.firstOrNull() ?: snap.latestPackets.firstOrNull())
        syncVoiceOrbVisibility(snap)

        if (!snap.statusNotice.isNullOrBlank() && snap.statusNotice != lastStatusNotice) {
            lastStatusNotice = snap.statusNotice
            showInlineNotice(snap.statusNotice)
        }

        // Throttled live foreground notification (D7)
        maybeUpdateNotification(snap)

        // Target app icon
        if (snap.targetApp.packageName != lastIconPackage) {
            lastIconPackage = snap.targetApp.packageName
            val icon = runCatching {
                packageManager.getApplicationIcon(snap.targetApp.packageName)
            }.getOrNull() ?: ContextCompat.getDrawable(this, R.mipmap.ic_launcher)
            b.ivTargetIcon.setImageDrawable(icon)
        }

        // Mode & dimension transitions (toggle visibility & content BEFORE updating bounds)
        val modeChanged = hud.mode != lastMode
        val sizeChanged = hud.widthDp != lastWidthDp || hud.heightDp != lastHeightDp
        if (modeChanged) {
            lastWidthDp = hud.widthDp
            lastHeightDp = hud.heightDp
            applyControlModeTransition(hud.mode, snap)
        } else if (sizeChanged) {
            lastWidthDp = hud.widthDp
            lastHeightDp = hud.heightDp
            if (hud.mode != HudMode.COMPACT_PILL) {
                recalculateControlBounds(forceUpdate = true, modeOverride = hud.mode)
            }
        }

        val isCompact = hud.mode == HudMode.COMPACT_PILL
        if (isCompact) {
            val bubbleSizeChanged = bindCompactBubbleContent(b, snap)
            if (bubbleSizeChanged && !modeChanged) {
                recalculateControlBounds(forceUpdate = false, modeOverride = HudMode.COMPACT_PILL)
            }
            return
        }

        val totalPkts = snap.totalPacketCount.coerceAtLeast(snap.latestPackets.size)

        // Expanded Control Window
        updateHeaderStatusDot(b, snap)
        OverlayWindowHelper.setTextIfChanged(b.tvHeaderTitle, snap.targetApp.displayName)
        val uidSuffix = snap.targetApp.uid?.let { " • u$it" } ?: ""
        OverlayWindowHelper.setTextIfChanged(
            b.tvHeaderSubtitle,
            "${snap.captureModeLabel}$uidSuffix • ${snap.network.latencyMs}ms"
        )

        val (rootLabel, rootBg, rootColor) = when {
            snap.isProbingRoot -> Triple("CHK", R.drawable.bg_hud_btn_cyan, COLOR_CYAN)
            snap.rootStatus.isRootAvailable && snap.rootStatus.hasTcpdump ->
                Triple("ROOT", R.drawable.bg_hud_btn_green, COLOR_GREEN)
            snap.rootStatus.isRootAvailable ->
                Triple("NO TCPD", R.drawable.bg_hud_btn_amber, COLOR_AMBER)
            else -> Triple("NO ROOT", R.drawable.bg_hud_btn_red, COLOR_RED)
        }
        if (rootLabel != lastRootBadgeKey) {
            lastRootBadgeKey = rootLabel
            b.tvRootBadge.text = rootLabel
            b.tvRootBadge.setBackgroundResource(rootBg)
            b.tvRootBadge.setTextColor(rootColor)
        }

        OverlayWindowHelper.setTextIfChanged(b.tvStatPackets, totalPkts.toString())
        OverlayWindowHelper.setTextIfChanged(
            b.tvStatRate,
            OverlayWindowHelper.formatRate(snap.network.rxBytesPerSec + snap.network.txBytesPerSec)
        )
        OverlayWindowHelper.setTextIfChanged(
            b.tvStatSockets,
            "${snap.network.targetSocketCount}/${snap.network.activeSocketCount}"
        )

        renderPersistentBanner(b, snap)

        if (lastPlayCapturing != snap.isCapturingPackets) {
            lastPlayCapturing = snap.isCapturingPackets
            b.btnPlayStop.text = if (snap.isCapturingPackets) "STOP" else "PLAY"
            b.btnPlayStop.setBackgroundResource(
                if (snap.isCapturingPackets) R.drawable.bg_hud_btn_red else R.drawable.bg_hud_btn_green
            )
            b.btnPlayStop.setTextColor(if (snap.isCapturingPackets) COLOR_RED else COLOR_GREEN)
        }
        OverlayWindowHelper.setTextIfChanged(b.btnTargetDrawer, if (showTargetDrawer) "HIDE APPS" else "TARGET")

        if (showTargetDrawer) {
            val appsKey = "${snap.installedApps.size}:${snap.targetApp.selectedPackages.joinToString(",")}"
            if (appsKey != lastDrawerAppsKey) {
                lastDrawerAppsKey = appsKey
                rebuildTargetDrawerList(snap.installedApps)
            }
        }

        styleToggle(b.btnPauseIn, snap.trafficRules.pauseInbound, "IN: PAUSED", "IN: ON")
        styleToggle(b.btnPauseOut, snap.trafficRules.pauseOutbound, "OUT: PAUSED", "OUT: ON")
        styleToggle(b.btnLock, hud.positionLocked, "LOCKED", "LOCK")
        styleToggle(b.btnFreeFloat, hud.edgeSnap, "SNAP: ON", "FREE")
        styleToggle(b.btnVoiceToggle, snap.ttsAlertsEnabled, "TTS: ON", "TTS: OFF")
        syncControlToggleStyles(snap)

        if (!b.alphaSeekBar.isPressed) {
            val pct = (alpha * 100).toInt().coerceIn(55, 100)
            val prog = pct - 55
            if (b.alphaSeekBar.progress != prog) {
                b.alphaSeekBar.progress = prog
                b.alphaPercentText.text = "$pct%"
            }
        }
    }

    private fun updateHeaderStatusDot(b: OverlayFloatingHudBinding, snap: HudLiveSnapshot) {
        val dotColor = when {
            snap.captureError != null && !snap.isCapturingPackets -> COLOR_RED
            snap.captureModeLabel == "RECOVERING" ||
                snap.captureModeLabel == "STARTING" ||
                snap.captureModeLabel == "RESTARTING" -> COLOR_AMBER
            snap.isCapturingPackets -> COLOR_GREEN
            else -> COLOR_CYAN
        }
        if (dotColor != lastHeaderDotColor) {
            lastHeaderDotColor = dotColor
            b.ivHeaderStatusDot.background = OverlayWindowHelper.makeDotDrawable(dotColor)
        }
    }

    private fun syncControlToggleStyles(snap: HudLiveSnapshot = TelemetryBus.snapshot.value) {
        val b = binding ?: return
        val pktsOpen = ::packetViewer.isInitialized && packetViewer.isVisible
        val payldOpen = ::payloadWindow.isInitialized && payloadWindow.isVisible
        styleToggle(
            view = b.btnTogglePacketViewer,
            active = pktsOpen,
            activeLabel = "PKTS: ON",
            inactiveLabel = "PKTS: OFF",
            activeBgRes = R.drawable.bg_hud_btn_cyan,
            activeColor = COLOR_CYAN
        )
        styleToggle(
            view = b.btnDualPayload,
            active = payldOpen,
            activeLabel = "PAYLD: ON",
            inactiveLabel = "PAYLD: OFF",
            activeBgRes = R.drawable.bg_hud_btn_cyan,
            activeColor = COLOR_CYAN
        )
        val voiceState = if (::voiceController.isInitialized) {
            voiceController.currentState()
        } else {
            VoiceCommandController.VoiceState.IDLE
        }
        val missingMic = snap.voiceCommandsEnabled && !hasMicPermission()
        val voiceLabel = when {
            !snap.voiceCommandsEnabled -> "VOICE: OFF"
            missingMic -> "VOICE: MIC?"
            voiceState == VoiceCommandController.VoiceState.LISTENING ||
                voiceState == VoiceCommandController.VoiceState.MATCHED -> "VOICE: LIVE"
            else -> "VOICE: ON"
        }
        styleToggle(
            view = b.btnVoiceAi,
            active = snap.voiceCommandsEnabled,
            activeLabel = voiceLabel,
            inactiveLabel = voiceLabel,
            activeBgRes = if (missingMic) R.drawable.bg_hud_btn_amber else R.drawable.bg_hud_btn_cyan,
            activeColor = if (missingMic) COLOR_AMBER else COLOR_CYAN
        )

        val openCount = (if (pktsOpen) 1 else 0) +
            (if (payldOpen) 1 else 0) +
            (if (voiceOrbVisible) 1 else 0)
        OverlayWindowHelper.setTextIfChanged(b.tvOpenWindowsCount, "$openCount/3 ON")

        val toggleAllKey = if (openCount > 0) "HIDE" else "SHOW"
        if (toggleAllKey != lastToggleAllKey) {
            lastToggleAllKey = toggleAllKey
            if (openCount > 0) {
                b.tvToggleAllWindowsLabel.text = "HIDE ALL"
                b.tvToggleAllWindowsLabel.setBackgroundResource(R.drawable.bg_hud_btn_red)
                b.tvToggleAllWindowsLabel.setTextColor(COLOR_RED)
            } else {
                b.tvToggleAllWindowsLabel.text = "SHOW VIEW"
                b.tvToggleAllWindowsLabel.setBackgroundResource(R.drawable.bg_hud_btn_cyan)
                b.tvToggleAllWindowsLabel.setTextColor(COLOR_CYAN)
            }
        }

        val (syncDotColor, syncState) = when {
            snap.captureError != null && !snap.isCapturingPackets -> COLOR_RED to "SYNC ERR"
            snap.captureModeLabel == "RECOVERING" -> COLOR_AMBER to "RECOVERING"
            snap.isCapturingPackets -> COLOR_GREEN to "SYNC LIVE"
            else -> COLOR_CYAN to "SYNC READY"
        }
        if (syncDotColor != lastSyncDotColor) {
            lastSyncDotColor = syncDotColor
            b.hudSyncDot.background = OverlayWindowHelper.makeDotDrawable(syncDotColor)
        }
        OverlayWindowHelper.setTextIfChanged(
            b.tvSyncStatusLine,
            "$syncState • M:${snap.magicPacketCount} R:${snap.reassembledCount} • $openCount/3 WIN"
        )
        val (badgeText, badgeColor) = when {
            snap.hudSettings.positionLocked -> "LOCK" to COLOR_AMBER
            snap.hudSettings.edgeSnap -> "SNAP" to COLOR_GOLD
            else -> "FREE" to COLOR_CYAN
        }
        OverlayWindowHelper.setTextIfChanged(b.tvSyncBadge, badgeText)
        OverlayWindowHelper.setTextColorIfChanged(b.tvSyncBadge, badgeColor)
    }

    private fun styleToggle(
        view: TextView,
        active: Boolean,
        activeLabel: String,
        inactiveLabel: String,
        activeBgRes: Int = R.drawable.bg_hud_btn_gold,
        activeColor: Int = COLOR_GOLD
    ) {
        val label = if (active) activeLabel else inactiveLabel
        val key = "$active:$label:$activeBgRes"
        if (toggleStateCache[view.id] == key) return
        toggleStateCache[view.id] = key
        view.text = label
        view.setBackgroundResource(if (active) activeBgRes else R.drawable.bg_hud_btn_dark)
        view.setTextColor(if (active) activeColor else COLOR_TEXT_HINT)
    }

    private fun renderPersistentBanner(b: OverlayFloatingHudBinding, snap: HudLiveSnapshot) {
        val root = snap.rootStatus
        val isRecovering = snap.captureModeLabel == "RECOVERING"
        val bannerKey = "${snap.isInstallingTcpdump}:${snap.isProbingRoot}:${root.isRootAvailable}:" +
            "${root.hasTcpdump}:${root.availability}:${root.rootManagerName}:${snap.captureError}:$isRecovering"
        if (bannerKey == lastBannerKey) return
        lastBannerKey = bannerKey
        when {
            snap.isInstallingTcpdump -> {
                b.persistentAlertBanner.visibility = View.VISIBLE
                b.persistentAlertBanner.setBackgroundResource(R.drawable.bg_hud_banner_warning)
                b.tvPersistentAlertTitle.text = "STAGING TCPDUMP"
                b.tvPersistentAlertTitle.setTextColor(COLOR_AMBER)
                b.tvPersistentAlertDetail.text = "Scanning local device paths for tcpdump..."
                b.btnPersistentAlertAction.text = "WORKING..."
                b.btnPersistentAlertAction.setBackgroundResource(R.drawable.bg_hud_btn_dark)
                b.btnPersistentAlertAction.setTextColor(COLOR_TEXT_MUTED)
                b.btnPersistentRetry.visibility = View.GONE
            }
            !snap.isProbingRoot && !root.isRootAvailable -> {
                val isErr = snap.captureError != null || root.availability == RootAvailabilityStatus.PERMISSION_DENIED
                b.persistentAlertBanner.visibility = View.VISIBLE
                b.persistentAlertBanner.setBackgroundResource(
                    if (isErr) R.drawable.bg_hud_banner_error else R.drawable.bg_hud_banner_warning
                )
                b.tvPersistentAlertTitle.text = "ROOT NOT GRANTED"
                b.tvPersistentAlertTitle.setTextColor(if (isErr) COLOR_RED else COLOR_AMBER)
                b.tvPersistentAlertDetail.text = snap.captureError
                    ?: "Open ${root.rootManagerName} and grant root to Targs Code."
                b.btnPersistentAlertAction.text = "OPEN MANAGER"
                b.btnPersistentAlertAction.setBackgroundResource(R.drawable.bg_hud_btn_gold_solid)
                b.btnPersistentAlertAction.setTextColor(COLOR_TEXT_DARK)
                b.btnPersistentRetry.visibility = View.VISIBLE
            }
            !snap.isProbingRoot && root.isRootAvailable && !root.hasTcpdump -> {
                b.persistentAlertBanner.visibility = View.VISIBLE
                b.persistentAlertBanner.setBackgroundResource(R.drawable.bg_hud_banner_warning)
                b.tvPersistentAlertTitle.text = "TCPDUMP MISSING"
                b.tvPersistentAlertTitle.setTextColor(COLOR_AMBER)
                b.tvPersistentAlertDetail.text = snap.captureError
                    ?: "Root is ready, but tcpdump was not found locally."
                b.btnPersistentAlertAction.text = "FIND TCPDUMP"
                b.btnPersistentAlertAction.setBackgroundResource(R.drawable.bg_hud_btn_gold_solid)
                b.btnPersistentAlertAction.setTextColor(COLOR_TEXT_DARK)
                b.btnPersistentRetry.visibility = View.VISIBLE
            }
            isRecovering -> {
                b.persistentAlertBanner.visibility = View.VISIBLE
                b.persistentAlertBanner.setBackgroundResource(R.drawable.bg_hud_banner_warning)
                b.tvPersistentAlertTitle.text = "RECOVERING CAPTURE"
                b.tvPersistentAlertTitle.setTextColor(COLOR_AMBER)
                b.tvPersistentAlertDetail.text = snap.statusNotice?.takeIf { it.isNotBlank() }
                    ?: "Reconnecting tcpdump stream — buffered packets preserved."
                b.btnPersistentAlertAction.text = "RETRYING..."
                b.btnPersistentAlertAction.setBackgroundResource(R.drawable.bg_hud_btn_dark)
                b.btnPersistentAlertAction.setTextColor(COLOR_AMBER)
                b.btnPersistentRetry.visibility = View.GONE
            }
            snap.captureError != null -> {
                b.persistentAlertBanner.visibility = View.VISIBLE
                b.persistentAlertBanner.setBackgroundResource(R.drawable.bg_hud_banner_error)
                b.tvPersistentAlertTitle.text = "CAPTURE ERROR"
                b.tvPersistentAlertTitle.setTextColor(COLOR_RED)
                b.tvPersistentAlertDetail.text = snap.captureError
                b.btnPersistentAlertAction.text = "RETRY"
                b.btnPersistentAlertAction.setBackgroundResource(R.drawable.bg_hud_btn_red)
                b.btnPersistentAlertAction.setTextColor(COLOR_RED)
                b.btnPersistentRetry.visibility = View.GONE
            }
            else -> b.persistentAlertBanner.visibility = View.GONE
        }
    }

    private fun rebuildTargetDrawerList(apps: List<InstalledAppEntry>) {
        val b = binding ?: return
        b.tvTargetDrawerTitle.text = if (apps.isEmpty()) "TARGET APPS" else "TARGET APPS (${apps.size})"
        b.targetDrawerList.removeAllViews()
        if (apps.isEmpty()) {
            b.targetDrawerList.addView(TextView(this).apply {
                text = "Scanning installed apps..."
                setTextColor(COLOR_TEXT_HINT)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 9.5f)
                setPadding(dp(4), dp(8), dp(4), dp(8))
            })
            return
        }
        val sorted = apps.sortedWith(
            compareByDescending<InstalledAppEntry> { it.packageName in pendingTargetSelection }
                .thenByDescending { it.isGame }
                .thenBy(String.CASE_INSENSITIVE_ORDER) { it.displayName }
        )
        val shown = sorted.take(120)
        if (apps.size > 12) {
            b.targetDrawerList.addView(TextView(this).apply {
                text = "Showing ${shown.size} of ${apps.size} apps"
                setTextColor(COLOR_TEXT_MUTED)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 8.5f)
                typeface = Typeface.MONOSPACE
                setPadding(dp(4), dp(2), dp(4), dp(4))
            })
        }
        shown.forEach { app ->
            val checked = app.packageName in pendingTargetSelection
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                minimumHeight = dp(48)
                setPadding(dp(8), dp(2), dp(2), dp(2))
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { bottomMargin = dp(4) }
                background = GradientDrawable().apply {
                    setColor(if (checked) COLOR_GOLD_CONTAINER else COLOR_CHIP_IDLE_BG)
                    cornerRadius = dp(10).toFloat()
                    setStroke(dp(1), if (checked) COLOR_GOLD_STROKE else COLOR_OUTLINE)
                }
            }
            val checkTv = TextView(this).apply {
                text = if (checked) "[x]" else "[ ]"
                setTextColor(if (checked) COLOR_GOLD else COLOR_TEXT_MUTED)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 10f)
                typeface = Typeface.MONOSPACE
                setPadding(0, 0, dp(6), 0)
            }
            val nameTv = TextView(this).apply {
                text = "${app.displayName} (u${app.uid})"
                setTextColor(COLOR_TEXT)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 10f)
                isSingleLine = true
                maxLines = 1
                ellipsize = TextUtils.TruncateAt.END
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            }
            val playBtn = TextView(this).apply {
                text = "PLAY"
                setTextColor(COLOR_GREEN)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 9.5f)
                setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
                gravity = Gravity.CENTER
                minWidth = dp(48)
                minHeight = dp(48)
                setBackgroundResource(R.drawable.bg_hud_btn_green)
                setPadding(dp(8), dp(4), dp(8), dp(4))
                setOnClickListener {
                    pendingTargetSelection = mutableSetOf(app.packageName)
                    TelemetryBus.sendCommand(HudCommand.SelectTargetApps(setOf(app.packageName), startNow = true))
                    showTargetDrawer = false
                    b.targetDrawerCard.visibility = View.GONE
                    OverlayWindowHelper.setTextIfChanged(b.btnTargetDrawer, "TARGET")
                }
            }
            row.setOnClickListener {
                if (app.packageName in pendingTargetSelection) {
                    if (pendingTargetSelection.size > 1) pendingTargetSelection.remove(app.packageName)
                } else {
                    pendingTargetSelection.add(app.packageName)
                }
                rebuildTargetDrawerList(apps)
            }
            row.addView(checkTv)
            row.addView(nameTv)
            row.addView(playBtn)
            b.targetDrawerList.addView(row)
        }
    }

    // ==================== WINDOW 4: VOICE AI COMMAND ORB ====================

    private fun handleVoiceToggleButton() {
        runCatching {
            val snap = TelemetryBus.snapshot.value
            val next = !snap.voiceCommandsEnabled
            TelemetryBus.publishSnapshot {
                it.copy(
                    voiceCommandsEnabled = next,
                    hudSettings = it.hudSettings.copy(voiceCommandsEnabled = next)
                )
            }
            TelemetryBus.sendCommand(HudCommand.SetVoiceCommandsEnabled(next))
            showInlineNotice(
                when {
                    next && !hasMicPermission() -> "Voice AI ON — tap MIC? orb to grant permission"
                    next -> "Voice AI ON"
                    else -> "Voice AI OFF"
                }
            )
        }.onFailure {
            Log.e(TAG, "handleVoiceToggleButton failed", it)
            showInlineNotice("Voice toggle recovered")
        }
    }

    private fun syncVoiceOrbVisibility(snap: HudLiveSnapshot) {
        val shouldShow = snap.voiceCommandsEnabled
        if (shouldShow && !voiceOrbVisible) {
            showVoiceOrb(snap)
        } else if (!shouldShow && voiceOrbVisible) {
            hideVoiceOrb(updateForeground = true)
        }
    }

    private fun showVoiceOrb(snap: HudLiveSnapshot) {
        runCatching {
            // Duplicate-window guard (D2)
            if (voiceBinding != null && voiceParams != null) {
                voiceOrbVisible = true
                return@runCatching
            }
            val vb = OverlayVoiceOrbBinding.inflate(LayoutInflater.from(this))
            voiceBinding = vb
            vb.voiceOrbGlow.setCornerRadiusDp(999f)
            vb.voiceOrbGlow.setAnimateWhenIdle(true)
            vb.voiceOrbRoot.alpha = currentAlpha(snap)

            val bounds = OverlayWindowHelper.computeOverlayBounds(this, windowManager)
            val orbSize = dp(54)
            val vParams = WindowManager.LayoutParams(
                orbSize,
                orbSize,
                OverlayWindowHelper.overlayWindowType(),
                OverlayWindowHelper.overlayWindowFlags(),
                PixelFormat.TRANSLUCENT
            ).apply {
                gravity = Gravity.TOP or Gravity.START
                x = (bounds.maxX - orbSize - dp(12)).coerceAtLeast(bounds.minX)
                y = (bounds.minY + dp(10)).coerceIn(bounds.minY, (bounds.maxY - orbSize).coerceAtLeast(bounds.minY))
                OverlayWindowHelper.applyCutoutMode(this)
            }
            voiceParams = vParams
            lastVoiceOrbW = orbSize
            voiceOrbPrePillX = null
            voiceOrbShiftedX = null

            OverlayWindowHelper.attachDragTouchListener(
                context = this,
                windowManager = windowManager,
                handle = vb.voiceOrbButton,
                container = vb.voiceOrbRoot,
                params = vParams,
                onSingleTap = { handleVoiceOrbTap() }
            )

            val added = runCatching {
                windowManager.addView(vb.voiceOrbRoot, vParams)
                true
            }.onFailure {
                Log.w(TAG, "Failed to attach Voice Orb window", it)
            }.getOrDefault(false)
            if (!added) {
                voiceBinding = null
                voiceParams = null
                return@runCatching
            }
            voiceOrbVisible = true

            if (hasMicPermission()) {
                val elevated = promoteToForeground(snap, includeMic = true)
                if (elevated || Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    voiceController.startListening()
                } else {
                    voiceController.enterStandby("Tap mic")
                }
            } else {
                voiceController.markNoPermission("MIC?")
            }
            syncControlToggleStyles(snap)
            maybeUpdateNotification(snap)
        }.onFailure { err ->
            Log.e(TAG, "showVoiceOrb failed; keeping all other overlays running", err)
            OverlayWindowHelper.safeRemoveView(windowManager, voiceBinding?.voiceOrbRoot)
            voiceBinding = null
            voiceParams = null
            voiceOrbVisible = false
            showInlineNotice("Voice orb unavailable")
        }
    }

    private fun hideVoiceOrb(updateForeground: Boolean) {
        runCatching {
            voicePillHideJob?.cancel()
            if (::voiceController.isInitialized) voiceController.stopAndRelease()
            OverlayWindowHelper.safeRemoveView(windowManager, voiceBinding?.voiceOrbRoot)
            voiceBinding = null
            voiceParams = null
            lastVoiceOrbW = -1
            voiceOrbPrePillX = null
            voiceOrbShiftedX = null
            val wasVisible = voiceOrbVisible
            voiceOrbVisible = false
            if (updateForeground && wasVisible && foregroundIncludesMic) {
                promoteToForeground(TelemetryBus.snapshot.value, includeMic = false)
            }
            syncControlToggleStyles()
            maybeUpdateNotification(TelemetryBus.snapshot.value)
        }.onFailure {
            Log.w(TAG, "hideVoiceOrb error", it)
        }
    }

    private fun handleVoiceOrbTap() {
        runCatching {
            if (!hasMicPermission()) {
                showInlineNotice("Requesting microphone permission — overlays stay open")
                openMainAppForMicPermission()
                return@runCatching
            }
            if (!voiceController.isActive()) {
                promoteToForeground(TelemetryBus.snapshot.value, includeMic = true)
            }
            voiceController.toggleListeningOrStandby()
        }.onFailure {
            Log.w(TAG, "handleVoiceOrbTap error", it)
            showInlineNotice("Voice mic busy — tap again")
        }
    }

    private fun renderVoiceOrbState(state: VoiceCommandController.VoiceState, label: String?) {
        runCatching {
            val vb = voiceBinding ?: return@runCatching
            when (state) {
                VoiceCommandController.VoiceState.LISTENING -> {
                    vb.voiceOrbButton.setBackgroundResource(R.drawable.bg_voice_orb_live)
                    ImageViewCompat.setImageTintList(vb.voiceOrbIcon, ColorStateList.valueOf(COLOR_GREEN))
                    vb.voiceOrbGlow.setVoiceMode(listening = true, rmsNormalized = 0.25f)
                }
                VoiceCommandController.VoiceState.MATCHED -> {
                    vb.voiceOrbButton.setBackgroundResource(R.drawable.bg_voice_orb_live)
                    ImageViewCompat.setImageTintList(vb.voiceOrbIcon, ColorStateList.valueOf(COLOR_GOLD))
                    vb.voiceOrbGlow.setVoiceMode(listening = true, rmsNormalized = 0.8f)
                }
                VoiceCommandController.VoiceState.NO_PERMISSION,
                VoiceCommandController.VoiceState.UNAVAILABLE -> {
                    vb.voiceOrbButton.setBackgroundResource(R.drawable.bg_voice_orb)
                    ImageViewCompat.setImageTintList(vb.voiceOrbIcon, ColorStateList.valueOf(COLOR_AMBER))
                    vb.voiceOrbGlow.setVoiceMode(listening = false)
                }
                VoiceCommandController.VoiceState.STANDBY,
                VoiceCommandController.VoiceState.IDLE -> {
                    vb.voiceOrbButton.setBackgroundResource(R.drawable.bg_voice_orb)
                    ImageViewCompat.setImageTintList(vb.voiceOrbIcon, ColorStateList.valueOf(COLOR_TEXT_HINT))
                    vb.voiceOrbGlow.setVoiceMode(listening = false)
                }
            }

            voicePillHideJob?.cancel()
            if (!label.isNullOrBlank()) {
                vb.voiceOrbStatusPill.text = label
                vb.voiceOrbStatusPill.setTextColor(
                    when (state) {
                        VoiceCommandController.VoiceState.LISTENING -> COLOR_GREEN
                        VoiceCommandController.VoiceState.MATCHED -> COLOR_GOLD
                        VoiceCommandController.VoiceState.NO_PERMISSION,
                        VoiceCommandController.VoiceState.UNAVAILABLE -> COLOR_AMBER
                        else -> COLOR_TEXT_HINT
                    }
                )
                vb.voiceOrbStatusPill.visibility = View.VISIBLE
                recalculateVoiceOrbBounds()
                if (state != VoiceCommandController.VoiceState.NO_PERMISSION) {
                    val stayMs = if (state == VoiceCommandController.VoiceState.LISTENING) 2_200L else 3_200L
                    voicePillHideJob = serviceScope.launch {
                        delay(stayMs)
                        voiceBinding?.voiceOrbStatusPill?.visibility = View.GONE
                        recalculateVoiceOrbBounds()
                    }
                }
            } else {
                if (vb.voiceOrbStatusPill.visibility != View.GONE) {
                    vb.voiceOrbStatusPill.visibility = View.GONE
                    recalculateVoiceOrbBounds()
                }
            }
            syncControlToggleStyles()
            maybeUpdateNotification(TelemetryBus.snapshot.value)
        }.onFailure {
            Log.w(TAG, "renderVoiceOrbState error", it)
        }
    }

    private fun dispatchVoiceCommand(cmd: VoiceCommandController.VoiceCommand, utterance: String) {
        runCatching {
            val feedback = when (cmd.id) {
                VoiceCommandController.CMD_OPEN_CONTROL -> {
                    expandFromBubble(); "Control opened"
                }
                VoiceCommandController.CMD_CLOSE_CONTROL -> {
                    minimizeToBubble(); "Control minimized"
                }
                VoiceCommandController.CMD_OPEN_PACKETS -> {
                    packetViewer.open(); packetViewer.setAlpha(currentAlpha()); syncControlToggleStyles(); "Packets opened"
                }
                VoiceCommandController.CMD_CLOSE_PACKETS -> {
                    packetViewer.close(); syncControlToggleStyles(); "Packets closed"
                }
                VoiceCommandController.CMD_START_CAPTURE -> {
                    TelemetryBus.sendCommand(HudCommand.StartCapture); "Starting capture"
                }
                VoiceCommandController.CMD_STOP_CAPTURE -> {
                    TelemetryBus.sendCommand(HudCommand.StopCapture); "Stopping capture"
                }
                VoiceCommandController.CMD_CLEAR_PACKETS -> {
                    performClearPackets(includeSaved = false); "Packets cleared"
                }
                VoiceCommandController.CMD_OPEN_FF_MAX -> launchPackageOrNotice("com.dts.freefiremax", "Free Fire MAX")
                VoiceCommandController.CMD_OPEN_FF -> launchPackageOrNotice("com.dts.freefireth", "Free Fire")
                else -> utterance
            }
            renderVoiceOrbState(VoiceCommandController.VoiceState.MATCHED, feedback)
            showInlineNotice("Voice: $feedback")
        }.onFailure {
            Log.w(TAG, "dispatchVoiceCommand error", it)
        }
    }

    private fun launchPackageOrNotice(packageName: String, label: String): String {
        val launch = packageManager.getLaunchIntentForPackage(packageName)
        return if (launch != null) {
            launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            runCatching { startActivity(launch) }
            "Opening $label"
        } else {
            "$label not installed"
        }
    }

    // ==================== SHARED ACTIONS & BOUNDS ====================

    private fun performClearPackets(includeSaved: Boolean) {
        payloadWindow.onPacketsCleared()
        TelemetryBus.sendCommand(HudCommand.ClearPackets(includeSaved = includeSaved))
        showInlineNotice(
            if (includeSaved) "Cleared live + saved packets" else "Cleared live packet buffer",
            speak = true
        )
    }

    private fun performClearAndRestart() {
        payloadWindow.onPacketsCleared()
        TelemetryBus.sendCommand(HudCommand.ClearAndRestartCapture)
        showInlineNotice("Buffer cleared & restarting...", speak = true)
    }

    private fun handleSmartStatusAction(snap: HudLiveSnapshot) {
        if (snap.isProbingRoot || snap.isInstallingTcpdump) return
        when {
            !snap.rootStatus.isRootAvailable -> {
                if (!RootDiagnosticsEngine.openRootManager(this)) {
                    showInlineNotice("Open KernelSU / Magisk manually to grant root.")
                }
            }
            !snap.rootStatus.hasTcpdump -> {
                TelemetryBus.sendCommand(HudCommand.InstallTcpdump)
                showInlineNotice("Scanning local paths for tcpdump...")
            }
            snap.captureError != null -> TelemetryBus.sendCommand(HudCommand.StartCapture)
            else -> TelemetryBus.sendCommand(HudCommand.ToggleCapture)
        }
    }

    private fun togglePositionLock() {
        val cur = TelemetryBus.snapshot.value.hudSettings
        val next = !cur.positionLocked
        val updated = cur.copy(positionLocked = next)
        TelemetryBus.publishSnapshot { it.copy(hudSettings = it.hudSettings.copy(positionLocked = next)) }
        TelemetryBus.sendCommand(HudCommand.UpdateHudSettings(updated))
        showInlineNotice(if (next) "HUD position locked" else "HUD unlocked")
    }

    private fun expandFromBubble() {
        setControlModeImmediate(HudMode.EXPANDED_CONSOLE)
    }

    private fun minimizeToBubble() {
        setControlModeImmediate(HudMode.COMPACT_PILL)
    }

    private fun setControlModeImmediate(targetMode: HudMode) {
        val curSnap = TelemetryBus.snapshot.value
        val cur = curSnap.hudSettings
        if (cur.mode == targetMode && lastMode == targetMode) return
        val updatedHud = cur.copy(mode = targetMode)
        applyControlModeTransition(targetMode, curSnap.copy(hudSettings = updatedHud))
        TelemetryBus.publishSnapshot { it.copy(hudSettings = it.hudSettings.copy(mode = targetMode)) }
        TelemetryBus.sendCommand(HudCommand.UpdateHudSettings(updatedHud))
    }

    private fun applyControlModeTransition(targetMode: HudMode, snap: HudLiveSnapshot) {
        val b = binding ?: return
        val wasInitialized = lastMode != null
        lastMode = targetMode
        centerAnimator?.cancel()
        centerAnimator = null

        val isCompact = targetMode == HudMode.COMPACT_PILL
        val incoming = if (isCompact) b.bubbleContainer else b.expandedContainer
        val outgoing = if (isCompact) b.expandedContainer else b.bubbleContainer
        incoming.animate().cancel()
        outgoing.animate().cancel()
        outgoing.visibility = View.GONE
        if (isCompact) {
            bindCompactBubbleContent(b, snap)
        }
        incoming.scaleX = 1f
        incoming.scaleY = 1f
        incoming.visibility = View.VISIBLE

        recalculateControlBounds(forceUpdate = true, modeOverride = targetMode)
        if (!isCompact) {
            b.expandedContainer.requestLayout()
            syncControlToggleStyles(snap)
        }

        if (wasInitialized) {
            incoming.alpha = 0.78f
            incoming.animate()
                .alpha(1f)
                .setDuration(90L)
                .setInterpolator(DecelerateInterpolator())
                .start()
        } else {
            incoming.alpha = 1f
        }
    }

    private fun bindCompactBubbleContent(b: OverlayFloatingHudBinding, snap: HudLiveSnapshot): Boolean {
        val totalPkts = snap.totalPacketCount.coerceAtLeast(snap.latestPackets.size)
        val hasError = snap.captureError != null && !snap.isCapturingPackets
        val isRecovering = snap.captureModeLabel == "RECOVERING"
        val isStarting = snap.captureModeLabel == "STARTING" || snap.captureModeLabel == "RESTARTING"
        val (dotColor, statusText, statusColor) = when {
            hasError -> Triple(COLOR_RED, "ERR", COLOR_RED)
            isRecovering -> Triple(COLOR_AMBER, "RTRY", COLOR_AMBER)
            snap.isCapturingPackets -> Triple(COLOR_GREEN, "LIVE", COLOR_GREEN)
            isStarting -> Triple(COLOR_AMBER, "WAIT", COLOR_AMBER)
            else -> Triple(COLOR_CYAN, "READY", COLOR_CYAN)
        }
        if (dotColor != lastBubbleDotColor) {
            lastBubbleDotColor = dotColor
            b.bubbleLiveDot.background = OverlayWindowHelper.makeDotDrawable(dotColor)
        }
        val pktText = "${totalPkts}p"
        val targetName = snap.targetApp.displayName
        val cueText = if (snap.isCapturingPackets) "ON" else "HUD"
        OverlayWindowHelper.setTextIfChanged(b.bubbleStatusText, statusText)
        OverlayWindowHelper.setTextColorIfChanged(b.bubbleStatusText, statusColor)
        OverlayWindowHelper.setTextIfChanged(b.bubblePacketCount, pktText)
        OverlayWindowHelper.setTextIfChanged(b.bubbleTargetLabel, targetName)
        if (lastBubbleCapturing != snap.isCapturingPackets) {
            lastBubbleCapturing = snap.isCapturingPackets
            b.bubbleCueLabel.text = cueText
            b.bubbleCueLabel.setTextColor(if (snap.isCapturingPackets) COLOR_GREEN else COLOR_CYAN)
            b.bubbleCueLabel.setBackgroundResource(
                if (snap.isCapturingPackets) R.drawable.bg_hud_btn_green else R.drawable.bg_hud_btn_cyan
            )
        }
        val sizeKey = "$statusText:$pktText:$targetName:$cueText"
        val changed = sizeKey != lastBubbleSizeKey
        lastBubbleSizeKey = sizeKey
        return changed
    }

    private fun centerControlWindow() {
        val container = binding?.hudRootContainer ?: return
        val params = layoutParams ?: return
        if (!container.isAttachedToWindow) return
        OverlayWindowHelper.cancelPendingSnap(container)

        val cur = TelemetryBus.snapshot.value.hudSettings
        if (cur.edgeSnap) {
            TelemetryBus.publishSnapshot { it.copy(hudSettings = it.hudSettings.copy(edgeSnap = false)) }
            TelemetryBus.sendCommand(HudCommand.UpdateHudSettings(cur.copy(edgeSnap = false)))
        }
        val bounds = OverlayWindowHelper.computeOverlayBounds(this, windowManager)
        val winW = if (params.width > 0) params.width else container.width.coerceAtLeast(dp(180))
        val winH = if (params.height > 0) params.height else container.height.coerceAtLeast(dp(48))
        val targetX = (bounds.minX + (bounds.usableW - winW) / 2)
            .coerceIn(bounds.minX, (bounds.maxX - winW).coerceAtLeast(bounds.minX))
        val targetY = (bounds.minY + (bounds.usableH - winH) / 2)
            .coerceIn(bounds.minY, (bounds.maxY - winH).coerceAtLeast(bounds.minY))
        val startX = params.x
        val startY = params.y
        centerAnimator?.cancel()
        centerAnimator = ValueAnimator.ofFloat(0f, 1f).apply {
            duration = 190L
            interpolator = DecelerateInterpolator()
            addUpdateListener { anim ->
                if (container.isAttachedToWindow) {
                    val t = anim.animatedValue as Float
                    val nextX = (startX + (targetX - startX) * t).toInt()
                    val nextY = (startY + (targetY - startY) * t).toInt()
                    if (nextX != params.x || nextY != params.y) {
                        params.x = nextX
                        params.y = nextY
                        OverlayWindowHelper.safeUpdateLayout(windowManager, container, params)
                    }
                } else {
                    cancel()
                }
            }
            start()
        }
        showInlineNotice("HUD centered (Free-Float ON)")
    }

    private fun recalculateAllWindowBounds(orientation: Int = resources.configuration.orientation) {
        recalculateControlBounds(orientation, forceUpdate = true)
        if (::packetViewer.isInitialized) packetViewer.recalculateBounds(orientation, forceUpdate = true)
        if (::payloadWindow.isInitialized) payloadWindow.recalculateBounds(orientation, forceUpdate = true)
        recalculateVoiceOrbBounds(forceUpdate = true)
    }

    private fun recalculateControlBounds(
        orientation: Int = resources.configuration.orientation,
        forceUpdate: Boolean = true,
        modeOverride: HudMode? = null
    ) {
        val b = binding ?: return
        val params = layoutParams ?: return
        val container = b.hudRootContainer
        if (!container.isAttachedToWindow || isResizingControl) return
        OverlayWindowHelper.cancelPendingSnap(container)

        val prevW = params.width
        val prevH = params.height
        val prevX = params.x
        val prevY = params.y
        val bounds = OverlayWindowHelper.computeOverlayBounds(this, windowManager)
        val isLandscape = orientation == Configuration.ORIENTATION_LANDSCAPE
        val settings = TelemetryBus.snapshot.value.hudSettings
        val mode = modeOverride ?: lastMode ?: settings.mode

        if (mode == HudMode.COMPACT_PILL) {
            OverlayWindowHelper.measureAndApplyExactBubbleSize(
                context = this,
                bubbleContainer = b.bubbleContainer,
                bubbleContent = b.bubbleContent,
                params = params,
                bounds = bounds,
                minWidthDp = 168,
                maxWidthDp = 248,
                heightDp = 48
            )
        } else {
            val maxW = (if (isLandscape) (bounds.usableW * 0.56f).toInt() else (bounds.usableW - dp(16)))
                .coerceAtLeast(dp(240))
            val maxH = (bounds.usableH - dp(24)).coerceAtLeast(dp(240))
            val minW = dp(280).coerceAtMost(maxW)
            val minH = dp(260).coerceAtMost(maxH)
            params.width = dp(settings.widthDp).coerceIn(minW, maxW)
            params.height = dp(settings.heightDp).coerceIn(minH, maxH)
        }
        OverlayWindowHelper.clampPosition(params, container, bounds, dp(168), dp(48))

        val changed = abs(params.width - prevW) >= 2 ||
            params.height != prevH ||
            params.x != prevX ||
            params.y != prevY
        if (forceUpdate || changed) {
            OverlayWindowHelper.safeUpdateLayout(windowManager, container, params)
            if (mode != HudMode.COMPACT_PILL && (params.width != prevW || params.height != prevH)) {
                b.expandedContainer.requestLayout()
            }
        } else {
            params.width = prevW
            params.height = prevH
            params.x = prevX
            params.y = prevY
        }
    }

    private fun recalculateVoiceOrbBounds(forceUpdate: Boolean = false) {
        val vb = voiceBinding ?: return
        val params = voiceParams ?: return
        if (!vb.voiceOrbRoot.isAttachedToWindow) return

        val bounds = OverlayWindowHelper.computeOverlayBounds(this, windowManager)
        val orbSize = dp(54)
        val pillVisible = vb.voiceOrbStatusPill.visibility == View.VISIBLE
        val measuredW = if (pillVisible) {
            val maxW = dp(244).coerceAtMost((bounds.usableW - dp(12)).coerceAtLeast(orbSize))
            vb.voiceOrbRoot.measure(
                View.MeasureSpec.makeMeasureSpec(0, View.MeasureSpec.UNSPECIFIED),
                View.MeasureSpec.makeMeasureSpec(orbSize, View.MeasureSpec.EXACTLY)
            )
            vb.voiceOrbRoot.measuredWidth.coerceIn(orbSize, maxW)
        } else {
            orbSize
        }

        val prevX = params.x
        val prevY = params.y
        if (pillVisible) {
            val maxX = (bounds.maxX - measuredW).coerceAtLeast(bounds.minX)
            if (params.x > maxX) {
                if (voiceOrbPrePillX == null) voiceOrbPrePillX = params.x
                params.x = maxX
                voiceOrbShiftedX = maxX
            }
        } else {
            val preX = voiceOrbPrePillX
            val shiftedX = voiceOrbShiftedX
            if (preX != null && shiftedX != null && params.x == shiftedX) {
                params.x = preX
            }
            voiceOrbPrePillX = null
            voiceOrbShiftedX = null
        }

        params.width = measuredW
        params.height = orbSize
        OverlayWindowHelper.clampPosition(params, vb.voiceOrbRoot, bounds, orbSize, orbSize)

        if (forceUpdate || measuredW != lastVoiceOrbW || params.x != prevX || params.y != prevY) {
            lastVoiceOrbW = measuredW
            OverlayWindowHelper.safeUpdateLayout(windowManager, vb.voiceOrbRoot, params)
        }
    }

    private fun currentAlpha(snap: HudLiveSnapshot = TelemetryBus.snapshot.value): Float =
        if (lastAppliedAlpha > 0f) lastAppliedAlpha else snap.hudSettings.opacity.coerceIn(0.55f, 1.0f)

    private fun applyAlphaToAllWindows(alpha: Float) {
        val clamped = alpha.coerceIn(0.55f, 1.0f)
        if (abs(clamped - lastAppliedAlpha) < 0.005f) return
        lastAppliedAlpha = clamped
        binding?.hudRootContainer?.alpha = clamped
        if (::packetViewer.isInitialized) packetViewer.setAlpha(clamped)
        if (::payloadWindow.isInitialized) payloadWindow.setAlpha(clamped)
        voiceBinding?.voiceOrbRoot?.alpha = clamped
    }

    private fun showInlineNotice(msg: String, speak: Boolean = false) {
        if (speak) TelemetryBus.sendCommand(HudCommand.SpeakNotice(msg))
        val tv = binding?.tvInlineNotice ?: return
        val lower = msg.lowercase()
        val (bgHex, strokeHex) = when {
            lower.contains("error") || lower.contains("failed") || lower.contains("denied") || lower.contains("no root") ->
                "#FF380B14" to "#99FF4D6D"
            lower.contains("paused") || lower.contains("stopped") || lower.contains("off") ||
                lower.contains("cleared") || lower.contains("closed") || lower.contains("missing") ||
                lower.contains("hidden") ->
                "#FF332305" to "#99FFB020"
            lower.contains("started") || lower.contains("saved") || lower.contains("opened") ||
                lower.contains("on") || lower.contains("unlocked") || lower.contains("centered") ->
                "#FF062B19" to "#9900E676"
            else -> "#FF072B33" to "#9922D3EE"
        }
        noticeBgDrawable.setColor(Color.parseColor(bgHex))
        noticeBgDrawable.setStroke(dp(1), Color.parseColor(strokeHex))
        if (tv.background !== noticeBgDrawable) {
            tv.background = noticeBgDrawable
        }
        OverlayWindowHelper.setTextColorIfChanged(tv, COLOR_TEXT)
        OverlayWindowHelper.setTextIfChanged(tv, msg)
        tv.animate().cancel()
        tv.visibility = View.VISIBLE
        tv.alpha = 0f
        tv.animate().alpha(1f).setDuration(140L).start()

        noticeClearJob?.cancel()
        noticeClearJob = serviceScope.launch {
            delay(2_800L)
            val target = binding?.tvInlineNotice ?: return@launch
            target.animate().cancel()
            target.animate().alpha(0f).setDuration(140L).withEndAction {
                binding?.tvInlineNotice?.visibility = View.GONE
            }.start()
        }
    }

    private fun hasMicPermission(): Boolean =
        ContextCompat.checkSelfPermission(this, Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED

    private fun openMainApp() {
        runCatching {
            startActivity(Intent(this, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            })
        }
    }

    private fun openMainAppForMicPermission() {
        runCatching {
            startActivity(Intent(this, MainActivity::class.java).apply {
                putExtra(EXTRA_REQUEST_MIC_PERMISSION, true)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            })
        }
    }

    private fun openSettingsScreen() {
        runCatching {
            startActivity(Intent(this, MainActivity::class.java).apply {
                putExtra(EXTRA_OPEN_TAB, "route_hud_export")
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            })
        }
    }

    // ==================== FOREGROUND & NOTIFICATION ====================

    private fun isAppProcessForeground(): Boolean = runCatching {
        val info = ActivityManager.RunningAppProcessInfo()
        ActivityManager.getMyMemoryState(info)
        info.importance == ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND
    }.getOrDefault(false)

    private fun promoteToForeground(
        snap: HudLiveSnapshot,
        includeMic: Boolean,
        forceStartCall: Boolean = false
    ): Boolean {
        val hasMic = hasMicPermission()
        val notification = buildNotification(snap)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            // Android 14+ forbids elevating an active FGS to MICROPHONE while the app is backgrounded
            val wantMic = includeMic && hasMic && isAppProcessForeground()
            if (!forceStartCall && isInForeground && wantMic == foregroundIncludesMic) {
                runCatching { notificationManager.notify(NOTIFICATION_ID, notification) }
                return !includeMic || foregroundIncludesMic
            }
            val fgsType = if (wantMic) {
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE or ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE
            } else {
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            }
            val ok = runCatching {
                startForeground(NOTIFICATION_ID, notification, fgsType)
                isInForeground = true
                foregroundIncludesMic = wantMic
                true
            }.onFailure {
                Log.w(TAG, "startForeground(mic=$wantMic) failed", it)
            }.getOrDefault(false)
            if (ok) return !includeMic || foregroundIncludesMic
            if (isInForeground && !forceStartCall) {
                return false
            }
            runCatching {
                startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
                isInForeground = true
                foregroundIncludesMic = false
            }.onFailure {
                Log.e(TAG, "Fallback startForeground(SPECIAL_USE) failed", it)
            }
            return false
        }
        val wantMic = includeMic && hasMic
        if (!forceStartCall && isInForeground && wantMic == foregroundIncludesMic) {
            runCatching { notificationManager.notify(NOTIFICATION_ID, notification) }
            return !includeMic || foregroundIncludesMic
        }
        return runCatching {
            startForeground(NOTIFICATION_ID, notification)
            isInForeground = true
            foregroundIncludesMic = wantMic
            !includeMic || foregroundIncludesMic
        }.onFailure {
            Log.w(TAG, "startForeground failed", it)
        }.getOrDefault(false)
    }

    private fun maybeUpdateNotification(snap: HudLiveSnapshot) {
        val total = snap.totalPacketCount.coerceAtLeast(snap.latestPackets.size)
        val voiceState = if (::voiceController.isInitialized) voiceController.currentState() else VoiceCommandController.VoiceState.IDLE
        val coreKey = "${snap.isCapturingPackets}:${snap.captureModeLabel}:${snap.targetApp.displayName}:" +
            "${snap.voiceCommandsEnabled}:$voiceState:${hasMicPermission()}:${snap.captureError != null}:${snap.rootStatus.isRootAvailable}"
        val fullKey = "$coreKey:$total"
        val now = SystemClock.elapsedRealtime()
        if (coreKey != lastNotifCoreKey || (fullKey != lastNotifStateKey && now - lastNotifUpdateMs >= 2_000L)) {
            lastNotifCoreKey = coreKey
            lastNotifStateKey = fullKey
            lastNotifUpdateMs = now
            runCatching { notificationManager.notify(NOTIFICATION_ID, buildNotification(snap)) }
        }
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.hud_notification_channel_name),
                NotificationManager.IMPORTANCE_LOW
            )
            notificationManager.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(snap: HudLiveSnapshot): Notification {
        val flags = PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        val openIntent = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), flags)
        val toggleCaptureIntent = PendingIntent.getService(
            this, 2, Intent(this, FloatingHudService::class.java).apply { action = ACTION_TOGGLE_CAPTURE }, flags
        )
        val toggleViewerIntent = PendingIntent.getService(
            this, 4, Intent(this, FloatingHudService::class.java).apply { action = ACTION_TOGGLE_PACKET_VIEWER }, flags
        )
        val stopHudIntent = PendingIntent.getService(
            this, 1, Intent(this, FloatingHudService::class.java).apply { action = ACTION_STOP }, flags
        )

        val status = when {
            snap.captureModeLabel == "RECOVERING" -> "RECOVERING"
            snap.isCapturingPackets -> "LIVE (${snap.captureModeLabel})"
            snap.captureError != null -> "ERROR"
            !snap.rootStatus.isRootAvailable && !snap.isProbingRoot -> "NO ROOT"
            else -> "IDLE"
        }
        val total = snap.totalPacketCount.coerceAtLeast(snap.latestPackets.size)
        val voiceState = if (::voiceController.isInitialized) voiceController.currentState() else VoiceCommandController.VoiceState.IDLE
        val voiceTag = when {
            !snap.voiceCommandsEnabled -> ""
            !hasMicPermission() -> " • Voice MIC?"
            voiceState == VoiceCommandController.VoiceState.LISTENING ||
                voiceState == VoiceCommandController.VoiceState.MATCHED -> " • Voice LIVE"
            else -> " • Voice ON"
        }
        val contentText = "$status • $total pkts • ${snap.targetApp.displayName}$voiceTag"

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle(getString(R.string.hud_service_title))
            .setContentText(contentText)
            .setContentIntent(openIntent)
            .addAction(0, if (snap.isCapturingPackets) "Stop" else "Play", toggleCaptureIntent)
            .addAction(0, "Packets", toggleViewerIntent)
            .addAction(0, "Close HUD", stopHudIntent)
            .setOngoing(true)
            .build()
    }

    private fun dp(value: Int): Int = OverlayWindowHelper.dp(this, value)

    companion object {
        private const val TAG = "FloatingHudService"
        private const val CHANNEL_ID = "targs_code_hud_channel"
        private const val NOTIFICATION_ID = 7001

        const val ACTION_STOP = "com.aistudio.targscodex.kqmzxr.overlay.STOP_HUD"
        const val ACTION_TOGGLE_CAPTURE = "com.aistudio.targscodex.kqmzxr.overlay.TOGGLE_CAPTURE"
        const val ACTION_STOP_CAPTURE = "com.aistudio.targscodex.kqmzxr.overlay.STOP_CAPTURE"
        const val ACTION_OPEN_PAYLOAD_WINDOW = "com.aistudio.targscodex.kqmzxr.overlay.OPEN_PAYLOAD_WINDOW"
        const val ACTION_TOGGLE_PACKET_VIEWER = "com.aistudio.targscodex.kqmzxr.overlay.TOGGLE_PACKET_VIEWER"

        const val EXTRA_OPEN_TAB = "extra_open_tab"
        const val EXTRA_REQUEST_MIC_PERMISSION = "extra_request_mic_permission"
        const val EXTRA_TARGET_PACKAGE = "extra_target_package"
        const val EXTRA_TARGET_NAME = "extra_target_name"
        const val EXTRA_TARGET_UID = "extra_target_uid"
        const val EXTRA_AUTO_START_CAPTURE = "extra_auto_start_capture"
        const val EXTRA_OPEN_DUAL_PAYLOAD = "extra_open_dual_payload"
        const val EXTRA_OPEN_PACKET_VIEWER = "extra_open_packet_viewer"
        const val EXTRA_PAYLOAD_PACKET_ID = "extra_payload_packet_id"
    }
}
