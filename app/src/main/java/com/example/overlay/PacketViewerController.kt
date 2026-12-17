package com.example.overlay

import android.content.Context
import android.content.Intent
import android.content.res.Configuration
import android.graphics.PixelFormat
import android.graphics.Typeface
import android.graphics.drawable.Drawable
import android.os.SystemClock
import android.view.Gravity
import android.view.LayoutInflater
import android.view.View
import android.view.WindowManager
import android.widget.TextView
import androidx.recyclerview.widget.LinearLayoutManager
import com.example.R
import com.example.core.DiagnosticsEngineHolder
import com.example.core.MagicCategory
import com.example.core.SyntaxHighlighter
import com.example.databinding.OverlayPacketViewerBinding
import com.example.model.CapturedPacket
import com.example.model.DirectionFilter
import com.example.model.ProtocolFilter
import com.example.overlay.OverlayWindowHelper.COLOR_AMBER
import com.example.overlay.OverlayWindowHelper.COLOR_CYAN
import com.example.overlay.OverlayWindowHelper.COLOR_GOLD
import com.example.overlay.OverlayWindowHelper.COLOR_GREEN
import com.example.overlay.OverlayWindowHelper.COLOR_RED
import com.example.overlay.OverlayWindowHelper.COLOR_TEXT_DARK
import com.example.overlay.OverlayWindowHelper.COLOR_TEXT_HINT
import com.example.overlay.OverlayWindowHelper.COLOR_TEXT_MUTED
import com.example.overlay.OverlayWindowHelper.dp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlin.math.abs

/**
 * Window 2: Independent movable, resizable, minimizable floating Packet Viewer.
 * Maintains its own local protocol/magic/search filters and queries DiagnosticsEngineHolder
 * synchronously (capped at 500 matching rows with exact match count) on filter switches.
 */
class PacketViewerController(
    private val context: Context,
    private val windowManager: WindowManager,
    private val scope: CoroutineScope,
    private val uiTypeface: Typeface,
    private val chipIdleDrawable: Drawable,
    private val chipGoldSelectedDrawable: Drawable,
    private val chipInviteSelectedDrawable: Drawable,
    private val chipInviteIdleDrawable: Drawable,
    private val onPacketTap: (CapturedPacket) -> Unit,
    private val onClearConfirmed: (includeSaved: Boolean) -> Unit,
    private val onClearAndRestart: () -> Unit,
    private val onNotice: (String, Boolean) -> Unit,
    private val onVisibilityChanged: (Boolean) -> Unit
) {
    private var binding: OverlayPacketViewerBinding? = null
    private var params: WindowManager.LayoutParams? = null
    private var adapter: HudPacketAdapter? = null
    private val protoViews = mutableMapOf<ProtocolFilter, TextView>()
    private val magicCatViews = mutableMapOf<MagicCategory?, TextView>()
    private val chipBgKeys = mutableMapOf<View, String>()
    private var dirChip: TextView? = null
    private var noEmptyChip: TextView? = null

    var isVisible: Boolean = false
        private set
    private var minimized = false
    private var widthDp = 336
    private var heightDp = 420
    private var isResizing = false

    private var protocolFilter: ProtocolFilter = ProtocolFilter.ALL
    private var directionFilter: DirectionFilter = DirectionFilter.ALL
    private var hideEmpty: Boolean = false
    private var displayLimit: Int = INITIAL_VIEWER_ROWS
    private var magicMode: Boolean = false
    private var magicCategory: MagicCategory? = null
    private var searchQuery: String = ""

    private var lastSnapshot: HudLiveSnapshot = TelemetryBus.snapshot.value
    private var lastRevision: Long = -1L
    private var lastFlushMs: Long = 0L
    private var throttleJob: Job? = null
    private var queryJob: Job? = null
    private var querySeq: Long = 0L

    private var lastAlpha: Float = -1f
    private var lastDotColor: Int = 0
    private var lastBubbleText: String = ""
    private var lastEmptyKey: String = ""

    var visiblePackets: List<CapturedPacket> = emptyList()
        private set

    fun open() {
        val snap = TelemetryBus.snapshot.value
        lastSnapshot = snap

        // Duplicate-window guard (D2)
        if (binding != null && params != null) {
            isVisible = true
            minimized = false
            applyModeVisibility()
            refreshPacketsImmediate(scrollToTop = false)
            onVisibilityChanged(true)
            return
        }

        widthDp = snap.hudSettings.viewerWidthDp.coerceIn(280, 560)
        heightDp = snap.hudSettings.viewerHeightDp.coerceIn(280, 720)

        val vb = OverlayPacketViewerBinding.inflate(LayoutInflater.from(context))
        binding = vb
        vb.viewerBubbleGlow.setCornerRadiusDp(28f)
        vb.viewerWindowGlow.setCornerRadiusDp(16f)
        vb.viewerBubbleGlow.setAnimateWhenIdle(true)
        vb.viewerWindowGlow.setAnimateWhenIdle(false)
        vb.viewerBubbleGlow.setCaptureActive(snap.isCapturingPackets)
        vb.viewerWindowGlow.setCaptureActive(snap.isCapturingPackets)

        val bounds = OverlayWindowHelper.computeOverlayBounds(context, windowManager)
        val maxW = (bounds.usableW - dp(context, 12)).coerceAtLeast(dp(context, 240))
        val maxH = (bounds.usableH - dp(context, 20)).coerceAtLeast(dp(context, 240))
        val wPx = dp(context, widthDp).coerceIn(dp(context, 280).coerceAtMost(maxW), maxW)
        val hPx = dp(context, heightDp).coerceIn(dp(context, 280).coerceAtMost(maxH), maxH)

        val vParams = WindowManager.LayoutParams(
            wPx,
            hPx,
            OverlayWindowHelper.overlayWindowType(),
            OverlayWindowHelper.overlayWindowFlags(),
            PixelFormat.TRANSLUCENT
        ).apply {
            gravity = Gravity.TOP or Gravity.START
            x = (bounds.maxX - wPx - dp(context, 10)).coerceAtLeast(bounds.minX)
            y = (bounds.minY + dp(context, 72))
                .coerceIn(bounds.minY, (bounds.maxY - hPx).coerceAtLeast(bounds.minY))
            OverlayWindowHelper.applyCutoutMode(this)
        }
        params = vParams
        lastAlpha = snap.hudSettings.opacity.coerceIn(0.55f, 1.0f)
        vb.viewerRootContainer.alpha = lastAlpha
        lastDotColor = 0
        lastBubbleText = ""
        lastEmptyKey = ""

        // Protocol, direction, and size filter chips
        protoViews.clear()
        chipBgKeys.clear()
        ProtocolFilter.entries.forEach { proto ->
            val tv = OverlayWindowHelper.createHudChip(context, uiTypeface, proto.label) {
                protocolFilter = proto
                displayLimit = INITIAL_VIEWER_ROWS
                updateFilterChipStyles()
                refreshPacketsImmediate(scrollToTop = true)
            }
            protoViews[proto] = tv
            vb.viewerProtoBar.addView(tv)
        }
        val dChip = OverlayWindowHelper.createHudChip(context, uiTypeface, directionFilter.label) {
            directionFilter = when (directionFilter) {
                DirectionFilter.ALL -> DirectionFilter.IN
                DirectionFilter.IN -> DirectionFilter.OUT
                DirectionFilter.OUT -> DirectionFilter.ALL
            }
            displayLimit = INITIAL_VIEWER_ROWS
            updateFilterChipStyles()
            refreshPacketsImmediate(scrollToTop = true)
        }
        dirChip = dChip
        vb.viewerProtoBar.addView(dChip)

        val neChip = OverlayWindowHelper.createHudChip(context, uiTypeface, "NO 0B") {
            hideEmpty = !hideEmpty
            displayLimit = INITIAL_VIEWER_ROWS
            updateFilterChipStyles()
            refreshPacketsImmediate(scrollToTop = true)
        }
        noEmptyChip = neChip
        vb.viewerProtoBar.addView(neChip)

        // Magic category chips
        magicCatViews.clear()
        val allMagic = OverlayWindowHelper.createHudChip(context, uiTypeface, "ALL MAGIC") {
            magicCategory = null
            displayLimit = INITIAL_VIEWER_ROWS
            updateFilterChipStyles()
            refreshPacketsImmediate(scrollToTop = true)
        }
        magicCatViews[null] = allMagic
        vb.viewerMagicCatBar.addView(allMagic)

        MagicCategory.DISPLAY_ORDER.forEach { cat ->
            val tv = OverlayWindowHelper.createHudChip(context, uiTypeface, cat.label) {
                magicCategory = cat
                displayLimit = INITIAL_VIEWER_ROWS
                updateFilterChipStyles()
                refreshPacketsImmediate(scrollToTop = true)
            }
            magicCatViews[cat] = tv
            vb.viewerMagicCatBar.addView(tv)
        }

        // RecyclerView setup (DiffUtil + stable IDs + no change animator)
        val pktAdapter = HudPacketAdapter(
            onRowTap = onPacketTap,
            onOpenPayloadTap = onPacketTap,
            onStarTap = { pkt ->
                TelemetryBus.sendCommand(HudCommand.ToggleStarPacket(pkt.id))
            }
        )
        adapter = pktAdapter
        vb.viewerRecyclerView.layoutManager = LinearLayoutManager(context)
        vb.viewerRecyclerView.itemAnimator = null
        vb.viewerRecyclerView.setHasFixedSize(true)
        vb.viewerRecyclerView.adapter = pktAdapter

        // Header drag + minimize/close
        OverlayWindowHelper.attachDragTouchListener(
            context = context,
            windowManager = windowManager,
            handle = vb.viewerHeaderBar,
            container = vb.viewerRootContainer,
            params = vParams,
            onDoubleTap = {
                minimized = !minimized
                applyModeVisibility()
            }
        )
        OverlayWindowHelper.attachDragTouchListener(
            context = context,
            windowManager = windowManager,
            handle = vb.viewerBubbleContainer,
            container = vb.viewerRootContainer,
            params = vParams,
            onSingleTap = {
                minimized = false
                applyModeVisibility()
                refreshPacketsImmediate(scrollToTop = false)
            }
        )

        vb.btnViewerMin.setOnClickListener {
            minimized = true
            applyModeVisibility()
        }
        vb.btnViewerClose.setOnClickListener { close() }

        // Search via translucent IME activity (keeps FLAG_NOT_FOCUSABLE)
        vb.viewerSearchTrigger.setOnClickListener {
            val promptIntent = Intent(context, HudTextPromptActivity::class.java).apply {
                putExtra(HudTextPromptActivity.EXTRA_INITIAL_QUERY, searchQuery)
                putExtra(HudTextPromptActivity.EXTRA_TARGET_SCOPE, HudTextPromptActivity.SCOPE_VIEWER)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            }
            runCatching { context.startActivity(promptIntent) }
        }
        vb.btnViewerClearSearch.setOnClickListener {
            updateSearchQuery("")
        }

        // Action buttons
        vb.btnViewerMagic.setOnClickListener {
            magicMode = !magicMode
            displayLimit = INITIAL_VIEWER_ROWS
            updateFilterChipStyles()
            refreshPacketsImmediate(scrollToTop = true)
            onNotice(if (magicMode) "Viewer Magic filter ON" else "Viewer Magic filter OFF", false)
        }
        vb.btnViewerClearAll.setOnClickListener {
            val showing = vb.viewerClearConfirmCard.visibility == View.VISIBLE
            vb.viewerClearConfirmCard.visibility = if (showing) View.GONE else View.VISIBLE
        }
        vb.btnConfirmClearLive.setOnClickListener {
            vb.viewerClearConfirmCard.visibility = View.GONE
            onClearConfirmed(false)
        }
        vb.btnConfirmClearAllSaved.setOnClickListener {
            vb.viewerClearConfirmCard.visibility = View.GONE
            onClearConfirmed(true)
        }
        vb.btnCancelClear.setOnClickListener {
            vb.viewerClearConfirmCard.visibility = View.GONE
        }
        vb.btnViewerClearRestart.setOnClickListener {
            vb.viewerClearConfirmCard.visibility = View.GONE
            onClearAndRestart()
        }
        vb.btnViewerExport.setOnClickListener {
            TelemetryBus.sendCommand(HudCommand.QuickExportSession)
            onNotice("Exporting encrypted .tgcx vault...", false)
        }
        vb.btnViewerResetFilter.setOnClickListener {
            resetFilters()
        }
        vb.btnViewerShowMore.setOnClickListener {
            displayLimit = (displayLimit + PAGE_STEP_ROWS).coerceAtMost(MAX_PAGINATED_ROWS)
            refreshPacketsImmediate(scrollToTop = false)
        }

        OverlayWindowHelper.attachResizeListener(
            context = context,
            windowManager = windowManager,
            handle = vb.viewerResizeHandle,
            container = vb.viewerRootContainer,
            params = vParams,
            minWidthDp = 280,
            minHeightDp = 280,
            maxWidthDpCap = 560,
            maxHeightDpCap = 720,
            onResizingChanged = { isResizing = it },
            onResizeCommitted = { w, h ->
                widthDp = w
                heightDp = h
                val cur = TelemetryBus.snapshot.value.hudSettings
                TelemetryBus.publishSnapshot { it.copy(hudSettings = it.hudSettings.copy(viewerWidthDp = w, viewerHeightDp = h)) }
                TelemetryBus.sendCommand(
                    HudCommand.UpdateHudSettings(cur.copy(viewerWidthDp = w, viewerHeightDp = h))
                )
            }
        )

        minimized = false
        vb.viewerBubbleContainer.visibility = View.GONE
        vb.viewerExpandedContainer.visibility = View.VISIBLE
        vb.viewerClearConfirmCard.visibility = View.GONE
        updateBubbleHeader(vb, snap, resizeIfMinimized = false)
        updateFilterChipStyles()
        updateSearchLabel()

        val added = runCatching {
            windowManager.addView(vb.viewerRootContainer, vParams)
            true
        }.getOrDefault(false)

        if (added) {
            isVisible = true
            refreshPacketsImmediate(scrollToTop = false)
            onVisibilityChanged(true)
        } else {
            binding = null
            params = null
            adapter = null
            protoViews.clear()
            magicCatViews.clear()
            chipBgKeys.clear()
            dirChip = null
            noEmptyChip = null
        }
    }

    fun updateSearchQuery(query: String) {
        searchQuery = query.trim()
        displayLimit = INITIAL_VIEWER_ROWS
        updateSearchLabel()
        if (isVisible) refreshPacketsImmediate(scrollToTop = true)
    }

    fun resetFilters() {
        protocolFilter = ProtocolFilter.ALL
        directionFilter = DirectionFilter.ALL
        hideEmpty = false
        displayLimit = INITIAL_VIEWER_ROWS
        magicMode = false
        magicCategory = null
        searchQuery = ""
        updateFilterChipStyles()
        updateSearchLabel()
        if (isVisible) refreshPacketsImmediate(scrollToTop = true)
    }

    fun onSnapshot(snap: HudLiveSnapshot) {
        lastSnapshot = snap
        val vb = binding ?: return
        setAlpha(snap.hudSettings.opacity)
        vb.viewerBubbleGlow.setCaptureActive(snap.isCapturingPackets)
        vb.viewerWindowGlow.setCaptureActive(snap.isCapturingPackets)

        updateBubbleHeader(vb, snap, resizeIfMinimized = minimized)

        if (minimized) return

        OverlayWindowHelper.setTextIfChanged(
            vb.tvViewerHint,
            "M:${snap.magicPacketCount} R:${snap.reassembledCount} D:${snap.otherUidDroppedCount} • TAP INSPECT"
        )

        val revChanged = snap.packetRevision != lastRevision
        if (revChanged) {
            lastRevision = snap.packetRevision
            scheduleThrottledRefresh()
        } else if (visiblePackets.isEmpty()) {
            renderEmptyState(vb, snap, snap.totalPacketCount.coerceAtLeast(snap.latestPackets.size))
        }
    }

    private fun updateBubbleHeader(
        vb: OverlayPacketViewerBinding,
        snap: HudLiveSnapshot,
        resizeIfMinimized: Boolean
    ) {
        val isRecovering = snap.captureModeLabel == "RECOVERING"
        val dotColor = when {
            snap.captureError != null && !snap.isCapturingPackets -> COLOR_RED
            isRecovering -> COLOR_AMBER
            snap.isCapturingPackets -> COLOR_GREEN
            else -> COLOR_CYAN
        }
        if (dotColor != lastDotColor) {
            lastDotColor = dotColor
            vb.viewerBubbleDot.background = OverlayWindowHelper.makeDotDrawable(dotColor)
        }
        val title = when {
            isRecovering -> "RTRY • ${snap.totalPacketCount}p"
            snap.isCapturingPackets -> "LIVE • ${snap.totalPacketCount}p"
            else -> "PKTS • ${snap.totalPacketCount}"
        }
        if (title != lastBubbleText) {
            lastBubbleText = title
            vb.viewerBubbleTitle.text = title
            if (resizeIfMinimized) {
                recalculateBounds(forceUpdate = false)
            }
        }
    }

    fun refreshPacketsImmediate(scrollToTop: Boolean) {
        if (binding == null || adapter == null) return
        throttleJob?.cancel()
        queryJob?.cancel()
        lastFlushMs = SystemClock.elapsedRealtime()
        val snap = lastSnapshot
        lastRevision = snap.packetRevision

        val holder = DiagnosticsEngineHolder.getInstance(context.applicationContext)
        val proto = protocolFilter
        val dir = directionFilter
        val noEmpty = hideEmpty
        val limit = displayLimit
        val magic = magicMode
        val cat = magicCategory
        val query = searchQuery
        val hasFilter = hasActiveFilter()
        val seq = ++querySeq

        if (holder.packetRingBuffer.size() > ASYNC_QUERY_THRESHOLD) {
            queryJob = scope.launch {
                val (items, totalMatched) = withContext(Dispatchers.Default) {
                    holder.queryBufferedPackets(
                        protocol = proto,
                        magicMode = magic,
                        magicCategory = cat,
                        searchQuery = query,
                        limit = limit,
                        directionFilter = dir,
                        hideEmptyPayloads = noEmpty
                    )
                }
                if (seq == querySeq) {
                    applyQueryResult(items, totalMatched, hasFilter, snap, scrollToTop)
                }
            }
        } else {
            val (items, totalMatched) = holder.queryBufferedPackets(
                protocol = proto,
                magicMode = magic,
                magicCategory = cat,
                searchQuery = query,
                limit = limit,
                directionFilter = dir,
                hideEmptyPayloads = noEmpty
            )
            applyQueryResult(items, totalMatched, hasFilter, snap, scrollToTop)
        }
    }

    private fun applyQueryResult(
        items: List<CapturedPacket>,
        totalMatched: Int,
        hasFilter: Boolean,
        snap: HudLiveSnapshot,
        scrollToTop: Boolean
    ) {
        val vb = binding ?: return
        val pktAdapter = adapter ?: return
        visiblePackets = items
        val totalBuffered = snap.totalPacketCount.coerceAtLeast(totalMatched)

        val livePrefix = when {
            snap.captureModeLabel == "RECOVERING" -> "RETRY • "
            snap.isCapturingPackets && magicMode -> "LIVE • "
            else -> ""
        }
        val countText = when {
            totalMatched > items.size -> "$livePrefix${items.size} of $totalMatched ($totalBuffered)"
            magicMode -> "${livePrefix}MAGIC:ON ($totalMatched/$totalBuffered)"
            hasFilter -> "$livePrefix$totalMatched match / $totalBuffered total"
            else -> "$totalBuffered captured"
        }
        OverlayWindowHelper.setTextIfChanged(vb.tvViewerCount, countText)
        OverlayWindowHelper.setTextIfChanged(
            vb.tvViewerHint,
            "M:${snap.magicPacketCount} R:${snap.reassembledCount} D:${snap.otherUidDroppedCount} • TAP INSPECT"
        )
        if (totalMatched > items.size && items.size < MAX_PAGINATED_ROWS) {
            OverlayWindowHelper.setTextIfChanged(vb.btnViewerShowMore, "SHOW MORE (${items.size}/$totalMatched)")
            if (vb.btnViewerShowMore.visibility != View.VISIBLE) vb.btnViewerShowMore.visibility = View.VISIBLE
        } else if (vb.btnViewerShowMore.visibility != View.GONE) {
            vb.btnViewerShowMore.visibility = View.GONE
        }

        if (items.isEmpty()) {
            if (pktAdapter.itemCount > 0) pktAdapter.submitList(emptyList())
            if (vb.viewerRecyclerView.visibility != View.GONE) vb.viewerRecyclerView.visibility = View.GONE
            if (vb.viewerEmptyState.visibility != View.VISIBLE) vb.viewerEmptyState.visibility = View.VISIBLE
            renderEmptyState(vb, snap, totalBuffered)
        } else {
            lastEmptyKey = ""
            if (vb.viewerEmptyState.visibility != View.GONE) vb.viewerEmptyState.visibility = View.GONE
            if (vb.viewerRecyclerView.visibility != View.VISIBLE) vb.viewerRecyclerView.visibility = View.VISIBLE
            if (scrollToTop) {
                pktAdapter.submitList(items) {
                    binding?.viewerRecyclerView?.scrollToPosition(0)
                }
            } else {
                pktAdapter.submitList(items)
            }
        }
    }

    fun setAlpha(alpha: Float) {
        val clamped = alpha.coerceIn(0.55f, 1.0f)
        if (abs(clamped - lastAlpha) < 0.005f) return
        lastAlpha = clamped
        binding?.viewerRootContainer?.alpha = clamped
    }

    fun recalculateBounds(
        orientation: Int = context.resources.configuration.orientation,
        forceUpdate: Boolean = true
    ) {
        val vb = binding ?: return
        val vParams = params ?: return
        val container = vb.viewerRootContainer
        if (!container.isAttachedToWindow || isResizing) return
        OverlayWindowHelper.cancelPendingSnap(container)

        val prevW = vParams.width
        val prevH = vParams.height
        val prevX = vParams.x
        val prevY = vParams.y
        val bounds = OverlayWindowHelper.computeOverlayBounds(context, windowManager)
        val isLandscape = orientation == Configuration.ORIENTATION_LANDSCAPE

        if (minimized) {
            OverlayWindowHelper.measureAndApplyExactBubbleSize(
                context = context,
                bubbleContainer = vb.viewerBubbleContainer,
                bubbleContent = vb.viewerBubbleContent,
                params = vParams,
                bounds = bounds,
                minWidthDp = 136,
                maxWidthDp = 216,
                heightDp = 48
            )
        } else {
            val maxW = (if (isLandscape) (bounds.usableW * 0.62f).toInt() else (bounds.usableW - dp(context, 12)))
                .coerceAtLeast(dp(context, 240))
            val maxH = (bounds.usableH - dp(context, 20)).coerceAtLeast(dp(context, 240))
            val minW = dp(context, 280).coerceAtMost(maxW)
            val minH = dp(context, 280).coerceAtMost(maxH)
            vParams.width = dp(context, widthDp).coerceIn(minW, maxW)
            vParams.height = dp(context, heightDp).coerceIn(minH, maxH)
        }
        OverlayWindowHelper.clampPosition(vParams, container, bounds, dp(context, 136), dp(context, 48))

        val changed = abs(vParams.width - prevW) >= 2 ||
            vParams.height != prevH ||
            vParams.x != prevX ||
            vParams.y != prevY
        if (forceUpdate || changed) {
            OverlayWindowHelper.safeUpdateLayout(windowManager, container, vParams)
            if (!minimized && (vParams.width != prevW || vParams.height != prevH)) {
                vb.viewerExpandedContainer.requestLayout()
            }
        } else {
            vParams.width = prevW
            vParams.height = prevH
            vParams.x = prevX
            vParams.y = prevY
        }
    }

    fun close() {
        throttleJob?.cancel()
        queryJob?.cancel()
        querySeq++
        OverlayWindowHelper.safeRemoveView(windowManager, binding?.viewerRootContainer)
        binding = null
        params = null
        adapter = null
        protoViews.clear()
        magicCatViews.clear()
        chipBgKeys.clear()
        dirChip = null
        noEmptyChip = null
        val wasVisible = isVisible
        isVisible = false
        minimized = false
        isResizing = false
        lastRevision = -1L
        lastAlpha = -1f
        lastDotColor = 0
        lastBubbleText = ""
        lastEmptyKey = ""
        if (wasVisible) onVisibilityChanged(false)
    }

    private fun scheduleThrottledRefresh() {
        val now = SystemClock.elapsedRealtime()
        val elapsed = now - lastFlushMs
        if (elapsed >= LIVE_THROTTLE_MS) {
            refreshPacketsImmediate(scrollToTop = false)
        } else {
            throttleJob?.cancel()
            throttleJob = scope.launch {
                delay((LIVE_THROTTLE_MS - elapsed).coerceAtLeast(32L))
                refreshPacketsImmediate(scrollToTop = false)
            }
        }
    }

    private fun applyModeVisibility() {
        val vb = binding ?: return
        if (minimized) {
            updateBubbleHeader(vb, lastSnapshot, resizeIfMinimized = false)
            vb.viewerExpandedContainer.visibility = View.GONE
            vb.viewerClearConfirmCard.visibility = View.GONE
            vb.viewerBubbleContainer.visibility = View.VISIBLE
        } else {
            vb.viewerBubbleContainer.visibility = View.GONE
            vb.viewerExpandedContainer.visibility = View.VISIBLE
        }
        recalculateBounds(forceUpdate = true)
    }

    private fun updateSearchLabel() {
        val vb = binding ?: return
        if (searchQuery.isEmpty()) {
            vb.viewerSearchTrigger.text = "Search IP, host, cmd, hex..."
            vb.viewerSearchTrigger.setTextColor(COLOR_TEXT_MUTED)
            vb.btnViewerClearSearch.visibility = View.GONE
        } else {
            vb.viewerSearchTrigger.text = "Filter: $searchQuery"
            vb.viewerSearchTrigger.setTextColor(COLOR_GOLD)
            vb.btnViewerClearSearch.visibility = View.VISIBLE
        }
    }

    private fun setChipBackgroundCached(view: View, key: String, template: Drawable) {
        if (chipBgKeys[view] == key) return
        chipBgKeys[view] = key
        view.background = OverlayWindowHelper.cloneDrawable(template)
    }

    private fun updateFilterChipStyles() {
        val vb = binding ?: return
        protoViews.forEach { (proto, view) ->
            val selected = proto == protocolFilter
            view.setTextColor(if (selected) COLOR_TEXT_DARK else COLOR_TEXT_HINT)
            setChipBackgroundCached(
                view,
                if (selected) "gold" else "idle",
                if (selected) chipGoldSelectedDrawable else chipIdleDrawable
            )
        }
        dirChip?.let { view ->
            val active = directionFilter != DirectionFilter.ALL
            OverlayWindowHelper.setTextIfChanged(view, directionFilter.label)
            view.setTextColor(if (active) COLOR_TEXT_DARK else COLOR_TEXT_HINT)
            setChipBackgroundCached(
                view,
                if (active) "gold" else "idle",
                if (active) chipGoldSelectedDrawable else chipIdleDrawable
            )
        }
        noEmptyChip?.let { view ->
            view.setTextColor(if (hideEmpty) COLOR_TEXT_DARK else COLOR_TEXT_HINT)
            setChipBackgroundCached(
                view,
                if (hideEmpty) "gold" else "idle",
                if (hideEmpty) chipGoldSelectedDrawable else chipIdleDrawable
            )
        }
        vb.btnViewerMagic.text = if (magicMode) "MAGIC:ON" else "MAGIC"
        vb.btnViewerMagic.setBackgroundResource(
            if (magicMode) R.drawable.bg_hud_btn_cyan else R.drawable.bg_hud_btn_dark
        )
        vb.btnViewerMagic.setTextColor(if (magicMode) COLOR_CYAN else COLOR_TEXT_HINT)
        vb.viewerMagicCatScroll.visibility = if (magicMode) View.VISIBLE else View.GONE

        magicCatViews.forEach { (cat, view) ->
            val selected = cat == magicCategory
            val isInvite = cat == MagicCategory.INVITE
            val accentColor = if (cat != null) SyntaxHighlighter.magicCategoryColorInt(cat) else COLOR_GOLD
            view.setTextColor(
                when {
                    selected -> COLOR_TEXT_DARK
                    else -> accentColor
                }
            )
            val (bgKey, template) = when {
                selected && isInvite -> "inv_sel" to chipInviteSelectedDrawable
                selected -> "gold" to chipGoldSelectedDrawable
                isInvite -> "inv_idle" to chipInviteIdleDrawable
                else -> "idle" to chipIdleDrawable
            }
            setChipBackgroundCached(view, bgKey, template)
        }
    }

    private fun hasActiveFilter(): Boolean =
        protocolFilter != ProtocolFilter.ALL ||
            directionFilter != DirectionFilter.ALL ||
            hideEmpty ||
            magicMode ||
            searchQuery.isNotEmpty()

    private fun renderEmptyState(vb: OverlayPacketViewerBinding, snap: HudLiveSnapshot, totalBuffered: Int) {
        val hasFilter = hasActiveFilter()
        val emptyKey = "${snap.captureError}:${snap.isCapturingPackets}:${snap.captureModeLabel}:" +
            "${snap.rootStatus.isRootAvailable}:${snap.isProbingRoot}:${snap.targetApp.displayName}:" +
            "$totalBuffered:$hasFilter:$protocolFilter:$directionFilter:$hideEmpty:$magicMode:$magicCategory"
        if (emptyKey == lastEmptyKey) return
        lastEmptyKey = emptyKey
        val magicTag = if (magicMode) " • MAGIC:${magicCategory?.label ?: "ALL"}" else ""
        when {
            snap.captureError != null && !snap.isCapturingPackets -> {
                vb.tvViewerEmptyTitle.text = "CAPTURE ERROR"
                vb.tvViewerEmptyTitle.setTextColor(COLOR_RED)
                vb.tvViewerEmptyDetail.text = snap.captureError
                vb.btnViewerResetFilter.visibility = View.GONE
            }
            snap.captureModeLabel == "RECOVERING" -> {
                vb.tvViewerEmptyTitle.text = "RECOVERING CAPTURE..."
                vb.tvViewerEmptyTitle.setTextColor(COLOR_AMBER)
                vb.tvViewerEmptyDetail.text = "Reconnecting tcpdump stream — buffered packets kept safe."
                vb.btnViewerResetFilter.visibility = View.GONE
            }
            totalBuffered > 0 && hasFilter && snap.isCapturingPackets -> {
                vb.tvViewerEmptyTitle.text = "LISTENING • 0 MATCH"
                vb.tvViewerEmptyTitle.setTextColor(COLOR_GREEN)
                vb.tvViewerEmptyDetail.text =
                    "$totalBuffered buffered packets hidden by ${protocolFilter.label}$magicTag — capture is still running."
                vb.btnViewerResetFilter.visibility = View.VISIBLE
            }
            totalBuffered > 0 && hasFilter -> {
                vb.tvViewerEmptyTitle.text = "NO MATCHING PACKETS"
                vb.tvViewerEmptyTitle.setTextColor(COLOR_CYAN)
                vb.tvViewerEmptyDetail.text =
                    "$totalBuffered buffered packets are hidden by ${protocolFilter.label}$magicTag."
                vb.btnViewerResetFilter.visibility = View.VISIBLE
            }
            snap.isCapturingPackets -> {
                vb.tvViewerEmptyTitle.text = if (magicMode) {
                    "LISTENING • MAGIC:ON (0 MATCH)"
                } else {
                    "LISTENING (${snap.captureModeLabel})"
                }
                vb.tvViewerEmptyTitle.setTextColor(COLOR_GREEN)
                vb.tvViewerEmptyDetail.text = if (magicMode) {
                    "Capture is active for ${snap.targetApp.displayName}. Waiting for matching${magicTag.ifEmpty { " MAGIC" }} packets..."
                } else {
                    "Waiting for strict UID traffic from ${snap.targetApp.displayName}..."
                }
                vb.btnViewerResetFilter.visibility = if (hasFilter) View.VISIBLE else View.GONE
            }
            !snap.rootStatus.isRootAvailable && !snap.isProbingRoot -> {
                vb.tvViewerEmptyTitle.text = "ROOT NOT GRANTED"
                vb.tvViewerEmptyTitle.setTextColor(COLOR_RED)
                vb.tvViewerEmptyDetail.text = "Grant root in KernelSU/Magisk from the Control window."
                vb.btnViewerResetFilter.visibility = View.GONE
            }
            else -> {
                vb.tvViewerEmptyTitle.text = "NO PACKETS YET"
                vb.tvViewerEmptyTitle.setTextColor(COLOR_CYAN)
                vb.tvViewerEmptyDetail.text =
                    "Press PLAY in the Control window to capture ${snap.targetApp.displayName}."
                vb.btnViewerResetFilter.visibility = if (hasFilter) View.VISIBLE else View.GONE
            }
        }
    }

    companion object {
        private const val INITIAL_VIEWER_ROWS = 1_000
        private const val PAGE_STEP_ROWS = 1_000
        private const val MAX_PAGINATED_ROWS = 50_000
        private const val LIVE_THROTTLE_MS = 220L
        private const val ASYNC_QUERY_THRESHOLD = 400
    }
}
