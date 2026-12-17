package com.example.overlay

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.res.Configuration
import android.graphics.Color
import android.graphics.PixelFormat
import android.graphics.Typeface
import android.graphics.drawable.Drawable
import android.graphics.drawable.GradientDrawable
import android.graphics.text.LineBreaker
import android.os.Build
import android.text.Layout
import android.text.TextUtils
import android.util.TypedValue
import android.view.Gravity
import android.view.LayoutInflater
import android.view.View
import android.view.WindowManager
import android.widget.LinearLayout
import android.widget.TextView
import com.example.core.DiagnosticsEngineHolder
import com.example.core.DnsTlsParser
import com.example.core.FieldValueKind
import com.example.core.MagicPacketDecodeResult
import com.example.core.MuxDecoderEngine
import com.example.core.PacketCaptureManager
import com.example.core.ProtoWireDecoder
import com.example.core.SectionAccent
import com.example.core.StructuredField
import com.example.core.StructuredPacketFormatter
import com.example.core.StructuredPacketReport
import com.example.core.SyntaxHighlighter
import com.example.databinding.OverlayPayloadWindowBinding
import com.example.model.CapturedPacket
import com.example.model.PayloadInspectorTab
import com.example.overlay.OverlayWindowHelper.COLOR_CHIP_IDLE_BG
import com.example.overlay.OverlayWindowHelper.COLOR_CYAN
import com.example.overlay.OverlayWindowHelper.COLOR_GOLD
import com.example.overlay.OverlayWindowHelper.COLOR_OUTLINE
import com.example.overlay.OverlayWindowHelper.COLOR_TEXT_DARK
import com.example.overlay.OverlayWindowHelper.COLOR_TEXT_MUTED
import com.example.overlay.OverlayWindowHelper.dp
import com.example.ui.components.buildMultiDecodedText
import com.example.ui.components.formatOffsetHexAsciiDump
import kotlin.math.abs

/**
 * Window 3: Independent movable, resizable, minimizable floating Payload Inspector window.
 * Uses shared SyntaxHighlighter for semantic JSON, Hex, Multi, Decoder, and Meta highlighting.
 */
class PayloadWindowController(
    private val context: Context,
    private val windowManager: WindowManager,
    private val uiTypeface: Typeface,
    private val chipIdleDrawable: Drawable,
    private val chipGoldSelectedDrawable: Drawable,
    private val getPacketList: () -> List<CapturedPacket>,
    private val onNotice: (String, Boolean) -> Unit,
    private val onVisibilityChanged: (Boolean) -> Unit
) {
    private var binding: OverlayPayloadWindowBinding? = null
    private var params: WindowManager.LayoutParams? = null
    private val tabViews = mutableMapOf<PayloadInspectorTab, TextView>()

    var isVisible: Boolean = false
        private set
    private var minimized = false
    private var widthDp = 324
    private var heightDp = 380
    private var isResizing = false
    private var activeTab: PayloadInspectorTab = PayloadInspectorTab.STRUCTURED
    private var inspectedPacket: CapturedPacket? = null
    private var cachedDecode: Triple<Long, Int, MagicPacketDecodeResult>? = null
    private var cachedReport: Triple<Long, Int, StructuredPacketReport>? = null
    private var cachedHighlighted: Pair<String, CharSequence>? = null
    private var rawHexExpandedForPacketId: Long = -1L
    private var collapseStatePacketId: Long = -1L
    private val collapsedSectionTitles = mutableSetOf<String>()
    private var lastJsonText: String = "{}"
    private var captureActive: Boolean = false
    private var lastAlpha: Float = -1f
    private var lastBubbleTitle: String = ""
    private var lastStyledTab: PayloadInspectorTab? = null
    private var lastRenderedBodyKey: String = ""
    private var decodeVersion: Long = 0L
    private var cachedDecodeVersion: Long = -1L
    private var showFullHexForPacketId: Long = -1L
    private var extraCopyLabel: String = ""
    private var extraCopyText: String = ""

    fun open(packet: CapturedPacket?) {
        inspectedPacket = packet
            ?: inspectedPacket
            ?: getPacketList().firstOrNull()
            ?: TelemetryBus.snapshot.value.latestPackets.firstOrNull()

        // Duplicate-window guard (D2)
        if (binding != null && params != null) {
            isVisible = true
            val wasMinimized = minimized
            minimized = false
            if (wasMinimized) {
                lastRenderedBodyKey = ""
                applyModeVisibility()
            }
            refreshUi()
            onVisibilityChanged(true)
            return
        }

        val pb = OverlayPayloadWindowBinding.inflate(LayoutInflater.from(context))
        binding = pb
        pb.payloadBubbleGlow.setCornerRadiusDp(28f)
        pb.payloadWindowGlow.setCornerRadiusDp(16f)
        pb.payloadBubbleGlow.setAnimateWhenIdle(true)
        pb.payloadWindowGlow.setAnimateWhenIdle(false)
        pb.payloadBubbleGlow.setCaptureActive(captureActive)
        pb.payloadWindowGlow.setCaptureActive(captureActive)

        val bounds = OverlayWindowHelper.computeOverlayBounds(context, windowManager)
        val maxW = (bounds.usableW - dp(context, 16)).coerceAtLeast(dp(context, 240))
        val maxH = (bounds.usableH - dp(context, 24)).coerceAtLeast(dp(context, 240))
        val wPx = dp(context, widthDp).coerceIn(dp(context, 260).coerceAtMost(maxW), maxW)
        val hPx = dp(context, heightDp).coerceIn(dp(context, 260).coerceAtMost(maxH), maxH)

        val pParams = WindowManager.LayoutParams(
            wPx,
            hPx,
            OverlayWindowHelper.overlayWindowType(),
            OverlayWindowHelper.overlayWindowFlags(),
            PixelFormat.TRANSLUCENT
        ).apply {
            gravity = Gravity.TOP or Gravity.START
            x = (bounds.minX + (bounds.usableW - wPx) / 2)
                .coerceIn(bounds.minX, (bounds.maxX - wPx).coerceAtLeast(bounds.minX))
            y = (bounds.minY + (bounds.usableH - hPx) / 2)
                .coerceIn(bounds.minY, (bounds.maxY - hPx).coerceAtLeast(bounds.minY))
            OverlayWindowHelper.applyCutoutMode(this)
        }
        params = pParams
        lastAlpha = TelemetryBus.snapshot.value.hudSettings.opacity.coerceIn(0.55f, 1.0f)
        pb.payloadRootContainer.alpha = lastAlpha
        lastBubbleTitle = ""
        lastStyledTab = null
        lastRenderedBodyKey = ""

        tabViews.clear()
        PayloadInspectorTab.entries.forEach { tab ->
            val tv = OverlayWindowHelper.createHudChip(context, uiTypeface, tab.label) {
                if (activeTab != tab) {
                    activeTab = tab
                    refreshUi()
                }
            }
            tabViews[tab] = tv
            pb.payloadTabBar.addView(tv)
        }

        OverlayWindowHelper.attachDragTouchListener(
            context = context,
            windowManager = windowManager,
            handle = pb.payloadHeaderBar,
            container = pb.payloadRootContainer,
            params = pParams,
            onDoubleTap = {
                minimized = !minimized
                applyModeVisibility()
                if (!minimized) refreshUi()
            }
        )
        OverlayWindowHelper.attachDragTouchListener(
            context = context,
            windowManager = windowManager,
            handle = pb.payloadBubbleContainer,
            container = pb.payloadRootContainer,
            params = pParams,
            onSingleTap = {
                minimized = false
                applyModeVisibility()
                refreshUi()
            }
        )

        pb.payloadBubbleOpenBtn.setOnClickListener {
            minimized = false
            applyModeVisibility()
            refreshUi()
        }
        pb.payloadBubbleCloseBtn.setOnClickListener { close() }
        pb.btnPayloadMin.setOnClickListener {
            minimized = true
            applyModeVisibility()
        }
        pb.btnPayloadClose.setOnClickListener { close() }
        pb.btnPrevPacket.setOnClickListener { stepPacket(-1) }
        pb.btnNextPacket.setOnClickListener { stepPacket(+1) }

        pb.btnPayloadCopyStructured.setOnClickListener {
            val pkt = inspectedPacket
            if (pkt != null) {
                val report = getOrBuildReport(pkt, getOrDecodePacket(pkt))
                copyToClipboard("Structured Packet", report.plainTextSummary)
                onNotice("Copied structured decode", false)
            } else {
                onNotice("No packet selected", false)
            }
        }
        pb.btnPayloadCopyHex.setOnClickListener {
            inspectedPacket?.let { pkt ->
                copyToClipboard("Payload Hex", MuxDecoderEngine.toHex(pkt.rawBytes))
                onNotice("Copied ${pkt.rawBytes.size}B hex", false)
            }
        }
        pb.btnPayloadCopyJson.setOnClickListener {
            copyToClipboard("Packet JSON", lastJsonText)
            onNotice("Copied decoded JSON", false)
        }
        pb.btnPayloadCopyExtra.setOnClickListener {
            if (extraCopyText.isNotEmpty()) {
                copyToClipboard(extraCopyLabel.ifEmpty { "Payload" }, extraCopyText)
                onNotice("Copied $extraCopyLabel", false)
            }
        }
        pb.btnPayloadFullHex.setOnClickListener {
            val pkt = inspectedPacket ?: return@setOnClickListener
            showFullHexForPacketId = if (showFullHexForPacketId == pkt.id) -1L else pkt.id
            cachedHighlighted = null
            lastRenderedBodyKey = ""
            refreshUi()
        }
        pb.btnPayloadCopyIp.setOnClickListener {
            inspectedPacket?.let { pkt ->
                copyToClipboard("Endpoint", "${pkt.remoteIp}:${pkt.remotePort}")
                onNotice("Copied ${pkt.remoteIp}:${pkt.remotePort}", false)
            }
        }
        pb.btnPayloadBlockIp.setOnClickListener {
            inspectedPacket?.let { pkt ->
                TelemetryBus.sendCommand(HudCommand.BlockIpOrHost(pkt.remoteIp))
                onNotice("Blocked ${pkt.remoteIp}", true)
            }
        }
        pb.btnPayloadSaveVault.setOnClickListener {
            TelemetryBus.sendCommand(HudCommand.QuickExportSession)
            onNotice("Saving encrypted .tgcx vault...", false)
        }

        OverlayWindowHelper.attachResizeListener(
            context = context,
            windowManager = windowManager,
            handle = pb.payloadResizeHandle,
            container = pb.payloadRootContainer,
            params = pParams,
            minWidthDp = 260,
            minHeightDp = 260,
            maxWidthDpCap = 620,
            maxHeightDpCap = 780,
            onResizingChanged = { isResizing = it },
            onResizeCommitted = { w, h ->
                widthDp = w
                heightDp = h
            }
        )

        minimized = false
        pb.payloadBubbleContainer.visibility = View.GONE
        pb.payloadExpandedContainer.visibility = View.VISIBLE
        refreshUi()

        val added = runCatching {
            windowManager.addView(pb.payloadRootContainer, pParams)
            true
        }.getOrDefault(false)

        if (added) {
            isVisible = true
            onVisibilityChanged(true)
        } else {
            binding = null
            params = null
            tabViews.clear()
        }
    }

    fun selectTab(tab: PayloadInspectorTab) {
        if (activeTab == tab) return
        activeTab = tab
        if (isVisible && !minimized) refreshUi()
    }

    fun updateIfEmpty(candidate: CapturedPacket?) {
        if (isVisible && inspectedPacket == null && candidate != null) {
            inspectedPacket = candidate
            refreshUi()
        }
    }

    fun onDecodeVersion(version: Long) {
        if (version == decodeVersion) return
        decodeVersion = version
        cachedDecode = null
        cachedReport = null
        cachedHighlighted = null
        lastRenderedBodyKey = ""
        if (isVisible && !minimized) refreshUi()
    }

    fun onPacketsCleared() {
        inspectedPacket = null
        cachedDecode = null
        cachedReport = null
        cachedHighlighted = null
        rawHexExpandedForPacketId = -1L
        showFullHexForPacketId = -1L
        collapseStatePacketId = -1L
        collapsedSectionTitles.clear()
        lastRenderedBodyKey = ""
        lastJsonText = "{}"
        extraCopyLabel = ""
        extraCopyText = ""
        if (isVisible) refreshUi()
    }

    fun setAlpha(alpha: Float) {
        val clamped = alpha.coerceIn(0.55f, 1.0f)
        if (abs(clamped - lastAlpha) < 0.005f) return
        lastAlpha = clamped
        binding?.payloadRootContainer?.alpha = clamped
    }

    fun setCaptureActive(active: Boolean) {
        captureActive = active
        binding?.payloadBubbleGlow?.setCaptureActive(active)
        binding?.payloadWindowGlow?.setCaptureActive(active)
    }

    private fun applyModeVisibility() {
        val pb = binding ?: return
        if (minimized) {
            updateBubbleHeader(pb, resizeIfMinimized = false)
            pb.payloadExpandedContainer.visibility = View.GONE
            pb.payloadBubbleContainer.visibility = View.VISIBLE
        } else {
            pb.payloadBubbleContainer.visibility = View.GONE
            pb.payloadExpandedContainer.visibility = View.VISIBLE
        }
        recalculateBounds(forceUpdate = true)
    }

    fun recalculateBounds(
        orientation: Int = context.resources.configuration.orientation,
        forceUpdate: Boolean = true
    ) {
        val pb = binding ?: return
        val pParams = params ?: return
        val container = pb.payloadRootContainer
        if (!container.isAttachedToWindow || isResizing) return
        OverlayWindowHelper.cancelPendingSnap(container)

        val prevW = pParams.width
        val prevH = pParams.height
        val prevX = pParams.x
        val prevY = pParams.y
        val bounds = OverlayWindowHelper.computeOverlayBounds(context, windowManager)
        val isLandscape = orientation == Configuration.ORIENTATION_LANDSCAPE

        if (minimized) {
            OverlayWindowHelper.measureAndApplyExactBubbleSize(
                context = context,
                bubbleContainer = pb.payloadBubbleContainer,
                bubbleContent = pb.payloadBubbleContent,
                params = pParams,
                bounds = bounds,
                minWidthDp = 184,
                maxWidthDp = 276,
                heightDp = 48
            )
        } else {
            val maxW = (if (isLandscape) (bounds.usableW * 0.60f).toInt() else (bounds.usableW - dp(context, 16)))
                .coerceAtLeast(dp(context, 240))
            val maxH = (bounds.usableH - dp(context, 24)).coerceAtLeast(dp(context, 240))
            val minW = dp(context, 260).coerceAtMost(maxW)
            val minH = dp(context, 260).coerceAtMost(maxH)
            pParams.width = dp(context, widthDp).coerceIn(minW, maxW)
            pParams.height = dp(context, heightDp).coerceIn(minH, maxH)
        }

        OverlayWindowHelper.clampPosition(pParams, container, bounds, dp(context, 184), dp(context, 48))
        val changed = abs(pParams.width - prevW) >= 2 ||
            pParams.height != prevH ||
            pParams.x != prevX ||
            pParams.y != prevY
        if (forceUpdate || changed) {
            OverlayWindowHelper.safeUpdateLayout(windowManager, container, pParams)
            if (!minimized && (pParams.width != prevW || pParams.height != prevH)) {
                pb.payloadExpandedContainer.requestLayout()
            }
        } else {
            pParams.width = prevW
            pParams.height = prevH
            pParams.x = prevX
            pParams.y = prevY
        }
    }

    fun close() {
        OverlayWindowHelper.safeRemoveView(windowManager, binding?.payloadRootContainer)
        binding = null
        params = null
        val wasVisible = isVisible
        isVisible = false
        minimized = false
        isResizing = false
        lastAlpha = -1f
        lastBubbleTitle = ""
        lastStyledTab = null
        lastRenderedBodyKey = ""
        tabViews.clear()
        if (wasVisible) onVisibilityChanged(false)
    }

    private fun stepPacket(delta: Int) {
        val list = getPacketList().ifEmpty { TelemetryBus.snapshot.value.latestPackets }
        if (list.isEmpty()) {
            onNotice("No captured packets yet", false)
            return
        }
        val curIdx = inspectedPacket?.let { cur -> list.indexOfFirst { it.id == cur.id } } ?: -1
        val nextIdx = if (curIdx < 0) 0 else (curIdx + delta).coerceIn(0, list.lastIndex)
        inspectedPacket = list[nextIdx]
        refreshUi()
    }

    private fun updateBubbleHeader(pb: OverlayPayloadWindowBinding, resizeIfMinimized: Boolean) {
        val pkt = inspectedPacket
        val shortName = pkt?.magicName?.takeIf { it.isNotBlank() }
            ?: pkt?.cmdName?.takeIf { it.isNotBlank() }
            ?: pkt?.protocol
        val title = if (pkt != null) "#${pkt.id} • $shortName" else "PAYLOAD"
        val color = when {
            pkt == null -> COLOR_CYAN
            pkt.magicCategory != null -> SyntaxHighlighter.magicCategoryColorInt(pkt.magicCategory)
            else -> SyntaxHighlighter.protocolColorInt(pkt.protocol, pkt.sourcePort, pkt.destPort)
        }
        OverlayWindowHelper.setTextColorIfChanged(pb.payloadBubbleTitle, color)
        if (title != lastBubbleTitle) {
            lastBubbleTitle = title
            pb.payloadBubbleTitle.text = title
            if (resizeIfMinimized) {
                recalculateBounds(forceUpdate = false)
            }
        }
    }

    private fun refreshUi() {
        val pb = binding ?: return
        updateBubbleHeader(pb, resizeIfMinimized = minimized)

        if (minimized) return

        if (lastStyledTab != activeTab) {
            lastStyledTab = activeTab
            tabViews.forEach { (tab, view) ->
                val selected = tab == activeTab
                view.setTextColor(if (selected) COLOR_TEXT_DARK else COLOR_TEXT_MUTED)
                view.background = OverlayWindowHelper.cloneDrawable(
                    if (selected) chipGoldSelectedDrawable else chipIdleDrawable
                )
            }
        }

        val pkt = inspectedPacket
        if (pkt == null) {
            lastJsonText = "{}"
            lastRenderedBodyKey = ""
            extraCopyLabel = ""
            extraCopyText = ""
            pb.btnPayloadCopyExtra.visibility = View.GONE
            pb.btnPayloadFullHex.visibility = View.GONE
            OverlayWindowHelper.setTextIfChanged(pb.payloadTitleText, "PAYLOAD INSPECTOR • WAITING")
            OverlayWindowHelper.setTextColorIfChanged(pb.payloadTitleText, COLOR_CYAN)
            OverlayWindowHelper.setTextIfChanged(pb.payloadEndpointText, "Tap any packet in the Packet Viewer")
            pb.payloadStructuredContainer.visibility = View.GONE
            pb.payloadStructuredContainer.removeAllViews()
            pb.payloadBodyText.visibility = View.VISIBLE
            OverlayWindowHelper.setTextIfChanged(
                pb.payloadBodyText,
                "No packet selected yet.\nPress PLAY to start capturing packets, then tap any row."
            )
            return
        }

        val showFullHex = showFullHexForPacketId == pkt.id
        val streamRev = if (activeTab == PayloadInspectorTab.STREAM) TelemetryBus.snapshot.value.packetRevision else 0L
        val activeDecoderKey = if (activeTab == PayloadInspectorTab.DECODER) {
            val dec = DiagnosticsEngineHolder.getInstance(context.applicationContext).getActiveDecoder()
            "${dec.id}:${dec.fields.size}"
        } else ""
        val bodyKey = "${pkt.id}:${pkt.rawBytes.size}:${pkt.magicKeyHex.orEmpty()}:${activeTab.name}:${pkt.isStarred}:$decodeVersion:$showFullHex:$streamRev:$activeDecoderKey"
        if (bodyKey == lastRenderedBodyKey) return
        lastRenderedBodyKey = bodyKey

        val magicDec = getOrDecodePacket(pkt)
        val report = getOrBuildReport(pkt, magicDec)
        lastJsonText = magicDec.prettyJson
        val host = pkt.sniOrDomain ?: pkt.destIp

        pb.payloadTitleText.text = if (report.isRecognized) {
            val keyBadge = magicDec.magicKeyHex ?: magicDec.cmdId?.let { "CMD $it" } ?: "MAGIC"
            "#${pkt.id} • ${report.packetName} ($keyBadge)"
        } else {
            "#${pkt.id} • ${report.packetName}"
        }
        pb.payloadTitleText.setTextColor(
            if (report.isRecognized) {
                SyntaxHighlighter.magicCategoryColorInt(report.category)
            } else {
                SyntaxHighlighter.COLOR_MUTED_GOLD
            }
        )
        pb.payloadEndpointText.text = "${pkt.sourceIp}:${pkt.sourcePort} -> $host:${pkt.destPort} (${pkt.lengthBytes}B)"

        val canToggleFullHex = activeTab == PayloadInspectorTab.HEX_DUMP && pkt.rawBytes.size > COMPACT_HEX_BYTES
        pb.btnPayloadFullHex.visibility = if (canToggleFullHex) View.VISIBLE else View.GONE
        if (canToggleFullHex) {
            pb.btnPayloadFullHex.text = if (showFullHex) "COMPACT HEX" else "FULL HEX"
        }

        if (activeTab == PayloadInspectorTab.STRUCTURED) {
            updateExtraCopyButton(pb, pkt, magicDec, streamTranscript = null)
            pb.payloadBodyText.visibility = View.GONE
            pb.payloadStructuredContainer.visibility = View.VISIBLE
            renderStructuredPanels(pb.payloadStructuredContainer, report)
            pb.payloadBodyScroll.scrollTo(0, 0)
            pb.payloadBodyScroll.requestLayout()
            return
        }

        pb.payloadStructuredContainer.visibility = View.GONE
        pb.payloadBodyText.visibility = View.VISIBLE

        var streamTranscriptForCopy: String? = null
        val cached = cachedHighlighted
        val bodyContent: CharSequence = if (
            cached != null &&
            cached.first == bodyKey &&
            activeTab != PayloadInspectorTab.META &&
            activeTab != PayloadInspectorTab.DECODER &&
            activeTab != PayloadInspectorTab.STREAM
        ) {
            cached.second
        } else {
            val built: CharSequence = when (activeTab) {
                PayloadInspectorTab.STRUCTURED -> report.plainTextSummary
                PayloadInspectorTab.JSON_BODY -> formatCappedHighlight(
                    magicDec.prettyJson.ifBlank { "<empty JSON>" },
                    SyntaxHighlighter::highlightJsonSpannable
                )
                PayloadInspectorTab.HEX_DUMP -> {
                    val maxBytes = if (showFullHex) FULL_HEX_BYTES else COMPACT_HEX_BYTES
                    val dump = formatOffsetHexAsciiDump(pkt.rawBytes, maxBytes).ifBlank { "<empty payload>" }
                    formatCappedHighlight(dump, SyntaxHighlighter::highlightHexSpannable)
                }
                PayloadInspectorTab.UTF8 -> {
                    if (pkt.rawBytes.isEmpty()) {
                        val flags = if (pkt.tcpFlagsLabel.isNotBlank()) " [${pkt.tcpFlagsLabel}]" else ""
                        "<empty payload (0 bytes)$flags>"
                    } else {
                        val sanitized = SyntaxHighlighter.sanitizeDisplayText(
                            pkt.rawBytes.toString(Charsets.UTF_8)
                        )
                        if (sanitized.isBlank() || !SyntaxHighlighter.hasPrintableContent(sanitized)) {
                            "[Binary payload: ${pkt.rawBytes.size}B — control/NUL bytes shown as '·'; open HEX tab for exact bytes]\n$sanitized"
                        } else {
                            sanitized
                        }
                    }
                }
                PayloadInspectorTab.STREAM -> {
                    val holder = DiagnosticsEngineHolder.getInstance(context.applicationContext)
                    val stream = holder.getBufferedPacketsForStream(pkt)
                    streamTranscriptForCopy = stream.formattedTranscript
                    if (stream.formattedTranscript.isBlank()) {
                        "<no stream payload segments buffered>"
                    } else {
                        formatCappedHighlight(
                            stream.formattedTranscript,
                            SyntaxHighlighter::highlightStreamSpannable
                        )
                    }
                }
                PayloadInspectorTab.STRINGS -> {
                    val rawStrings = DnsTlsParser.extractPrintableStrings(pkt.rawBytes)
                    val decStrings = magicDec.decryptedHex
                        ?.takeIf { it.isNotBlank() }
                        ?.let { DnsTlsParser.extractPrintableStrings(PacketCaptureManager.hexToBytes(it)) }
                        .orEmpty()
                    val combined = buildString {
                        appendLine("RAW STRINGS (${rawStrings.size}):")
                        if (rawStrings.isEmpty()) {
                            appendLine("  <none>")
                        } else {
                            rawStrings.forEachIndexed { idx, s -> appendLine("  [${idx + 1}] $s") }
                        }
                        if (decStrings.isNotEmpty()) {
                            appendLine()
                            appendLine("DECRYPTED STRINGS (${decStrings.size}):")
                            decStrings.forEachIndexed { idx, s -> appendLine("  [${idx + 1}] $s") }
                        }
                    }
                    formatCappedHighlight(combined, SyntaxHighlighter::highlightKeyValueSpannable)
                }
                PayloadInspectorTab.DECODER -> {
                    val holder = DiagnosticsEngineHolder.getInstance(context.applicationContext)
                    val out = holder.decoderEngine.decode(pkt.rawBytes, holder.getActiveDecoder())
                    val safePreview = SyntaxHighlighter.sanitizeDisplayText(out.utf8Preview.take(320), 320)
                        .ifBlank { "<none>" }
                    val raw = buildString {
                        appendLine("Profile: ${out.profileName}")
                        appendLine("Transform: ${out.transformApplied}")
                        appendLine("Mux Channel: ${out.muxChannelId?.let { "0x%04X ($it)".format(it) } ?: "-"}")
                        appendLine("Declared Len: ${out.declaredPayloadLength ?: "-"} | Bytes: ${out.transformedByteCount}")
                        out.errorNote?.let { appendLine("Note: $it") }
                        appendLine("--------------------------------")
                        if (out.decodedFields.isEmpty()) {
                            appendLine("<no custom fields matched>")
                        } else {
                            out.decodedFields.forEach { f ->
                                appendLine("${f.label} [@${f.offset}]: ${f.formattedValue}")
                            }
                        }
                        appendLine()
                        appendLine("ASCII Preview:")
                        append(safePreview)
                    }
                    formatCappedHighlight(raw, SyntaxHighlighter::highlightKeyValueSpannable)
                }
                PayloadInspectorTab.MULTI -> formatCappedHighlight(
                    buildMultiDecodedText(pkt.rawBytes),
                    SyntaxHighlighter::highlightMultiSpannable
                )
                PayloadInspectorTab.META -> {
                    val raw = buildString {
                        appendLine("Packet ID   : #${pkt.id}")
                        appendLine("Timestamp   : ${pkt.timestampText} (${pkt.timestampMs})")
                        appendLine("Protocol    : ${pkt.protocol} (${pkt.direction.name})")
                        appendLine("Source      : ${pkt.sourceIp}:${pkt.sourcePort}")
                        appendLine("Destination : ${pkt.destIp}:${pkt.destPort}")
                        appendLine("Remote Peer : ${pkt.remoteHost}:${pkt.remotePort}")
                        appendLine("SNI / Host  : ${pkt.sniOrDomain ?: "-"}")
                        if (pkt.tcpFlagsLabel.isNotBlank()) {
                            appendLine("TCP Flags   : [${pkt.tcpFlagsLabel}] (0x${"%02X".format(pkt.tcpFlags)})")
                            appendLine("TCP Seq     : ${pkt.tcpSeqNum}")
                        }
                        if (pkt.isReassembled) {
                            appendLine("Reassembled : true")
                        }
                        pkt.streamKey?.let { appendLine("Stream Key  : $it") }
                        pkt.dnsSummary?.let { appendLine("DNS Summary : $it") }
                        appendLine("Matched UID : ${pkt.matchedUid ?: "-"}")
                        appendLine("Target Match: ${pkt.matchesTargetFilter}")
                        appendLine("Magic Key   : ${pkt.magicKeyHex ?: "-"} (${pkt.magicName ?: "-"})")
                        appendLine("Magic Cat   : ${pkt.magicCategory?.label ?: "-"} [${pkt.magicConfidence}]")
                        appendLine("RUDP Cmd    : ${pkt.cmdId?.let { "$it (${pkt.cmdName ?: "-"})" } ?: "-"}")
                        appendLine("Mux Channel : ${pkt.muxChannelId?.let { "0x%04X".format(it) } ?: "-"}")
                        appendLine("Payload Len : ${pkt.lengthBytes} bytes")
                        appendLine("Starred     : ${pkt.isStarred}")
                        appendLine("Summary     : ${pkt.summary}")
                    }
                    formatCappedHighlight(raw, SyntaxHighlighter::highlightKeyValueSpannable)
                }
            }
            if (activeTab != PayloadInspectorTab.META &&
                activeTab != PayloadInspectorTab.DECODER &&
                activeTab != PayloadInspectorTab.STREAM
            ) {
                cachedHighlighted = bodyKey to built
            }
            built
        }
        updateExtraCopyButton(pb, pkt, magicDec, streamTranscriptForCopy)
        pb.payloadBodyText.text = if (bodyContent.isEmpty()) "<empty payload>" else bodyContent
        pb.payloadBodyScroll.scrollTo(0, 0)
        pb.payloadBodyScroll.requestLayout()
    }

    private inline fun formatCappedHighlight(
        raw: String,
        highlight: (String) -> CharSequence,
        maxChars: Int = SyntaxHighlighter.DEFAULT_MAX_DISPLAY_CHARS
    ): CharSequence {
        val safe = SyntaxHighlighter.sanitizeDisplayText(raw, maxChars)
        if (safe.isEmpty()) return "<empty payload>"
        return if (safe.length > MAX_INLINE_HIGHLIGHT_CHARS) safe else highlight(safe)
    }

    private fun updateExtraCopyButton(
        pb: OverlayPayloadWindowBinding,
        pkt: CapturedPacket,
        magicDec: MagicPacketDecodeResult,
        streamTranscript: String?
    ) {
        val curl = if (activeTab != PayloadInspectorTab.STREAM && pkt.rawBytes.isNotEmpty()) {
            DnsTlsParser.buildCurlCommand(pkt.rawBytes, pkt.remoteHost, pkt.remotePort)
        } else null
        when {
            activeTab == PayloadInspectorTab.STREAM && !streamTranscript.isNullOrBlank() -> {
                extraCopyLabel = "stream transcript"
                extraCopyText = streamTranscript
                pb.btnPayloadCopyExtra.text = "COPY STREAM"
                pb.btnPayloadCopyExtra.visibility = View.VISIBLE
            }
            !curl.isNullOrBlank() -> {
                extraCopyLabel = "cURL command"
                extraCopyText = curl
                pb.btnPayloadCopyExtra.text = "COPY cURL"
                pb.btnPayloadCopyExtra.visibility = View.VISIBLE
            }
            !magicDec.decryptedHex.isNullOrBlank() -> {
                extraCopyLabel = "decrypted hex"
                extraCopyText = magicDec.decryptedHex
                pb.btnPayloadCopyExtra.text = "COPY DEC"
                pb.btnPayloadCopyExtra.visibility = View.VISIBLE
            }
            else -> {
                extraCopyLabel = ""
                extraCopyText = ""
                pb.btnPayloadCopyExtra.visibility = View.GONE
            }
        }
    }

    private fun renderStructuredPanels(container: LinearLayout, report: StructuredPacketReport) {
        container.removeAllViews()
        if (collapseStatePacketId != report.packetId) {
            collapseStatePacketId = report.packetId
            collapsedSectionTitles.clear()
            report.sections.filter { it.collapsedByDefault }.forEach { collapsedSectionTitles.add(it.title) }
        }

        val catColor = if (report.isRecognized) {
            SyntaxHighlighter.magicCategoryColorInt(report.category)
        } else {
            SyntaxHighlighter.COLOR_MUTED_GOLD
        }

        // 1. PACKET TYPE card
        val typeCard = makeSectionCard(catColor, bottomMarginDp = 6)
        val typeHeader = TextView(context).apply {
            text = "PACKET TYPE"
            setTextColor(catColor)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 9f)
            setTypeface(uiTypeface, Typeface.BOLD)
            letterSpacing = 0.08f
            setPadding(dp(context, 10), dp(context, 8), dp(context, 10), dp(context, 4))
        }
        typeCard.addView(typeHeader)

        val badgeRow = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(context, 10), 0, dp(context, 10), dp(context, 6))
        }
        badgeRow.addView(makePill(report.categoryLabel, catColor).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { marginEnd = dp(context, 6) }
        })
        badgeRow.addView(makePill(report.kindBadge, SyntaxHighlighter.COLOR_BOOL).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { marginEnd = dp(context, 6) }
        })
        report.region?.let { reg ->
            badgeRow.addView(makePill(reg, SyntaxHighlighter.COLOR_STRING))
        }
        typeCard.addView(badgeRow)

        typeCard.addView(TextView(context).apply {
            text = report.packetName
            setTextColor(SyntaxHighlighter.COLOR_TEXT)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            setTypeface(uiTypeface, Typeface.BOLD)
            maxLines = 2
            ellipsize = TextUtils.TruncateAt.END
            setPadding(dp(context, 10), 0, dp(context, 10), dp(context, 6))
        })

        typeCard.addView(makeDivider())
        val typeBody = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(context, 10), dp(context, 6), dp(context, 10), dp(context, 8))
        }
        report.typeFields.forEach { typeBody.addView(makeFieldRow(it)) }
        typeCard.addView(typeBody)
        container.addView(typeCard)

        // 2. Decoded structured sections (collapsible)
        if (report.sections.isEmpty()) {
            val emptyCard = makeSectionCard(SyntaxHighlighter.COLOR_NULL, bottomMarginDp = 6)
            emptyCard.addView(TextView(context).apply {
                text = if (report.rawByteCount == 0) {
                    "No payload bytes in this packet."
                } else {
                    "No structured fields parsed for this ${report.rawByteCount}B frame. Expand RAW / HEX or switch to HEX / UTF-8."
                }
                setTextColor(SyntaxHighlighter.COLOR_PUNCT)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 9.5f)
                typeface = Typeface.MONOSPACE
                setPadding(dp(context, 10), dp(context, 8), dp(context, 10), dp(context, 8))
            })
            container.addView(emptyCard)
        }
        report.sections.forEach { section ->
            val accentColor = accentToColor(section.accent)
            val card = makeSectionCard(accentColor, bottomMarginDp = 6)
            val isCollapsedInitial = section.title in collapsedSectionTitles

            val bodyLayout = LinearLayout(context).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(context, 10), dp(context, 6), dp(context, 10), dp(context, 8))
                visibility = if (isCollapsedInitial) View.GONE else View.VISIBLE
            }
            section.fields.forEach { bodyLayout.addView(makeFieldRow(it)) }

            val divider = makeDivider().apply {
                visibility = if (isCollapsedInitial) View.GONE else View.VISIBLE
            }
            val headerRow = LinearLayout(context).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                minimumHeight = dp(context, 48)
                isClickable = true
                isFocusable = false
                contentDescription = "Toggle ${section.title} section"
                setPadding(dp(context, 10), dp(context, 4), dp(context, 10), dp(context, 4))
            }
            val titleTv = TextView(context).apply {
                text = "${section.title} (${section.fields.size})"
                setTextColor(accentColor)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 9.5f)
                setTypeface(uiTypeface, Typeface.BOLD)
                maxLines = 1
                isSingleLine = true
                ellipsize = TextUtils.TruncateAt.END
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            }
            val toggleTv = TextView(context).apply {
                text = if (isCollapsedInitial) "EXPAND" else "HIDE"
                setTextColor(SyntaxHighlighter.COLOR_PUNCT)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 8.5f)
                setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
                maxLines = 1
                setPadding(dp(context, 6), 0, 0, 0)
            }
            headerRow.addView(titleTv)
            headerRow.addView(toggleTv)
            headerRow.setOnClickListener {
                val nowCollapsed = bodyLayout.visibility == View.VISIBLE
                if (nowCollapsed) {
                    collapsedSectionTitles.add(section.title)
                    bodyLayout.visibility = View.GONE
                    divider.visibility = View.GONE
                    toggleTv.text = "EXPAND"
                } else {
                    collapsedSectionTitles.remove(section.title)
                    bodyLayout.visibility = View.VISIBLE
                    divider.visibility = View.VISIBLE
                    toggleTv.text = "HIDE"
                }
            }

            card.addView(headerRow)
            card.addView(divider)
            card.addView(bodyLayout)
            container.addView(card)
        }

        // 3. RAW / HEX collapsible card (collapsed by default)
        val hexExpanded = rawHexExpandedForPacketId == report.packetId
        val hexCard = makeSectionCard(SyntaxHighlighter.COLOR_NULL, bottomMarginDp = 2)
        val hexDivider = makeDivider().apply { visibility = if (hexExpanded) View.VISIBLE else View.GONE }
        var hexHighlightedBuilt = false
        val hexText = TextView(context).apply {
            typeface = Typeface.MONOSPACE
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 9f)
            setTextColor(SyntaxHighlighter.COLOR_TEXT)
            setLineSpacing(dp(context, 2).toFloat(), 1f)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                breakStrategy = LineBreaker.BREAK_STRATEGY_SIMPLE
            }
            hyphenationFrequency = Layout.HYPHENATION_FREQUENCY_NONE
            setPadding(dp(context, 10), dp(context, 6), dp(context, 10), dp(context, 8))
            visibility = if (hexExpanded) View.VISIBLE else View.GONE
            if (hexExpanded) {
                text = formatCappedHighlight(
                    report.rawHexDump.ifBlank { "<empty payload>" },
                    maxChars = STRUCTURED_HEX_MAX_CHARS,
                    highlight = SyntaxHighlighter::highlightHexSpannable
                )
                hexHighlightedBuilt = true
            }
        }
        val hexHeader = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            minimumHeight = dp(context, 48)
            isClickable = true
            isFocusable = false
            contentDescription = "Toggle raw hex dump"
            setPadding(dp(context, 10), dp(context, 4), dp(context, 10), dp(context, 4))
        }
        val hexTitle = TextView(context).apply {
            text = "RAW / HEX (${report.rawByteCount}B)"
            setTextColor(SyntaxHighlighter.COLOR_PUNCT)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 9.5f)
            setTypeface(uiTypeface, Typeface.BOLD)
            maxLines = 1
            isSingleLine = true
            ellipsize = TextUtils.TruncateAt.END
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val hexToggle = TextView(context).apply {
            text = if (hexExpanded) "HIDE" else "EXPAND"
            setTextColor(SyntaxHighlighter.COLOR_KEY)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 8.5f)
            setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
            maxLines = 1
            setPadding(dp(context, 6), 0, 0, 0)
        }
        hexHeader.addView(hexTitle)
        hexHeader.addView(hexToggle)
        hexHeader.setOnClickListener {
            val expand = hexText.visibility != View.VISIBLE
            rawHexExpandedForPacketId = if (expand) report.packetId else -1L
            if (expand && !hexHighlightedBuilt) {
                hexText.text = formatCappedHighlight(
                    report.rawHexDump.ifBlank { "<empty payload>" },
                    maxChars = STRUCTURED_HEX_MAX_CHARS,
                    highlight = SyntaxHighlighter::highlightHexSpannable
                )
                hexHighlightedBuilt = true
            }
            hexDivider.visibility = if (expand) View.VISIBLE else View.GONE
            hexText.visibility = if (expand) View.VISIBLE else View.GONE
            hexToggle.text = if (expand) "HIDE" else "EXPAND"
        }
        hexCard.addView(hexHeader)
        hexCard.addView(hexDivider)
        hexCard.addView(hexText)
        container.addView(hexCard)
    }

    private fun makeSectionCard(accentColor: Int, bottomMarginDp: Int): LinearLayout {
        val strokeColor = Color.argb(
            120,
            Color.red(accentColor),
            Color.green(accentColor),
            Color.blue(accentColor)
        )
        return LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(context, bottomMarginDp) }
            // Fresh GradientDrawable per card — never share mutable Drawables across views
            background = GradientDrawable().apply {
                setColor(COLOR_CARD_BG)
                cornerRadius = dp(context, 10).toFloat()
                setStroke(dp(context, 1), strokeColor)
            }
        }
    }

    private fun makePill(label: String, accentColor: Int): TextView {
        val fillColor = Color.argb(
            42,
            Color.red(accentColor),
            Color.green(accentColor),
            Color.blue(accentColor)
        )
        val strokeColor = Color.argb(
            165,
            Color.red(accentColor),
            Color.green(accentColor),
            Color.blue(accentColor)
        )
        return TextView(context).apply {
            text = label
            setTextColor(accentColor)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 8.5f)
            setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
            maxLines = 1
            isSingleLine = true
            ellipsize = TextUtils.TruncateAt.END
            setPadding(dp(context, 7), dp(context, 2), dp(context, 7), dp(context, 2))
            background = GradientDrawable().apply {
                setColor(fillColor)
                cornerRadius = dp(context, 8).toFloat()
                setStroke(dp(context, 1), strokeColor)
            }
        }
    }

    private fun makeDivider(): View = View(context).apply {
        layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(context, 1))
        setBackgroundColor(COLOR_OUTLINE)
    }

    private fun makeFieldRow(field: StructuredField): LinearLayout {
        val indentPx = dp(context, (field.depth * 10).coerceAtMost(36))
        val row = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.TOP
            setPadding(indentPx, dp(context, 2), 0, dp(context, 2))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        }
        val keyTv = TextView(context).apply {
            text = "${field.key} = "
            setTextColor(SyntaxHighlighter.COLOR_KEY)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 9.5f)
            setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
            maxWidth = dp(context, 136)
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
        }
        val (valColor, bold) = when (field.kind) {
            FieldValueKind.TEXT -> SyntaxHighlighter.COLOR_TEXT to false
            FieldValueKind.NUMBER -> SyntaxHighlighter.COLOR_NUMBER to false
            FieldValueKind.BOOL_ON -> SyntaxHighlighter.COLOR_STRING to true
            FieldValueKind.BOOL_OFF -> SyntaxHighlighter.COLOR_RED to false
            FieldValueKind.HEX -> SyntaxHighlighter.COLOR_PUNCT to false
            FieldValueKind.MUTED -> SyntaxHighlighter.COLOR_NULL to false
            FieldValueKind.HIGHLIGHT -> SyntaxHighlighter.COLOR_BOOL to true
        }
        val valTv = TextView(context).apply {
            text = field.value
            setTextColor(valColor)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 9.5f)
            setTypeface(Typeface.MONOSPACE, if (bold) Typeface.BOLD else Typeface.NORMAL)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        row.addView(keyTv)
        row.addView(valTv)
        return row
    }

    private fun accentToColor(accent: SectionAccent): Int = when (accent) {
        SectionAccent.GOLD -> SyntaxHighlighter.COLOR_KEY
        SectionAccent.GREEN -> SyntaxHighlighter.COLOR_STRING
        SectionAccent.AMBER -> SyntaxHighlighter.COLOR_NUMBER
        SectionAccent.RED -> SyntaxHighlighter.COLOR_RED
        SectionAccent.MUTED -> SyntaxHighlighter.COLOR_MUTED_GOLD
    }

    private fun getOrDecodePacket(pkt: CapturedPacket): MagicPacketDecodeResult {
        if (cachedDecodeVersion != decodeVersion) {
            cachedDecodeVersion = decodeVersion
            cachedDecode = null
            cachedReport = null
            cachedHighlighted = null
        }
        val cached = cachedDecode
        if (cached != null && cached.first == pkt.id && cached.second == pkt.rawBytes.size) return cached.third
        return ProtoWireDecoder.decodePacket(pkt).also { cachedDecode = Triple(pkt.id, pkt.rawBytes.size, it) }
    }

    private fun getOrBuildReport(pkt: CapturedPacket, decoded: MagicPacketDecodeResult): StructuredPacketReport {
        val cached = cachedReport
        if (cached != null && cached.first == pkt.id && cached.second == pkt.rawBytes.size && cachedDecodeVersion == decodeVersion) return cached.third
        return StructuredPacketFormatter.format(pkt, decoded).also { cachedReport = Triple(pkt.id, pkt.rawBytes.size, it) }
    }

    private fun copyToClipboard(label: String, value: String) {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText(label, value))
    }

    companion object {
        private val COLOR_CARD_BG = Color.parseColor("#0F171F")
        private const val COMPACT_HEX_BYTES = 4_096
        private const val FULL_HEX_BYTES = 65_536
        private const val MAX_INLINE_HIGHLIGHT_CHARS = 16_000
        private const val STRUCTURED_HEX_MAX_CHARS = 24_000
    }
}
