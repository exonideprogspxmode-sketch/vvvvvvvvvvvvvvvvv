package com.example.overlay

import android.animation.ValueAnimator
import android.annotation.SuppressLint
import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.SystemClock
import android.text.TextUtils
import android.util.TypedValue
import android.view.GestureDetector
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.view.ViewConfiguration
import android.view.WindowInsets
import android.view.WindowManager
import android.view.animation.DecelerateInterpolator
import android.widget.LinearLayout
import android.widget.TextView
import androidx.annotation.ColorInt
import androidx.core.content.res.ResourcesCompat
import com.example.R
import java.util.WeakHashMap
import kotlin.math.abs

/**
 * Shared overlay geometry, dark terminal emerald/cyan palette constants, drag/resize handlers
 * (with touch bleed-through protection and safe-area clamping), and reusable chip builders.
 */
object OverlayWindowHelper {

    @ColorInt val COLOR_GOLD = Color.parseColor("#00E676")
    @ColorInt val COLOR_GOLD_CONTAINER = Color.parseColor("#062B19")
    @ColorInt val COLOR_GOLD_STROKE = Color.parseColor("#9900E676")
    @ColorInt val COLOR_SOFT_GOLD = Color.parseColor("#67E8F9")
    @ColorInt val COLOR_CYAN = Color.parseColor("#22D3EE")
    @ColorInt val COLOR_CYAN_BRIGHT = Color.parseColor("#67E8F9")
    @ColorInt val COLOR_CYAN_CONTAINER = Color.parseColor("#072B33")
    @ColorInt val COLOR_CYAN_STROKE = Color.parseColor("#9922D3EE")
    @ColorInt val COLOR_GREEN = Color.parseColor("#00E676")
    @ColorInt val COLOR_RED = Color.parseColor("#FF4D6D")
    @ColorInt val COLOR_AMBER = Color.parseColor("#FFB020")
    @ColorInt val COLOR_AMBER_CONTAINER = Color.parseColor("#332305")
    @ColorInt val COLOR_AMBER_BORDER = Color.parseColor("#99FFB020")
    @ColorInt val COLOR_TEXT = Color.parseColor("#E8F4F8")
    @ColorInt val COLOR_TEXT_HINT = Color.parseColor("#91AAB8")
    @ColorInt val COLOR_TEXT_MUTED = Color.parseColor("#5C7685")
    @ColorInt val COLOR_TEXT_DARK = Color.parseColor("#04120A")
    @ColorInt val COLOR_CHIP_IDLE_BG = Color.parseColor("#14202B")
    @ColorInt val COLOR_OUTLINE = Color.parseColor("#233847")

    private val activeSnapAnimators = WeakHashMap<View, ValueAnimator>()

    fun cancelPendingSnap(container: View?) {
        if (container == null) return
        activeSnapAnimators.remove(container)?.cancel()
    }

    data class OverlayBounds(
        val minX: Int,
        val minY: Int,
        val maxX: Int,
        val maxY: Int,
        val usableW: Int,
        val usableH: Int
    )

    fun dp(context: Context, value: Int): Int =
        (value * context.resources.displayMetrics.density).toInt()

    fun overlayWindowType(): Int = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
        WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY
    } else {
        @Suppress("DEPRECATION")
        WindowManager.LayoutParams.TYPE_PHONE
    }

    fun overlayWindowFlags(): Int =
        WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
            WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL or
            WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN or
            WindowManager.LayoutParams.FLAG_LAYOUT_NO_LIMITS or
            WindowManager.LayoutParams.FLAG_HARDWARE_ACCELERATED

    fun applyCutoutMode(params: WindowManager.LayoutParams) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            params.layoutInDisplayCutoutMode =
                WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_ALWAYS
        } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            params.layoutInDisplayCutoutMode =
                WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_SHORT_EDGES
        }
    }

    fun computeOverlayBounds(context: Context, windowManager: WindowManager): OverlayBounds {
        val minUsable = dp(context, 220)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val metrics = windowManager.currentWindowMetrics
            val b = metrics.bounds
            val insets = metrics.windowInsets.getInsetsIgnoringVisibility(
                WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout()
            )
            val minX = insets.left
            val minY = insets.top
            val maxX = (b.width() - insets.right).coerceAtLeast(minX + minUsable)
            val maxY = (b.height() - insets.bottom).coerceAtLeast(minY + minUsable)
            return OverlayBounds(
                minX = minX,
                minY = minY,
                maxX = maxX,
                maxY = maxY,
                usableW = (maxX - minX).coerceAtLeast(minUsable),
                usableH = (maxY - minY).coerceAtLeast(minUsable)
            )
        }
        val w = context.resources.displayMetrics.widthPixels.coerceAtLeast(minUsable)
        val h = context.resources.displayMetrics.heightPixels.coerceAtLeast(minUsable)
        val statusBarH = runCatching {
            val resId = context.resources.getIdentifier("status_bar_height", "dimen", "android")
            if (resId > 0) context.resources.getDimensionPixelSize(resId) else dp(context, 24)
        }.getOrDefault(dp(context, 24))
        return OverlayBounds(
            minX = 0,
            minY = statusBarH,
            maxX = w,
            maxY = h,
            usableW = w,
            usableH = (h - statusBarH).coerceAtLeast(minUsable)
        )
    }

    fun makeDotDrawable(@ColorInt color: Int): GradientDrawable = GradientDrawable().apply {
        shape = GradientDrawable.OVAL
        setColor(color)
    }

    fun makeChipDrawable(
        context: Context,
        @ColorInt fill: Int,
        @ColorInt stroke: Int
    ): android.graphics.drawable.Drawable {
        val pill = GradientDrawable().apply {
            setColor(fill)
            cornerRadius = dp(context, 10).toFloat()
            setStroke(dp(context, 1), stroke)
        }
        val vInset = dp(context, 7)
        return android.graphics.drawable.InsetDrawable(pill, 0, vInset, 0, vInset)
    }

    fun cloneDrawable(d: android.graphics.drawable.Drawable): android.graphics.drawable.Drawable =
        d.constantState?.newDrawable()?.mutate() ?: d

    fun loadUiTypeface(context: Context): Typeface =
        runCatching { ResourcesCompat.getFont(context, R.font.space_grotesk) }.getOrNull()
            ?: Typeface.SANS_SERIF

    fun createHudChip(
        context: Context,
        typeface: Typeface,
        label: String,
        onClick: () -> Unit
    ): TextView = TextView(context).apply {
        text = label
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 9.5f)
        setTypeface(typeface, Typeface.BOLD)
        isSingleLine = true
        maxLines = 1
        ellipsize = TextUtils.TruncateAt.END
        gravity = Gravity.CENTER
        minWidth = dp(context, 48)
        minHeight = dp(context, 48)
        isClickable = true
        isFocusable = false
        setPadding(dp(context, 11), dp(context, 10), dp(context, 11), dp(context, 10))
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.WRAP_CONTENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { marginEnd = dp(context, 6) }
        setOnClickListener { onClick() }
    }

    fun safeRemoveView(windowManager: WindowManager, view: View?) {
        if (view == null) return
        cancelPendingSnap(view)
        runCatching {
            if (view.isAttachedToWindow) {
                windowManager.removeViewImmediate(view)
            } else {
                windowManager.removeView(view)
            }
        }
    }

    fun safeUpdateLayout(windowManager: WindowManager, view: View?, params: WindowManager.LayoutParams?) {
        if (view == null || params == null || !view.isAttachedToWindow) return
        runCatching { windowManager.updateViewLayout(view, params) }
    }

    fun setTextIfChanged(tv: TextView, text: CharSequence) {
        val current = tv.text
        if (current != null && current.contentEquals(text)) return
        tv.text = text
    }

    fun setTextColorIfChanged(tv: TextView, @ColorInt color: Int) {
        if (tv.currentTextColor == color) return
        tv.setTextColor(color)
    }

    /**
     * Measures the minimized pill's inner content and applies EXACT pixel dimensions to both
     * [WindowManager.LayoutParams] and [bubbleContainer]. Avoids WRAP_CONTENT FrameLayout/ViewRoot
     * inflation and ensures single-child match_parent glow borders match the exact pill bounds.
     */
    fun measureAndApplyExactBubbleSize(
        context: Context,
        bubbleContainer: View,
        bubbleContent: View,
        params: WindowManager.LayoutParams,
        bounds: OverlayBounds,
        minWidthDp: Int,
        maxWidthDp: Int,
        heightDp: Int = 48
    ): Pair<Int, Int> {
        val hPx = dp(context, heightDp).coerceAtLeast(dp(context, 48))
        val screenCapW = (bounds.usableW - dp(context, 16)).coerceAtLeast(dp(context, 120))
        val maxW = dp(context, maxWidthDp).coerceAtMost(screenCapW)
        val minW = dp(context, minWidthDp).coerceAtMost(maxW)

        bubbleContent.measure(
            View.MeasureSpec.makeMeasureSpec(0, View.MeasureSpec.UNSPECIFIED),
            View.MeasureSpec.makeMeasureSpec(hPx, View.MeasureSpec.EXACTLY)
        )
        val wPx = bubbleContent.measuredWidth.coerceIn(minW, maxW)

        val lp = bubbleContainer.layoutParams
        if (lp != null && (lp.width != wPx || lp.height != hPx)) {
            lp.width = wPx
            lp.height = hPx
            bubbleContainer.layoutParams = lp
        }
        val sizeChanged = params.width != wPx || params.height != hPx
        params.width = wPx
        params.height = hPx
        if (sizeChanged) bubbleContainer.requestLayout()
        return wPx to hPx
    }

    fun clampPosition(
        params: WindowManager.LayoutParams,
        container: View,
        bounds: OverlayBounds,
        fallbackW: Int,
        fallbackH: Int
    ) {
        val approxW = if (params.width > 0) params.width else container.width.coerceAtLeast(fallbackW)
        val approxH = if (params.height > 0) params.height else container.height.coerceAtLeast(fallbackH)
        params.x = params.x.coerceIn(bounds.minX, (bounds.maxX - approxW).coerceAtLeast(bounds.minX))
        params.y = params.y.coerceIn(bounds.minY, (bounds.maxY - approxH).coerceAtLeast(bounds.minY))
    }

    /**
     * Attaches drag + optional tap/double-tap/long-press handling.
     * Always consumes DOWN/MOVE/UP/CANCEL so touches never leak through to apps beneath (D8).
     */
    @SuppressLint("ClickableViewAccessibility")
    fun attachDragTouchListener(
        context: Context,
        windowManager: WindowManager,
        handle: View,
        container: View,
        params: WindowManager.LayoutParams,
        isLocked: () -> Boolean = { false },
        shouldEdgeSnap: () -> Boolean = { false },
        onSingleTap: (() -> Unit)? = null,
        onDoubleTap: (() -> Unit)? = null,
        onLongPress: (() -> Unit)? = null
    ) {
        var initialX = 0
        var initialY = 0
        var initialTouchX = 0f
        var initialTouchY = 0f
        var moved = false
        var cachedBounds: OverlayBounds? = null
        val touchSlop = ViewConfiguration.get(context).scaledTouchSlop
        val immediateSingleTap = onDoubleTap == null && onSingleTap != null

        container.addOnAttachStateChangeListener(object : View.OnAttachStateChangeListener {
            override fun onViewAttachedToWindow(v: View) = Unit
            override fun onViewDetachedFromWindow(v: View) {
                cancelPendingSnap(container)
            }
        })

        val gestureDetector = GestureDetector(
            context,
            object : GestureDetector.SimpleOnGestureListener() {
                override fun onSingleTapUp(e: MotionEvent): Boolean {
                    if (immediateSingleTap && !moved) {
                        onSingleTap?.invoke()
                        return true
                    }
                    return false
                }

                override fun onSingleTapConfirmed(e: MotionEvent): Boolean {
                    if (!immediateSingleTap && !moved && onSingleTap != null) {
                        onSingleTap.invoke()
                        return true
                    }
                    return false
                }

                override fun onDoubleTap(e: MotionEvent): Boolean {
                    if (onDoubleTap != null) {
                        onDoubleTap.invoke()
                        return true
                    }
                    return false
                }

                override fun onLongPress(e: MotionEvent) {
                    if (!moved) onLongPress?.invoke()
                }
            }
        ).apply {
            setIsLongpressEnabled(onLongPress != null)
        }

        handle.setOnTouchListener { _, event ->
            gestureDetector.onTouchEvent(event)

            when (event.actionMasked) {
                MotionEvent.ACTION_DOWN -> {
                    cancelPendingSnap(container)
                    handle.parent?.requestDisallowInterceptTouchEvent(true)
                    cachedBounds = computeOverlayBounds(context, windowManager)
                    initialX = params.x
                    initialY = params.y
                    initialTouchX = event.rawX
                    initialTouchY = event.rawY
                    moved = false
                    true
                }
                MotionEvent.ACTION_MOVE -> {
                    val dx = event.rawX - initialTouchX
                    val dy = event.rawY - initialTouchY
                    if (!moved && (abs(dx) > touchSlop || abs(dy) > touchSlop)) {
                        moved = true
                    }
                    if (moved && !isLocked()) {
                        val bounds = cachedBounds ?: computeOverlayBounds(context, windowManager).also {
                            cachedBounds = it
                        }
                        val w = if (params.width > 0) params.width else container.width
                        val h = if (params.height > 0) params.height else container.height
                        val maxX = (bounds.maxX - w).coerceAtLeast(bounds.minX)
                        val maxY = (bounds.maxY - h).coerceAtLeast(bounds.minY)
                        val newX = (initialX + dx.toInt()).coerceIn(bounds.minX, maxX)
                        val newY = (initialY + dy.toInt()).coerceIn(bounds.minY, maxY)
                        if (newX != params.x || newY != params.y) {
                            params.x = newX
                            params.y = newY
                            safeUpdateLayout(windowManager, container, params)
                        }
                    }
                    true
                }
                MotionEvent.ACTION_UP -> {
                    val bounds = cachedBounds ?: computeOverlayBounds(context, windowManager)
                    cachedBounds = null
                    if (moved && !isLocked() && shouldEdgeSnap() && container.isAttachedToWindow) {
                        val w = if (params.width > 0) params.width else container.width
                        val mid = params.x + w / 2
                        val centerBound = bounds.minX + bounds.usableW / 2
                        val margin = dp(context, 8)
                        val targetX = if (mid < centerBound) {
                            bounds.minX + margin
                        } else {
                            (bounds.maxX - w - margin).coerceAtLeast(bounds.minX + margin)
                        }
                        if (targetX != params.x) {
                            cancelPendingSnap(container)
                            val anim = ValueAnimator.ofInt(params.x, targetX).apply {
                                duration = 150L
                                interpolator = DecelerateInterpolator()
                                addUpdateListener { animator ->
                                    if (container.isAttachedToWindow) {
                                        val nextX = animator.animatedValue as Int
                                        if (nextX != params.x) {
                                            params.x = nextX
                                            safeUpdateLayout(windowManager, container, params)
                                        }
                                    } else {
                                        cancel()
                                    }
                                }
                            }
                            activeSnapAnimators[container] = anim
                            anim.start()
                        }
                    }
                    true
                }
                MotionEvent.ACTION_CANCEL -> {
                    cancelPendingSnap(container)
                    cachedBounds = null
                    true
                }
                else -> false
            }
        }
    }

    /**
     * Generic resize handle listener that clamps width/height AND re-clamps x/y inside safe-area
     * bounds during drag, throttled to ~60Hz during MOVE and flushed precisely on UP/CANCEL.
     */
    @SuppressLint("ClickableViewAccessibility")
    fun attachResizeListener(
        context: Context,
        windowManager: WindowManager,
        handle: View,
        container: View,
        params: WindowManager.LayoutParams,
        minWidthDp: Int,
        minHeightDp: Int,
        maxWidthDpCap: Int,
        maxHeightDpCap: Int,
        onResizingChanged: (Boolean) -> Unit,
        onResizeCommitted: (widthDp: Int, heightDp: Int) -> Unit
    ) {
        var startW = 0
        var startH = 0
        var startTouchX = 0f
        var startTouchY = 0f
        var cachedBounds: OverlayBounds? = null
        var minW = 0
        var maxW = 0
        var minH = 0
        var maxH = 0
        var lastUpdateMs = 0L
        var pendingW = 0
        var pendingH = 0
        var resizing = false

        handle.setOnTouchListener { _, event ->
            when (event.actionMasked) {
                MotionEvent.ACTION_DOWN -> {
                    cancelPendingSnap(container)
                    handle.parent?.requestDisallowInterceptTouchEvent(true)
                    resizing = true
                    onResizingChanged(true)
                    val bounds = computeOverlayBounds(context, windowManager)
                    cachedBounds = bounds
                    maxW = (bounds.usableW - dp(context, 12))
                        .coerceAtMost(dp(context, maxWidthDpCap))
                        .coerceAtLeast(dp(context, 220))
                    maxH = (bounds.usableH - dp(context, 16))
                        .coerceAtMost(dp(context, maxHeightDpCap))
                        .coerceAtLeast(dp(context, 220))
                    minW = dp(context, minWidthDp).coerceAtMost(maxW)
                    minH = dp(context, minHeightDp).coerceAtMost(maxH)
                    startW = if (params.width > 0) params.width else container.width
                    startH = if (params.height > 0) params.height else container.height
                    pendingW = startW
                    pendingH = startH
                    startTouchX = event.rawX
                    startTouchY = event.rawY
                    lastUpdateMs = 0L
                    true
                }
                MotionEvent.ACTION_MOVE -> {
                    if (!resizing) return@setOnTouchListener true
                    val bounds = cachedBounds ?: computeOverlayBounds(context, windowManager).also {
                        cachedBounds = it
                    }
                    val newW = (startW + (event.rawX - startTouchX).toInt()).coerceIn(minW, maxW)
                    val newH = (startH + (event.rawY - startTouchY).toInt()).coerceIn(minH, maxH)
                    pendingW = newW
                    pendingH = newH
                    val now = SystemClock.uptimeMillis()
                    if (now - lastUpdateMs < 16L) return@setOnTouchListener true
                    if (abs(newW - params.width) < 2 && abs(newH - params.height) < 2) {
                        return@setOnTouchListener true
                    }
                    lastUpdateMs = now
                    params.width = newW
                    params.height = newH
                    params.x = params.x.coerceIn(bounds.minX, (bounds.maxX - newW).coerceAtLeast(bounds.minX))
                    params.y = params.y.coerceIn(bounds.minY, (bounds.maxY - newH).coerceAtLeast(bounds.minY))
                    safeUpdateLayout(windowManager, container, params)
                    true
                }
                MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                    if (!resizing) return@setOnTouchListener true
                    resizing = false
                    val bounds = cachedBounds ?: computeOverlayBounds(context, windowManager)
                    cachedBounds = null
                    val finalW = pendingW.coerceIn(minW.coerceAtLeast(1), maxW.coerceAtLeast(1))
                    val finalH = pendingH.coerceIn(minH.coerceAtLeast(1), maxH.coerceAtLeast(1))
                    val finalX = params.x.coerceIn(bounds.minX, (bounds.maxX - finalW).coerceAtLeast(bounds.minX))
                    val finalY = params.y.coerceIn(bounds.minY, (bounds.maxY - finalH).coerceAtLeast(bounds.minY))
                    if (finalW != params.width || finalH != params.height || finalX != params.x || finalY != params.y) {
                        params.width = finalW
                        params.height = finalH
                        params.x = finalX
                        params.y = finalY
                        safeUpdateLayout(windowManager, container, params)
                    }
                    onResizingChanged(false)
                    val density = context.resources.displayMetrics.density.coerceAtLeast(1f)
                    val widthDp = (params.width / density).toInt().coerceIn(minWidthDp, maxWidthDpCap)
                    val heightDp = (params.height / density).toInt().coerceIn(minHeightDp, maxHeightDpCap)
                    onResizeCommitted(widthDp, heightDp)
                    true
                }
                else -> false
            }
        }
    }

    fun formatRate(bytesPerSec: Long): String = when {
        bytesPerSec >= 1_048_576L -> "%.1fM/s".format(bytesPerSec / 1_048_576.0)
        bytesPerSec >= 1_024L -> "%.1fK/s".format(bytesPerSec / 1_024.0)
        else -> "${bytesPerSec}B/s"
    }
}
