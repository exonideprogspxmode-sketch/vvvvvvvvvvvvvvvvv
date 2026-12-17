package com.example.overlay

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Matrix
import android.graphics.Paint
import android.graphics.RectF
import android.graphics.SweepGradient
import android.os.SystemClock
import android.util.AttributeSet
import android.view.View
import android.view.animation.LinearInterpolator
import kotlin.math.PI
import kotlin.math.abs
import kotlin.math.sin

/**
 * Hardware-accelerated animated glowing border overlay for rounded HUD windows, pill bubbles,
 * and the Voice AI command orb.
 * - Idle: calm terminal cyan/slate border (static on expanded windows when animateWhenIdle = false).
 * - Capture active: emerald + terminal cyan rotating border with gentle pulse.
 * - Voice listening: bright emerald + cyan glow responsive to normalized microphone RMS level.
 */
class FlowGlowBorderView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
    defStyleAttr: Int = 0
) : View(context, attrs, defStyleAttr) {

    private var cornerRadiusPx = 16f * resources.displayMetrics.density
    private val rect = RectF()
    private val shaderMatrix = Matrix()
    private var sweepGradient: SweepGradient? = null
    private var currentAngle = 0f
    private var captureActive = false
    private var voiceListening = false
    private var voiceRms = 0f
    private var animateWhenIdle = true
    private var lastDrawStepMs = 0L
    private var lastRmsInvalidateMs = 0L

    private val idleGoldColors = intArrayOf(
        Color.parseColor("#8822D3EE"),
        Color.parseColor("#4422D3EE"),
        Color.parseColor("#22072B33"),
        Color.parseColor("#AA00E676"),
        Color.parseColor("#5522D3EE"),
        Color.parseColor("#8822D3EE")
    )

    private val activeCaptureColors = intArrayOf(
        Color.parseColor("#FF00E676"),
        Color.parseColor("#FF22D3EE"),
        Color.parseColor("#FF67E8F9"),
        Color.parseColor("#9900E676"),
        Color.parseColor("#FF22D3EE"),
        Color.parseColor("#FF00E676")
    )

    private val voiceListeningColors = intArrayOf(
        Color.parseColor("#FF00E676"),
        Color.parseColor("#FF67E8F9"),
        Color.parseColor("#FF00E676"),
        Color.parseColor("#FF22D3EE"),
        Color.parseColor("#FF00E676")
    )

    private var activeColors: IntArray = idleGoldColors

    private val outerGlowPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeWidth = 3.5f * resources.displayMetrics.density
        alpha = 48
    }

    private val crispBorderPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeWidth = 1.6f * resources.displayMetrics.density
        alpha = 185
    }

    private val animator = ValueAnimator.ofFloat(0f, 360f).apply {
        duration = 4600L
        repeatCount = ValueAnimator.INFINITE
        repeatMode = ValueAnimator.RESTART
        interpolator = LinearInterpolator()
        addUpdateListener { anim ->
            val now = SystemClock.uptimeMillis()
            val intervalMs = when {
                voiceListening -> 33L
                captureActive -> if (animateWhenIdle) 33L else 50L
                else -> 66L
            }
            if (now - lastDrawStepMs < intervalMs) return@addUpdateListener
            lastDrawStepMs = now
            currentAngle = anim.animatedValue as Float
            updatePulseAlpha()
            invalidate()
        }
    }

    init {
        setWillNotDraw(false)
        isClickable = false
        isFocusable = false
        importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_NO
    }

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        setMeasuredDimension(
            resolveSize(suggestedMinimumWidth, widthMeasureSpec),
            resolveSize(suggestedMinimumHeight, heightMeasureSpec)
        )
    }

    fun setAnimateWhenIdle(animate: Boolean) {
        if (animateWhenIdle == animate) return
        animateWhenIdle = animate
        updateAnimatorState()
    }

    fun setCornerRadiusDp(dp: Float) {
        val nextPx = dp * resources.displayMetrics.density
        if (abs(cornerRadiusPx - nextPx) < 0.25f) return
        cornerRadiusPx = nextPx
        if (isShown) invalidate()
    }

    fun setCaptureActive(active: Boolean) {
        if (captureActive == active && !voiceListening) return
        captureActive = active
        if (!voiceListening) {
            applyPalette(
                colors = if (active) activeCaptureColors else idleGoldColors,
                durationMs = if (active) 2100L else 4600L,
                outerStrokeDp = if (active) 4.4f else 3.0f,
                crispStrokeDp = if (active) 2.0f else 1.4f
            )
        }
        updateAnimatorState()
    }

    fun setVoiceMode(listening: Boolean, rmsNormalized: Float = 0f) {
        val clamped = rmsNormalized.coerceIn(0f, 1f)
        if (!listening && !voiceListening) {
            voiceRms = 0f
            return
        }
        if (voiceListening != listening) {
            voiceListening = listening
            voiceRms = if (listening) clamped else 0f
            applyPalette(
                colors = if (listening) voiceListeningColors else if (captureActive) activeCaptureColors else idleGoldColors,
                durationMs = if (listening) 1500L else if (captureActive) 2100L else 4400L,
                outerStrokeDp = if (listening) 5.0f else if (captureActive) 4.4f else 3.2f,
                crispStrokeDp = if (listening) 2.2f else if (captureActive) 2.0f else 1.5f
            )
            updateAnimatorState()
        } else {
            val now = SystemClock.uptimeMillis()
            if (abs(clamped - voiceRms) < 0.06f && now - lastRmsInvalidateMs < 50L) return
            voiceRms = clamped
            lastRmsInvalidateMs = now
            updatePulseAlpha()
            if (isShown) invalidate()
        }
    }

    private fun shouldAnimate(): Boolean = captureActive || voiceListening || animateWhenIdle

    private fun updateAnimatorState() {
        val active = isAttachedToWindow && isShown && shouldAnimate()
        if (active) {
            if (!animator.isStarted) {
                lastDrawStepMs = 0L
                animator.start()
            } else if (animator.isPaused) {
                animator.resume()
            }
        } else {
            if (animator.isStarted || animator.isRunning) {
                animator.cancel()
            }
        }
    }

    private fun applyPalette(
        colors: IntArray,
        durationMs: Long,
        outerStrokeDp: Float,
        crispStrokeDp: Float
    ) {
        activeColors = colors
        val d = resources.displayMetrics.density
        outerGlowPaint.strokeWidth = outerStrokeDp * d
        crispBorderPaint.strokeWidth = crispStrokeDp * d
        if (width > 0 && height > 0) {
            sweepGradient = SweepGradient(width / 2f, height / 2f, activeColors, null)
            outerGlowPaint.shader = sweepGradient
            crispBorderPaint.shader = sweepGradient
        }
        if (animator.duration != durationMs) {
            animator.duration = durationMs
        }
        updatePulseAlpha()
        if (isShown) invalidate()
    }

    private fun updatePulseAlpha() {
        val wave = ((sin(currentAngle * PI / 180.0) + 1.0) * 0.5).toFloat()
        when {
            voiceListening -> {
                val boost = (voiceRms * 85f).toInt()
                outerGlowPaint.alpha = (85 + (wave * 60f).toInt() + boost).coerceIn(70, 225)
                crispBorderPaint.alpha = (210 + (wave * 45f).toInt()).coerceIn(200, 255)
            }
            captureActive -> {
                outerGlowPaint.alpha = (68 + (wave * 76f).toInt()).coerceIn(60, 155)
                crispBorderPaint.alpha = (205 + (wave * 50f).toInt()).coerceIn(195, 255)
            }
            else -> {
                outerGlowPaint.alpha = (34 + (wave * 22f).toInt()).coerceIn(28, 62)
                crispBorderPaint.alpha = (150 + (wave * 42f).toInt()).coerceIn(140, 198)
            }
        }
    }

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        if (w > 0 && h > 0) {
            val inset = 2.2f * resources.displayMetrics.density
            rect.set(inset, inset, w - inset, h - inset)
            sweepGradient = SweepGradient(w / 2f, h / 2f, activeColors, null)
            outerGlowPaint.shader = sweepGradient
            crispBorderPaint.shader = sweepGradient
            updatePulseAlpha()
        } else {
            sweepGradient = null
        }
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        updateAnimatorState()
    }

    override fun onDetachedFromWindow() {
        animator.cancel()
        super.onDetachedFromWindow()
    }

    override fun onVisibilityChanged(changedView: View, visibility: Int) {
        super.onVisibilityChanged(changedView, visibility)
        updateAnimatorState()
    }

    override fun onWindowVisibilityChanged(visibility: Int) {
        super.onWindowVisibilityChanged(visibility)
        updateAnimatorState()
    }

    override fun onDraw(canvas: Canvas) {
        val shader = sweepGradient ?: return
        if (rect.width() <= 0f || rect.height() <= 0f) return
        val cx = width / 2f
        val cy = height / 2f
        shaderMatrix.setRotate(currentAngle, cx, cy)
        shader.setLocalMatrix(shaderMatrix)
        val r = cornerRadiusPx.coerceAtMost(minOf(rect.width(), rect.height()) / 2f)
        canvas.drawRoundRect(rect, r, r, outerGlowPaint)
        canvas.drawRoundRect(rect, r, r, crispBorderPaint)
    }
}
