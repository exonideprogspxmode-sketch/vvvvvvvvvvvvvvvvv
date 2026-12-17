package com.example.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.unit.dp
import com.example.model.TelemetryHistoryPoint
import com.example.ui.theme.AmberWarning
import com.example.ui.theme.GoldMuted
import com.example.ui.theme.GoldPrimary
import com.example.ui.theme.GreenLive
import com.example.ui.theme.ObsidianBg
import com.example.ui.theme.ObsidianCard
import com.example.ui.theme.ObsidianElevated
import com.example.ui.theme.ObsidianOutline
import com.example.ui.theme.RedStop
import com.example.ui.theme.TextMuted
import com.example.ui.theme.TextPrimary
import com.example.ui.theme.TextSecondary

private val ChartOuterShape = RoundedCornerShape(16.dp)
private val ChartInnerShape = RoundedCornerShape(12.dp)

@Composable
fun TelemetryOscilloscopeChart(
    history: List<TelemetryHistoryPoint>,
    modifier: Modifier = Modifier
) {
    val gridColor = ObsidianOutline.copy(alpha = 0.65f)
    val cpuColor = GoldPrimary
    val netColor = GreenLive

    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(ChartOuterShape)
            .background(ObsidianCard)
            .border(1.dp, GoldMuted, ChartOuterShape)
            .padding(16.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "TELEMETRY SCOPE",
                style = MaterialTheme.typography.labelMedium,
                color = GoldPrimary
            )
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                LegendDot(color = cpuColor, label = "CPU")
                LegendDot(color = netColor, label = "RX")
            }
        }
        Spacer(modifier = Modifier.height(10.dp))
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(144.dp)
                .clip(ChartInnerShape)
                .background(ObsidianBg)
                .border(1.dp, ObsidianOutline, ChartInnerShape)
        ) {
            Spacer(
                modifier = Modifier
                    .fillMaxSize()
                    .drawWithCache {
                        val netFillBrush = Brush.verticalGradient(
                            colors = listOf(netColor.copy(alpha = 0.22f), Color.Transparent)
                        )
                        val cpuFillBrush = Brush.verticalGradient(
                            colors = listOf(cpuColor.copy(alpha = 0.26f), Color.Transparent)
                        )
                        val netStroke = Stroke(width = 3f, cap = StrokeCap.Round, join = StrokeJoin.Round)
                        val cpuStroke = Stroke(width = 3.5f, cap = StrokeCap.Round, join = StrokeJoin.Round)

                        val netPath = Path()
                        val netFill = Path()
                        val cpuPath = Path()
                        val cpuFill = Path()

                        val w = size.width
                        val h = size.height
                        if (history.size >= 2 && w > 0f && h > 0f) {
                            val maxKbps = (history.maxOfOrNull { it.rxKbps } ?: 100f).coerceAtLeast(100f)
                            val stepX = w / (history.size - 1).coerceAtLeast(1)
                            history.forEachIndexed { idx, pt ->
                                val x = idx * stepX
                                val netY = h - ((pt.rxKbps / maxKbps).coerceIn(0f, 1f) * (h - 12f)) - 6f
                                val cpuY = h - ((pt.cpuPercent / 100f).coerceIn(0f, 1f) * (h - 12f)) - 6f
                                if (idx == 0) {
                                    netPath.moveTo(x, netY)
                                    netFill.moveTo(x, h)
                                    netFill.lineTo(x, netY)
                                    cpuPath.moveTo(x, cpuY)
                                    cpuFill.moveTo(x, h)
                                    cpuFill.lineTo(x, cpuY)
                                } else {
                                    netPath.lineTo(x, netY)
                                    netFill.lineTo(x, netY)
                                    cpuPath.lineTo(x, cpuY)
                                    cpuFill.lineTo(x, cpuY)
                                }
                            }
                            netFill.lineTo(w, h)
                            netFill.close()
                            cpuFill.lineTo(w, h)
                            cpuFill.close()
                        }

                        onDrawBehind {
                            val rows = 4
                            for (i in 1 until rows) {
                                val y = h * (i.toFloat() / rows)
                                drawLine(gridColor, Offset(0f, y), Offset(w, y), strokeWidth = 1f)
                            }
                            val cols = 6
                            for (j in 1 until cols) {
                                val x = w * (j.toFloat() / cols)
                                drawLine(gridColor, Offset(x, 0f), Offset(x, h), strokeWidth = 1f)
                            }
                            if (history.size >= 2) {
                                drawPath(path = netFill, brush = netFillBrush)
                                drawPath(path = netPath, color = netColor, style = netStroke)
                                drawPath(path = cpuFill, brush = cpuFillBrush)
                                drawPath(path = cpuPath, color = cpuColor, style = cpuStroke)
                            }
                        }
                    }
            )
            if (history.size < 2) {
                Text(
                    text = "Sampling telemetry...",
                    style = MaterialTheme.typography.bodySmall,
                    color = TextMuted,
                    modifier = Modifier.align(Alignment.Center)
                )
            }
        }
    }
}

@Composable
fun CoreLoadBarsGrid(
    coreUsages: List<Float>,
    coreFreqsMhz: List<Int>,
    modifier: Modifier = Modifier
) {
    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(ChartOuterShape)
            .background(ObsidianCard)
            .border(1.dp, GoldMuted, ChartOuterShape)
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Text(
            text = "CPU CORES (${coreUsages.size})",
            style = MaterialTheme.typography.labelMedium,
            color = GoldPrimary
        )
        if (coreUsages.isEmpty()) {
            Text(
                text = "Waiting for CPU core samples...",
                style = MaterialTheme.typography.bodySmall,
                color = TextMuted
            )
        } else {
            val rows = coreUsages.chunked(2)
            rows.forEachIndexed { rowIdx, pair ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    pair.forEachIndexed { colIdx, pct ->
                        val coreNum = rowIdx * 2 + colIdx
                        val freq = coreFreqsMhz.getOrNull(coreNum)
                        CoreMeterCell(
                            coreIndex = coreNum,
                            usagePct = pct,
                            freqMhz = freq,
                            modifier = Modifier.weight(1f)
                        )
                    }
                    if (pair.size == 1) {
                        Spacer(modifier = Modifier.weight(1f))
                    }
                }
            }
        }
    }
}

@Composable
private fun CoreMeterCell(
    coreIndex: Int,
    usagePct: Float,
    freqMhz: Int?,
    modifier: Modifier = Modifier
) {
    val barColor = when {
        usagePct >= 85f -> RedStop
        usagePct >= 60f -> AmberWarning
        else -> GoldPrimary
    }
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(10.dp))
            .background(ObsidianElevated)
            .border(1.dp, ObsidianOutline, RoundedCornerShape(10.dp))
            .padding(10.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text(
                text = "CPU$coreIndex",
                style = MaterialTheme.typography.labelSmall,
                color = TextPrimary
            )
            Text(
                text = if (freqMhz != null) "${usagePct.toInt()}% • ${freqMhz}MHz" else "${usagePct.toInt()}%",
                style = MaterialTheme.typography.labelSmall,
                color = barColor
            )
        }
        Spacer(modifier = Modifier.height(6.dp))
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(6.dp)
                .clip(RoundedCornerShape(3.dp))
                .background(ObsidianBg)
        ) {
            Box(
                modifier = Modifier
                    .fillMaxWidth((usagePct / 100f).coerceIn(0.03f, 1f))
                    .height(6.dp)
                    .clip(RoundedCornerShape(3.dp))
                    .background(barColor)
            )
        }
    }
}

@Composable
private fun LegendDot(color: Color, label: String) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Box(
            modifier = Modifier
                .size(8.dp)
                .clip(CircleShape)
                .background(color)
        )
        Spacer(modifier = Modifier.width(5.dp))
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = TextSecondary
        )
    }
}
