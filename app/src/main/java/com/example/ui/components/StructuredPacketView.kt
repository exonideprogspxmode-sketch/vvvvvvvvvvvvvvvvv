package com.example.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.core.FieldValueKind
import com.example.core.SectionAccent
import com.example.core.StructuredField
import com.example.core.StructuredPacketReport
import com.example.core.SyntaxHighlighter
import com.example.ui.theme.GreenLive
import com.example.ui.theme.ObsidianCard
import com.example.ui.theme.ObsidianOutline
import com.example.ui.theme.TextMuted
import com.example.ui.theme.TextPrimary
import com.example.ui.theme.TextSecondary

/**
 * Composable structured packet report rendered inside the main app's [PacketInspectorSheet].
 * Displays PACKET TYPE header card, collapsible decoded field sections, and a RAW / HEX card
 * that stays collapsed by default.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun StructuredPacketReportView(
    report: StructuredPacketReport,
    rawHexForCopy: String,
    modifier: Modifier = Modifier
) {
    val collapsedMap = remember(report.packetId, report.packetName, report.kindBadge, report.sections.size) {
        mutableStateMapOf<String, Boolean>().apply {
            report.sections.filter { it.collapsedByDefault }.forEach { put(it.title, true) }
        }
    }
    var hexExpanded by remember(report.packetId) { mutableStateOf(false) }

    val catColor = if (report.isRecognized) {
        SyntaxHighlighter.magicCategoryColorCompose(report.category)
    } else {
        SyntaxHighlighter.COMPOSE_MUTED_GOLD
    }
    val cardShape = RoundedCornerShape(14.dp)

    Column(
        modifier = modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // 1. PACKET TYPE card
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(cardShape)
                .background(ObsidianCard)
                .border(1.dp, catColor.copy(alpha = 0.55f), cardShape)
                .padding(12.dp)
                .testTag("structured_packet_type_card")
        ) {
            Text(
                text = "PACKET TYPE",
                style = MaterialTheme.typography.labelSmall,
                fontWeight = FontWeight.Bold,
                color = catColor
            )
            Spacer(modifier = Modifier.height(6.dp))
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                StructuredBadgePill(label = report.categoryLabel, accent = catColor)
                StructuredBadgePill(label = report.kindBadge, accent = SyntaxHighlighter.COMPOSE_BOOL)
                report.region?.let { reg ->
                    StructuredBadgePill(label = reg, accent = GreenLive)
                }
            }
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = report.packetName,
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold,
                color = TextPrimary,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(modifier = Modifier.height(8.dp))
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(1.dp)
                    .background(ObsidianOutline)
            )
            Spacer(modifier = Modifier.height(6.dp))
            report.typeFields.forEach { field ->
                StructuredFieldRow(field = field)
            }
        }

        // 2. Collapsible decoded sections
        if (report.sections.isEmpty()) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(cardShape)
                    .background(ObsidianCard)
                    .border(1.dp, ObsidianOutline, cardShape)
                    .padding(12.dp)
            ) {
                Text(
                    text = if (report.rawByteCount == 0) {
                        "No payload bytes in this packet."
                    } else {
                        "No structured fields parsed for this ${report.rawByteCount}B frame. Expand RAW / HEX or switch to HEX / UTF-8."
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = TextSecondary
                )
            }
        }
        report.sections.forEachIndexed { idx, section ->
            val accent = sectionAccentColor(section.accent)
            val isCollapsed = collapsedMap[section.title] == true
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(cardShape)
                    .background(ObsidianCard)
                    .border(1.dp, accent.copy(alpha = 0.45f), cardShape)
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp)
                        .clickable { collapsedMap[section.title] = !isCollapsed }
                        .padding(horizontal = 12.dp, vertical = 10.dp)
                        .testTag("structured_section_toggle_$idx"),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "${section.title} (${section.fields.size})",
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.Bold,
                        color = accent,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = if (isCollapsed) "EXPAND" else "HIDE",
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.Bold,
                        color = TextSecondary
                    )
                }
                if (!isCollapsed) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(1.dp)
                            .background(ObsidianOutline)
                    )
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 12.dp, vertical = 8.dp),
                        verticalArrangement = Arrangement.spacedBy(2.dp)
                    ) {
                        section.fields.forEach { field ->
                            StructuredFieldRow(field = field)
                        }
                    }
                }
            }
        }

        // 3. RAW / HEX collapsible card (collapsed by default)
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(cardShape)
                .background(ObsidianCard)
                .border(1.dp, ObsidianOutline, cardShape)
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 48.dp)
                    .clickable { hexExpanded = !hexExpanded }
                    .padding(horizontal = 12.dp, vertical = 10.dp)
                    .testTag("structured_raw_hex_toggle"),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "RAW / HEX (${report.rawByteCount}B)",
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.Bold,
                    color = TextSecondary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = if (hexExpanded) "HIDE" else "EXPAND",
                    style = MaterialTheme.typography.labelSmall,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    color = SyntaxHighlighter.COMPOSE_KEY
                )
            }
            if (hexExpanded) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(1.dp)
                        .background(ObsidianOutline)
                )
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 8.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.End
                    ) {
                        CopyActionChip(label = "Copy Hex", textToCopy = rawHexForCopy, accent = SyntaxHighlighter.COMPOSE_KEY)
                    }
                    Spacer(modifier = Modifier.height(6.dp))
                    val rawDump = report.rawHexDump.ifBlank { "<empty payload>" }
                    val highlightedHex = remember(rawDump) {
                        SyntaxHighlighter.highlightHexAnnotated(rawDump)
                    }
                    Text(
                        text = highlightedHex,
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace,
                        color = TextPrimary
                    )
                }
            }
        }
    }
}

@Composable
private fun StructuredBadgePill(label: String, accent: Color) {
    val pillShape = RoundedCornerShape(8.dp)
    Text(
        text = label,
        style = MaterialTheme.typography.labelSmall,
        fontFamily = FontFamily.Monospace,
        fontWeight = FontWeight.Bold,
        color = accent,
        maxLines = 1,
        softWrap = false,
        overflow = TextOverflow.Ellipsis,
        modifier = Modifier
            .clip(pillShape)
            .background(accent.copy(alpha = 0.16f))
            .border(1.dp, accent.copy(alpha = 0.65f), pillShape)
            .padding(horizontal = 8.dp, vertical = 3.dp)
    )
}

@Composable
private fun StructuredFieldRow(field: StructuredField) {
    val indent = (field.depth * 12).coerceAtMost(40).dp
    val (valueColor, isBold) = when (field.kind) {
        FieldValueKind.TEXT -> TextPrimary to false
        FieldValueKind.NUMBER -> SyntaxHighlighter.COMPOSE_NUMBER to false
        FieldValueKind.BOOL_ON -> SyntaxHighlighter.COMPOSE_STRING to true
        FieldValueKind.BOOL_OFF -> SyntaxHighlighter.COMPOSE_RED to false
        FieldValueKind.HEX -> TextSecondary to false
        FieldValueKind.MUTED -> TextMuted to false
        FieldValueKind.HIGHLIGHT -> SyntaxHighlighter.COMPOSE_BOOL to true
    }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(start = indent, top = 2.dp, bottom = 2.dp),
        verticalAlignment = Alignment.Top
    ) {
        Text(
            text = "${field.key} = ",
            style = MaterialTheme.typography.bodySmall,
            fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.Bold,
            color = SyntaxHighlighter.COMPOSE_KEY,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.widthIn(max = 156.dp)
        )
        Text(
            text = field.value,
            style = MaterialTheme.typography.bodySmall,
            fontFamily = FontFamily.Monospace,
            fontWeight = if (isBold) FontWeight.Bold else FontWeight.Normal,
            color = valueColor,
            modifier = Modifier.weight(1f)
        )
    }
}

private fun sectionAccentColor(accent: SectionAccent): Color = when (accent) {
    SectionAccent.GOLD -> SyntaxHighlighter.COMPOSE_KEY
    SectionAccent.GREEN -> SyntaxHighlighter.COMPOSE_STRING
    SectionAccent.AMBER -> SyntaxHighlighter.COMPOSE_NUMBER
    SectionAccent.RED -> SyntaxHighlighter.COMPOSE_RED
    SectionAccent.MUTED -> SyntaxHighlighter.COMPOSE_MUTED_GOLD
}
