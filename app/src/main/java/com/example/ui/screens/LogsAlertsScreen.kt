package com.example.ui.screens

import android.Manifest
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material.icons.filled.FilterList
import androidx.compose.material.icons.filled.NotificationsActive
import androidx.compose.material.icons.filled.NotificationsNone
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material.icons.filled.Terminal
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedIconButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.model.AlertRule
import com.example.model.AlertRuleType
import com.example.model.AlertSeverity
import com.example.model.LogSeverity
import com.example.ui.TargsUiState
import com.example.ui.components.PasteableOutlinedTextField
import com.example.ui.components.PrimaryButton
import com.example.ui.components.SecondaryButton
import com.example.ui.components.StatusPill
import com.example.ui.components.TacticalActionButton
import com.example.ui.components.TacticalCard
import com.example.ui.components.TargsStateCard
import com.example.ui.components.targsFilterChipBorder
import com.example.ui.components.targsFilterChipColors
import com.example.ui.components.targsOutlinedTextFieldColors
import com.example.ui.components.targsSwitchColors
import com.example.ui.theme.AmberWarning
import com.example.ui.theme.GoldMuted
import com.example.ui.theme.GoldPrimary
import com.example.ui.theme.GoldStroke
import com.example.ui.theme.GreenLive
import com.example.ui.theme.ObsidianOutline
import com.example.ui.theme.RedStop
import com.example.ui.theme.TextMuted
import com.example.ui.theme.TextPrimary
import com.example.ui.theme.TextSecondary

private val LogControlShape = RoundedCornerShape(12.dp)

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun LogsAlertsScreen(
    state: TargsUiState,
    onStartLogs: () -> Unit,
    onStopLogs: () -> Unit,
    onClearLogs: () -> Unit,
    onUpdateLogFilters: (LogSeverity?, Boolean, String) -> Unit,
    onToggleAlertRule: (String) -> Unit,
    onUpdateAlertRule: (AlertRule) -> Unit,
    onAcknowledgeAll: () -> Unit,
    onToggleAlertNotifications: (Boolean) -> Unit,
    modifier: Modifier = Modifier
) {
    var showAlertRulesSection by remember { mutableStateOf(false) }

    val notifPermLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { granted ->
        onToggleAlertNotifications(granted)
    }

    val filteredLogs = remember(
        state.logs,
        state.logSeverityFilter,
        state.logTargetOnly,
        state.logSearchQuery
    ) {
        state.logs.filter { entry ->
            val sevOk = state.logSeverityFilter == null || entry.severity == state.logSeverityFilter
            val targetOk = !state.logTargetOnly || entry.matchesTarget
            val queryOk = state.logSearchQuery.isBlank() ||
                entry.tag.contains(state.logSearchQuery, ignoreCase = true) ||
                entry.message.contains(state.logSearchQuery, ignoreCase = true)
            sevOk && targetOk && queryOk
        }
    }

    val chipColors = targsFilterChipColors()

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item(key = "logs_header", contentType = "logs_header") {
            TacticalCard(borderColor = GoldStroke) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "LOGCAT & ALERTS",
                            style = MaterialTheme.typography.titleSmall,
                            color = GoldPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            text = if (state.rootStatus.isRootAvailable) "Root logcat active" else "User-space logcat",
                            style = MaterialTheme.typography.bodySmall,
                            color = TextSecondary
                        )
                    }
                    Spacer(modifier = Modifier.width(8.dp))
                    StatusPill(
                        text = if (state.isStreamingLogs) "LIVE" else "PAUSED",
                        accentColor = if (state.isStreamingLogs) GreenLive else AmberWarning
                    )
                }
                Spacer(modifier = Modifier.height(12.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    TacticalActionButton(
                        text = if (state.isStreamingLogs) "Pause" else "Stream",
                        icon = if (state.isStreamingLogs) Icons.Default.Stop else Icons.Default.PlayArrow,
                        accent = if (state.isStreamingLogs) RedStop else GreenLive,
                        filled = true,
                        onClick = { if (state.isStreamingLogs) onStopLogs() else onStartLogs() },
                        modifier = Modifier
                            .weight(1f)
                            .testTag("toggle_logcat_button")
                    )
                    SecondaryButton(
                        text = if (showAlertRulesSection) "Logs" else "Alerts (${state.alerts.count { !it.acknowledged }})",
                        icon = if (showAlertRulesSection) Icons.Default.Terminal else Icons.Default.NotificationsActive,
                        onClick = { showAlertRulesSection = !showAlertRulesSection },
                        modifier = Modifier
                            .weight(1f)
                            .testTag("toggle_alert_rules_button")
                    )
                }
            }
        }

        if (showAlertRulesSection) {
            item(key = "alerts_push_card", contentType = "tactical_card") {
                TacticalCard(borderColor = GoldMuted) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "Push Notifications",
                                style = MaterialTheme.typography.titleSmall,
                                color = TextPrimary
                            )
                            Text(
                                text = "CPU, net burst & fatal alerts",
                                style = MaterialTheme.typography.bodySmall,
                                color = TextSecondary
                            )
                        }
                        Spacer(modifier = Modifier.width(12.dp))
                        Switch(
                            checked = state.alertNotificationsEnabled,
                            onCheckedChange = { enable ->
                                if (enable && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                                    notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                                } else {
                                    onToggleAlertNotifications(enable)
                                }
                            },
                            colors = targsSwitchColors(),
                            modifier = Modifier.testTag("alert_notifications_switch")
                        )
                    }
                }
            }

            items(state.alertRules, key = { it.id }, contentType = { "alert_rule" }) { rule ->
                AlertRuleEditorCard(
                    rule = rule,
                    onToggle = { onToggleAlertRule(rule.id) },
                    onUpdate = onUpdateAlertRule
                )
            }

            item(key = "alerts_history_hdr", contentType = "section_header") {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 4.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "ALERT HISTORY (${state.alerts.size})",
                        style = MaterialTheme.typography.labelMedium,
                        color = TextSecondary,
                        fontWeight = FontWeight.Bold
                    )
                    if (state.alerts.any { !it.acknowledged }) {
                        TacticalActionButton(
                            text = "Ack All",
                            accent = AmberWarning,
                            filled = false,
                            onClick = onAcknowledgeAll,
                            modifier = Modifier.testTag("ack_all_alerts_button")
                        )
                    }
                }
            }

            if (state.alerts.isEmpty()) {
                item(key = "alerts_empty", contentType = "empty_state") {
                    TargsStateCard(
                        title = "No Alerts Triggered",
                        subtitle = "Enabled CPU, network burst, and logcat rules will record events here.",
                        icon = Icons.Default.NotificationsNone,
                        accent = GoldPrimary
                    )
                }
            } else {
                items(state.alerts, key = { it.id }, contentType = { "alert_item" }) { alert ->
                    val severityColor = when (alert.severity) {
                        AlertSeverity.CRITICAL -> RedStop
                        AlertSeverity.WARNING -> AmberWarning
                        AlertSeverity.INFO -> GoldPrimary
                    }
                    TacticalCard(
                        borderColor = if (!alert.acknowledged) {
                            severityColor.copy(alpha = 0.65f)
                        } else {
                            ObsidianOutline
                        }
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = alert.title,
                                style = MaterialTheme.typography.titleSmall,
                                color = severityColor,
                                fontWeight = FontWeight.Bold,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f)
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            StatusPill(
                                text = if (alert.acknowledged) "ACK" else alert.severity.name,
                                accentColor = if (alert.acknowledged) TextMuted else severityColor
                            )
                        }
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(
                            text = alert.detail,
                            style = MaterialTheme.typography.bodySmall,
                            color = TextPrimary
                        )
                    }
                }
            }
        } else {
            item(key = "logs_filter_bar", contentType = "filter_bar") {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    PasteableOutlinedTextField(
                        value = state.logSearchQuery,
                        onValueChange = {
                            onUpdateLogFilters(state.logSeverityFilter, state.logTargetOnly, it)
                        },
                        label = "Filter tag or message (e.g. mux, freefire, ssl)",
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("log_search_input")
                    )
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        FilterChip(
                            selected = state.logTargetOnly,
                            onClick = {
                                onUpdateLogFilters(state.logSeverityFilter, !state.logTargetOnly, state.logSearchQuery)
                            },
                            colors = chipColors,
                            border = targsFilterChipBorder(selected = state.logTargetOnly),
                            shape = LogControlShape,
                            label = { Text("Target Only", maxLines = 1, softWrap = false, overflow = TextOverflow.Ellipsis) }
                        )
                        val allSelected = state.logSeverityFilter == null
                        FilterChip(
                            selected = allSelected,
                            onClick = {
                                onUpdateLogFilters(null, state.logTargetOnly, state.logSearchQuery)
                            },
                            colors = chipColors,
                            border = targsFilterChipBorder(selected = allSelected),
                            shape = LogControlShape,
                            label = { Text("ALL", maxLines = 1, softWrap = false, overflow = TextOverflow.Ellipsis) }
                        )
                        listOf(LogSeverity.ERROR, LogSeverity.WARN, LogSeverity.INFO, LogSeverity.DEBUG).forEach { sev ->
                            val selected = state.logSeverityFilter == sev
                            FilterChip(
                                selected = selected,
                                onClick = {
                                    onUpdateLogFilters(sev, state.logTargetOnly, state.logSearchQuery)
                                },
                                colors = chipColors,
                                border = targsFilterChipBorder(selected = selected),
                                shape = LogControlShape,
                                label = { Text(sev.name, maxLines = 1, softWrap = false, overflow = TextOverflow.Ellipsis) }
                            )
                        }
                        OutlinedIconButton(
                            onClick = onClearLogs,
                            shape = LogControlShape,
                            border = BorderStroke(1.dp, RedStop.copy(alpha = 0.6f)),
                            modifier = Modifier
                                .size(48.dp)
                                .testTag("clear_logs_button")
                        ) {
                            Icon(
                                imageVector = Icons.Default.DeleteSweep,
                                contentDescription = "Clear logs",
                                tint = RedStop
                            )
                        }
                    }
                }
            }

            if (filteredLogs.isEmpty()) {
                item(key = "logs_empty", contentType = "empty_state") {
                    when {
                        state.logs.isEmpty() && state.isStreamingLogs -> {
                            TargsStateCard(
                                title = "Listening for Logcat",
                                subtitle = "Waiting for incoming system or target app log lines...",
                                accent = GoldPrimary,
                                isLoading = true
                            )
                        }
                        state.logs.isEmpty() -> {
                            TargsStateCard(
                                title = "Logcat Stream Paused",
                                subtitle = "Start streaming to monitor live system and target app logs.",
                                icon = Icons.Default.Terminal,
                                accent = GoldPrimary,
                                actionLabel = "Start Stream",
                                onAction = onStartLogs,
                                actionTestTag = "empty_start_logs_button"
                            )
                        }
                        else -> {
                            TargsStateCard(
                                title = "No Matching Entries",
                                subtitle = "Adjust your search query, severity filter, or Mux-only toggle.",
                                icon = Icons.Default.FilterList,
                                accent = GoldPrimary,
                                actionLabel = "Reset Filters",
                                onAction = { onUpdateLogFilters(null, false, "") },
                                actionFilled = false,
                                actionTestTag = "reset_log_filters_button"
                            )
                        }
                    }
                }
            } else {
                items(filteredLogs, key = { it.id }, contentType = { "log_row" }) { entry ->
                    val sevColor = when (entry.severity) {
                        LogSeverity.FATAL, LogSeverity.ERROR -> RedStop
                        LogSeverity.WARN -> AmberWarning
                        LogSeverity.INFO -> GreenLive
                        LogSeverity.DEBUG -> GoldPrimary
                        else -> TextSecondary
                    }
                    TacticalCard(
                        borderColor = if (entry.matchesTarget) GoldStroke else ObsidianOutline
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "${entry.severity.code}/${entry.tag}",
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.Bold,
                                color = sevColor,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f)
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(
                                text = "${entry.timestamp} | PID ${entry.pid}",
                                style = MaterialTheme.typography.labelSmall,
                                color = TextMuted,
                                maxLines = 1,
                                softWrap = false
                            )
                        }
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(
                            text = entry.message,
                            style = MaterialTheme.typography.bodySmall,
                            color = TextPrimary
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun AlertRuleEditorCard(
    rule: AlertRule,
    onToggle: () -> Unit,
    onUpdate: (AlertRule) -> Unit
) {
    var thresholdText by remember(rule.id, rule.thresholdValue) {
        mutableStateOf(rule.thresholdValue.toInt().toString())
    }
    var patternText by remember(rule.id, rule.pattern) {
        mutableStateOf(rule.pattern)
    }

    TacticalCard(borderColor = if (rule.enabled) GoldMuted else ObsidianOutline) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = rule.name,
                    style = MaterialTheme.typography.titleSmall,
                    color = TextPrimary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = rule.type.name,
                    style = MaterialTheme.typography.labelSmall,
                    color = GoldPrimary
                )
            }
            Spacer(modifier = Modifier.width(12.dp))
            Switch(
                checked = rule.enabled,
                onCheckedChange = { onToggle() },
                colors = targsSwitchColors()
            )
        }
        Spacer(modifier = Modifier.height(10.dp))
        if (rule.type == AlertRuleType.CPU_THRESHOLD || rule.type == AlertRuleType.NET_RATE_KBPS) {
            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                OutlinedTextField(
                    value = thresholdText,
                    onValueChange = { thresholdText = it },
                    label = {
                        Text(
                            text = if (rule.type == AlertRuleType.CPU_THRESHOLD) "Threshold (%)" else "Threshold (kbps)",
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    },
                    singleLine = true,
                    shape = LogControlShape,
                    colors = targsOutlinedTextFieldColors(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    modifier = Modifier.weight(1f)
                )
                PrimaryButton(
                    text = "Save",
                    onClick = {
                        val v = thresholdText.toFloatOrNull() ?: rule.thresholdValue
                        onUpdate(rule.copy(thresholdValue = v))
                    }
                )
            }
        } else {
            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                PasteableOutlinedTextField(
                    value = patternText,
                    onValueChange = { patternText = it },
                    label = if (rule.type == AlertRuleType.MUX_PATTERN_HEX) "Hex Needle (e.g. FF 00)" else "Keywords (| separated)",
                    modifier = Modifier.weight(1f)
                )
                PrimaryButton(
                    text = "Save",
                    onClick = { onUpdate(rule.copy(pattern = patternText)) }
                )
            }
        }
    }
}
