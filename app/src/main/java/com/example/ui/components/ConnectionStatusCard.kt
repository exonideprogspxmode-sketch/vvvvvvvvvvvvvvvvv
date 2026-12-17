package com.example.ui.components

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.ErrorOutline
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.Lan
import androidx.compose.material.icons.filled.NetworkCheck
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Schedule
import androidx.compose.material.icons.filled.SettingsEthernet
import androidx.compose.material.icons.filled.SignalCellularAlt
import androidx.compose.material.icons.filled.VpnKey
import androidx.compose.material.icons.filled.Wifi
import androidx.compose.material.icons.filled.WifiOff
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.core.DeviceNetworkStatus
import com.example.core.EndpointCheckPhase
import com.example.core.LocalEndpointStatus
import com.example.ui.theme.AmberWarning
import com.example.ui.theme.GoldMuted
import com.example.ui.theme.GoldPrimary
import com.example.ui.theme.GreenLive
import com.example.ui.theme.ObsidianElevated
import com.example.ui.theme.ObsidianOutline
import com.example.ui.theme.ObsidianSurface
import com.example.ui.theme.RedStop
import com.example.ui.theme.TerminalCyan
import com.example.ui.theme.TerminalCyanMuted
import com.example.ui.theme.TextMuted
import com.example.ui.theme.TextPrimary
import com.example.ui.theme.TextSecondary

@Composable
fun ConnectionStatusCard(
    networkStatus: DeviceNetworkStatus,
    endpointStatus: LocalEndpointStatus,
    isCapturing: Boolean,
    hasCaptureError: Boolean,
    captureModeLabel: String,
    bufferedPacketCount: Int,
    latencyMs: Int,
    overlayActive: Boolean,
    hasOverlayPermission: Boolean,
    onUpdateEndpointHost: (String) -> Unit,
    onUpdateEndpointPort: (String) -> Unit,
    onCheckEndpointNow: () -> Unit,
    onToggleAutoRefresh: (Boolean) -> Unit,
    onOpenPacketsTab: () -> Unit,
    onToggleHudOrPermission: () -> Unit,
    modifier: Modifier = Modifier
) {
    var checkerExpanded by rememberSaveable { mutableStateOf(false) }

    val (netPill, netAccent, netIcon) = when {
        !networkStatus.isConnected -> Triple(
            stringResource(R.string.status_offline),
            RedStop,
            Icons.Default.WifiOff
        )
        networkStatus.isValidated -> Triple(
            stringResource(R.string.status_online),
            GreenLive,
            transportIcon(networkStatus.transportLabel)
        )
        else -> Triple(
            stringResource(R.string.status_limited),
            AmberWarning,
            transportIcon(networkStatus.transportLabel)
        )
    }

    val subtitleParts = buildList {
        if (networkStatus.isConnected) {
            add(networkStatus.transportLabel)
            if (networkStatus.hasVpnTransport && networkStatus.transportLabel != "VPN") add("VPN")
            if (networkStatus.localIpAddress.isNotBlank()) add(networkStatus.localIpAddress)
            else if (networkStatus.interfaceName.isNotBlank()) add(networkStatus.interfaceName)
        } else {
            add(stringResource(R.string.connection_no_active_network))
        }
    }.joinToString(" • ")

    TacticalCard(
        borderColor = if (networkStatus.isConnected) TerminalCyan.copy(alpha = 0.50f) else RedStop.copy(alpha = 0.6f),
        modifier = modifier.testTag("connection_status_card")
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                modifier = Modifier.weight(1f),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(
                    imageVector = netIcon,
                    contentDescription = stringResource(R.string.connection_icon_desc),
                    tint = netAccent,
                    modifier = Modifier.size(22.dp)
                )
                Spacer(modifier = Modifier.width(10.dp))
                Column {
                    Text(
                        text = stringResource(R.string.connection_status_title),
                        style = MaterialTheme.typography.labelSmall,
                        color = TerminalCyan,
                        maxLines = 1,
                        softWrap = false
                    )
                    Text(
                        text = subtitleParts,
                        style = MaterialTheme.typography.titleSmall,
                        color = TextPrimary,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
            Spacer(modifier = Modifier.width(8.dp))
            StatusPill(
                text = netPill,
                accentColor = netAccent,
                modifier = Modifier.testTag("connection_overall_pill")
            )
        }

        Spacer(modifier = Modifier.height(12.dp))

        // Quick Connect / Start Telemetry Button
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            val isLive = isCapturing
            TacticalActionButton(
                text = if (isLive) "STOP CAPTURE & DISCONNECT" else "QUICK CONNECT & START",
                icon = if (isLive) Icons.Default.Refresh else Icons.Default.CheckCircle,
                accent = if (isLive) RedStop else GreenLive,
                filled = true,
                isLoading = captureModeLabel.equals("RECOVERING", ignoreCase = true),
                onClick = {
                    onCheckEndpointNow()
                    onToggleHudOrPermission()
                },
                modifier = Modifier
                    .weight(1f)
                    .testTag("quick_connect_toggle_button")
            )
        }

        Spacer(modifier = Modifier.height(12.dp))

        // 2x2 at-a-glance status tiles
        val (capValue, capSub, capAccent) = when {
            captureModeLabel.equals("RECOVERING", ignoreCase = true) -> Triple(
                stringResource(R.string.status_recovering),
                stringResource(R.string.connection_capture_restoring),
                AmberWarning
            )
            isCapturing -> Triple(
                stringResource(R.string.status_live),
                stringResource(R.string.connection_packets_count, bufferedPacketCount),
                GreenLive
            )
            hasCaptureError -> Triple(
                stringResource(R.string.status_error),
                stringResource(R.string.connection_tap_to_inspect),
                RedStop
            )
            else -> Triple(
                stringResource(R.string.status_ready),
                stringResource(R.string.connection_packets_count, bufferedPacketCount),
                TerminalCyan
            )
        }

        val netSub = when {
            !networkStatus.isConnected -> stringResource(R.string.connection_check_wifi_data)
            latencyMs > 0 -> {
                val meterTag = if (networkStatus.isMetered) " • Metered" else ""
                "${latencyMs} ms$meterTag"
            }
            networkStatus.interfaceName.isNotBlank() -> networkStatus.interfaceName
            else -> if (networkStatus.isValidated) "Internet OK" else "Limited"
        }

        val (hudValue, hudSub, hudAccent) = when {
            overlayActive -> Triple(
                stringResource(R.string.status_active),
                stringResource(R.string.connection_hud_running),
                TerminalCyan
            )
            !hasOverlayPermission -> Triple(
                stringResource(R.string.status_no_perm),
                stringResource(R.string.connection_tap_to_allow),
                AmberWarning
            )
            else -> Triple(
                stringResource(R.string.status_off),
                stringResource(R.string.connection_tap_to_start),
                TextSecondary
            )
        }

        val (epValue, epSub, epAccent) = when (endpointStatus.phase) {
            EndpointCheckPhase.CONNECTED -> Triple(
                stringResource(R.string.status_connected),
                "${endpointStatus.host}:${endpointStatus.portText} • ${endpointStatus.latencyMs ?: 1} ms",
                GreenLive
            )
            EndpointCheckPhase.CHECKING -> Triple(
                stringResource(R.string.status_checking),
                "${endpointStatus.host}:${endpointStatus.portText}",
                TerminalCyan
            )
            EndpointCheckPhase.UNREACHABLE -> Triple(
                stringResource(R.string.status_offline),
                "${endpointStatus.host}:${endpointStatus.portText}",
                RedStop
            )
            EndpointCheckPhase.INVALID -> Triple(
                stringResource(R.string.status_invalid),
                stringResource(R.string.connection_tap_to_edit),
                AmberWarning
            )
            EndpointCheckPhase.IDLE -> Triple(
                stringResource(R.string.status_idle),
                stringResource(R.string.connection_not_checked),
                TextSecondary
            )
        }

        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                StatusOverviewTile(
                    label = stringResource(R.string.connection_tile_capture),
                    value = capValue,
                    subtitle = capSub,
                    accent = capAccent,
                    onClick = onOpenPacketsTab,
                    modifier = Modifier
                        .weight(1f)
                        .testTag("status_tile_capture")
                )
                StatusOverviewTile(
                    label = stringResource(R.string.connection_tile_network),
                    value = if (networkStatus.isConnected) networkStatus.transportLabel.uppercase() else stringResource(R.string.status_offline),
                    subtitle = netSub,
                    accent = netAccent,
                    onClick = null,
                    modifier = Modifier
                        .weight(1f)
                        .testTag("status_tile_network")
                )
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                StatusOverviewTile(
                    label = stringResource(R.string.connection_tile_hud),
                    value = hudValue,
                    subtitle = hudSub,
                    accent = hudAccent,
                    onClick = onToggleHudOrPermission,
                    modifier = Modifier
                        .weight(1f)
                        .testTag("status_tile_hud")
                )
                StatusOverviewTile(
                    label = stringResource(R.string.connection_tile_local_check),
                    value = epValue,
                    subtitle = epSub,
                    accent = epAccent,
                    isLoading = endpointStatus.phase == EndpointCheckPhase.CHECKING,
                    onClick = { checkerExpanded = !checkerExpanded },
                    modifier = Modifier
                        .weight(1f)
                        .testTag("status_tile_local_check")
                )
            }
        }

        networkStatus.systemProxyLabel?.let { proxy ->
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = stringResource(R.string.connection_system_proxy, proxy),
                style = MaterialTheme.typography.labelSmall,
                color = AmberWarning,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.testTag("connection_system_proxy_label")
            )
        }

        Spacer(modifier = Modifier.height(10.dp))
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .minimumInteractiveComponentSize()
                .clip(RoundedCornerShape(12.dp))
                .background(ObsidianElevated)
                .border(1.dp, ObsidianOutline, RoundedCornerShape(12.dp))
                .clickable { checkerExpanded = !checkerExpanded }
                .padding(horizontal = 12.dp, vertical = 10.dp)
                .testTag("connection_toggle_local_checker_button"),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.weight(1f)
            ) {
                Icon(
                    imageVector = Icons.Default.Lan,
                    contentDescription = null,
                    tint = TerminalCyan,
                    modifier = Modifier.size(18.dp)
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = if (checkerExpanded) {
                        stringResource(R.string.connection_hide_local_check)
                    } else {
                        stringResource(R.string.connection_open_local_check)
                    },
                    style = MaterialTheme.typography.labelLarge,
                    color = TextPrimary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Icon(
                imageVector = if (checkerExpanded) Icons.Default.ExpandLess else Icons.Default.ExpandMore,
                contentDescription = if (checkerExpanded) {
                    stringResource(R.string.connection_collapse_desc)
                } else {
                    stringResource(R.string.connection_expand_desc)
                },
                tint = TerminalCyan
            )
        }

        AnimatedVisibility(visible = checkerExpanded) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 10.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .background(ObsidianSurface)
                    .border(1.dp, TerminalCyanMuted, RoundedCornerShape(10.dp))
                    .padding(12.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedTextField(
                        value = endpointStatus.host,
                        onValueChange = onUpdateEndpointHost,
                        label = {
                            Text(
                                text = stringResource(R.string.connection_host_label),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        },
                        singleLine = true,
                        shape = RoundedCornerShape(12.dp),
                        colors = targsOutlinedTextFieldColors(),
                        modifier = Modifier
                            .weight(1.5f)
                            .testTag("connection_host_input")
                    )
                    OutlinedTextField(
                        value = endpointStatus.portText,
                        onValueChange = { raw ->
                            val digits = raw.filter(Char::isDigit).take(5)
                            onUpdateEndpointPort(digits)
                        },
                        label = {
                            Text(
                                text = stringResource(R.string.connection_port_label),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        },
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        shape = RoundedCornerShape(12.dp),
                        colors = targsOutlinedTextFieldColors(),
                        modifier = Modifier
                            .weight(0.9f)
                            .testTag("connection_port_input")
                    )
                }

                val (bannerIcon, bannerColor) = when (endpointStatus.phase) {
                    EndpointCheckPhase.CONNECTED -> Icons.Default.CheckCircle to GreenLive
                    EndpointCheckPhase.UNREACHABLE -> Icons.Default.ErrorOutline to RedStop
                    EndpointCheckPhase.INVALID -> Icons.Default.ErrorOutline to AmberWarning
                    EndpointCheckPhase.CHECKING -> Icons.Default.NetworkCheck to TerminalCyan
                    EndpointCheckPhase.IDLE -> Icons.Default.Schedule to TextSecondary
                }
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .background(bannerColor.copy(alpha = 0.10f))
                        .border(1.dp, bannerColor.copy(alpha = 0.35f), RoundedCornerShape(10.dp))
                        .padding(horizontal = 10.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    if (endpointStatus.phase == EndpointCheckPhase.CHECKING) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(16.dp),
                            strokeWidth = 2.dp,
                            color = TerminalCyan
                        )
                    } else {
                        Icon(
                            imageVector = bannerIcon,
                            contentDescription = null,
                            tint = bannerColor,
                            modifier = Modifier.size(16.dp)
                        )
                    }
                    Spacer(modifier = Modifier.width(8.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = endpointStatus.statusMessage,
                            style = MaterialTheme.typography.bodySmall,
                            color = TextPrimary,
                            modifier = Modifier.testTag("connection_check_result_text")
                        )
                        if (endpointStatus.lastCheckedText.isNotBlank()) {
                            Text(
                                text = stringResource(R.string.connection_last_checked, endpointStatus.lastCheckedText),
                                style = MaterialTheme.typography.labelSmall,
                                color = TextMuted
                            )
                        }
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    TacticalActionButton(
                        text = if (endpointStatus.phase == EndpointCheckPhase.CHECKING) {
                            stringResource(R.string.status_checking)
                        } else {
                            stringResource(R.string.connection_check_now)
                        },
                        icon = Icons.Default.Refresh,
                        accent = GoldPrimary,
                        filled = true,
                        isLoading = endpointStatus.phase == EndpointCheckPhase.CHECKING,
                        onClick = onCheckEndpointNow,
                        modifier = Modifier
                            .weight(1f)
                            .testTag("connection_check_now_button")
                    )
                    FilterChip(
                        selected = endpointStatus.autoRefresh,
                        onClick = { onToggleAutoRefresh(!endpointStatus.autoRefresh) },
                        colors = targsFilterChipColors(),
                        border = targsFilterChipBorder(selected = endpointStatus.autoRefresh),
                        shape = RoundedCornerShape(12.dp),
                        label = {
                            Text(
                                text = stringResource(R.string.connection_auto_check),
                                maxLines = 1,
                                softWrap = false
                            )
                        },
                        modifier = Modifier.testTag("connection_auto_check_chip")
                    )
                }

                Text(
                    text = stringResource(R.string.connection_local_check_note),
                    style = MaterialTheme.typography.labelSmall,
                    color = TextMuted
                )
            }
        }
    }
}

@Composable
private fun StatusOverviewTile(
    label: String,
    value: String,
    subtitle: String,
    accent: Color,
    isLoading: Boolean = false,
    onClick: (() -> Unit)?,
    modifier: Modifier = Modifier
) {
    val shape = RoundedCornerShape(12.dp)
    val baseModifier = modifier
        .heightIn(min = 66.dp)
        .clip(shape)
        .background(ObsidianElevated)
        .border(1.dp, ObsidianOutline, shape)
        .let { m -> if (onClick != null) m.clickable(onClick = onClick) else m }
        .padding(horizontal = 10.dp, vertical = 8.dp)

    Column(
        modifier = baseModifier,
        verticalArrangement = Arrangement.spacedBy(2.dp)
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = TextMuted,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis
        )
        Row(verticalAlignment = Alignment.CenterVertically) {
            if (isLoading) {
                CircularProgressIndicator(
                    modifier = Modifier.size(10.dp),
                    strokeWidth = 1.5.dp,
                    color = accent
                )
            } else {
                Box(
                    modifier = Modifier
                        .size(7.dp)
                        .clip(CircleShape)
                        .background(accent)
                )
            }
            Spacer(modifier = Modifier.width(6.dp))
            Text(
                text = value,
                style = MaterialTheme.typography.labelLarge,
                fontWeight = FontWeight.Bold,
                color = accent,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Ellipsis
            )
        }
        Text(
            text = subtitle,
            style = MaterialTheme.typography.labelSmall,
            color = TextSecondary,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

private fun transportIcon(transportLabel: String): ImageVector = when (transportLabel) {
    "Wi-Fi" -> Icons.Default.Wifi
    "Cellular" -> Icons.Default.SignalCellularAlt
    "Ethernet" -> Icons.Default.SettingsEthernet
    "VPN" -> Icons.Default.VpnKey
    "Offline" -> Icons.Default.WifiOff
    else -> Icons.Default.NetworkCheck
}
