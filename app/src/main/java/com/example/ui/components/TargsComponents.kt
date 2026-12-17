package com.example.ui.components

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.spring
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.ContentPaste
import androidx.compose.material.icons.filled.ErrorOutline
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.LockOpen
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Replay
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CheckboxColors
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.InputChipDefaults
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.SelectableChipColors
import androidx.compose.material3.SliderColors
import androidx.compose.material3.SliderDefaults
import androidx.compose.material3.SwitchColors
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TextFieldColors
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import com.example.core.StructuredPacketFormatter
import com.example.core.SyntaxHighlighter
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.core.Base64Compat
import com.example.core.DnsTlsParser
import com.example.core.MagicCategory
import com.example.core.MagicPacketDecodeResult
import com.example.core.MuxDecoderEngine
import com.example.core.PacketCaptureManager
import com.example.core.ProtoWireDecoder
import com.example.core.TcpStreamReassembler
import com.example.model.CapturedPacket
import com.example.model.CpuSnapshot
import com.example.model.HudMode
import com.example.model.HudSettings
import kotlinx.coroutines.delay
import com.example.model.HudTab
import com.example.model.MuxDecodeOutput
import com.example.model.NetworkThroughput
import com.example.ui.theme.AmberContainer
import com.example.ui.theme.AmberWarning
import com.example.ui.theme.GoldContainer
import com.example.ui.theme.GoldMuted
import com.example.ui.theme.GoldPrimary
import com.example.ui.theme.GoldSoft
import com.example.ui.theme.GoldStroke
import com.example.ui.theme.GreenContainer
import com.example.ui.theme.GreenLive
import com.example.ui.theme.ObsidianBg
import com.example.ui.theme.ObsidianBright
import com.example.ui.theme.ObsidianCard
import com.example.ui.theme.ObsidianElevated
import com.example.ui.theme.ObsidianOutline
import com.example.ui.theme.ObsidianSurface
import com.example.ui.theme.RedContainer
import com.example.ui.theme.RedStop
import com.example.ui.theme.TextDisabled
import com.example.ui.theme.TextMuted
import com.example.ui.theme.TextOnGold
import com.example.ui.theme.TextPrimary
import com.example.ui.theme.TextSecondary
import org.json.JSONArray
import org.json.JSONObject
import java.net.URLDecoder
import kotlin.math.roundToInt

private val CardShape16 = RoundedCornerShape(16.dp)
private val StatShape14 = RoundedCornerShape(14.dp)
private val ButtonShape12 = RoundedCornerShape(12.dp)
private val PillShape10 = RoundedCornerShape(10.dp)
private val ToastPillShape = RoundedCornerShape(24.dp)

@Composable
fun targsFilterChipColors(): SelectableChipColors = FilterChipDefaults.filterChipColors(
    containerColor = ObsidianElevated,
    labelColor = TextSecondary,
    iconColor = TextSecondary,
    selectedContainerColor = GoldPrimary,
    selectedLabelColor = TextOnGold,
    selectedLeadingIconColor = TextOnGold,
    selectedTrailingIconColor = TextOnGold,
    disabledContainerColor = ObsidianSurface,
    disabledLabelColor = TextDisabled
)

@Composable
fun targsFilterChipBorder(
    selected: Boolean,
    enabled: Boolean = true,
    accent: Color? = null
): BorderStroke = FilterChipDefaults.filterChipBorder(
    enabled = enabled,
    selected = selected,
    borderColor = accent?.copy(alpha = 0.65f) ?: ObsidianOutline,
    selectedBorderColor = accent ?: GoldPrimary,
    disabledBorderColor = ObsidianOutline.copy(alpha = 0.5f),
    borderWidth = 1.dp,
    selectedBorderWidth = 1.dp
)

@Composable
fun targsInputChipColors(accent: Color = GoldPrimary): SelectableChipColors {
    val container = when (accent) {
        RedStop -> RedContainer
        GreenLive -> GreenContainer
        AmberWarning -> AmberContainer
        else -> GoldContainer
    }
    return InputChipDefaults.inputChipColors(
        containerColor = ObsidianElevated,
        labelColor = TextSecondary,
        selectedContainerColor = container,
        selectedLabelColor = accent,
        selectedLeadingIconColor = accent,
        selectedTrailingIconColor = accent
    )
}

@Composable
fun targsSwitchColors(): SwitchColors = SwitchDefaults.colors(
    checkedThumbColor = TextOnGold,
    checkedTrackColor = GoldPrimary,
    checkedBorderColor = GoldPrimary,
    uncheckedThumbColor = TextMuted,
    uncheckedTrackColor = ObsidianElevated,
    uncheckedBorderColor = ObsidianOutline,
    disabledCheckedThumbColor = TextDisabled,
    disabledCheckedTrackColor = ObsidianBright,
    disabledUncheckedThumbColor = TextDisabled,
    disabledUncheckedTrackColor = ObsidianSurface
)

@Composable
fun targsSliderColors(): SliderColors = SliderDefaults.colors(
    thumbColor = GoldPrimary,
    activeTrackColor = GoldPrimary,
    inactiveTrackColor = ObsidianOutline,
    activeTickColor = TextOnGold,
    inactiveTickColor = TextMuted
)

@Composable
fun targsCheckboxColors(): CheckboxColors = CheckboxDefaults.colors(
    checkedColor = GoldPrimary,
    uncheckedColor = TextMuted,
    checkmarkColor = TextOnGold
)

@Composable
fun targsOutlinedTextFieldColors(): TextFieldColors = OutlinedTextFieldDefaults.colors(
    focusedContainerColor = ObsidianElevated,
    unfocusedContainerColor = ObsidianSurface,
    disabledContainerColor = ObsidianSurface,
    focusedBorderColor = GoldPrimary,
    unfocusedBorderColor = ObsidianOutline,
    disabledBorderColor = ObsidianOutline.copy(alpha = 0.5f),
    errorBorderColor = RedStop,
    focusedLabelColor = GoldPrimary,
    unfocusedLabelColor = TextMuted,
    focusedTextColor = TextPrimary,
    unfocusedTextColor = TextPrimary,
    cursorColor = GoldPrimary,
    focusedPlaceholderColor = TextMuted,
    unfocusedPlaceholderColor = TextMuted,
    focusedLeadingIconColor = GoldPrimary,
    unfocusedLeadingIconColor = TextSecondary,
    focusedTrailingIconColor = GoldPrimary,
    unfocusedTrailingIconColor = TextSecondary
)

@Composable
fun AppBrandLogo(
    size: Dp = 38.dp,
    modifier: Modifier = Modifier
) {
    Box(
        modifier = modifier
            .size(size)
            .clip(ButtonShape12)
            .background(ObsidianElevated)
            .border(1.2.dp, GoldStroke, ButtonShape12)
    ) {
        Image(
            painter = painterResource(id = R.drawable.targs_codex_icon_1797188391412),
            contentDescription = "Targs Code Logo",
            contentScale = ContentScale.Crop,
            modifier = Modifier.fillMaxSize()
        )
    }
}

@Composable
fun TargetGameLogo(
    installedIcon: ImageBitmap?,
    isInstalled: Boolean,
    size: Dp = 46.dp,
    modifier: Modifier = Modifier
) {
    val borderColor = if (isInstalled) GoldStroke else AmberWarning.copy(alpha = 0.7f)
    Box(
        modifier = modifier
            .size(size)
            .clip(ButtonShape12)
            .background(ObsidianBg)
            .border(1.2.dp, borderColor, ButtonShape12)
    ) {
        if (installedIcon != null) {
            Image(
                bitmap = installedIcon,
                contentDescription = "Installed App Icon",
                contentScale = ContentScale.Crop,
                modifier = Modifier.fillMaxSize()
            )
        } else {
            Image(
                painter = painterResource(id = R.drawable.img_game_mux_logo_1797189850244),
                contentDescription = "Target App Icon",
                contentScale = ContentScale.Crop,
                modifier = Modifier.fillMaxSize()
            )
        }
    }
}

@Composable
fun TacticalCard(
    modifier: Modifier = Modifier,
    borderColor: Color = GoldMuted,
    containerColor: Color = ObsidianCard,
    content: @Composable ColumnScope.() -> Unit
) {
    CompositionLocalProvider(LocalContentColor provides TextPrimary) {
        Column(
            modifier = modifier
                .fillMaxWidth()
                .clip(CardShape16)
                .background(containerColor)
                .border(1.dp, borderColor, CardShape16)
                .padding(16.dp),
            content = content
        )
    }
}

@Composable
fun PrimaryButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    icon: ImageVector? = null
) {
    TacticalActionButton(
        text = text,
        onClick = onClick,
        modifier = modifier,
        accent = GoldPrimary,
        filled = true,
        enabled = enabled,
        icon = icon
    )
}

@Composable
fun SecondaryButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    icon: ImageVector? = null
) {
    TacticalActionButton(
        text = text,
        onClick = onClick,
        modifier = modifier,
        accent = GoldPrimary,
        filled = false,
        enabled = enabled,
        icon = icon
    )
}

@Composable
fun DangerButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    filled: Boolean = false,
    enabled: Boolean = true,
    icon: ImageVector? = null
) {
    TacticalActionButton(
        text = text,
        onClick = onClick,
        modifier = modifier,
        accent = RedStop,
        filled = filled,
        enabled = enabled,
        icon = icon
    )
}

/**
 * Unified, single-line, zero-wrap tactical button with 48dp minimum touch height and 12dp radius.
 */
@Composable
fun TacticalActionButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    accent: Color = GoldPrimary,
    filled: Boolean = false,
    enabled: Boolean = true,
    isLoading: Boolean = false,
    icon: ImageVector? = null
) {
    val tintContainer = when (accent) {
        GreenLive -> GreenContainer
        RedStop -> RedContainer
        AmberWarning -> AmberContainer
        GoldPrimary -> ObsidianElevated
        else -> accent.copy(alpha = 0.16f)
    }
    val bgColor = when {
        !enabled -> ObsidianSurface
        filled -> accent
        else -> tintContainer
    }
    val fgColor = when {
        !enabled -> TextDisabled
        filled -> TextOnGold
        else -> accent
    }
    val borderColor = when {
        !enabled -> ObsidianOutline.copy(alpha = 0.6f)
        filled -> accent
        accent == GoldPrimary -> GoldStroke
        else -> accent.copy(alpha = 0.65f)
    }

    Button(
        onClick = onClick,
        enabled = enabled && !isLoading,
        shape = ButtonShape12,
        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
        border = BorderStroke(1.dp, borderColor),
        elevation = ButtonDefaults.buttonElevation(
            defaultElevation = 0.dp,
            pressedElevation = 0.dp,
            focusedElevation = 0.dp,
            hoveredElevation = 0.dp
        ),
        colors = ButtonDefaults.buttonColors(
            containerColor = bgColor,
            contentColor = fgColor,
            disabledContainerColor = ObsidianSurface,
            disabledContentColor = TextDisabled
        ),
        modifier = modifier.heightIn(min = 48.dp)
    ) {
        if (isLoading) {
            CircularProgressIndicator(
                modifier = Modifier.size(16.dp),
                strokeWidth = 2.dp,
                color = fgColor
            )
            Spacer(modifier = Modifier.width(6.dp))
        } else if (icon != null) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                modifier = Modifier.size(16.dp)
            )
            Spacer(modifier = Modifier.width(6.dp))
        }
        Text(
            text = text,
            style = MaterialTheme.typography.labelLarge,
            fontWeight = FontWeight.SemiBold,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
fun StatusPill(
    text: String,
    accentColor: Color,
    modifier: Modifier = Modifier
) {
    val bg = when (accentColor) {
        GreenLive -> GreenContainer
        RedStop -> RedContainer
        AmberWarning -> AmberContainer
        GoldPrimary -> GoldContainer
        else -> accentColor.copy(alpha = 0.16f)
    }
    Row(
        modifier = modifier
            .clip(PillShape10)
            .background(bg)
            .border(1.dp, accentColor.copy(alpha = 0.6f), PillShape10)
            .padding(horizontal = 8.dp, vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            modifier = Modifier
                .size(6.dp)
                .clip(CircleShape)
                .background(accentColor)
        )
        Spacer(modifier = Modifier.width(5.dp))
        Text(
            text = text,
            style = MaterialTheme.typography.labelSmall,
            color = accentColor,
            fontWeight = FontWeight.Bold,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
fun TargsStateCard(
    title: String,
    subtitle: String,
    modifier: Modifier = Modifier,
    icon: ImageVector = Icons.Default.Info,
    accent: Color = GoldPrimary,
    isLoading: Boolean = false,
    actionLabel: String? = null,
    onAction: (() -> Unit)? = null,
    actionFilled: Boolean = true,
    actionTestTag: String? = null
) {
    val borderColor = when (accent) {
        RedStop -> RedStop.copy(alpha = 0.65f)
        AmberWarning -> AmberWarning.copy(alpha = 0.65f)
        GreenLive -> GreenLive.copy(alpha = 0.55f)
        else -> GoldMuted
    }
    val containerColor = when (accent) {
        RedStop -> RedContainer.copy(alpha = 0.45f)
        else -> ObsidianCard
    }
    TacticalCard(
        modifier = modifier,
        borderColor = borderColor,
        containerColor = containerColor
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(vertical = 6.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            if (isLoading) {
                CircularProgressIndicator(
                    modifier = Modifier.size(28.dp),
                    strokeWidth = 2.5.dp,
                    color = accent
                )
            } else {
                Box(
                    modifier = Modifier
                        .size(40.dp)
                        .clip(CircleShape)
                        .background(accent.copy(alpha = 0.14f))
                        .border(1.dp, accent.copy(alpha = 0.45f), CircleShape),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = icon,
                        contentDescription = null,
                        tint = accent,
                        modifier = Modifier.size(20.dp)
                    )
                }
            }
            Spacer(modifier = Modifier.height(10.dp))
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                color = if (accent == RedStop) RedStop else TextPrimary,
                textAlign = TextAlign.Center
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = TextSecondary,
                textAlign = TextAlign.Center
            )
            if (actionLabel != null && onAction != null) {
                Spacer(modifier = Modifier.height(12.dp))
                TacticalActionButton(
                    text = actionLabel,
                    accent = accent,
                    filled = actionFilled,
                    onClick = onAction,
                    modifier = if (actionTestTag != null) Modifier.testTag(actionTestTag) else Modifier
                )
            }
        }
    }
}

@Composable
fun MetricStatBox(
    label: String,
    value: String,
    subValue: String,
    accent: Color = GoldPrimary,
    modifier: Modifier = Modifier
) {
    Column(
        modifier = modifier
            .clip(StatShape14)
            .background(ObsidianCard)
            .border(1.dp, GoldMuted, StatShape14)
            .padding(14.dp)
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = TextMuted,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis
        )
        Spacer(modifier = Modifier.height(6.dp))
        Text(
            text = value,
            style = MaterialTheme.typography.headlineSmall,
            color = accent,
            fontWeight = FontWeight.Bold,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis
        )
        Spacer(modifier = Modifier.height(3.dp))
        Text(
            text = subValue,
            style = MaterialTheme.typography.labelSmall,
            color = TextSecondary,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
fun TargsAnimatedToastBanner(
    message: String?,
    onDismiss: () -> Unit,
    modifier: Modifier = Modifier
) {
    val lower = message?.lowercase().orEmpty()
    val accent = when {
        lower.contains("error") || lower.contains("failed") || lower.contains("denied") ||
            lower.contains("rejected") || lower.contains("blocked") || lower.contains("no root") -> RedStop
        lower.contains("paused") || lower.contains("stopped") || lower.contains("warn") ||
            lower.contains("off") || lower.contains("cleared") || lower.contains("missing") -> AmberWarning
        lower.contains("started") || lower.contains("active") || lower.contains("saved") ||
            lower.contains("verified") || lower.contains("resumed") || lower.contains("unlocked") ||
            lower.contains("enabled") || lower.contains("loaded") || lower.contains("exported") ||
            lower.contains("ready") || lower.contains(" on") -> GreenLive
        else -> GoldPrimary
    }
    val icon = when (accent) {
        RedStop -> Icons.Default.ErrorOutline
        AmberWarning -> Icons.Default.Warning
        GreenLive -> Icons.Default.CheckCircle
        else -> Icons.Default.Info
    }

    AnimatedVisibility(
        visible = !message.isNullOrBlank(),
        enter = fadeIn() +
            slideInVertically(
                animationSpec = spring(
                    dampingRatio = Spring.DampingRatioMediumBouncy,
                    stiffness = Spring.StiffnessMedium
                ),
                initialOffsetY = { it / 2 }
            ) +
            scaleIn(initialScale = 0.94f),
        exit = fadeOut() + slideOutVertically(targetOffsetY = { it / 2 }),
        modifier = modifier
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp)
                .clip(ToastPillShape)
                .background(ObsidianElevated)
                .border(1.2.dp, accent.copy(alpha = 0.78f), ToastPillShape)
                .heightIn(min = 48.dp)
                .clickable(onClick = onDismiss)
                .padding(horizontal = 14.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = accent,
                modifier = Modifier.size(18.dp)
            )
            Text(
                text = message.orEmpty(),
                style = MaterialTheme.typography.labelLarge,
                fontWeight = FontWeight.SemiBold,
                color = TextPrimary,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f)
            )
        }
    }
}

@Composable
fun PasteableOutlinedTextField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    modifier: Modifier = Modifier,
    singleLine: Boolean = true,
    minLines: Int = 1,
    maxLines: Int = if (singleLine) 1 else 5,
    visualTransformation: VisualTransformation = VisualTransformation.None
) {
    val clipboard = LocalClipboardManager.current
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        label = { Text(label, maxLines = 1, overflow = TextOverflow.Ellipsis) },
        singleLine = singleLine,
        minLines = minLines,
        maxLines = maxLines,
        shape = ButtonShape12,
        colors = targsOutlinedTextFieldColors(),
        visualTransformation = visualTransformation,
        trailingIcon = {
            Row(verticalAlignment = Alignment.CenterVertically) {
                if (value.isNotEmpty()) {
                    IconButton(onClick = { onValueChange("") }) {
                        Icon(
                            imageVector = Icons.Default.Clear,
                            contentDescription = "Clear $label",
                            tint = TextSecondary
                        )
                    }
                }
                IconButton(
                    onClick = {
                        val clip = clipboard.getText()?.text
                        if (!clip.isNullOrEmpty()) {
                            onValueChange(clip)
                        }
                    }
                ) {
                    Icon(
                        imageVector = Icons.Default.ContentPaste,
                        contentDescription = "Paste into $label",
                        tint = GoldPrimary
                    )
                }
            }
        },
        modifier = modifier
    )
}

@Composable
fun CopyActionChip(
    label: String,
    textToCopy: String,
    modifier: Modifier = Modifier,
    accent: Color = GoldPrimary
) {
    val clipboard = LocalClipboardManager.current
    var copied by remember { mutableStateOf(false) }
    LaunchedEffect(copied) {
        if (copied) {
            delay(1_000L)
            copied = false
        }
    }
    val displayAccent = if (copied) GreenLive else accent
    val bg = when (displayAccent) {
        GreenLive -> GreenContainer
        AmberWarning -> AmberContainer
        RedStop -> RedContainer
        else -> ObsidianElevated
    }
    Row(
        modifier = modifier
            .minimumInteractiveComponentSize()
            .heightIn(min = 38.dp)
            .clip(ButtonShape12)
            .background(bg)
            .border(1.dp, displayAccent.copy(alpha = 0.55f), ButtonShape12)
            .clickable {
                clipboard.setText(AnnotatedString(textToCopy))
                copied = true
            }
            .padding(horizontal = 12.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Icon(
            imageVector = if (copied) Icons.Default.Check else Icons.Default.ContentCopy,
            contentDescription = if (copied) "Copied $label" else "Copy $label",
            tint = displayAccent,
            modifier = Modifier.size(14.dp)
        )
        Spacer(modifier = Modifier.width(6.dp))
        Text(
            text = if (copied) "Copied" else label,
            style = MaterialTheme.typography.labelSmall,
            color = displayAccent,
            fontWeight = FontWeight.SemiBold,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
fun InteractiveMiniHudPreview(
    hudSettings: HudSettings,
    cpu: CpuSnapshot,
    net: NetworkThroughput,
    isCapturing: Boolean = false,
    protocolLabel: String = "ALL",
    onToggleCapture: () -> Unit = {},
    onUpdateHud: (HudSettings) -> Unit,
    modifier: Modifier = Modifier
) {
    val density = LocalDensity.current
    var offsetX by remember { mutableFloatStateOf(16f) }
    var offsetY by remember { mutableFloatStateOf(16f) }
    var cardSizePx by remember { mutableStateOf(IntSize.Zero) }

    val sandboxBg = remember {
        Brush.radialGradient(
            colors = listOf(GoldSoft, ObsidianBg)
        )
    }

    BoxWithConstraints(
        modifier = modifier
            .fillMaxWidth()
            .height(228.dp)
            .clip(CardShape16)
            .background(sandboxBg)
            .border(1.dp, GoldMuted, CardShape16)
    ) {
        val containerW = with(density) { maxWidth.toPx() }
        val containerH = with(density) { maxHeight.toPx() }
        val maxOffX = (containerW - cardSizePx.width).coerceAtLeast(0f)
        val maxOffY = (containerH - cardSizePx.height).coerceAtLeast(0f)

        Text(
            text = "SANDBOX: DRAG / 2x TAP / HOLD",
            style = MaterialTheme.typography.labelSmall,
            color = TextMuted,
            modifier = Modifier
                .align(Alignment.BottomStart)
                .padding(12.dp)
        )

        Column(
            modifier = Modifier
                .onSizeChanged { cardSizePx = it }
                .offset {
                    IntOffset(
                        offsetX.coerceIn(0f, maxOffX).roundToInt(),
                        offsetY.coerceIn(0f, maxOffY).roundToInt()
                    )
                }
                .alpha(hudSettings.opacity.coerceIn(0.55f, 1.0f))
                .width(if (hudSettings.mode == HudMode.COMPACT_PILL) 224.dp else 280.dp)
                .clip(RoundedCornerShape(18.dp))
                .background(ObsidianSurface)
                .border(1.5.dp, GoldStroke, RoundedCornerShape(18.dp))
                .pointerInput(hudSettings.positionLocked, hudSettings.mode, hudSettings.activeTab) {
                    detectTapGestures(
                        onDoubleTap = {
                            val nextMode = if (hudSettings.mode == HudMode.EXPANDED_CONSOLE) {
                                HudMode.COMPACT_PILL
                            } else {
                                HudMode.EXPANDED_CONSOLE
                            }
                            onUpdateHud(hudSettings.copy(mode = nextMode))
                        },
                        onLongPress = {
                            onUpdateHud(hudSettings.copy(positionLocked = !hudSettings.positionLocked))
                        }
                    )
                }
                .pointerInput(hudSettings.positionLocked, maxOffX, maxOffY) {
                    detectDragGestures { change, dragAmount ->
                        change.consume()
                        if (!hudSettings.positionLocked) {
                            offsetX = (offsetX + dragAmount.x).coerceIn(0f, maxOffX)
                            offsetY = (offsetY + dragAmount.y).coerceIn(0f, maxOffY)
                        }
                    }
                }
                .padding(horizontal = 12.dp, vertical = 10.dp)
                .testTag("hud_gesture_sandbox_card")
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "TARGS HUD",
                    style = MaterialTheme.typography.labelMedium,
                    color = GoldPrimary,
                    fontWeight = FontWeight.Bold
                )
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    val toggleAccent = if (isCapturing) RedStop else GreenLive
                    IconButton(onClick = onToggleCapture) {
                        Box(
                            modifier = Modifier
                                .size(28.dp)
                                .clip(RoundedCornerShape(8.dp))
                                .background(if (isCapturing) RedContainer else GreenContainer)
                                .border(1.dp, toggleAccent.copy(alpha = 0.65f), RoundedCornerShape(8.dp)),
                            contentAlignment = Alignment.Center
                        ) {
                            Icon(
                                imageVector = if (isCapturing) Icons.Default.Stop else Icons.Default.PlayArrow,
                                contentDescription = if (isCapturing) "Stop" else "Start",
                                tint = toggleAccent,
                                modifier = Modifier.size(16.dp)
                            )
                        }
                    }
                    Icon(
                        imageVector = if (hudSettings.positionLocked) Icons.Default.Lock else Icons.Default.LockOpen,
                        contentDescription = "Lock status",
                        tint = if (hudSettings.positionLocked) GoldPrimary else TextMuted,
                        modifier = Modifier.size(14.dp)
                    )
                    Text(
                        text = if (hudSettings.positionLocked) "LOCK" else "DRAG",
                        style = MaterialTheme.typography.labelSmall,
                        color = if (hudSettings.positionLocked) GoldPrimary else TextSecondary
                    )
                }
            }
            if (hudSettings.mode == HudMode.EXPANDED_CONSOLE) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    HudTab.entries.forEach { tab ->
                        val active = tab == hudSettings.activeTab
                        FilterChip(
                            selected = active,
                            onClick = { onUpdateHud(hudSettings.copy(activeTab = tab)) },
                            colors = targsFilterChipColors(),
                            border = targsFilterChipBorder(selected = active),
                            shape = PillShape10,
                            label = {
                                Text(
                                    text = tab.label,
                                    style = MaterialTheme.typography.labelSmall,
                                    maxLines = 1,
                                    softWrap = false
                                )
                            }
                        )
                    }
                }
            }
            val rxKb = net.rxBytesPerSec / 1024f
            val txKb = net.txBytesPerSec / 1024f
            Text(
                text = "${net.latencyMs}ms | ↓${"%.1f".format(rxKb)}K ↑${"%.1f".format(txKb)}K",
                style = MaterialTheme.typography.bodySmall,
                color = TextPrimary
            )
            if (hudSettings.mode == HudMode.EXPANDED_CONSOLE) {
                Text(
                    text = "CPU ${cpu.totalUsagePercent.toInt()}% | FILTER: $protocolLabel",
                    style = MaterialTheme.typography.labelSmall,
                    color = GoldPrimary
                )
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PacketInspectorSheet(
    packet: CapturedPacket,
    decodeOutput: MuxDecodeOutput?,
    magicDecode: MagicPacketDecodeResult? = null,
    onDismiss: () -> Unit,
    onSendToScratchpad: (CapturedPacket) -> Unit,
    onLoadIntoReplay: (CapturedPacket) -> Unit = {},
    onOpenFloatingPayload: ((CapturedPacket) -> Unit)? = null,
    onBlockIp: ((String) -> Unit)? = null,
    onFollowStream: ((CapturedPacket) -> TcpStreamReassembler.Companion.FollowedStream)? = null
) {
    var selectedTab by remember(packet.id) { mutableIntStateOf(0) }
    var showFullHex by remember(packet.id) { mutableStateOf(false) }
    val tabTitles = listOf(
        "Structured",
        "JSON Body",
        "Hex Dump",
        "UTF-8",
        "Stream",
        "Strings",
        "B64 / JSON / URL",
        "Custom Decoder"
    )

    val headerLine = "${packet.protocol} ${packet.direction.arrow} ${packet.sourceIp}:${packet.sourcePort} -> ${packet.destIp}:${packet.destPort} (${packet.lengthBytes}B)"
    val resolvedMagic = remember(packet.id, packet.rawBytes.size, magicDecode) {
        magicDecode ?: ProtoWireDecoder.decodePacket(packet)
    }
    val structuredReport = remember(packet.id, packet.rawBytes.size, resolvedMagic) {
        StructuredPacketFormatter.format(packet, resolvedMagic)
    }
    val hexPayload = remember(packet.id, packet.rawBytes.size) { MuxDecoderEngine.toHex(packet.rawBytes) }
    val hexDumpFormatted = remember(packet.id, packet.rawBytes.size, showFullHex) {
        formatOffsetHexAsciiDump(packet.rawBytes, if (showFullHex) 65_536 else 4_096)
    }
    val utf8Text = remember(packet.id, packet.rawBytes.size) { packet.rawBytes.toString(Charsets.UTF_8) }
    val utf8DisplayText = remember(packet.id, packet.rawBytes.size, utf8Text) {
        if (packet.rawBytes.isEmpty()) {
            val flags = packet.tcpFlagsLabel.takeIf { it.isNotBlank() }?.let { " [$it]" } ?: ""
            "<empty payload (0 bytes)$flags>"
        } else {
            val sanitized = SyntaxHighlighter.sanitizeDisplayText(utf8Text)
            if (sanitized.isBlank() || !SyntaxHighlighter.hasPrintableContent(sanitized)) {
                "[Binary payload: ${packet.rawBytes.size}B — control/NUL bytes shown as '·'; open Hex Dump for exact bytes]\n$sanitized"
            } else {
                sanitized
            }
        }
    }
    val b64JsonUrlText = remember(packet.id, packet.rawBytes.size) { buildMultiDecodedText(packet.rawBytes) }
    val curlCmd = remember(packet.id) {
        if (packet.rawBytes.isNotEmpty()) {
            DnsTlsParser.buildCurlCommand(packet.rawBytes, packet.remoteHost, packet.remotePort)
        } else null
    }
    val followedStream = remember(packet.id, selectedTab) {
        if (selectedTab == 4) onFollowStream?.invoke(packet) else null
    }
    val customDecodedSummary = remember(packet.id, decodeOutput) {
        if (decodeOutput == null) "No decoder profile active" else buildString {
            appendLine("Profile: ${decodeOutput.profileName} (${decodeOutput.transformApplied})")
            appendLine("Mux Channel: ${decodeOutput.muxChannelId ?: "-"} | Len: ${decodeOutput.declaredPayloadLength ?: "-"}")
            decodeOutput.decodedFields.forEach { f ->
                appendLine("${f.label} (@${f.offset}): ${f.formattedValue}")
            }
        }
    }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        containerColor = ObsidianSurface,
        contentColor = TextPrimary
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "PACKET #${packet.id} • ${packet.protocol} ${packet.direction.arrow}",
                        style = MaterialTheme.typography.titleMedium,
                        color = SyntaxHighlighter.protocolColorCompose(packet.protocol, packet.sourcePort, packet.destPort)
                    )
                    Text(
                        text = "${packet.sourceIp}:${packet.sourcePort} -> ${packet.destIp}:${packet.destPort} (${packet.lengthBytes}B)",
                        style = MaterialTheme.typography.bodySmall,
                        color = TextSecondary
                    )
                    if (structuredReport.isRecognized) {
                        val badgeAccent = SyntaxHighlighter.magicCategoryColorCompose(structuredReport.category)
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            modifier = Modifier.padding(top = 2.dp)
                        ) {
                            val pillShape = RoundedCornerShape(6.dp)
                            Text(
                                text = structuredReport.categoryLabel,
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.Bold,
                                color = badgeAccent,
                                maxLines = 1,
                                modifier = Modifier
                                    .clip(pillShape)
                                    .background(badgeAccent.copy(alpha = 0.16f))
                                    .border(1.dp, badgeAccent.copy(alpha = 0.65f), pillShape)
                                    .padding(horizontal = 6.dp, vertical = 2.dp)
                            )
                            Text(
                                text = "${structuredReport.packetName} (${structuredReport.magicDisplay})",
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.Bold,
                                color = badgeAccent,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    } else {
                        Text(
                            text = structuredReport.packetName,
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.Bold,
                            color = SyntaxHighlighter.COMPOSE_MUTED_GOLD,
                            modifier = Modifier.padding(top = 2.dp)
                        )
                    }
                    packet.sniOrDomain?.let { sni ->
                        Text(
                            text = "SNI/Host: $sni",
                            style = MaterialTheme.typography.labelMedium,
                            color = GreenLive
                        )
                    }
                }
                IconButton(onClick = onDismiss) {
                    Icon(
                        imageVector = Icons.Default.Close,
                        contentDescription = "Close packet sheet",
                        tint = TextPrimary
                    )
                }
            }

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                CopyActionChip(label = "Copy Structured", textToCopy = structuredReport.plainTextSummary, accent = GoldPrimary)
                CopyActionChip(label = "Copy Hex", textToCopy = hexPayload, accent = GoldPrimary)
                CopyActionChip(label = "Copy JSON", textToCopy = resolvedMagic.prettyJson, accent = GoldPrimary)
                resolvedMagic.decryptedHex?.takeIf { it.isNotBlank() }?.let { decHex ->
                    CopyActionChip(label = "Copy Decrypted", textToCopy = decHex, accent = GreenLive)
                }
                curlCmd?.let { cmd ->
                    CopyActionChip(label = "Copy cURL", textToCopy = cmd, accent = AmberWarning)
                }
                if (selectedTab == 4 && followedStream != null && followedStream.segmentCount > 0) {
                    CopyActionChip(label = "Copy Stream", textToCopy = followedStream.formattedTranscript, accent = GreenLive)
                }
                CopyActionChip(label = "Copy IP", textToCopy = packet.remoteIp, accent = TextSecondary)
                onBlockIp?.let { block ->
                    FilterChip(
                        selected = false,
                        onClick = {
                            block(packet.remoteIp)
                            onDismiss()
                        },
                        modifier = Modifier.testTag("inspector_block_ip_chip"),
                        shape = PillShape10,
                        colors = FilterChipDefaults.filterChipColors(
                            containerColor = RedContainer,
                            labelColor = RedStop
                        ),
                        border = BorderStroke(1.dp, RedStop.copy(alpha = 0.65f)),
                        label = {
                            Text(
                                text = "Block IP",
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.Bold,
                                maxLines = 1,
                                softWrap = false
                            )
                        }
                    )
                }
                CopyActionChip(label = "Copy Port", textToCopy = packet.remotePort.toString(), accent = TextSecondary)
                packet.sniOrDomain?.let { sni ->
                    CopyActionChip(label = "Copy SNI", textToCopy = sni, accent = GreenLive)
                }
                CopyActionChip(label = "Copy Header", textToCopy = headerLine, accent = AmberWarning)
            }

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                tabTitles.forEachIndexed { idx, title ->
                    val selected = selectedTab == idx
                    FilterChip(
                        selected = selected,
                        onClick = { selectedTab = idx },
                        colors = targsFilterChipColors(),
                        border = targsFilterChipBorder(selected = selected),
                        shape = ButtonShape12,
                        label = { Text(title, maxLines = 1, softWrap = false, overflow = TextOverflow.Ellipsis) }
                    )
                }
            }

            if (selectedTab == 0) {
                StructuredPacketReportView(
                    report = structuredReport,
                    rawHexForCopy = hexPayload
                )
            } else TacticalCard(borderColor = GoldStroke) {
                when (selectedTab) {
                    1 -> {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "DECODED JSON BODY (${resolvedMagic.decodeMode.uppercase()})",
                                style = MaterialTheme.typography.labelMedium,
                                color = GoldPrimary,
                                modifier = Modifier.weight(1f),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            CopyActionChip(label = "Copy", textToCopy = resolvedMagic.prettyJson, accent = GoldPrimary)
                        }
                        Spacer(modifier = Modifier.height(6.dp))
                        val rawJson = resolvedMagic.prettyJson.ifBlank { "<empty JSON>" }
                        val safeJson = remember(rawJson) { SyntaxHighlighter.sanitizeDisplayText(rawJson) }
                        if (safeJson.length > 16_000) {
                            Text(
                                text = safeJson,
                                style = MaterialTheme.typography.bodySmall,
                                color = TextPrimary
                            )
                        } else {
                            val highlightedJson = remember(safeJson) {
                                SyntaxHighlighter.highlightJsonAnnotated(safeJson)
                            }
                            Text(
                                text = highlightedJson,
                                style = MaterialTheme.typography.bodySmall,
                                color = TextPrimary
                            )
                        }
                    }
                    2 -> {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "HEX DUMP (${packet.rawBytes.size}B)",
                                style = MaterialTheme.typography.labelMedium,
                                color = GoldPrimary,
                                modifier = Modifier.weight(1f),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            if (packet.rawBytes.size > 4_096) {
                                TextButton(
                                    onClick = { showFullHex = !showFullHex },
                                    modifier = Modifier.testTag("inspector_full_hex_button")
                                ) {
                                    Text(
                                        text = if (showFullHex) "Compact" else "Full Hex",
                                        color = AmberWarning,
                                        maxLines = 1,
                                        softWrap = false
                                    )
                                }
                            }
                            CopyActionChip(label = "Copy Hex", textToCopy = hexPayload, accent = GoldPrimary)
                        }
                        Spacer(modifier = Modifier.height(6.dp))
                        val displayHex = hexDumpFormatted.ifBlank { "<empty payload>" }
                        if (displayHex.length > 16_000) {
                            Text(
                                text = displayHex,
                                style = MaterialTheme.typography.bodySmall,
                                color = TextPrimary
                            )
                        } else {
                            val highlightedHex = remember(displayHex) {
                                SyntaxHighlighter.highlightHexAnnotated(displayHex)
                            }
                            Text(
                                text = highlightedHex,
                                style = MaterialTheme.typography.bodySmall,
                                color = TextPrimary
                            )
                        }
                    }
                    3 -> {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "UTF-8 / RAW TEXT",
                                style = MaterialTheme.typography.labelMedium,
                                color = GoldPrimary
                            )
                            CopyActionChip(label = "Copy Text", textToCopy = utf8Text, accent = GoldPrimary)
                        }
                        Spacer(modifier = Modifier.height(6.dp))
                        Text(
                            text = utf8DisplayText,
                            style = MaterialTheme.typography.bodySmall,
                            color = TextPrimary
                        )
                    }
                    4 -> {
                        val stream = followedStream
                        if (stream == null) {
                            Text(
                                text = "Stream view is unavailable for this packet.",
                                style = MaterialTheme.typography.bodySmall,
                                color = TextSecondary
                            )
                        } else {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = "FOLLOW STREAM (${stream.protocol})",
                                        style = MaterialTheme.typography.labelMedium,
                                        color = GreenLive,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                    Text(
                                        text = "${stream.segmentCount} segs • ↑${stream.clientBytes}B ↓${stream.serverBytes}B",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = TextSecondary,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                                Spacer(modifier = Modifier.width(8.dp))
                                if (stream.formattedTranscript.isNotBlank()) {
                                    CopyActionChip(label = "Copy Stream", textToCopy = stream.formattedTranscript, accent = GreenLive)
                                }
                            }
                            Spacer(modifier = Modifier.height(6.dp))
                            if (stream.formattedTranscript.isBlank()) {
                                Text(
                                    text = "<no stream payload segments buffered>",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = TextSecondary
                                )
                            } else {
                                val highlightedStream = remember(stream.formattedTranscript) {
                                    SyntaxHighlighter.highlightStreamAnnotated(stream.formattedTranscript)
                                }
                                Text(
                                    text = highlightedStream,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = TextPrimary
                                )
                            }
                        }
                    }
                    5 -> {
                        val stringsText = remember(packet.id, resolvedMagic.decryptedHex) {
                            val rawStrings = DnsTlsParser.extractPrintableStrings(packet.rawBytes)
                            val decStrings = resolvedMagic.decryptedHex
                                ?.takeIf { it.isNotBlank() }
                                ?.let { DnsTlsParser.extractPrintableStrings(PacketCaptureManager.hexToBytes(it)) }
                                .orEmpty()
                            buildString {
                                appendLine("[RAW STRINGS: ${rawStrings.size}]")
                                if (rawStrings.isEmpty()) {
                                    appendLine("  <none>")
                                } else {
                                    rawStrings.forEachIndexed { idx, s -> appendLine("  [${idx + 1}] $s") }
                                }
                                if (decStrings.isNotEmpty()) {
                                    appendLine()
                                    appendLine("[DECRYPTED STRINGS: ${decStrings.size}]")
                                    decStrings.forEachIndexed { idx, s -> appendLine("  [${idx + 1}] $s") }
                                }
                            }
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "EXTRACTED STRINGS",
                                style = MaterialTheme.typography.labelMedium,
                                color = GoldPrimary
                            )
                            CopyActionChip(label = "Copy", textToCopy = stringsText, accent = GoldPrimary)
                        }
                        Spacer(modifier = Modifier.height(6.dp))
                        val highlightedStrings = remember(stringsText) {
                            SyntaxHighlighter.highlightKeyValueAnnotated(stringsText)
                        }
                        Text(
                            text = highlightedStrings,
                            style = MaterialTheme.typography.bodySmall,
                            color = TextPrimary
                        )
                    }
                    6 -> {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "BASE64 / JSON / URL",
                                style = MaterialTheme.typography.labelMedium,
                                color = AmberWarning
                            )
                            CopyActionChip(label = "Copy", textToCopy = b64JsonUrlText, accent = AmberWarning)
                        }
                        Spacer(modifier = Modifier.height(6.dp))
                        val highlightedMulti = remember(b64JsonUrlText) {
                            SyntaxHighlighter.highlightMultiAnnotated(b64JsonUrlText)
                        }
                        Text(
                            text = highlightedMulti,
                            style = MaterialTheme.typography.bodySmall,
                            color = TextPrimary
                        )
                    }
                    else -> {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "CUSTOM MODULE DECODER",
                                style = MaterialTheme.typography.labelMedium,
                                color = GoldPrimary
                            )
                            CopyActionChip(label = "Copy", textToCopy = customDecodedSummary, accent = GoldPrimary)
                        }
                        Spacer(modifier = Modifier.height(6.dp))
                        val highlightedCustom = remember(customDecodedSummary) {
                            SyntaxHighlighter.highlightKeyValueAnnotated(customDecodedSummary)
                        }
                        Text(
                            text = highlightedCustom,
                            style = MaterialTheme.typography.bodySmall,
                            color = TextPrimary
                        )
                    }
                }
            }

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                PrimaryButton(
                    text = "Decoder Studio",
                    onClick = {
                        onSendToScratchpad(packet)
                        onDismiss()
                    },
                    modifier = Modifier
                        .weight(1f)
                        .testTag("send_packet_to_decoder_button")
                )
                SecondaryButton(
                    text = "Replay",
                    icon = Icons.Default.Replay,
                    onClick = {
                        onLoadIntoReplay(packet)
                        onDismiss()
                    },
                    modifier = Modifier
                        .weight(1f)
                        .testTag("load_packet_into_replay_button")
                )
            }
            if (onOpenFloatingPayload != null) {
                SecondaryButton(
                    text = "Float Payload Window",
                    onClick = {
                        onOpenFloatingPayload(packet)
                        onDismiss()
                    },
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("pop_out_floating_payload_button")
                )
            }
            Spacer(modifier = Modifier.height(16.dp))
        }
    }
}

fun formatOffsetHexAsciiDump(bytes: ByteArray, maxBytes: Int = 4_096): String {
    if (bytes.isEmpty()) return ""
    val limit = bytes.size.coerceAtMost(maxBytes.coerceAtLeast(16))
    val sb = StringBuilder()
    var off = 0
    while (off < limit) {
        sb.append("%04X: ".format(off))
        val end = (off + 16).coerceAtMost(limit)
        for (i in off until off + 16) {
            if (i < end) {
                sb.append("%02X ".format(bytes[i].toInt() and 0xFF))
            } else {
                sb.append("   ")
            }
        }
        sb.append("| ")
        for (i in off until end) {
            val c = bytes[i].toInt() and 0xFF
            sb.append(if (c in 32..126) c.toChar() else '.')
        }
        if (end < limit) sb.append('\n')
        off += 16
    }
    if (bytes.size > limit) sb.append("\n... (${bytes.size - limit} more bytes)")
    return sb.toString()
}

fun buildMultiDecodedText(bytes: ByteArray): String {
    if (bytes.isEmpty()) return "<empty payload>"
    val utf8 = bytes.toString(Charsets.UTF_8).trim()
    val b64 = Base64Compat.encodeNoWrap(bytes.take(512).toByteArray())
    val prettyJson = runCatching {
        when {
            utf8.startsWith("{") -> JSONObject(utf8).toString(2)
            utf8.startsWith("[") -> JSONArray(utf8).toString(2)
            else -> null
        }
    }.getOrNull()
    val urlDecoded = if (utf8.contains("%") || (utf8.contains("=") && utf8.contains("&"))) {
        runCatching { URLDecoder.decode(utf8, "UTF-8") }.getOrNull()
    } else null

    return buildString {
        if (prettyJson != null) {
            appendLine("[JSON PRETTY]")
            appendLine(SyntaxHighlighter.sanitizeDisplayText(prettyJson, 1200))
            appendLine()
        }
        if (urlDecoded != null && urlDecoded != utf8) {
            appendLine("[URL DECODED]")
            appendLine(SyntaxHighlighter.sanitizeDisplayText(urlDecoded, 800))
            appendLine()
        }
        appendLine("[BASE64]")
        append(b64)
    }
}
