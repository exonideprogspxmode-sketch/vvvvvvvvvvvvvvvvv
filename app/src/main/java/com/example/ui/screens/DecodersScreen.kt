package com.example.ui.screens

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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedIconButton
import androidx.compose.material3.OutlinedTextField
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
import com.example.core.MuxDecoderEngine
import com.example.core.SyntaxHighlighter
import com.example.model.ByteOrderMode
import com.example.model.DecoderFieldRule
import com.example.model.DecoderProfile
import com.example.model.FieldType
import com.example.model.PreTransformType
import com.example.ui.TargsUiState
import com.example.ui.components.CopyActionChip
import com.example.ui.components.PasteableOutlinedTextField
import com.example.ui.components.PrimaryButton
import com.example.ui.components.SecondaryButton
import com.example.ui.components.StatusPill
import com.example.ui.components.TacticalCard
import com.example.ui.components.TargsStateCard
import com.example.ui.components.targsFilterChipBorder
import com.example.ui.components.targsFilterChipColors
import com.example.ui.components.targsOutlinedTextFieldColors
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
import java.util.UUID

private val DecoderControlShape = RoundedCornerShape(12.dp)

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun DecodersScreen(
    state: TargsUiState,
    onSelectDecoder: (String) -> Unit,
    onSaveDecoder: (DecoderProfile) -> Unit,
    onDeleteDecoder: (String) -> Unit,
    onAddField: (DecoderFieldRule) -> Unit,
    onRemoveField: (String) -> Unit,
    onUpdateScratchpadHex: (String) -> Unit,
    onSetSessionAesKey: (String, String) -> String? = { _, _ -> null },
    onClearSessionAesKey: () -> Unit = {},
    modifier: Modifier = Modifier
) {
    val active = state.decoders.firstOrNull { it.id == state.activeDecoderId }
        ?: state.decoders.firstOrNull()

    if (active == null) {
        Column(
            modifier = modifier
                .fillMaxSize()
                .padding(16.dp),
            verticalArrangement = Arrangement.Center
        ) {
            TargsStateCard(
                title = "No Decoder Profiles",
                subtitle = "Create a custom Mux decoder profile to start parsing packet payloads.",
                icon = Icons.Default.Tune,
                accent = GoldPrimary,
                actionLabel = "Create Profile",
                onAction = {
                    onSaveDecoder(
                        DecoderProfile(
                            id = "custom_${UUID.randomUUID().toString().take(6)}",
                            name = "Custom Decoder",
                            description = "User-defined Mux decoder profile",
                            isBuiltIn = false
                        )
                    )
                },
                actionTestTag = "create_first_decoder_button"
            )
        }
        return
    }

    var nameInput by remember(active.id) { mutableStateOf(active.name) }
    var xorKeyInput by remember(active.id) { mutableStateOf(active.transformKeyHex) }
    var magicInput by remember(active.id) { mutableStateOf(active.magicHeaderHex) }
    var muxOffsetInput by remember(active.id) { mutableStateOf(active.muxChannelOffset.toString()) }
    var muxLenInput by remember(active.id) { mutableStateOf(active.muxChannelLength.toString()) }
    var lenOffsetInput by remember(active.id) { mutableStateOf(active.payloadLengthOffset.toString()) }
    var lenSizeInput by remember(active.id) { mutableStateOf(active.payloadLengthSize.toString()) }

    var newFieldLabel by remember { mutableStateOf("Custom Field") }
    var newFieldType by remember { mutableStateOf(FieldType.UINT16) }
    var newFieldOffset by remember { mutableStateOf("0") }
    var newFieldLength by remember { mutableStateOf("4") }
    var aesKeyInput by remember(state.sessionAesKeyHex) { mutableStateOf(state.sessionAesKeyHex) }
    var aesIvInput by remember(state.sessionAesIvHex) { mutableStateOf(state.sessionAesIvHex) }
    var aesError by remember { mutableStateOf<String?>(null) }

    val fieldColors = targsOutlinedTextFieldColors()
    val chipColors = targsFilterChipColors()
    val numericKeyboard = remember { KeyboardOptions(keyboardType = KeyboardType.Number) }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // 1. Decoder Profiles Selector
        item(key = "decoder_profiles") {
            TacticalCard(borderColor = GoldStroke) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.weight(1f)) {
                        Icon(Icons.Default.Tune, contentDescription = null, tint = GoldPrimary)
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = "MUX DECODER STUDIO",
                            style = MaterialTheme.typography.titleSmall,
                            color = TextPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    Spacer(modifier = Modifier.width(8.dp))
                    StatusPill(text = "${state.decoders.size} PROFILES", accentColor = GoldPrimary)
                }
                Spacer(modifier = Modifier.height(10.dp))
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    state.decoders.forEach { profile ->
                        val selected = profile.id == active.id
                        FilterChip(
                            selected = selected,
                            onClick = { onSelectDecoder(profile.id) },
                            colors = chipColors,
                            border = targsFilterChipBorder(selected = selected),
                            shape = DecoderControlShape,
                            label = {
                                Text(
                                    text = profile.name,
                                    maxLines = 1,
                                    softWrap = false,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        )
                    }
                }
                Spacer(modifier = Modifier.height(10.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    SecondaryButton(
                        text = "Clone Profile",
                        icon = Icons.Default.Add,
                        onClick = {
                            val newId = "custom_${UUID.randomUUID().toString().take(6)}"
                            onSaveDecoder(
                                active.copy(
                                    id = newId,
                                    name = "${active.name} Copy",
                                    isBuiltIn = false
                                )
                            )
                        },
                        modifier = Modifier
                            .weight(1f)
                            .testTag("clone_decoder_button")
                    )
                    if (state.decoders.size > 1) {
                        OutlinedIconButton(
                            onClick = { onDeleteDecoder(active.id) },
                            shape = DecoderControlShape,
                            border = BorderStroke(1.dp, RedStop.copy(alpha = 0.6f)),
                            modifier = Modifier
                                .size(48.dp)
                                .testTag("delete_decoder_button")
                        ) {
                            Icon(
                                imageVector = Icons.Default.Delete,
                                contentDescription = "Delete decoder",
                                tint = RedStop
                            )
                        }
                    }
                }
            }
        }

        // 2. Pipeline Configurator
        item(key = "decoder_pipeline") {
            TacticalCard(borderColor = GoldMuted) {
                Text(
                    text = "PIPELINE & FRAMING",
                    style = MaterialTheme.typography.titleSmall,
                    color = GoldPrimary
                )
                Spacer(modifier = Modifier.height(10.dp))
                PasteableOutlinedTextField(
                    value = nameInput,
                    onValueChange = { nameInput = it },
                    label = "Profile Name",
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(modifier = Modifier.height(10.dp))
                Text(
                    text = "Byte Order",
                    style = MaterialTheme.typography.labelMedium,
                    color = TextSecondary
                )
                Spacer(modifier = Modifier.height(4.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    ByteOrderMode.entries.forEach { order ->
                        val selected = active.byteOrder == order
                        FilterChip(
                            selected = selected,
                            onClick = { onSaveDecoder(active.copy(byteOrder = order)) },
                            colors = chipColors,
                            border = targsFilterChipBorder(selected = selected),
                            shape = DecoderControlShape,
                            label = {
                                Text(
                                    text = order.label,
                                    maxLines = 1,
                                    softWrap = false,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        )
                    }
                }
                Spacer(modifier = Modifier.height(8.dp))
                Text(
                    text = "Pre-Decode Transform",
                    style = MaterialTheme.typography.labelMedium,
                    color = TextSecondary
                )
                Spacer(modifier = Modifier.height(4.dp))
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    PreTransformType.entries.forEach { tx ->
                        val selected = active.preTransform == tx
                        FilterChip(
                            selected = selected,
                            onClick = { onSaveDecoder(active.copy(preTransform = tx)) },
                            colors = chipColors,
                            border = targsFilterChipBorder(selected = selected),
                            shape = DecoderControlShape,
                            label = {
                                Text(
                                    text = tx.label,
                                    maxLines = 1,
                                    softWrap = false,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        )
                    }
                }
                if (active.preTransform == PreTransformType.XOR_KEY) {
                    Spacer(modifier = Modifier.height(10.dp))
                    PasteableOutlinedTextField(
                        value = xorKeyInput,
                        onValueChange = { xorKeyInput = it },
                        label = "XOR Key (Hex, e.g. 5A or DE AD BE EF)",
                        modifier = Modifier.fillMaxWidth()
                    )
                }
                Spacer(modifier = Modifier.height(10.dp))
                PasteableOutlinedTextField(
                    value = magicInput,
                    onValueChange = { magicInput = it },
                    label = "Optional Magic Header (Hex)",
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(modifier = Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = muxOffsetInput,
                        onValueChange = { muxOffsetInput = it },
                        label = { Text("Mux Offset", maxLines = 1, overflow = TextOverflow.Ellipsis) },
                        singleLine = true,
                        shape = DecoderControlShape,
                        colors = fieldColors,
                        keyboardOptions = numericKeyboard,
                        modifier = Modifier.weight(1f)
                    )
                    OutlinedTextField(
                        value = muxLenInput,
                        onValueChange = { muxLenInput = it },
                        label = { Text("Mux Bytes", maxLines = 1, overflow = TextOverflow.Ellipsis) },
                        singleLine = true,
                        shape = DecoderControlShape,
                        colors = fieldColors,
                        keyboardOptions = numericKeyboard,
                        modifier = Modifier.weight(1f)
                    )
                }
                Spacer(modifier = Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = lenOffsetInput,
                        onValueChange = { lenOffsetInput = it },
                        label = { Text("Length Offset", maxLines = 1, overflow = TextOverflow.Ellipsis) },
                        singleLine = true,
                        shape = DecoderControlShape,
                        colors = fieldColors,
                        keyboardOptions = numericKeyboard,
                        modifier = Modifier.weight(1f)
                    )
                    OutlinedTextField(
                        value = lenSizeInput,
                        onValueChange = { lenSizeInput = it },
                        label = { Text("Length Bytes", maxLines = 1, overflow = TextOverflow.Ellipsis) },
                        singleLine = true,
                        shape = DecoderControlShape,
                        colors = fieldColors,
                        keyboardOptions = numericKeyboard,
                        modifier = Modifier.weight(1f)
                    )
                }
                Spacer(modifier = Modifier.height(12.dp))
                PrimaryButton(
                    text = "Apply Pipeline",
                    onClick = {
                        onSaveDecoder(
                            active.copy(
                                name = nameInput.ifBlank { active.name },
                                transformKeyHex = xorKeyInput,
                                magicHeaderHex = magicInput,
                                muxChannelOffset = muxOffsetInput.toIntOrNull() ?: 0,
                                muxChannelLength = (muxLenInput.toIntOrNull() ?: 2).coerceIn(1, 4),
                                payloadLengthOffset = lenOffsetInput.toIntOrNull() ?: 2,
                                payloadLengthSize = (lenSizeInput.toIntOrNull() ?: 2).coerceIn(0, 4)
                            )
                        )
                    },
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("save_decoder_pipeline_button")
                )
            }
        }

        // 3. Field Rules Builder
        item(key = "decoder_fields") {
            TacticalCard(borderColor = GoldMuted) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "FIELD EXTRACTION SCHEMA",
                        style = MaterialTheme.typography.titleSmall,
                        color = GoldPrimary
                    )
                    StatusPill(
                        text = "${active.fields.size} FIELDS",
                        accentColor = if (active.fields.isEmpty()) TextMuted else GoldPrimary
                    )
                }
                Spacer(modifier = Modifier.height(10.dp))
                if (active.fields.isEmpty()) {
                    TargsStateCard(
                        title = "No Field Rules Defined",
                        subtitle = "Add a rule below to extract structured integers, floats, or text from decoded frames.",
                        icon = Icons.Default.Tune,
                        accent = GoldPrimary
                    )
                } else {
                    active.fields.forEachIndexed { index, field ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 4.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = field.label,
                                    style = MaterialTheme.typography.bodyMedium,
                                    fontWeight = FontWeight.SemiBold,
                                    color = TextPrimary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    text = "${field.type.label} | offset ${field.offset} | len ${field.length}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = GoldPrimary
                                )
                            }
                            IconButton(onClick = { onRemoveField(field.id) }) {
                                Icon(
                                    imageVector = Icons.Default.Delete,
                                    contentDescription = "Remove field ${field.label}",
                                    tint = RedStop
                                )
                            }
                        }
                        if (index < active.fields.lastIndex) {
                            HorizontalDivider(thickness = 1.dp, color = ObsidianOutline)
                        }
                    }
                }
                Spacer(modifier = Modifier.height(12.dp))
                Text(
                    text = "Add New Field",
                    style = MaterialTheme.typography.titleSmall,
                    color = TextPrimary
                )
                Spacer(modifier = Modifier.height(6.dp))
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    FieldType.entries.forEach { fType ->
                        val selected = newFieldType == fType
                        FilterChip(
                            selected = selected,
                            onClick = {
                                newFieldType = fType
                                newFieldLength = fType.defaultLength.toString()
                            },
                            colors = chipColors,
                            border = targsFilterChipBorder(selected = selected),
                            shape = DecoderControlShape,
                            label = {
                                Text(
                                    text = fType.label,
                                    maxLines = 1,
                                    softWrap = false,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        )
                    }
                }
                Spacer(modifier = Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = newFieldLabel,
                        onValueChange = { newFieldLabel = it },
                        label = { Text("Label", maxLines = 1, overflow = TextOverflow.Ellipsis) },
                        singleLine = true,
                        shape = DecoderControlShape,
                        colors = fieldColors,
                        modifier = Modifier.weight(1.4f)
                    )
                    OutlinedTextField(
                        value = newFieldOffset,
                        onValueChange = { newFieldOffset = it },
                        label = { Text("Offset", maxLines = 1, overflow = TextOverflow.Ellipsis) },
                        singleLine = true,
                        shape = DecoderControlShape,
                        colors = fieldColors,
                        keyboardOptions = numericKeyboard,
                        modifier = Modifier.weight(0.8f)
                    )
                    OutlinedTextField(
                        value = newFieldLength,
                        onValueChange = { newFieldLength = it },
                        label = { Text("Len", maxLines = 1, overflow = TextOverflow.Ellipsis) },
                        singleLine = true,
                        shape = DecoderControlShape,
                        colors = fieldColors,
                        keyboardOptions = numericKeyboard,
                        modifier = Modifier.weight(0.8f)
                    )
                }
                Spacer(modifier = Modifier.height(10.dp))
                SecondaryButton(
                    text = "Add Field Rule",
                    icon = Icons.Default.Add,
                    onClick = {
                        onAddField(
                            DecoderFieldRule(
                                id = "fld_${UUID.randomUUID().toString().take(6)}",
                                label = newFieldLabel.ifBlank { "Field" },
                                type = newFieldType,
                                offset = newFieldOffset.toIntOrNull() ?: 0,
                                length = (newFieldLength.toIntOrNull() ?: newFieldType.defaultLength).coerceAtLeast(0)
                            )
                        )
                    },
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("add_decoder_field_button")
                )
            }
        }

        // 3b. Dynamic Session AES Key / IV Override
        item(key = "decoder_session_aes") {
            TacticalCard(borderColor = GoldStroke) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "SESSION AES KEY / IV",
                        style = MaterialTheme.typography.titleSmall,
                        color = GoldPrimary,
                        modifier = Modifier.weight(1f),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    val (aesLabel, aesAccent) = when (state.sessionAesSource) {
                        "AUTO" -> "AUTO-DETECTED" to GreenLive
                        "MANUAL" -> "MANUAL" to AmberWarning
                        else -> "STATIC DEFAULT" to GoldPrimary
                    }
                    StatusPill(text = aesLabel, accentColor = aesAccent)
                }
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = "Override the AES-CBC key/IV used to decrypt post-login frames (also auto-populated when a login packet exposes session keys).",
                    style = MaterialTheme.typography.bodySmall,
                    color = TextSecondary
                )
                Spacer(modifier = Modifier.height(10.dp))
                PasteableOutlinedTextField(
                    value = aesKeyInput,
                    onValueChange = {
                        aesKeyInput = it
                        aesError = null
                    },
                    label = "AES Key Hex (32, 48, or 64 hex chars)",
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("session_aes_key_input")
                )
                Spacer(modifier = Modifier.height(8.dp))
                PasteableOutlinedTextField(
                    value = aesIvInput,
                    onValueChange = {
                        aesIvInput = it
                        aesError = null
                    },
                    label = "AES IV Hex (32 hex chars)",
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("session_aes_iv_input")
                )
                aesError?.let { err ->
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = err,
                        style = MaterialTheme.typography.bodySmall,
                        color = RedStop
                    )
                }
                Spacer(modifier = Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    PrimaryButton(
                        text = "Apply Key",
                        onClick = { aesError = onSetSessionAesKey(aesKeyInput, aesIvInput) },
                        modifier = Modifier
                            .weight(1f)
                            .testTag("apply_session_aes_button")
                    )
                    SecondaryButton(
                        text = "Clear",
                        onClick = {
                            aesKeyInput = ""
                            aesIvInput = ""
                            aesError = null
                            onClearSessionAesKey()
                        },
                        modifier = Modifier
                            .weight(1f)
                            .testTag("clear_session_aes_button")
                    )
                }
            }
        }

        // 4. Live Hex Scratchpad & Decoded Output
        item(key = "decoder_scratchpad") {
            TacticalCard(borderColor = GoldStroke) {
                Text(
                    text = "LIVE MUX SCRATCHPAD",
                    style = MaterialTheme.typography.titleSmall,
                    color = GoldPrimary
                )
                Spacer(modifier = Modifier.height(10.dp))
                PasteableOutlinedTextField(
                    value = state.scratchpadHex,
                    onValueChange = onUpdateScratchpadHex,
                    label = "Hex Payload Input",
                    singleLine = false,
                    minLines = 2,
                    maxLines = 4,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("decoder_scratchpad_input")
                )
                Spacer(modifier = Modifier.height(10.dp))
                val magicOut = state.scratchpadMagicDecode
                if (magicOut != null && (active.id == "auto_magic_protobuf" || magicOut.decodeMode != "raw")) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "MAGIC / PROTOBUF JSON (${magicOut.decodeMode.uppercase()})",
                            style = MaterialTheme.typography.labelMedium,
                            color = GoldPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f)
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        CopyActionChip(label = "Copy JSON", textToCopy = magicOut.prettyJson, accent = GoldPrimary)
                    }
                    if (magicOut.isMagicPacket) {
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(
                            text = "${magicOut.magicKeyHex ?: magicOut.cmdId?.let { "CMD $it" } ?: "HTTP"} | ${magicOut.magicName ?: magicOut.cmdName ?: magicOut.httpApiName ?: "Magic"} [${magicOut.magicCategory?.label ?: "-"}]",
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.Bold,
                            color = AmberWarning
                        )
                    }
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = remember(magicOut.prettyJson) {
                            SyntaxHighlighter.highlightJsonAnnotated(magicOut.prettyJson)
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = TextPrimary
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    HorizontalDivider(thickness = 1.dp, color = ObsidianOutline)
                    Spacer(modifier = Modifier.height(10.dp))
                }
                val out = state.scratchpadDecode
                if (out == null) {
                    if (magicOut == null) {
                        TargsStateCard(
                            title = "Awaiting Hex Payload",
                            subtitle = "Paste hexadecimal bytes above to inspect framing headers and decoded fields.",
                            icon = Icons.Default.Tune,
                            accent = GoldPrimary
                        )
                    }
                } else {
                    val transformedHex = MuxDecoderEngine.toHex(out.transformedBytes)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        CopyActionChip(label = "Copy Hex", textToCopy = transformedHex, accent = GoldPrimary)
                        CopyActionChip(label = "Copy UTF-8", textToCopy = out.utf8Preview, accent = GreenLive)
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        text = "Transform: ${out.transformApplied}  |  Bytes: ${out.transformedByteCount}",
                        style = MaterialTheme.typography.labelMedium,
                        color = GoldPrimary
                    )
                    Text(
                        text = "Mux Channel: ${out.muxChannelId ?: "-"}  |  Payload Len: ${out.declaredPayloadLength ?: "-"}",
                        style = MaterialTheme.typography.bodySmall,
                        color = AmberWarning
                    )
                    out.errorNote?.let { err ->
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(
                            text = err,
                            style = MaterialTheme.typography.bodySmall,
                            color = RedStop
                        )
                    }
                    if (out.decodedFields.isNotEmpty()) {
                        Spacer(modifier = Modifier.height(8.dp))
                        out.decodedFields.forEach { res ->
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(vertical = 2.dp),
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(
                                    text = "${res.label} [@${res.offset}]",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = TextSecondary,
                                    modifier = Modifier.weight(1f),
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Spacer(modifier = Modifier.width(8.dp))
                                Text(
                                    text = res.formattedValue,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = TextPrimary,
                                    fontWeight = FontWeight.SemiBold
                                )
                            }
                        }
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        text = "HEX: ${transformedHex.take(180)}",
                        style = MaterialTheme.typography.bodySmall,
                        color = TextSecondary
                    )
                    Spacer(modifier = Modifier.height(2.dp))
                    Text(
                        text = "UTF-8: ${out.utf8Preview.take(160)}",
                        style = MaterialTheme.typography.bodySmall,
                        color = TextPrimary
                    )
                }
            }
        }
    }
}
