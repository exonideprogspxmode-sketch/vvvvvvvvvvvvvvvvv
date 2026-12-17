package com.example.core

import com.example.model.ByteOrderMode
import com.example.model.DecodedFieldResult
import com.example.model.DecoderFieldRule
import com.example.model.DecoderProfile
import com.example.model.FieldType
import com.example.model.MuxDecodeOutput
import com.example.model.PreTransformType
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.zip.GZIPInputStream
import java.util.zip.Inflater

class MuxDecoderEngine {

    private val tsFormatter = object : ThreadLocal<SimpleDateFormat>() {
        override fun initialValue(): SimpleDateFormat = SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US)
    }

    fun decode(rawInput: ByteArray, profile: DecoderProfile): MuxDecodeOutput {
        if (rawInput.isEmpty()) {
            return MuxDecodeOutput(
                profileName = profile.name,
                transformApplied = profile.preTransform.label,
                magicMatched = null,
                muxChannelId = null,
                declaredPayloadLength = null,
                transformedByteCount = 0,
                transformedBytes = ByteArray(0),
                decodedFields = emptyList(),
                utf8Preview = "",
                errorNote = "Empty payload"
            )
        }

        val (transformed, transformNote, transformError) = applyPreTransform(rawInput, profile)
        val order = if (profile.byteOrder == ByteOrderMode.BIG_ENDIAN) {
            ByteOrder.BIG_ENDIAN
        } else {
            ByteOrder.LITTLE_ENDIAN
        }

        val magicMatched = if (profile.magicHeaderHex.isNotBlank()) {
            val magicBytes = PacketCaptureManager.hexToBytes(profile.magicHeaderHex)
            if (magicBytes.isNotEmpty() && transformed.size >= magicBytes.size) {
                transformed.copyOfRange(0, magicBytes.size).contentEquals(magicBytes)
            } else {
                false
            }
        } else null

        val muxChannelId = extractUnsignedInt(
            bytes = transformed,
            offset = profile.muxChannelOffset,
            length = profile.muxChannelLength.coerceIn(1, 4),
            order = order
        )

        val declaredLength = if (profile.payloadLengthSize > 0) {
            extractUnsignedInt(
                bytes = transformed,
                offset = profile.payloadLengthOffset,
                length = profile.payloadLengthSize.coerceIn(1, 4),
                order = order
            )?.toInt()
        } else null

        val fieldResults = profile.fields.map { rule ->
            decodeField(transformed, rule, order)
        }

        val utf8Preview = buildPrintablePreview(transformed)

        return MuxDecodeOutput(
            profileName = profile.name,
            transformApplied = transformNote,
            magicMatched = magicMatched,
            muxChannelId = muxChannelId,
            declaredPayloadLength = declaredLength,
            transformedByteCount = transformed.size,
            transformedBytes = transformed,
            decodedFields = fieldResults,
            utf8Preview = utf8Preview,
            errorNote = transformError
        )
    }

    private fun applyPreTransform(
        raw: ByteArray,
        profile: DecoderProfile
    ): Triple<ByteArray, String, String?> {
        return when (profile.preTransform) {
            PreTransformType.NONE -> Triple(raw, "None (Raw)", null)
            PreTransformType.XOR_KEY -> {
                val key = PacketCaptureManager.hexToBytes(profile.transformKeyHex)
                if (key.isEmpty()) {
                    Triple(raw, "XOR (no valid hex key)", "Enter a hex XOR key (e.g. A5 or DE AD)")
                } else {
                    val out = ByteArray(raw.size) { i ->
                        (raw[i].toInt() xor key[i % key.size].toInt()).toByte()
                    }
                    Triple(out, "XOR (${key.joinToString("") { "%02X".format(it) }})", null)
                }
            }
            PreTransformType.BASE64_DECODE -> {
                try {
                    val ascii = raw.toString(Charsets.UTF_8).trim()
                    val decoded = Base64Compat.decode(ascii)
                    Triple(decoded, "Base64 Decoded (${decoded.size}B)", null)
                } catch (t: Throwable) {
                    Triple(raw, "Base64 (fallback raw)", "Base64 decode failed: ${t.message}")
                }
            }
            PreTransformType.ZLIB_INFLATE -> {
                val (result, label) = tryInflateAny(raw, maxBytes = 256 * 1024)
                if (result != null && result.isNotEmpty()) {
                    Triple(result, "$label (${result.size}B)", null)
                } else {
                    Triple(raw, "Zlib/Deflate/Gzip (fallback raw)", "Input is not a valid Zlib, raw Deflate, or GZIP stream")
                }
            }
            PreTransformType.BITWISE_NOT -> {
                val out = ByteArray(raw.size) { i -> raw[i].toInt().inv().toByte() }
                Triple(out, "Bitwise NOT (~)", null)
            }
        }
    }

    private fun tryInflateAny(raw: ByteArray, maxBytes: Int): Pair<ByteArray?, String> {
        // 1. GZIP header (1F 8B)
        if (raw.size >= 2 && (raw[0].toInt() and 0xFF) == 0x1F && (raw[1].toInt() and 0xFF) == 0x8B) {
            val gz = runCatching {
                GZIPInputStream(ByteArrayInputStream(raw)).use { input ->
                    val out = ByteArrayOutputStream()
                    val buf = ByteArray(4096)
                    while (out.size() < maxBytes) {
                        val n = input.read(buf, 0, minOf(buf.size, maxBytes - out.size()))
                        if (n <= 0) break
                        out.write(buf, 0, n)
                    }
                    out.toByteArray()
                }
            }.getOrNull()
            if (gz != null && gz.isNotEmpty()) return gz to "GZIP Decompressed"
        }
        // 2. Zlib wrapper
        inflateSafe(raw, nowrap = false, maxBytes)?.let { return it to "Zlib Inflated" }
        // 3. Raw deflate
        inflateSafe(raw, nowrap = true, maxBytes)?.let { return it to "Deflate Inflated" }
        return null to "None"
    }

    private fun inflateSafe(raw: ByteArray, nowrap: Boolean, maxBytes: Int): ByteArray? {
        val inflater = Inflater(nowrap)
        return try {
            inflater.setInput(raw)
            val out = ByteArrayOutputStream()
            val buf = ByteArray(2048)
            while (!inflater.finished() && out.size() < maxBytes) {
                val n = inflater.inflate(buf, 0, minOf(buf.size, maxBytes - out.size()))
                if (n == 0 && (inflater.needsInput() || inflater.needsDictionary())) break
                if (n > 0) out.write(buf, 0, n)
            }
            out.toByteArray().takeIf { it.isNotEmpty() }
        } catch (_: Throwable) {
            null
        } finally {
            inflater.end()
        }
    }

    private fun decodeField(
        bytes: ByteArray,
        rule: DecoderFieldRule,
        order: ByteOrder
    ): DecodedFieldResult {
        if (rule.offset < 0 || rule.offset >= bytes.size) {
            return DecodedFieldResult(
                label = rule.label,
                type = rule.type,
                offset = rule.offset,
                byteCount = 0,
                formattedValue = "<out of bounds @${rule.offset}>",
                rawHex = ""
            )
        }

        val available = bytes.size - rule.offset
        return when (rule.type) {
            FieldType.UINT8 -> {
                val v = bytes[rule.offset].toInt() and 0xFF
                DecodedFieldResult(
                    label = rule.label,
                    type = rule.type,
                    offset = rule.offset,
                    byteCount = 1,
                    formattedValue = "$v (0x${"%02X".format(v)})",
                    rawHex = "%02X".format(bytes[rule.offset])
                )
            }
            FieldType.UINT16 -> {
                if (available < 2) outOfBounds(rule, available) else {
                    val slice = bytes.copyOfRange(rule.offset, rule.offset + 2)
                    val v = ByteBuffer.wrap(slice).order(order).short.toInt() and 0xFFFF
                    DecodedFieldResult(
                        label = rule.label,
                        type = rule.type,
                        offset = rule.offset,
                        byteCount = 2,
                        formattedValue = "$v (0x${"%04X".format(v)})",
                        rawHex = toHex(slice)
                    )
                }
            }
            FieldType.UINT32 -> {
                if (available < 4) outOfBounds(rule, available) else {
                    val slice = bytes.copyOfRange(rule.offset, rule.offset + 4)
                    val v = ByteBuffer.wrap(slice).order(order).int.toLong() and 0xFFFFFFFFL
                    DecodedFieldResult(
                        label = rule.label,
                        type = rule.type,
                        offset = rule.offset,
                        byteCount = 4,
                        formattedValue = "$v (0x${"%08X".format(v)})",
                        rawHex = toHex(slice)
                    )
                }
            }
            FieldType.INT32 -> {
                if (available < 4) outOfBounds(rule, available) else {
                    val slice = bytes.copyOfRange(rule.offset, rule.offset + 4)
                    val v = ByteBuffer.wrap(slice).order(order).int
                    DecodedFieldResult(
                        label = rule.label,
                        type = rule.type,
                        offset = rule.offset,
                        byteCount = 4,
                        formattedValue = v.toString(),
                        rawHex = toHex(slice)
                    )
                }
            }
            FieldType.FLOAT32 -> {
                if (available < 4) outOfBounds(rule, available) else {
                    val slice = bytes.copyOfRange(rule.offset, rule.offset + 4)
                    val v = ByteBuffer.wrap(slice).order(order).float
                    DecodedFieldResult(
                        label = rule.label,
                        type = rule.type,
                        offset = rule.offset,
                        byteCount = 4,
                        formattedValue = String.format(Locale.US, "%.4f", v),
                        rawHex = toHex(slice)
                    )
                }
            }
            FieldType.VARINT -> {
                var value = 0L
                var shift = 0
                var consumed = 0
                while (rule.offset + consumed < bytes.size && consumed < 10) {
                    val b = bytes[rule.offset + consumed].toInt() and 0xFF
                    value = value or ((b and 0x7F).toLong() shl shift)
                    consumed++
                    if ((b and 0x80) == 0) break
                    shift += 7
                }
                val slice = bytes.copyOfRange(rule.offset, rule.offset + consumed)
                DecodedFieldResult(
                    label = rule.label,
                    type = rule.type,
                    offset = rule.offset,
                    byteCount = consumed,
                    formattedValue = value.toString(),
                    rawHex = toHex(slice)
                )
            }
            FieldType.UTF8_STRING -> {
                val len = rule.length.coerceAtLeast(1).coerceAtMost(available)
                val slice = bytes.copyOfRange(rule.offset, rule.offset + len)
                DecodedFieldResult(
                    label = rule.label,
                    type = rule.type,
                    offset = rule.offset,
                    byteCount = len,
                    formattedValue = buildPrintablePreview(slice),
                    rawHex = toHex(slice)
                )
            }
            FieldType.HEX_BYTES -> {
                val len = rule.length.coerceAtLeast(1).coerceAtMost(available)
                val slice = bytes.copyOfRange(rule.offset, rule.offset + len)
                DecodedFieldResult(
                    label = rule.label,
                    type = rule.type,
                    offset = rule.offset,
                    byteCount = len,
                    formattedValue = toHex(slice),
                    rawHex = toHex(slice)
                )
            }
            FieldType.IPV4 -> {
                if (available < 4) outOfBounds(rule, available) else {
                    val slice = bytes.copyOfRange(rule.offset, rule.offset + 4)
                    val ip = InetAddress.getByAddress(slice).hostAddress ?: "0.0.0.0"
                    DecodedFieldResult(
                        label = rule.label,
                        type = rule.type,
                        offset = rule.offset,
                        byteCount = 4,
                        formattedValue = ip,
                        rawHex = toHex(slice)
                    )
                }
            }
            FieldType.TIMESTAMP_MS -> {
                if (available < 8) outOfBounds(rule, available) else {
                    val slice = bytes.copyOfRange(rule.offset, rule.offset + 8)
                    val ms = ByteBuffer.wrap(slice).order(order).long
                    val text = if (ms in 946684800000L..4102444800000L) {
                        tsFormatter.get()?.format(Date(ms)) ?: "$ms ms"
                    } else {
                        "$ms ms"
                    }
                    DecodedFieldResult(
                        label = rule.label,
                        type = rule.type,
                        offset = rule.offset,
                        byteCount = 8,
                        formattedValue = text,
                        rawHex = toHex(slice)
                    )
                }
            }
        }
    }

    private fun outOfBounds(rule: DecoderFieldRule, available: Int): DecodedFieldResult {
        return DecodedFieldResult(
            label = rule.label,
            type = rule.type,
            offset = rule.offset,
            byteCount = available,
            formattedValue = "<need more bytes: have $available>",
            rawHex = ""
        )
    }

    private fun extractUnsignedInt(
        bytes: ByteArray,
        offset: Int,
        length: Int,
        order: ByteOrder
    ): Long? {
        if (offset < 0 || offset + length > bytes.size) return null
        val slice = bytes.copyOfRange(offset, offset + length)
        return when (length) {
            1 -> (slice[0].toInt() and 0xFF).toLong()
            2 -> (ByteBuffer.wrap(slice).order(order).short.toInt() and 0xFFFF).toLong()
            4 -> ByteBuffer.wrap(slice).order(order).int.toLong() and 0xFFFFFFFFL
            else -> {
                var acc = 0L
                val ordered = if (order == ByteOrder.BIG_ENDIAN) slice else slice.reversedArray()
                for (b in ordered) {
                    acc = (acc shl 8) or (b.toInt() and 0xFF).toLong()
                }
                acc
            }
        }
    }

    companion object {
        fun toHex(bytes: ByteArray): String =
            bytes.joinToString(" ") { "%02X".format(it) }

        fun buildPrintablePreview(bytes: ByteArray): String {
            return buildString(bytes.size) {
                for (b in bytes) {
                    val c = b.toInt() and 0xFF
                    append(if (c in 0x20..0x7E) c.toChar() else '.')
                }
            }
        }

        fun defaultProfiles(): List<DecoderProfile> = listOf(
            DecoderProfile(
                id = "auto_magic_protobuf",
                name = "Auto Magic + Protobuf + AES",
                description = "Auto-detects 6B FF Magic Keys, UDP/RUDP CMD headers, HTTP API endpoints, AES-128-CBC bodies, and schema-mapped Protobuf JSON.",
                byteOrder = ByteOrderMode.BIG_ENDIAN,
                preTransform = PreTransformType.NONE,
                magicHeaderHex = "",
                muxChannelOffset = 0,
                muxChannelLength = 2,
                payloadLengthOffset = 4,
                payloadLengthSize = 2,
                headerSize = 6,
                fields = listOf(
                    DecoderFieldRule("m1", "Magic Key (2B)", FieldType.UINT16, 0, 2),
                    DecoderFieldRule("m2", "Reserved (2B)", FieldType.UINT16, 2, 2),
                    DecoderFieldRule("m3", "Body Length (2B)", FieldType.UINT16, 4, 2),
                    DecoderFieldRule("m4", "Body Varint Probe", FieldType.VARINT, 6, 0),
                    DecoderFieldRule("m5", "Body Hex Preview", FieldType.HEX_BYTES, 6, 32)
                ),
                isBuiltIn = true
            ),
            DecoderProfile(
                id = "freefire_mux_frame",
                name = "FreeFire Mux Frame",
                description = "Multiplexed game telemetry frame: 2B Channel ID, 2B Length, 4B Sequence, and UTF-8/Hex body.",
                byteOrder = ByteOrderMode.BIG_ENDIAN,
                preTransform = PreTransformType.NONE,
                magicHeaderHex = "",
                muxChannelOffset = 0,
                muxChannelLength = 2,
                payloadLengthOffset = 2,
                payloadLengthSize = 2,
                headerSize = 8,
                fields = listOf(
                    DecoderFieldRule("f1", "Mux Channel", FieldType.UINT16, 0, 2),
                    DecoderFieldRule("f2", "Frame Length", FieldType.UINT16, 2, 2),
                    DecoderFieldRule("f3", "Sequence ID", FieldType.UINT32, 4, 4),
                    DecoderFieldRule("f4", "Body Varint", FieldType.VARINT, 8, 0),
                    DecoderFieldRule("f5", "Body UTF-8", FieldType.UTF8_STRING, 8, 24)
                ),
                isBuiltIn = true
            ),
            DecoderProfile(
                id = "protobuf_varint_probe",
                name = "Protobuf Varint Probe",
                description = "Little-endian Varint & tag scanner for compact binary RPC frames.",
                byteOrder = ByteOrderMode.LITTLE_ENDIAN,
                preTransform = PreTransformType.NONE,
                muxChannelOffset = 0,
                muxChannelLength = 1,
                payloadLengthOffset = 1,
                payloadLengthSize = 1,
                headerSize = 2,
                fields = listOf(
                    DecoderFieldRule("p1", "Wire Tag 0", FieldType.UINT8, 0, 1),
                    DecoderFieldRule("p2", "Varint #1", FieldType.VARINT, 1, 0),
                    DecoderFieldRule("p3", "Payload Slice", FieldType.HEX_BYTES, 2, 16),
                    DecoderFieldRule("p4", "ASCII Probe", FieldType.UTF8_STRING, 2, 24)
                ),
                isBuiltIn = true
            ),
            DecoderProfile(
                id = "xor_mux_unwrapper",
                name = "XOR Mux Unwrapper",
                description = "Applies configurable hex XOR key before extracting Mux header & UTF-8 payload.",
                byteOrder = ByteOrderMode.BIG_ENDIAN,
                preTransform = PreTransformType.XOR_KEY,
                transformKeyHex = "5A",
                muxChannelOffset = 0,
                muxChannelLength = 2,
                payloadLengthOffset = 2,
                payloadLengthSize = 2,
                headerSize = 4,
                fields = listOf(
                    DecoderFieldRule("x1", "Channel ID", FieldType.UINT16, 0, 2),
                    DecoderFieldRule("x2", "Length", FieldType.UINT16, 2, 2),
                    DecoderFieldRule("x3", "Decoded Text", FieldType.UTF8_STRING, 4, 32)
                ),
                isBuiltIn = true
            )
        )
    }
}
