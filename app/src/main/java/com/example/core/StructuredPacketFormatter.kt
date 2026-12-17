package com.example.core

import com.example.model.CapturedPacket
import java.util.Locale

enum class SectionAccent {
    GOLD,
    GREEN,
    AMBER,
    RED,
    MUTED
}

enum class FieldValueKind {
    TEXT,
    NUMBER,
    BOOL_ON,
    BOOL_OFF,
    HEX,
    MUTED,
    HIGHLIGHT
}

data class StructuredField(
    val key: String,
    val value: String,
    val depth: Int = 0,
    val kind: FieldValueKind = FieldValueKind.TEXT
)

data class StructuredSection(
    val title: String,
    val accent: SectionAccent,
    val fields: List<StructuredField>,
    val collapsedByDefault: Boolean = false
)

data class StructuredPacketReport(
    val packetId: Long,
    val category: MagicCategory?,
    val categoryLabel: String,
    val packetName: String,
    val kindBadge: String,
    val magicDisplay: String,
    val region: String?,
    val schemaName: String?,
    val decodeMode: String,
    val isRecognized: Boolean,
    val isTruncated: Boolean,
    val typeFields: List<StructuredField>,
    val sections: List<StructuredSection>,
    val rawHexDump: String,
    val rawByteCount: Int,
    val plainTextSummary: String
)

/**
 * Formats a decoded [CapturedPacket] into scannable, human-readable structured panels shared by
 * both the floating Payload Inspector window and the main app's PacketInspectorSheet.
 */
object StructuredPacketFormatter {

    private const val MAX_DEPTH = 4
    private const val MAX_LIST_ITEMS = 24
    private const val MAX_HEX_PREVIEW_BYTES = 2048
    private val PAREN_INT_REGEX = Regex("\\((-?\\d+)\\)")
    private val LEAD_INT_REGEX = Regex("^(-?\\d+)\\b")

    private val REGION_KEYS = listOf(
        "region", "lock_region", "noti_region", "self_region",
        "invitee_region", "country_code", "ip_region", "area"
    )

    private val REGION_SUFFIXES = listOf(
        "_BD" to "BD",
        "_IND" to "IND",
        "_ME" to "ME",
        "_SG" to "SG",
        "_VN" to "VN",
        "_TH" to "TH",
        "_ID" to "ID",
        "_BR" to "BR",
        "_EU" to "EU",
        "_NA" to "NA",
        "_GLOBAL" to "GLOBAL"
    )

    private val ENUM_BY_FIELD = mapOf(
        "game_mode" to "GameMode",
        "gamemode" to "GameMode",
        "match_mode" to "MatchMode",
        "matchmode" to "MatchMode",
        "group_mode" to "GroupMode",
        "groupmode" to "GroupMode",
        "leave_reason" to "LeaveReason",
        "reason" to "LeaveReason",
        "dismiss_reason" to "DismissReason",
        "invite_channel" to "InviteChannelType",
        "channel" to "InviteChannelType",
        "invitee_type" to "InviteeType",
        "room_type" to "RoomType",
        "create_from" to "CreateFromType",
        "join_from" to "JoinFromType",
        "player_role" to "PlayerRole",
        "role" to "PlayerRole",
        "msg_type" to "MsgType"
    )

    private val MAJOR_LOGIN_FINGERPRINT = setOf(
        "game_name", "client_version", "system_software", "system_hardware",
        "gpu_renderer", "open_id", "unique_device_id", "access_token", "platform_id"
    )

    private val ML_SESSION_KEYS = listOf(
        "game_name", "client_version", "client_using_version", "client_version_code",
        "release_channel", "platform_id", "platform_sdk_id", "origin_platform_type",
        "primary_platform_type", "language", "event_time", "loading_time", "channel_type"
    )
    private val ML_DEVICE_KEYS = listOf(
        "device_type", "system_hardware", "system_software", "processor_details",
        "cpu_type", "cpu_architecture", "screen_width", "screen_height", "screen_dpi",
        "memory", "if_push"
    )
    private val ML_GPU_KEYS = listOf("gpu_renderer", "gpu_version", "graphics_api")
    private val ML_NETWORK_KEYS = listOf(
        "network_type", "network_type_a", "telecom_operator", "network_operator_a",
        "client_ip", "is_vpn"
    )
    private val ML_ACCOUNT_KEYS = listOf(
        "open_id", "open_id_type", "login_open_id_type", "login_by",
        "unique_device_id", "access_token", "reg_avatar"
    )
    private val ML_SECURITY_KEYS = listOf(
        "library_path", "library_token", "memory_available", "analytics_detail", "extra_info"
    )

    private val MODE_MATCH_KEYS = listOf(
        "match_id", "server_addr", "server_ip", "server_port", "game_mode", "match_mode",
        "group_mode", "map_id", "map_ids", "available_maps", "avg_wait_time_sec",
        "difficulty", "is_in_emulator_pool", "emulator_check", "region_list", "main"
    )

    private val TEAM_INVITE_KEYS = listOf(
        "group_id", "group_code", "secret_code", "room_id", "room_name", "room_type",
        "region", "invitee_id", "inviter_id", "account_id", "nickname", "inviter_nickname",
        "inviter_info", "invitee_info", "invite_channel", "invitee_type", "is_public",
        "ready", "is_ready", "accept", "reason", "leave_reason", "dismiss_reason",
        "members", "member_list", "players", "group_info", "info"
    )

    private val CS_GAME_MODES = setOf(15, 41, 52)
    private val MASKED_SECRET_KEYS = setOf("access_token", "library_token", "token", "auth_token")

    fun format(packet: CapturedPacket, decoded: MagicPacketDecodeResult): StructuredPacketReport {
        val rootMap = decoded.decodedMap
        val bodyRaw = rootMap?.get("body")
        @Suppress("UNCHECKED_CAST")
        val bodyMap = (bodyRaw as? Map<*, *>)?.entries
            ?.mapNotNull { (k, v) -> k?.toString()?.let { it to v } }
            ?.let { LinkedHashMap<String, Any?>(it.size).apply { it.forEach { (k, v) -> put(k, v) } } }

        val isRecognized = decoded.isMagicPacket || !decoded.schemaName.isNullOrBlank() ||
            packet.magicKeyHex != null || packet.cmdId != null || !packet.magicName.isNullOrBlank()
        val isTruncated = rootMap?.get("truncated_frame") == true

        val isDnsMode = decoded.decodeMode == "dns" || packet.protocol.equals("DNS", ignoreCase = true)
        val isTlsMode = decoded.decodeMode == "tls_record" || packet.protocol.equals("TLS", ignoreCase = true)
        val isQuic = packet.protocol.equals("QUIC", ignoreCase = true)
        val isTcpControl = packet.rawBytes.isEmpty() && packet.tcpFlagsLabel.isNotEmpty()
        val category = decoded.magicCategory ?: packet.magicCategory
        val categoryLabel = when {
            isRecognized -> category?.label ?: "MAGIC"
            isDnsMode -> "DNS"
            isTlsMode -> "TLS"
            isQuic -> "QUIC"
            isTcpControl -> "TCP CTL"
            else -> "RAW"
        }
        val resolvedName = decoded.magicName?.takeIf { it.isNotBlank() }
            ?: decoded.cmdName?.takeIf { it.isNotBlank() }
            ?: decoded.httpApiName?.takeIf { it.isNotBlank() }
            ?: decoded.schemaName?.takeIf { it.isNotBlank() }
            ?: packet.magicName?.takeIf { it.isNotBlank() }
            ?: packet.cmdName?.takeIf { it.isNotBlank() }
        val packetName = when {
            isRecognized -> resolvedName ?: "Magic (${decoded.magicKeyHex ?: packet.protocol})"
            isDnsMode -> packet.dnsSummary ?: rootMap?.get("summary")?.toString() ?: "DNS Message"
            isTlsMode -> rootMap?.get("summary")?.toString()
                ?: packet.sniOrDomain?.let { "TLS • $it" }
                ?: "TLS Encrypted Record"
            isQuic -> "QUIC Datagram (${packet.rawBytes.size}B)"
            isTcpControl -> "TCP [${packet.tcpFlagsLabel}]"
            else -> "Raw ${packet.protocol} (${packet.rawBytes.size}B)"
        }

        val magicParts = mutableListOf<String>()
        (decoded.magicKeyHex ?: packet.magicKeyHex)?.let { magicParts.add(it) }
        (decoded.cmdId ?: packet.cmdId)?.let { id ->
            val cmdStr = "CMD $id"
            if (magicParts.none { it.equals(cmdStr, true) }) magicParts.add(cmdStr)
        }
        val magicDisplay = magicParts.joinToString(" / ").ifEmpty {
            packet.muxChannelId?.let { "0x%04X".format(Locale.US, it) } ?: "-"
        }

        val schemaName = decoded.schemaName?.takeIf { it.isNotBlank() }
        val region = detectRegion(bodyMap, resolvedName, packet.cmdName)
        val kindBadge = resolveKindBadge(isRecognized, isTruncated, schemaName, decoded, category, packetName, bodyMap, packet)

        val typeFields = buildList {
            add(StructuredField("direction", "${packet.direction.name} (${packet.protocol})", kind = FieldValueKind.TEXT))
            add(StructuredField("endpoint", "${packet.sourceIp}:${packet.sourcePort} -> ${packet.sniOrDomain ?: packet.destIp}:${packet.destPort}", kind = FieldValueKind.TEXT))
            if (packet.isReassembled) {
                add(StructuredField("stream", "REASSEMBLED multi-segment TCP frame", kind = FieldValueKind.BOOL_ON))
            }
            if (packet.tcpFlagsLabel.isNotEmpty()) {
                add(StructuredField("tcp_flags", "[${packet.tcpFlagsLabel}]", kind = FieldValueKind.HIGHLIGHT))
            }
            if (packet.tcpSeqNum != 0L) {
                add(StructuredField("tcp_seq", "${packet.tcpSeqNum}", kind = FieldValueKind.NUMBER))
            }
            if (isRecognized) {
                add(StructuredField("magic_key", magicDisplay, kind = FieldValueKind.HEX))
                if (schemaName != null) {
                    add(StructuredField("schema", schemaName, kind = FieldValueKind.HIGHLIGHT))
                }
                if (region != null) {
                    add(StructuredField("region", region, kind = FieldValueKind.HIGHLIGHT))
                }
                add(StructuredField("decode_mode", humanDecodeMode(decoded.decodeMode), kind = FieldValueKind.TEXT))
                if (decoded.confidence.isNotBlank() && decoded.confidence != "none") {
                    add(StructuredField("confidence", decoded.confidence.uppercase(Locale.US), kind = FieldValueKind.MUTED))
                }
                if (!decoded.decryptedHex.isNullOrEmpty()) {
                    val keySrc = if (ProtoWireDecoder.hasSessionAesKey()) ProtoWireDecoder.sessionKeySource else "STATIC"
                    add(StructuredField("cipher", "AES-128-CBC decrypted ($keySrc)", kind = FieldValueKind.BOOL_ON))
                }
                if (isTruncated) {
                    val actual = rootMap?.get("actual_len") ?: packet.rawBytes.size
                    val declared = rootMap?.get("declared_len") ?: "?"
                    add(StructuredField("frame", "PARTIAL ($actual / $declared B — check STREAM tab / REASM packet)", kind = FieldValueKind.HIGHLIGHT))
                }
            } else {
                add(StructuredField("lead_bytes", magicDisplay, kind = FieldValueKind.HEX))
                add(StructuredField("decode_mode", humanDecodeMode(decoded.decodeMode), kind = FieldValueKind.TEXT))
            }
            if (!decoded.httpMethod.isNullOrBlank() && !decoded.httpPath.isNullOrBlank()) {
                add(StructuredField("http_route", "${decoded.httpMethod} ${decoded.httpPath}", kind = FieldValueKind.HIGHLIGHT))
            }
            packet.matchedUid?.let { uid ->
                add(StructuredField("uid", "$uid", kind = FieldValueKind.NUMBER))
            }
            add(StructuredField("size", "${packet.lengthBytes} bytes (${packet.rawBytes.size}B payload)", kind = FieldValueKind.NUMBER))
        }

        val sections = mutableListOf<StructuredSection>()
        if (!isRecognized) {
            if (isDnsMode && rootMap != null) {
                val dnsFields = mutableListOf<StructuredField>()
                flattenMap(rootMap.filterKeys { it !in setOf("packet_id", "timestamp", "protocol", "endpoint") }, 0, dnsFields)
                sections.add(StructuredSection("DNS MESSAGE", SectionAccent.GOLD, dnsFields))
            } else if (isTlsMode && rootMap != null) {
                val tlsFields = mutableListOf<StructuredField>()
                flattenMap(rootMap.filterKeys { it !in setOf("packet_id", "timestamp", "protocol", "endpoint") }, 0, tlsFields)
                tlsFields.add(StructuredField("note", "TLS application payloads are end-to-end encrypted; record headers and SNI are shown.", kind = FieldValueKind.MUTED))
                sections.add(StructuredSection("TLS RECORD", SectionAccent.GOLD, tlsFields))
            } else if (isTcpControl) {
                sections.add(
                    StructuredSection(
                        "TCP CONTROL SEGMENT",
                        SectionAccent.GREEN,
                        listOf(
                            StructuredField("flags", packet.tcpFlagsLabel, kind = FieldValueKind.HIGHLIGHT),
                            StructuredField("payload", "0 bytes (handshake / ACK / teardown)", kind = FieldValueKind.MUTED)
                        )
                    )
                )
            } else {
                val noteFields = mutableListOf(
                    StructuredField("status", "No matching FF magic header or protobuf schema", kind = FieldValueKind.MUTED),
                    StructuredField(
                        "payload",
                        if (packet.rawBytes.isEmpty()) "empty (0 bytes)"
                        else "${packet.rawBytes.size} raw bytes preserved — inspect HEX, TEXT, STRINGS, or STREAM tab",
                        kind = FieldValueKind.TEXT
                    )
                )
                if (isQuic) {
                    noteFields.add(StructuredField("transport", "QUIC (UDP-encrypted HTTP/3 / game transport)", kind = FieldValueKind.MUTED))
                }
                sections.add(StructuredSection("PAYLOAD SUMMARY", SectionAccent.MUTED, noteFields))

                val strings = DnsTlsParser.extractPrintableStrings(packet.rawBytes, minLen = 4, maxResults = 24)
                if (strings.isNotEmpty()) {
                    val strFields = strings.mapIndexed { idx, s ->
                        StructuredField("str_${idx + 1}", s, kind = FieldValueKind.TEXT)
                    }
                    sections.add(StructuredSection("READABLE STRINGS (${strings.size})", SectionAccent.AMBER, strFields))
                }
            }
        } else {
            val isMajorLogin = isMajorLoginPacket(schemaName, resolvedName, bodyMap)
            val magicKeyInt = decoded.magicKey ?: packet.magicKey
            val isHeartbeatAuth = !isMajorLogin && isHeartbeatOrAuthPacket(magicKeyInt, resolvedName, category)
            val isTeamInvite = !isMajorLogin && isTeamOrInvitePacket(schemaName, category, bodyMap)
            val isModeMatch = !isMajorLogin && isModeOrMatchPacket(schemaName, category, bodyMap)

            when {
                isMajorLogin && bodyMap != null -> buildMajorLoginSections(bodyMap, sections)
                isTeamInvite && bodyMap != null -> buildTeamInviteSections(bodyMap, category, sections)
                isModeMatch && bodyMap != null -> buildModeMatchSections(bodyMap, sections)
                isHeartbeatAuth -> buildHeartbeatAuthSections(magicKeyInt, resolvedName, bodyMap, bodyRaw, sections)
                else -> buildGenericSections(bodyMap, bodyRaw, category, sections)
            }
        }

        // HTTP headers (collapsed by default)
        val headersMap = rootMap?.get("headers") as? Map<*, *>
        if (!headersMap.isNullOrEmpty()) {
            val hFields = mutableListOf<StructuredField>()
            headersMap.entries.take(32).forEach { (k, v) ->
                if (k != null) {
                    hFields.add(StructuredField(k.toString(), v?.toString().orEmpty(), kind = FieldValueKind.TEXT))
                }
            }
            if (hFields.isNotEmpty()) {
                sections.add(
                    StructuredSection(
                        title = "HTTP HEADERS (${headersMap.size})",
                        accent = SectionAccent.MUTED,
                        fields = hFields,
                        collapsedByDefault = true
                    )
                )
            }
        }

        // Trailing concatenated frames (collapsed by default)
        val trailing = rootMap?.get("trailing_frames") as? List<*>
        if (!trailing.isNullOrEmpty()) {
            val tFields = mutableListOf<StructuredField>()
            trailing.take(16).forEachIndexed { idx, item ->
                val map = item as? Map<*, *>
                if (map != null) {
                    val key = map["msg_key"]?.toString() ?: "?"
                    val name = map["msg_name"]?.toString() ?: "Unknown"
                    val len = map["declared_len"]?.toString() ?: "?"
                    tFields.add(StructuredField("frame_${idx + 1}", "$key $name (${len}B)", depth = 0, kind = FieldValueKind.HIGHLIGHT))
                    val subBody = map["body"] as? Map<*, *>
                    if (subBody != null) {
                        flattenMap(subBody, depth = 1, out = tFields)
                    }
                }
            }
            if (tFields.isNotEmpty()) {
                sections.add(
                    StructuredSection(
                        title = "TRAILING FRAMES (${trailing.size})",
                        accent = SectionAccent.AMBER,
                        fields = tFields,
                        collapsedByDefault = true
                    )
                )
            }
        }

        // Decrypted payload preview (collapsed by default)
        if (!decoded.decryptedHex.isNullOrEmpty()) {
            val decHex = decoded.decryptedHex
            val decByteCount = decHex.length / 2
            val previewHex = if (decHex.length > 512) "${decHex.take(512)}... (${decByteCount}B total)" else decHex
            val decStrings = runCatching {
                DnsTlsParser.extractPrintableStrings(PacketCaptureManager.hexToBytes(decHex.take(4096)), minLen = 4, maxResults = 12)
            }.getOrDefault(emptyList())
            val dFields = mutableListOf(
                StructuredField("bytes", "$decByteCount B", kind = FieldValueKind.NUMBER),
                StructuredField("hex", previewHex, kind = FieldValueKind.HEX)
            )
            if (decStrings.isNotEmpty()) {
                dFields.add(StructuredField("strings", decStrings.joinToString(" | ").take(240), kind = FieldValueKind.TEXT))
            }
            sections.add(
                StructuredSection(
                    title = "DECRYPTED PAYLOAD (${decByteCount}B)",
                    accent = SectionAccent.GREEN,
                    fields = dFields,
                    collapsedByDefault = true
                )
            )
        }

        val rawHexDump = formatHexDump(packet.rawBytes, MAX_HEX_PREVIEW_BYTES)
        val plainText = buildPlainText(
            packetId = packet.id,
            categoryLabel = categoryLabel,
            packetName = packetName,
            kindBadge = kindBadge,
            typeFields = typeFields,
            sections = sections
        )

        return StructuredPacketReport(
            packetId = packet.id,
            category = category,
            categoryLabel = categoryLabel,
            packetName = packetName,
            kindBadge = kindBadge,
            magicDisplay = magicDisplay,
            region = region,
            schemaName = schemaName,
            decodeMode = decoded.decodeMode,
            isRecognized = isRecognized,
            isTruncated = isTruncated,
            typeFields = typeFields,
            sections = sections,
            rawHexDump = rawHexDump,
            rawByteCount = packet.rawBytes.size,
            plainTextSummary = plainText
        )
    }

    private fun isMajorLoginPacket(schemaName: String?, name: String?, body: Map<String, Any?>?): Boolean {
        if (schemaName.equals("MajorLogin", ignoreCase = true)) return true
        if (name != null && name.contains("MajorLogin", ignoreCase = true)) return true
        if (body == null) return false
        var hits = 0
        for (k in MAJOR_LOGIN_FINGERPRINT) {
            if (body.containsKey(k)) {
                hits++
                if (hits >= 3) return true
            }
        }
        return false
    }

    private fun isHeartbeatOrAuthPacket(magicKey: Int?, name: String?, category: MagicCategory?): Boolean {
        if (magicKey != null && (magicKey in 0x0100..0x0203 || magicKey in 0x7114..0x7119 || magicKey in 0x9214..0x9219)) {
            return true
        }
        val n = name.orEmpty()
        return category == MagicCategory.LOGIN ||
            n.contains("Heartbeat", true) ||
            n.contains("Auth_", true) ||
            n.contains("Handshake", true)
    }

    private fun isTeamOrInvitePacket(schemaName: String?, category: MagicCategory?, body: Map<String, Any?>?): Boolean {
        if (category == MagicCategory.TEAM || category == MagicCategory.INVITE || category == MagicCategory.ROOM) {
            return true
        }
        val s = schemaName.orEmpty()
        if (s.startsWith("Group", true) || s.startsWith("Room", true) ||
            s.contains("Invite", true) || s.startsWith("Kick", true) ||
            s.startsWith("ChangePubPvt", true) || s.startsWith("GetGroupCode", true)
        ) {
            return true
        }
        return body != null && (
            body.containsKey("group_id") || body.containsKey("group_code") ||
                body.containsKey("invitee_id") || body.containsKey("inviter_info")
            )
    }

    private fun isModeOrMatchPacket(schemaName: String?, category: MagicCategory?, body: Map<String, Any?>?): Boolean {
        if (category == MagicCategory.MATCH) return true
        val s = schemaName.orEmpty()
        if (s.contains("Match", true) || s.equals("StartMatch", true)) return true
        return body != null && (
            body.containsKey("game_mode") || body.containsKey("match_mode") ||
                body.containsKey("match_id") || body.containsKey("server_addr")
            )
    }

    private fun resolveKindBadge(
        isRecognized: Boolean,
        isTruncated: Boolean,
        schemaName: String?,
        decoded: MagicPacketDecodeResult,
        category: MagicCategory?,
        packetName: String,
        body: Map<String, Any?>?,
        packet: CapturedPacket
    ): String {
        if (!isRecognized) {
            return when {
                decoded.decodeMode == "dns" || packet.protocol.equals("DNS", true) -> "DNS"
                decoded.decodeMode == "tls_record" || packet.protocol.equals("TLS", true) -> "TLS RECORD"
                packet.protocol.equals("QUIC", true) -> "QUIC"
                packet.rawBytes.isEmpty() && packet.tcpFlagsLabel.isNotEmpty() -> packet.tcpFlagsLabel
                else -> "RAW PAYLOAD"
            }
        }
        if (packet.isReassembled) return "REASSEMBLED"
        if (isTruncated) return "PARTIAL FRAME"
        if (isMajorLoginPacket(schemaName, packetName, body)) return "CLIENT PROFILE"
        if (decoded.httpMethod != null) return if (decoded.httpMethod.startsWith("HTTP/")) "HTTP RESP" else "HTTP API"
        return when (category) {
            MagicCategory.LOGIN -> if (packetName.contains("Heartbeat", true)) "HEARTBEAT" else "AUTH / LOGIN"
            MagicCategory.TEAM -> "TEAM / GROUP"
            MagicCategory.INVITE -> "INVITE"
            MagicCategory.MATCH -> "MATCHMAKING"
            MagicCategory.ROOM -> "CUSTOM ROOM"
            MagicCategory.COMBAT -> "COMBAT"
            MagicCategory.ANTI_CHEAT -> "SECURITY"
            else -> if (schemaName != null) "PROTOBUF" else "MAGIC FRAME"
        }
    }

    private fun buildMajorLoginSections(body: Map<String, Any?>, out: MutableList<StructuredSection>) {
        val consumed = mutableSetOf<String>()

        fun pickFields(keys: List<String>, customDevice: Boolean = false): List<StructuredField> {
            val fields = mutableListOf<StructuredField>()
            if (customDevice) {
                val w = body["screen_width"]?.toString()?.takeIf { it.isNotBlank() }
                val h = body["screen_height"]?.toString()?.takeIf { it.isNotBlank() }
                val dpi = body["screen_dpi"]?.toString()?.takeIf { it.isNotBlank() }
                for (k in keys) {
                    if (k == "screen_width" || k == "screen_height" || k == "screen_dpi") {
                        consumed.add(k)
                        continue
                    }
                    if (!body.containsKey(k)) continue
                    consumed.add(k)
                    val v = body[k]
                    if (k == "memory" && v != null) {
                        val num = extractInt(v)
                        val label = if (num != null) "$num MB" else v.toString()
                        fields.add(StructuredField("memory", label, kind = FieldValueKind.NUMBER))
                    } else if (k == "if_push" && v != null) {
                        fields.add(formatToggleField("if_push", v))
                    } else {
                        appendEntry(k, v, 0, fields)
                    }
                }
                if (w != null || h != null || dpi != null) {
                    val res = buildString {
                        append("${w ?: "?"} x ${h ?: "?"}")
                        if (dpi != null) append(" ($dpi dpi)")
                    }
                    fields.add(StructuredField("resolution", res, kind = FieldValueKind.HIGHLIGHT))
                }
                return fields
            }
            for (k in keys) {
                if (!body.containsKey(k)) continue
                consumed.add(k)
                val v = body[k]
                if (k == "is_vpn" && v != null) {
                    fields.add(formatToggleField("is_vpn", v))
                } else {
                    appendEntry(k, v, 0, fields)
                }
            }
            return fields
        }

        val session = pickFields(ML_SESSION_KEYS)
        if (session.isNotEmpty()) out.add(StructuredSection("SESSION & APP", SectionAccent.GOLD, session))

        val device = pickFields(ML_DEVICE_KEYS, customDevice = true)
        if (device.isNotEmpty()) out.add(StructuredSection("DEVICE & OS", SectionAccent.GOLD, device))

        val gpu = pickFields(ML_GPU_KEYS)
        if (gpu.isNotEmpty()) out.add(StructuredSection("GRAPHICS / GPU", SectionAccent.AMBER, gpu))

        val net = pickFields(ML_NETWORK_KEYS)
        if (net.isNotEmpty()) out.add(StructuredSection("NETWORK & CARRIER", SectionAccent.GREEN, net))

        val account = pickFields(ML_ACCOUNT_KEYS)
        if (account.isNotEmpty()) out.add(StructuredSection("ACCOUNT & IDENTIFIERS", SectionAccent.GOLD, account))

        val security = pickFields(ML_SECURITY_KEYS)
        if (security.isNotEmpty()) out.add(StructuredSection("PATHS & SECURITY", SectionAccent.MUTED, security))

        val other = mutableListOf<StructuredField>()
        for ((k, v) in body) {
            if (k !in consumed) appendEntry(k, v, 0, other)
        }
        if (other.isNotEmpty()) out.add(StructuredSection("OTHER FIELDS", SectionAccent.MUTED, other))
        if (out.isEmpty()) {
            out.add(StructuredSection("SESSION & APP", SectionAccent.GOLD, listOf(StructuredField("status", "Empty frame body", kind = FieldValueKind.MUTED))))
        }
    }

    private fun buildTeamInviteSections(
        body: Map<String, Any?>,
        category: MagicCategory?,
        out: MutableList<StructuredSection>
    ) {
        val consumed = mutableSetOf<String>()
        val teamFields = mutableListOf<StructuredField>()
        for (k in TEAM_INVITE_KEYS) {
            if (!body.containsKey(k)) continue
            consumed.add(k)
            val v = body[k]
            when (k) {
                "is_public", "ready", "is_ready", "accept" -> teamFields.add(formatToggleField(k, v))
                "group_code", "secret_code", "group_id", "room_id", "nickname", "inviter_nickname" ->
                    teamFields.add(StructuredField(k, formatScalar(k, v).first, kind = FieldValueKind.HIGHLIGHT))
                else -> appendEntry(k, v, 0, teamFields)
            }
        }
        val title = when (category) {
            MagicCategory.INVITE -> "INVITE DETAILS"
            MagicCategory.ROOM -> "ROOM DETAILS"
            else -> "TEAM / GROUP"
        }
        val accent = when (category) {
            MagicCategory.INVITE -> SectionAccent.GOLD
            MagicCategory.ROOM -> SectionAccent.AMBER
            else -> SectionAccent.GREEN
        }
        if (teamFields.isNotEmpty()) out.add(StructuredSection(title, accent, teamFields))

        val modeFields = extractModeSectionFields(body, consumed)
        if (modeFields.isNotEmpty()) out.add(StructuredSection("MODE & MATCHMAKING", SectionAccent.AMBER, modeFields))

        val rest = mutableListOf<StructuredField>()
        for ((k, v) in body) {
            if (k !in consumed) appendEntry(k, v, 0, rest)
        }
        if (rest.isNotEmpty()) out.add(StructuredSection("OTHER FIELDS", SectionAccent.MUTED, rest))
        if (out.isEmpty()) {
            out.add(StructuredSection(title, accent, listOf(StructuredField("status", "Empty frame body", kind = FieldValueKind.MUTED))))
        }
    }

    private fun buildModeMatchSections(body: Map<String, Any?>, out: MutableList<StructuredSection>) {
        val consumed = mutableSetOf<String>()
        val modeFields = extractModeSectionFields(body, consumed)
        if (modeFields.isNotEmpty()) {
            out.add(StructuredSection("MODE & MATCHMAKING", SectionAccent.AMBER, modeFields))
        }
        val rest = mutableListOf<StructuredField>()
        for ((k, v) in body) {
            if (k !in consumed) appendEntry(k, v, 0, rest)
        }
        if (rest.isNotEmpty()) {
            out.add(StructuredSection("DECODED FIELDS", SectionAccent.GOLD, rest))
        }
        if (out.isEmpty()) {
            out.add(StructuredSection("MODE & MATCHMAKING", SectionAccent.AMBER, listOf(StructuredField("status", "Empty frame body", kind = FieldValueKind.MUTED))))
        }
    }

    private fun extractModeSectionFields(
        body: Map<String, Any?>,
        consumed: MutableSet<String>
    ): List<StructuredField> {
        val fields = mutableListOf<StructuredField>()
        for (k in MODE_MATCH_KEYS) {
            if (!body.containsKey(k)) continue
            consumed.add(k)
            val v = body[k]
            when (k) {
                "is_in_emulator_pool", "emulator_check" -> fields.add(formatToggleField(k, v))
                "avg_wait_time_sec" -> {
                    val n = extractInt(v)
                    fields.add(StructuredField(k, if (n != null) "${n}s" else v?.toString() ?: "-", kind = FieldValueKind.NUMBER))
                }
                else -> appendEntry(k, v, 0, fields)
            }
        }
        // Synthesize CS_MODE whenever game_mode or match_mode is present at root or 1 level deep
        val gmVal = findShallowValue(body, "game_mode")
        val mmVal = findShallowValue(body, "match_mode")
        if (gmVal != null || mmVal != null) {
            val gmInt = extractInt(gmVal)
            val mmInt = extractInt(mmVal)
            val gmStr = gmVal?.toString().orEmpty()
            val mmStr = mmVal?.toString().orEmpty()
            val isCs = gmInt in CS_GAME_MODES ||
                mmInt == 6 ||
                gmStr.equals("CS", true) ||
                gmStr.contains("TutorialCS", true) ||
                gmStr.contains("CSHardCore", true) ||
                mmStr.contains("CSRANKING", true)
            val insertAt = fields.indexOfFirst { it.key == "game_mode" || it.key == "match_mode" }
                .let { if (it >= 0) it + 1 else fields.size }
            fields.add(
                insertAt,
                StructuredField(
                    key = "CS_MODE",
                    value = if (isCs) "enabled" else "disabled",
                    kind = if (isCs) FieldValueKind.BOOL_ON else FieldValueKind.BOOL_OFF
                )
            )
        }
        return fields
    }

    private fun buildHeartbeatAuthSections(
        magicKey: Int?,
        name: String?,
        body: Map<String, Any?>?,
        bodyRaw: Any?,
        out: MutableList<StructuredSection>
    ) {
        val isHb = magicKey == 0x0202 || magicKey == 0x0203 || name.orEmpty().contains("Heartbeat", true)
        val title = if (isHb) "HEARTBEAT" else "AUTH / SESSION"
        val fields = mutableListOf<StructuredField>()
        if (body != null && body.isNotEmpty() && !(body.size == 1 && body["note"] == "empty_frame_body")) {
            flattenMap(body, 0, fields)
        } else if (bodyRaw != null && bodyRaw !is Map<*, *>) {
            appendEntry("value", bodyRaw, 0, fields)
        } else {
            val note = if (isHb) "Header-only keepalive pulse (no payload body)" else "Header-only auth / handshake frame"
            fields.add(StructuredField("status", note, kind = FieldValueKind.MUTED))
        }
        out.add(StructuredSection(title, SectionAccent.GOLD, fields))
    }

    private fun buildGenericSections(
        body: Map<String, Any?>?,
        bodyRaw: Any?,
        category: MagicCategory?,
        out: MutableList<StructuredSection>
    ) {
        val accent = when (category) {
            MagicCategory.TEAM -> SectionAccent.GREEN
            MagicCategory.MATCH, MagicCategory.ROOM, MagicCategory.REWARD -> SectionAccent.AMBER
            MagicCategory.COMBAT, MagicCategory.ANTI_CHEAT -> SectionAccent.RED
            MagicCategory.OTHER, null -> SectionAccent.MUTED
            else -> SectionAccent.GOLD
        }
        val fields = mutableListOf<StructuredField>()
        if (body != null) {
            if (body.isEmpty() || (body.size == 1 && body["note"] == "empty_frame_body")) {
                fields.add(StructuredField("status", "Empty frame body", kind = FieldValueKind.MUTED))
            } else {
                flattenMap(body, 0, fields)
            }
        } else if (bodyRaw != null) {
            appendEntry("body", bodyRaw, 0, fields)
        } else {
            fields.add(StructuredField("status", "No decoded fields", kind = FieldValueKind.MUTED))
        }
        out.add(StructuredSection("DECODED FIELDS", accent, fields))
    }

    private fun flattenMap(map: Map<*, *>, depth: Int, out: MutableList<StructuredField>) {
        if (depth > MAX_DEPTH) {
            out.add(StructuredField("...", "{${map.size} fields}", depth = MAX_DEPTH, kind = FieldValueKind.MUTED))
            return
        }
        for ((k, v) in map) {
            val key = k?.toString() ?: continue
            appendEntry(key, v, depth, out)
        }
    }

    private fun appendEntry(key: String, value: Any?, depth: Int, out: MutableList<StructuredField>) {
        when (value) {
            null -> out.add(StructuredField(key, "null", depth = depth, kind = FieldValueKind.MUTED))
            is Map<*, *> -> {
                if (value.isEmpty()) {
                    out.add(StructuredField(key, "{}", depth = depth, kind = FieldValueKind.MUTED))
                } else {
                    out.add(StructuredField(key, "{${value.size}}", depth = depth, kind = FieldValueKind.HIGHLIGHT))
                    flattenMap(value, depth + 1, out)
                }
            }
            is List<*> -> {
                if (value.isEmpty()) {
                    out.add(StructuredField(key, "[]", depth = depth, kind = FieldValueKind.MUTED))
                } else if (value.all { it == null || it !is Map<*, *> && it !is List<*> } && value.size <= 10) {
                    val joined = value.joinToString(", ") { formatScalar(key, it).first }
                    out.add(StructuredField(key, "[$joined]", depth = depth, kind = FieldValueKind.NUMBER))
                } else {
                    out.add(StructuredField(key, "[${value.size} items]", depth = depth, kind = FieldValueKind.HIGHLIGHT))
                    val shown = value.take(MAX_LIST_ITEMS)
                    shown.forEachIndexed { idx, item ->
                        if (depth + 1 > MAX_DEPTH) {
                            out.add(StructuredField("[$idx]", item?.toString()?.take(80) ?: "null", depth = MAX_DEPTH, kind = FieldValueKind.TEXT))
                        } else {
                            appendEntry("[$idx]", item, depth + 1, out)
                        }
                    }
                    if (value.size > MAX_LIST_ITEMS) {
                        out.add(StructuredField("...", "(+${value.size - MAX_LIST_ITEMS} more)", depth = (depth + 1).coerceAtMost(MAX_DEPTH), kind = FieldValueKind.MUTED))
                    }
                }
            }
            else -> {
                val (text, kind) = formatScalar(key, value)
                out.add(StructuredField(key, text, depth = depth, kind = kind))
            }
        }
    }

    private fun formatToggleField(key: String, value: Any?): StructuredField {
        val enabled = when (value) {
            is Boolean -> value
            is Number -> value.toLong() != 0L
            is String -> value.equals("true", true) || value == "1" || value.equals("enabled", true)
            else -> false
        }
        return StructuredField(
            key = key,
            value = if (enabled) "enabled" else "disabled",
            kind = if (enabled) FieldValueKind.BOOL_ON else FieldValueKind.BOOL_OFF
        )
    }

    private fun formatScalar(key: String, value: Any?): Pair<String, FieldValueKind> {
        if (value == null) return "null" to FieldValueKind.MUTED
        val lowerKey = key.lowercase(Locale.US)
        if (value is Boolean) {
            return (if (value) "true" else "false") to (if (value) FieldValueKind.BOOL_ON else FieldValueKind.BOOL_OFF)
        }
        val enumName = ENUM_BY_FIELD[lowerKey]
        if (enumName != null) {
            val num = extractInt(value)
            val resolved = num?.let { FfProtoSchema.ENUMS[enumName]?.get(it) }
            if (resolved != null) {
                return "$resolved ($num)" to FieldValueKind.HIGHLIGHT
            }
        }
        if (value is Number) {
            return value.toString() to FieldValueKind.NUMBER
        }
        val rawStr = value.toString()
        val str = SyntaxHighlighter.sanitizeDisplayText(rawStr, maxChars = 1024)
        if (lowerKey in MASKED_SECRET_KEYS && str.length > 20) {
            return "${str.take(8)}...${str.takeLast(4)} (${rawStr.length}c, full in JSON)" to FieldValueKind.HEX
        }
        if (str.startsWith("0x", ignoreCase = true) || lowerKey.endsWith("_hex")) {
            val trimmed = if (str.length > 96) "${str.take(96)}... (${rawStr.length} chars)" else str
            return trimmed to FieldValueKind.HEX
        }
        val clipped = if (str.length > 180) "${str.take(180)}..." else str
        return clipped.ifEmpty { "<empty>" } to (if (rawStr.isEmpty()) FieldValueKind.MUTED else FieldValueKind.TEXT)
    }

    private fun findShallowValue(body: Map<String, Any?>, key: String): Any? {
        if (body.containsKey(key)) return body[key]
        for (nestedKey in listOf("group_info", "info", "data", "main")) {
            val sub = body[nestedKey] as? Map<*, *>
            if (sub != null && sub.containsKey(key)) return sub[key]
        }
        return null
    }

    private fun extractInt(raw: Any?): Int? = when (raw) {
        is Int -> raw
        is Long -> raw.toInt()
        is Short -> raw.toInt()
        is Byte -> raw.toInt()
        is Number -> raw.toInt()
        is String -> {
            val trimmed = raw.trim()
            trimmed.toIntOrNull()
                ?: PAREN_INT_REGEX.find(trimmed)?.groupValues?.getOrNull(1)?.toIntOrNull()
                ?: LEAD_INT_REGEX.find(trimmed)?.groupValues?.getOrNull(1)?.toIntOrNull()
        }
        is Map<*, *> -> extractInt(raw["value"] ?: raw["id"])
        else -> null
    }

    private fun detectRegion(body: Map<String, Any?>?, name: String?, cmdName: String?): String? {
        if (body != null) {
            for (k in REGION_KEYS) {
                val v = body[k]?.toString()?.trim()
                if (!v.isNullOrEmpty() && v.length <= 16 && v.all { it in ' '..'~' } && v.any { it.isLetterOrDigit() }) {
                    return v.uppercase(Locale.US)
                }
            }
            for (nested in listOf("group_info", "info", "inviter_info", "main")) {
                val sub = body[nested] as? Map<*, *> ?: continue
                for (k in REGION_KEYS) {
                    val v = sub[k]?.toString()?.trim()
                    if (!v.isNullOrEmpty() && v.length <= 16 && v.all { it in ' '..'~' } && v.any { it.isLetterOrDigit() }) {
                        return v.uppercase(Locale.US)
                    }
                }
            }
        }
        val combined = listOfNotNull(name, cmdName).joinToString(" ").uppercase(Locale.US)
        for ((suffix, label) in REGION_SUFFIXES) {
            if (combined.contains(suffix)) return label
        }
        return null
    }

    private fun humanDecodeMode(mode: String): String = when (mode.lowercase(Locale.US)) {
        "aes_cbc+protobuf+schema" -> "AES-128-CBC + Protobuf (Schema)"
        "aes_cbc+protobuf" -> "AES-128-CBC + Protobuf (Wire)"
        "aes_cbc+json" -> "AES-128-CBC + JSON"
        "aes_cbc+text" -> "AES-128-CBC + Text"
        "aes_cbc_partial+protobuf+schema" -> "AES Partial + Protobuf (Schema)"
        "aes_cbc_partial+protobuf" -> "AES Partial + Protobuf (Wire)"
        "aes_cbc_partial+json" -> "AES Partial + JSON"
        "aes_cbc_partial+text" -> "AES Partial + Text"
        "protobuf+schema" -> "Protobuf (Schema)"
        "protobuf_raw", "protobuf", "raw_protobuf" -> "Protobuf (Wire)"
        "json" -> "JSON"
        "form_urlencoded" -> "Form URL-Encoded"
        "utf8_text" -> "UTF-8 Text"
        "dns" -> "DNS Wire"
        "tls_record" -> "TLS Record Header"
        "ff_header_only" -> "FF Header Only"
        "udp_key_only", "udp_1b_key" -> "UDP Key"
        "raw_hex", "raw" -> "Raw Bytes"
        "empty" -> "Empty"
        else -> mode.replace('_', ' ').replaceFirstChar { it.uppercase(Locale.US) }
    }

    fun formatHexDump(bytes: ByteArray, maxBytes: Int = MAX_HEX_PREVIEW_BYTES): String {
        if (bytes.isEmpty()) return "<empty payload>"
        val limit = bytes.size.coerceAtMost(maxBytes)
        val sb = StringBuilder(limit * 4)
        var off = 0
        while (off < limit) {
            sb.append("%04X: ".format(Locale.US, off))
            val end = (off + 16).coerceAtMost(limit)
            for (i in off until off + 16) {
                if (i < end) {
                    sb.append("%02X ".format(Locale.US, bytes[i].toInt() and 0xFF))
                } else {
                    sb.append("   ")
                }
            }
            sb.append("| ")
            for (i in off until end) {
                val b = bytes[i].toInt() and 0xFF
                sb.append(if (b in 0x20..0x7E) b.toChar() else '.')
            }
            if (end < limit || bytes.size > limit) sb.append('\n')
            off += 16
        }
        if (bytes.size > limit) {
            sb.append("... (+${bytes.size - limit} more bytes)")
        }
        return sb.toString()
    }

    private fun buildPlainText(
        packetId: Long,
        categoryLabel: String,
        packetName: String,
        kindBadge: String,
        typeFields: List<StructuredField>,
        sections: List<StructuredSection>
    ): String = buildString {
        appendLine("PACKET #$packetId — [$categoryLabel] $packetName ($kindBadge)")
        appendLine("-- PACKET TYPE --")
        typeFields.forEach { f ->
            appendLine("${"  ".repeat(f.depth)}${f.key} = ${f.value}")
        }
        sections.forEach { sec ->
            appendLine()
            appendLine("-- ${sec.title} --")
            sec.fields.forEach { f ->
                appendLine("${"  ".repeat(f.depth)}${f.key} = ${f.value}")
            }
        }
    }.trimEnd()
}
