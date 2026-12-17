package com.example.core

import android.content.Context
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.emptyPreferences
import androidx.datastore.preferences.core.floatPreferencesKey
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.example.model.AlertRule
import com.example.model.AlertRuleType
import com.example.model.ByteOrderMode
import com.example.model.DecoderFieldRule
import com.example.model.DecoderProfile
import com.example.model.FieldType
import com.example.model.HudMode
import com.example.model.HudSettings
import com.example.model.HudTab
import com.example.model.PreTransformType
import com.example.model.ProtocolFilter
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.map
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException

private val Context.targsDataStore by preferencesDataStore(name = "targs_codex_prefs")

data class StoredConfig(
    val targetPackage: String = "com.dts.freefireth",
    val selectedTargetPackages: Set<String> = setOf("com.dts.freefireth"),
    val recentTargetPackages: List<String> = listOf("com.dts.freefireth"),
    val muxFilterEnabled: Boolean = true,
    val customPortsCsv: String = "39698,39700,39800,10001,443,80",
    val decoders: List<DecoderProfile> = MuxDecoderEngine.defaultProfiles(),
    val activeDecoderId: String = "auto_magic_protobuf",
    val alertRules: List<AlertRule> = defaultAlertRules(),
    val hudSettings: HudSettings = HudSettings(),
    val autoSaveEnabled: Boolean = true,
    val autoStartOnBoot: Boolean = false,
    val ttsAlertsEnabled: Boolean = true,
    val voiceCommandsEnabled: Boolean = false,
    val maxBufferLimit: Int = PacketRingBuffer.DEFAULT_BUFFER_LIMIT,
    val autoScrollEnabled: Boolean = true,
    val defaultProtocolFilter: ProtocolFilter = ProtocolFilter.ALL,
    val blacklistRules: Set<String> = emptySet(),
    val whitelistRules: Set<String> = emptySet()
)

fun defaultAlertRules(): List<AlertRule> = listOf(
    AlertRule("rule_cpu_high", "CPU Saturation Spike", AlertRuleType.CPU_THRESHOLD, 85f, enabled = true),
    AlertRule("rule_net_burst", "Network Bandwidth Burst", AlertRuleType.NET_RATE_KBPS, 1500f, enabled = true),
    AlertRule("rule_log_fatal", "Critical / Fatal Log Event", AlertRuleType.LOG_CRITICAL, 1f, pattern = "FATAL|SIGSEGV|ANR", enabled = true),
    AlertRule("rule_mux_hex", "Mux Magic / Hex Watch", AlertRuleType.MUX_PATTERN_HEX, 1f, pattern = "FF 00", enabled = false)
)

class TargsDataStore(private val context: Context) {

    private object Keys {
        val TARGET_PACKAGE = stringPreferencesKey("target_package")
        val SELECTED_TARGET_PACKAGES = stringPreferencesKey("selected_target_packages_csv")
        val RECENT_TARGET_PACKAGES = stringPreferencesKey("recent_target_packages_csv")
        val MUX_FILTER = booleanPreferencesKey("mux_filter_enabled")
        val CUSTOM_PORTS = stringPreferencesKey("custom_ports_csv")
        val DECODERS_JSON = stringPreferencesKey("decoders_json")
        val ACTIVE_DECODER_ID = stringPreferencesKey("active_decoder_id")
        val ALERT_RULES_JSON = stringPreferencesKey("alert_rules_json")
        val HUD_MODE = stringPreferencesKey("hud_mode")
        val HUD_TAB = stringPreferencesKey("hud_tab")
        val HUD_OPACITY = floatPreferencesKey("hud_opacity")
        val HUD_SNAP = booleanPreferencesKey("hud_edge_snap")
        val HUD_LOCKED = booleanPreferencesKey("hud_locked")
        val HUD_WIDTH_DP = intPreferencesKey("hud_width_dp")
        val HUD_HEIGHT_DP = intPreferencesKey("hud_height_dp")
        val HUD_VIEWER_WIDTH_DP = intPreferencesKey("hud_viewer_width_dp")
        val HUD_VIEWER_HEIGHT_DP = intPreferencesKey("hud_viewer_height_dp")
        val HUD_KEEP_ALIVE = booleanPreferencesKey("hud_keep_alive")
        val HUD_DUAL_ON_PLAY = booleanPreferencesKey("hud_dual_on_play")
        val HUD_PACKET_VIEWER_ON_PLAY = booleanPreferencesKey("hud_packet_viewer_on_play")
        val AUTO_SAVE = booleanPreferencesKey("auto_save_enabled")
        val AUTO_START_BOOT = booleanPreferencesKey("auto_start_boot")
        val TTS_ALERTS = booleanPreferencesKey("tts_alerts_enabled")
        val VOICE_COMMANDS = booleanPreferencesKey("voice_commands_enabled")
        val MAX_BUFFER_LIMIT = intPreferencesKey("max_buffer_limit")
        val AUTO_SCROLL = booleanPreferencesKey("auto_scroll_enabled")
        val DEFAULT_PROTOCOL = stringPreferencesKey("default_protocol_filter")
        val BLACKLIST_CSV = stringPreferencesKey("blacklist_csv")
        val WHITELIST_CSV = stringPreferencesKey("whitelist_csv")
    }

    val configFlow: Flow<StoredConfig> = context.targsDataStore.data
        .catch { err ->
            if (err is IOException) emit(emptyPreferences()) else throw err
        }
        .map { prefs ->
        val rawDecoders = prefs[Keys.DECODERS_JSON]?.let(::deserializeDecoders)
            ?.takeIf { it.isNotEmpty() }
            ?: MuxDecoderEngine.defaultProfiles()
        val decoders = if (rawDecoders.any { it.id == "auto_magic_protobuf" }) {
            rawDecoders
        } else {
            listOf(MuxDecoderEngine.defaultProfiles().first()) + rawDecoders
        }
        val alerts = prefs[Keys.ALERT_RULES_JSON]?.let(::deserializeAlertRules)
            ?.takeIf { it.isNotEmpty() }
            ?: defaultAlertRules()

        val primaryPkg = prefs[Keys.TARGET_PACKAGE] ?: "com.dts.freefireth"
        val selectedPkgs = parseCsvSet(prefs[Keys.SELECTED_TARGET_PACKAGES]).ifEmpty { setOf(primaryPkg) }
        val recentPkgs = (prefs[Keys.RECENT_TARGET_PACKAGES] ?: primaryPkg)
            .split(",").map { it.trim() }.filter { it.isNotEmpty() }.distinct()
        val storedBuffer = prefs[Keys.MAX_BUFFER_LIMIT] ?: PacketRingBuffer.DEFAULT_BUFFER_LIMIT
        val normalizedBuffer = PacketRingBuffer.normalizeCapacity(storedBuffer)
        val voiceEnabled = prefs[Keys.VOICE_COMMANDS] ?: false

        StoredConfig(
            targetPackage = primaryPkg,
            selectedTargetPackages = selectedPkgs,
            recentTargetPackages = recentPkgs,
            muxFilterEnabled = prefs[Keys.MUX_FILTER] ?: true,
            customPortsCsv = prefs[Keys.CUSTOM_PORTS] ?: "39698,39700,39800,10001,443,80",
            decoders = decoders,
            activeDecoderId = prefs[Keys.ACTIVE_DECODER_ID] ?: decoders.first().id,
            alertRules = alerts,
            hudSettings = HudSettings(
                mode = prefs[Keys.HUD_MODE]?.let { runCatching { HudMode.valueOf(it) }.getOrNull() } ?: HudMode.EXPANDED_CONSOLE,
                activeTab = prefs[Keys.HUD_TAB]?.let { runCatching { HudTab.valueOf(it) }.getOrNull() } ?: HudTab.PACKETS,
                opacity = (prefs[Keys.HUD_OPACITY] ?: 0.92f).coerceIn(0.55f, 1.0f),
                edgeSnap = prefs[Keys.HUD_SNAP] ?: true,
                positionLocked = prefs[Keys.HUD_LOCKED] ?: false,
                widthDp = (prefs[Keys.HUD_WIDTH_DP] ?: 316).coerceIn(280, 520),
                heightDp = (prefs[Keys.HUD_HEIGHT_DP] ?: 360).coerceIn(260, 640),
                viewerWidthDp = (prefs[Keys.HUD_VIEWER_WIDTH_DP] ?: 336).coerceIn(280, 560),
                viewerHeightDp = (prefs[Keys.HUD_VIEWER_HEIGHT_DP] ?: 420).coerceIn(280, 780),
                keepAlivePriority = prefs[Keys.HUD_KEEP_ALIVE] ?: true,
                dualWindowOnPlay = prefs[Keys.HUD_DUAL_ON_PLAY] ?: false,
                packetViewerOnPlay = prefs[Keys.HUD_PACKET_VIEWER_ON_PLAY] ?: true,
                voiceCommandsEnabled = voiceEnabled
            ),
            autoSaveEnabled = prefs[Keys.AUTO_SAVE] ?: true,
            autoStartOnBoot = prefs[Keys.AUTO_START_BOOT] ?: false,
            ttsAlertsEnabled = prefs[Keys.TTS_ALERTS] ?: true,
            voiceCommandsEnabled = voiceEnabled,
            maxBufferLimit = normalizedBuffer,
            autoScrollEnabled = prefs[Keys.AUTO_SCROLL] ?: true,
            defaultProtocolFilter = prefs[Keys.DEFAULT_PROTOCOL]?.let { raw ->
                when (raw) {
                    "HTTP_TLS" -> ProtocolFilter.TLS
                    else -> runCatching { ProtocolFilter.valueOf(raw) }.getOrNull()
                }
            } ?: ProtocolFilter.ALL,
            blacklistRules = parseCsvSet(prefs[Keys.BLACKLIST_CSV]),
            whitelistRules = parseCsvSet(prefs[Keys.WHITELIST_CSV])
        )
    }

    suspend fun saveAutoSaveEnabled(enabled: Boolean) {
        context.targsDataStore.edit { prefs -> prefs[Keys.AUTO_SAVE] = enabled }
    }

    suspend fun saveAutoStartOnBoot(enabled: Boolean) {
        context.targsDataStore.edit { prefs -> prefs[Keys.AUTO_START_BOOT] = enabled }
    }

    suspend fun saveTtsAlertsEnabled(enabled: Boolean) {
        context.targsDataStore.edit { prefs -> prefs[Keys.TTS_ALERTS] = enabled }
    }

    suspend fun saveVoiceCommandsEnabled(enabled: Boolean) {
        context.targsDataStore.edit { prefs -> prefs[Keys.VOICE_COMMANDS] = enabled }
    }

    suspend fun saveBufferAndUiPrefs(maxBuffer: Int, autoScroll: Boolean, defaultFilter: ProtocolFilter) {
        val normalized = PacketRingBuffer.normalizeCapacity(maxBuffer)
        context.targsDataStore.edit { prefs ->
            prefs[Keys.MAX_BUFFER_LIMIT] = normalized
            prefs[Keys.AUTO_SCROLL] = autoScroll
            prefs[Keys.DEFAULT_PROTOCOL] = defaultFilter.name
        }
    }

    suspend fun saveTrafficRuleSets(blacklist: Set<String>, whitelist: Set<String>) {
        context.targsDataStore.edit { prefs ->
            prefs[Keys.BLACKLIST_CSV] = blacklist.joinToString(",")
            prefs[Keys.WHITELIST_CSV] = whitelist.joinToString(",")
        }
    }

    suspend fun saveTargetConfig(pkg: String, muxEnabled: Boolean, portsCsv: String) {
        context.targsDataStore.edit { prefs ->
            prefs[Keys.TARGET_PACKAGE] = pkg
            prefs[Keys.SELECTED_TARGET_PACKAGES] = pkg
            prefs[Keys.MUX_FILTER] = muxEnabled
            prefs[Keys.CUSTOM_PORTS] = portsCsv
            val oldRecent = (prefs[Keys.RECENT_TARGET_PACKAGES] ?: "")
                .split(",").map { it.trim() }.filter { it.isNotEmpty() }
            prefs[Keys.RECENT_TARGET_PACKAGES] = (listOf(pkg) + oldRecent).distinct().take(8).joinToString(",")
        }
    }

    suspend fun saveSelectedTargetApps(packages: Set<String>, muxEnabled: Boolean, portsCsv: String) {
        val clean = packages.map { it.trim() }.filter { it.isNotEmpty() }.toSet()
        if (clean.isEmpty()) return
        context.targsDataStore.edit { prefs ->
            prefs[Keys.TARGET_PACKAGE] = clean.first()
            prefs[Keys.SELECTED_TARGET_PACKAGES] = clean.joinToString(",")
            prefs[Keys.MUX_FILTER] = muxEnabled
            prefs[Keys.CUSTOM_PORTS] = portsCsv
            val oldRecent = (prefs[Keys.RECENT_TARGET_PACKAGES] ?: "")
                .split(",").map { it.trim() }.filter { it.isNotEmpty() }
            prefs[Keys.RECENT_TARGET_PACKAGES] = (clean.toList() + oldRecent).distinct().take(8).joinToString(",")
        }
    }

    suspend fun saveDecoders(decoders: List<DecoderProfile>, activeId: String) {
        context.targsDataStore.edit { prefs ->
            prefs[Keys.DECODERS_JSON] = serializeDecoders(decoders)
            prefs[Keys.ACTIVE_DECODER_ID] = activeId
        }
    }

    suspend fun saveAlertRules(rules: List<AlertRule>) {
        context.targsDataStore.edit { prefs ->
            prefs[Keys.ALERT_RULES_JSON] = serializeAlertRules(rules)
        }
    }

    suspend fun saveHudSettings(hud: HudSettings) {
        context.targsDataStore.edit { prefs ->
            prefs[Keys.HUD_MODE] = hud.mode.name
            prefs[Keys.HUD_TAB] = hud.activeTab.name
            prefs[Keys.HUD_OPACITY] = hud.opacity
            prefs[Keys.HUD_SNAP] = hud.edgeSnap
            prefs[Keys.HUD_LOCKED] = hud.positionLocked
            prefs[Keys.HUD_WIDTH_DP] = hud.widthDp.coerceIn(280, 520)
            prefs[Keys.HUD_HEIGHT_DP] = hud.heightDp.coerceIn(260, 640)
            prefs[Keys.HUD_VIEWER_WIDTH_DP] = hud.viewerWidthDp.coerceIn(280, 560)
            prefs[Keys.HUD_VIEWER_HEIGHT_DP] = hud.viewerHeightDp.coerceIn(280, 780)
            prefs[Keys.HUD_KEEP_ALIVE] = hud.keepAlivePriority
            prefs[Keys.HUD_DUAL_ON_PLAY] = hud.dualWindowOnPlay
            prefs[Keys.HUD_PACKET_VIEWER_ON_PLAY] = hud.packetViewerOnPlay
        }
    }

    private fun parseCsvSet(raw: String?): Set<String> {
        if (raw.isNullOrBlank()) return emptySet()
        return raw.split(",").map { it.trim() }.filter { it.isNotEmpty() }.toSet()
    }

    private fun serializeDecoders(list: List<DecoderProfile>): String {
        val arr = JSONArray()
        list.forEach { d ->
            arr.put(JSONObject().apply {
                put("id", d.id)
                put("name", d.name)
                put("description", d.description)
                put("byteOrder", d.byteOrder.name)
                put("preTransform", d.preTransform.name)
                put("transformKeyHex", d.transformKeyHex)
                put("magicHeaderHex", d.magicHeaderHex)
                put("muxChannelOffset", d.muxChannelOffset)
                put("muxChannelLength", d.muxChannelLength)
                put("payloadLengthOffset", d.payloadLengthOffset)
                put("payloadLengthSize", d.payloadLengthSize)
                put("headerSize", d.headerSize)
                put("isBuiltIn", d.isBuiltIn)
                put("fields", JSONArray().apply {
                    d.fields.forEach { f ->
                        put(JSONObject().apply {
                            put("id", f.id)
                            put("label", f.label)
                            put("type", f.type.name)
                            put("offset", f.offset)
                            put("length", f.length)
                        })
                    }
                })
            })
        }
        return arr.toString()
    }

    private fun deserializeDecoders(raw: String): List<DecoderProfile> {
        return try {
            val arr = JSONArray(raw)
            (0 until arr.length()).mapNotNull { idx ->
                runCatching {
                    val o = arr.getJSONObject(idx)
                    val fieldsArr = o.optJSONArray("fields") ?: JSONArray()
                    val fields = (0 until fieldsArr.length()).mapNotNull { fIdx ->
                        runCatching {
                            val fo = fieldsArr.getJSONObject(fIdx)
                            DecoderFieldRule(
                                id = fo.getString("id"),
                                label = fo.getString("label"),
                                type = FieldType.valueOf(fo.getString("type")),
                                offset = fo.getInt("offset"),
                                length = fo.optInt("length", 4)
                            )
                        }.getOrNull()
                    }
                    DecoderProfile(
                        id = o.getString("id"),
                        name = o.getString("name"),
                        description = o.optString("description", ""),
                        byteOrder = ByteOrderMode.valueOf(o.optString("byteOrder", ByteOrderMode.BIG_ENDIAN.name)),
                        preTransform = PreTransformType.valueOf(o.optString("preTransform", PreTransformType.NONE.name)),
                        transformKeyHex = o.optString("transformKeyHex", ""),
                        magicHeaderHex = o.optString("magicHeaderHex", ""),
                        muxChannelOffset = o.optInt("muxChannelOffset", 0),
                        muxChannelLength = o.optInt("muxChannelLength", 2),
                        payloadLengthOffset = o.optInt("payloadLengthOffset", 2),
                        payloadLengthSize = o.optInt("payloadLengthSize", 2),
                        headerSize = o.optInt("headerSize", 4),
                        fields = fields,
                        isBuiltIn = o.optBoolean("isBuiltIn", false)
                    )
                }.getOrNull()
            }
        } catch (_: Throwable) {
            emptyList()
        }
    }

    private fun serializeAlertRules(list: List<AlertRule>): String {
        val arr = JSONArray()
        list.forEach { r ->
            arr.put(JSONObject().apply {
                put("id", r.id)
                put("name", r.name)
                put("type", r.type.name)
                put("threshold", r.thresholdValue.toDouble())
                put("pattern", r.pattern)
                put("enabled", r.enabled)
            })
        }
        return arr.toString()
    }

    private fun deserializeAlertRules(raw: String): List<AlertRule> {
        return try {
            val arr = JSONArray(raw)
            (0 until arr.length()).mapNotNull { i ->
                runCatching {
                    val o = arr.getJSONObject(i)
                    AlertRule(
                        id = o.getString("id"),
                        name = o.getString("name"),
                        type = AlertRuleType.valueOf(o.getString("type")),
                        thresholdValue = o.optDouble("threshold", 80.0).toFloat(),
                        pattern = o.optString("pattern", ""),
                        enabled = o.optBoolean("enabled", true)
                    )
                }.getOrNull()
            }
        } catch (_: Throwable) {
            emptyList()
        }
    }
}
