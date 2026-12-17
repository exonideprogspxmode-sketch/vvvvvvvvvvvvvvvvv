package com.example.core

import android.content.Context
import com.example.model.AlertRule
import com.example.model.AlertRuleType
import com.example.model.ByteOrderMode
import com.example.model.DecoderFieldRule
import com.example.model.DecoderProfile
import com.example.model.ExternalModuleInfo
import com.example.model.FieldType
import com.example.model.PreTransformType
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest

data class LoadedModulePayload(
    val info: ExternalModuleInfo,
    val decoders: List<DecoderProfile>,
    val alertRules: List<AlertRule>
)

data class ModuleImportOutcome(
    val success: Boolean,
    val payload: LoadedModulePayload? = null,
    val requiresPassphrase: Boolean = false,
    val error: String? = null
)

/**
 * Manages verified .tgcx declarative capture modules:
 * - Persists verified encrypted .tgcx files inside private filesDir/modules/active_module.tgcx
 * - Supports pre-bundled structured asset module (assets/main_module.tgcx) on first launch or 1-tap restore
 * - Respects explicit Clear state (.cleared_flag) across restarts until re-imported or restored
 * - Safely blocks raw .dex / .jar executable bytecode without DexClassLoader (Play Policy compliant)
 * - Auto-wraps valid JSON module profiles into encrypted .tgcx containers on import
 */
class ModuleManager(private val context: Context) {

    private val modulesDir: File by lazy {
        File(context.filesDir, "modules").apply { mkdirs() }
    }
    private val activeModuleFile: File by lazy {
        File(modulesDir, ACTIVE_MODULE_FILENAME)
    }
    private val clearedFlagFile: File by lazy {
        File(modulesDir, CLEARED_FLAG_FILENAME)
    }

    fun hasPersistedFile(): Boolean = activeModuleFile.exists() && activeModuleFile.length() > 0L

    fun hasBundledAssetModule(): Boolean {
        return runCatching {
            context.assets.open(BUNDLED_ASSET_MODULE).use { it.available() > 0 }
        }.getOrDefault(false)
    }

    fun loadPersistedModule(passphrase: String? = null): ModuleImportOutcome {
        if (hasPersistedFile()) {
            val bytes = runCatching { activeModuleFile.readBytes() }.getOrElse { err ->
                return ModuleImportOutcome(
                    success = false,
                    error = "Unable to read stored module: ${err.message}"
                )
            }
            return verifyAndParseModule(bytes, passphrase, persistedTimestamp = activeModuleFile.lastModified())
        }

        // First-run seamless activation from bundled assets/main_module.tgcx unless explicitly cleared
        if (!clearedFlagFile.exists() && hasBundledAssetModule()) {
            return loadBundledAssetModule()
        }

        return ModuleImportOutcome(
            success = false,
            error = "No module stored"
        )
    }

    fun loadBundledAssetModule(): ModuleImportOutcome {
        val assetBytes = runCatching {
            context.assets.open(BUNDLED_ASSET_MODULE).use { it.readBytes() }
        }.getOrNull() ?: return ModuleImportOutcome(
            success = false,
            error = "Bundled assets/$BUNDLED_ASSET_MODULE not found"
        )

        val verified = verifyAndParseModule(assetBytes, passphrase = null, persistedTimestamp = System.currentTimeMillis())
        if (!verified.success || verified.payload == null) {
            return verified
        }
        persistActiveBytes(assetBytes)
        return verified
    }

    fun importModuleBytes(rawBytes: ByteArray, passphrase: String?): ModuleImportOutcome {
        if (rawBytes.isEmpty()) {
            return ModuleImportOutcome(success = false, error = "Selected file is empty")
        }

        // Safe header inspection: block executable bytecode containers (DCL forbidden by Play Integrity)
        if (isDalvikDexMagic(rawBytes)) {
            return ModuleImportOutcome(
                success = false,
                error = "Raw .dex bytecode cannot be executed dynamically. Use a .tgcx capture module or tap 'Load Assets .tgcx'."
            )
        }
        if (isZipOrJarMagic(rawBytes)) {
            return ModuleImportOutcome(
                success = false,
                error = "ZIP/JAR bytecode archives are blocked. Import a .tgcx module or .json profile instead."
            )
        }

        // Support JSON module profiles by automatically validating and wrapping into encrypted .tgcx
        val effectiveBytes = if (looksLikeJsonObject(rawBytes)) {
            wrapJsonModuleAsTgcx(rawBytes.toString(Charsets.UTF_8), passphrase)
                ?: return ModuleImportOutcome(
                    success = false,
                    error = "JSON file is not a valid Targs Code module schema"
                )
        } else {
            rawBytes
        }

        val outcome = verifyAndParseModule(
            rawBytes = effectiveBytes,
            passphrase = passphrase,
            persistedTimestamp = System.currentTimeMillis()
        )
        if (!outcome.success || outcome.payload == null) {
            return outcome
        }

        persistActiveBytes(effectiveBytes)
        return outcome
    }

    fun clearModule() {
        runCatching {
            if (activeModuleFile.exists()) activeModuleFile.delete()
            val tmp = File(modulesDir, "$ACTIVE_MODULE_FILENAME.tmp")
            if (tmp.exists()) tmp.delete()
            clearedFlagFile.writeText(System.currentTimeMillis().toString())
        }
    }

    private fun persistActiveBytes(bytes: ByteArray) {
        modulesDir.mkdirs()
        if (clearedFlagFile.exists()) clearedFlagFile.delete()
        val tmp = File(modulesDir, "$ACTIVE_MODULE_FILENAME.tmp")
        tmp.writeBytes(bytes)
        if (activeModuleFile.exists()) activeModuleFile.delete()
        if (!tmp.renameTo(activeModuleFile)) {
            activeModuleFile.writeBytes(bytes)
            tmp.delete()
        }
    }

    fun buildModuleContainerBytes(
        moduleId: String,
        name: String,
        version: String,
        author: String,
        targetPackage: String,
        targetPorts: List<Int>,
        decoders: List<DecoderProfile>,
        alertRules: List<AlertRule>,
        passphrase: String?
    ): ByteArray {
        val json = serializeModuleSchema(
            moduleId = moduleId,
            name = name,
            version = version,
            author = author,
            targetPackage = targetPackage,
            targetPorts = targetPorts,
            decoders = decoders,
            alertRules = alertRules
        )
        return TgcxBinaryCodec.encode(
            jsonPayload = json,
            payloadType = TgcxPayloadType.MODULE_CONFIG,
            passphrase = passphrase
        )
    }

    private fun wrapJsonModuleAsTgcx(rawJson: String, passphrase: String?): ByteArray? {
        return runCatching {
            val obj = JSONObject(rawJson)
            val name = obj.optString("name").ifBlank { obj.optString("moduleName") }
            val hasSignals = name.isNotBlank() ||
                obj.has("targetPackage") ||
                obj.has("targetPorts") ||
                obj.has("decoders") ||
                obj.has("profiles")
            if (!hasSignals) return null

            val normalized = JSONObject().apply {
                put("schema", "TARGS_MODULE_V1")
                put("moduleId", obj.optString("moduleId", "tgcx_json_${System.currentTimeMillis()}"))
                put("name", name.ifBlank { "Imported Mux Module" })
                put("version", obj.optString("version", "1.0"))
                put("author", obj.optString("author", "External Profile"))
                put("targetPackage", obj.optString("targetPackage", "com.dts.freefireth"))
                put("targetPorts", obj.optJSONArray("targetPorts") ?: JSONArray(listOf(39698, 39700, 39800, 10001, 443, 80)))
                put("decoders", obj.optJSONArray("decoders") ?: obj.optJSONArray("profiles") ?: JSONArray())
                put("alertRules", obj.optJSONArray("alertRules") ?: JSONArray())
            }.toString(2)

            TgcxBinaryCodec.encode(
                jsonPayload = normalized,
                payloadType = TgcxPayloadType.MODULE_CONFIG,
                passphrase = passphrase
            )
        }.getOrNull()
    }

    private fun verifyAndParseModule(
        rawBytes: ByteArray,
        passphrase: String?,
        persistedTimestamp: Long
    ): ModuleImportOutcome {
        val decoded = TgcxBinaryCodec.decode(rawBytes, passphrase)
        if (!decoded.success) {
            return ModuleImportOutcome(
                success = false,
                requiresPassphrase = decoded.usesCustomPassphrase,
                error = decoded.error ?: "Module verification failed"
            )
        }
        if (decoded.payloadType != TgcxPayloadType.MODULE_CONFIG) {
            return ModuleImportOutcome(
                success = false,
                error = "Container is ${decoded.payloadType?.name ?: "unknown"}, expected MODULE_CONFIG (.tgcx module)"
            )
        }
        return parseModulePayload(
            jsonText = decoded.jsonText,
            fileSize = rawBytes.size.toLong(),
            sha256Short = decoded.sha256Hex.take(12),
            importedAt = persistedTimestamp
        )
    }

    private fun parseModulePayload(
        jsonText: String,
        fileSize: Long,
        sha256Short: String,
        importedAt: Long
    ): ModuleImportOutcome {
        return try {
            val obj = JSONObject(jsonText)
            val moduleId = obj.optString("moduleId").ifBlank {
                "mod_${sha256Short.ifBlank { "local" }}"
            }
            val name = obj.optString("name").ifBlank { "Targs Capture Module" }
            val version = obj.optString("version").ifBlank { "1.0" }
            val author = obj.optString("author").ifBlank { "Targs Code" }
            val targetPackage = obj.optString("targetPackage").ifBlank { "com.dts.freefireth" }

            val portsArr = obj.optJSONArray("targetPorts")
            val ports = if (portsArr != null && portsArr.length() > 0) {
                (0 until portsArr.length()).mapNotNull { idx ->
                    portsArr.optInt(idx, -1).takeIf { it in 1..65535 }
                }
            } else {
                listOf(39698, 39700, 39800, 10001, 443, 80)
            }

            val decoders = parseDecodersArray(obj.optJSONArray("decoders"))
                .ifEmpty { MuxDecoderEngine.defaultProfiles() }
            val alerts = parseAlertsArray(obj.optJSONArray("alertRules"))

            val shaDisplay = sha256Short.ifBlank {
                MessageDigest.getInstance("SHA-256")
                    .digest(jsonText.toByteArray())
                    .joinToString("") { "%02x".format(it) }
                    .take(12)
            }

            val info = ExternalModuleInfo(
                isLoaded = true,
                moduleId = moduleId,
                name = name,
                version = version,
                author = author,
                targetPackage = targetPackage,
                targetPorts = ports,
                decoderCount = decoders.size,
                fileSizeBytes = fileSize,
                sha256Short = shaDisplay,
                importedAtMs = importedAt,
                statusMessage = "Verified & active"
            )
            ModuleImportOutcome(
                success = true,
                payload = LoadedModulePayload(
                    info = info,
                    decoders = decoders,
                    alertRules = alerts
                )
            )
        } catch (t: Throwable) {
            ModuleImportOutcome(
                success = false,
                error = "Corrupted module schema: ${t.message}"
            )
        }
    }

    private fun parseDecodersArray(arr: JSONArray?): List<DecoderProfile> {
        if (arr == null) return emptyList()
        val list = mutableListOf<DecoderProfile>()
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            val fieldsArr = o.optJSONArray("fields") ?: JSONArray()
            val fields = (0 until fieldsArr.length()).mapNotNull { fIdx ->
                val fo = fieldsArr.optJSONObject(fIdx) ?: return@mapNotNull null
                val type = runCatching { FieldType.valueOf(fo.getString("type")) }.getOrNull() ?: return@mapNotNull null
                DecoderFieldRule(
                    id = fo.optString("id", "f_$fIdx"),
                    label = fo.optString("label", "Field $fIdx"),
                    type = type,
                    offset = fo.optInt("offset", 0),
                    length = fo.optInt("length", type.defaultLength)
                )
            }
            val id = o.optString("id").ifBlank { "mod_dec_$i" }
            val name = o.optString("name").ifBlank { "Module Decoder $i" }
            list.add(
                DecoderProfile(
                    id = id,
                    name = name,
                    description = o.optString("description", ""),
                    byteOrder = runCatching {
                        ByteOrderMode.valueOf(o.optString("byteOrder", ByteOrderMode.BIG_ENDIAN.name))
                    }.getOrDefault(ByteOrderMode.BIG_ENDIAN),
                    preTransform = runCatching {
                        PreTransformType.valueOf(o.optString("preTransform", PreTransformType.NONE.name))
                    }.getOrDefault(PreTransformType.NONE),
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
            )
        }
        return list
    }

    private fun parseAlertsArray(arr: JSONArray?): List<AlertRule> {
        if (arr == null) return emptyList()
        val list = mutableListOf<AlertRule>()
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            val type = runCatching { AlertRuleType.valueOf(o.optString("type")) }.getOrNull() ?: continue
            list.add(
                AlertRule(
                    id = o.optString("id", "mod_rule_$i"),
                    name = o.optString("name", "Module Alert $i"),
                    type = type,
                    thresholdValue = o.optDouble("threshold", 80.0).toFloat(),
                    pattern = o.optString("pattern", ""),
                    enabled = o.optBoolean("enabled", true)
                )
            )
        }
        return list
    }

    private fun serializeModuleSchema(
        moduleId: String,
        name: String,
        version: String,
        author: String,
        targetPackage: String,
        targetPorts: List<Int>,
        decoders: List<DecoderProfile>,
        alertRules: List<AlertRule>
    ): String {
        val root = JSONObject().apply {
            put("schema", "TARGS_MODULE_V1")
            put("moduleId", moduleId)
            put("name", name)
            put("version", version)
            put("author", author)
            put("targetPackage", targetPackage)
            put("targetPorts", JSONArray(targetPorts))
            put("decoders", JSONArray().apply {
                decoders.forEach { d ->
                    put(JSONObject().apply {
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
            })
            put("alertRules", JSONArray().apply {
                alertRules.forEach { r ->
                    put(JSONObject().apply {
                        put("id", r.id)
                        put("name", r.name)
                        put("type", r.type.name)
                        put("threshold", r.thresholdValue.toDouble())
                        put("pattern", r.pattern)
                        put("enabled", r.enabled)
                    })
                }
            })
        }
        return root.toString(2)
    }

    private fun isDalvikDexMagic(bytes: ByteArray): Boolean {
        return bytes.size >= 4 &&
            bytes[0] == 0x64.toByte() && // 'd'
            bytes[1] == 0x65.toByte() && // 'e'
            bytes[2] == 0x78.toByte() && // 'x'
            bytes[3] == 0x0A.toByte()    // '\n'
    }

    private fun isZipOrJarMagic(bytes: ByteArray): Boolean {
        return bytes.size >= 4 &&
            bytes[0] == 0x50.toByte() && // 'P'
            bytes[1] == 0x4B.toByte() && // 'K'
            bytes[2] == 0x03.toByte() &&
            bytes[3] == 0x04.toByte()
    }

    private fun looksLikeJsonObject(bytes: ByteArray): Boolean {
        for (b in bytes) {
            val ch = b.toInt().toChar()
            if (ch.isWhitespace()) continue
            return ch == '{'
        }
        return false
    }

    companion object {
        const val ACTIVE_MODULE_FILENAME = "active_module.tgcx"
        const val CLEARED_FLAG_FILENAME = ".cleared_flag"
        const val BUNDLED_ASSET_MODULE = "main_module.tgcx"
    }
}
