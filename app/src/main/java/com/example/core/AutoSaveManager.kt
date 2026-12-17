package com.example.core

import android.content.Context
import com.example.model.CapturedPacket
import com.example.model.PacketDirection
import com.example.model.PacketSource
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap

data class SavedCaptureSession(
    val fileName: String,
    val absolutePath: String,
    val sizeBytes: Long,
    val packetCount: Int,
    val modifiedAtMs: Long
)

class AutoSaveManager(private val context: Context) {

    private val mutex = Mutex()
    private val sessionsDir: File by lazy {
        File(context.filesDir, "captures").apply { mkdirs() }
    }
    private val exportsDir: File by lazy {
        File(context.filesDir, "exports").apply { mkdirs() }
    }
    private val lastClearedMarker: File by lazy {
        File(sessionsDir, ".last_cleared_ms")
    }
    private var currentSessionFile: File? = null
    private val lineCountCache = ConcurrentHashMap<String, Int>()
    private val nameFmt = object : ThreadLocal<SimpleDateFormat>() {
        override fun initialValue(): SimpleDateFormat = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US)
    }

    private fun formatNow(): String = nameFmt.get()?.format(Date()) ?: System.currentTimeMillis().toString()

    private fun resolveSafeChild(dir: File, rawName: String): File? {
        val base = sanitizeFileName(rawName)
        if (base.isEmpty() || base == "." || base == "..") return null
        val candidate = File(dir, base)
        return runCatching {
            val dirCanon = dir.canonicalPath
            val fileCanon = candidate.canonicalPath
            if (fileCanon.startsWith(dirCanon + File.separator)) candidate else null
        }.getOrNull()
    }

    private fun readLastClearedMs(): Long = runCatching {
        if (lastClearedMarker.isFile) lastClearedMarker.readText().trim().toLongOrNull() ?: 0L else 0L
    }.getOrDefault(0L)

    private fun writeLastClearedMs(tsMs: Long) {
        runCatching { lastClearedMarker.writeText(tsMs.toString()) }
    }

    suspend fun appendPackets(packets: List<CapturedPacket>) = withContext(Dispatchers.IO) {
        if (packets.isEmpty()) return@withContext
        mutex.withLock {
            val target = currentSessionFile ?: File(
                sessionsDir,
                "tgx_session_${formatNow()}.tgxs"
            ).also { currentSessionFile = it }

            runCatching {
                target.appendText(
                    buildString {
                        for (p in packets) {
                            val json = JSONObject().apply {
                                put("id", p.id)
                                put("tsMs", p.timestampMs)
                                put("ts", p.timestampText)
                                put("proto", p.protocol)
                                put("dir", p.direction.name)
                                put("src", "${p.sourceIp}:${p.sourcePort}")
                                put("dst", "${p.destIp}:${p.destPort}")
                                put("sni", p.sniOrDomain ?: JSONObject.NULL)
                                put("len", p.lengthBytes)
                                put("muxCh", p.muxChannelId ?: JSONObject.NULL)
                                put("star", p.isStarred)
                                put("srcType", p.source.name)
                                put("target", p.matchesTargetFilter)
                                put("uid", p.matchedUid ?: JSONObject.NULL)
                                put("magicKey", p.magicKeyHex ?: JSONObject.NULL)
                                put("magicName", p.magicName ?: JSONObject.NULL)
                                put("magicCategory", p.magicCategory?.label ?: JSONObject.NULL)
                                put("cmdId", p.cmdId ?: JSONObject.NULL)
                                put("cmdName", p.cmdName ?: JSONObject.NULL)
                                if (p.tcpFlags != 0) put("tcpFlags", p.tcpFlags)
                                if (p.tcpFlagsLabel.isNotEmpty()) put("tcpFlagsLabel", p.tcpFlagsLabel)
                                if (p.tcpSeqNum != 0L) put("tcpSeq", p.tcpSeqNum)
                                if (p.isReassembled) put("reasm", true)
                                if (!p.streamKey.isNullOrBlank()) put("streamKey", p.streamKey)
                                if (!p.dnsSummary.isNullOrBlank()) put("dnsSummary", p.dnsSummary)
                                put("hex", MuxDecoderEngine.toHex(p.rawBytes))
                            }
                            append(json.toString())
                            append('\n')
                        }
                    }
                )
            }
        }
    }

    fun startNewSessionFile() {
        currentSessionFile = File(
            sessionsDir,
            "tgx_session_${formatNow()}.tgxs"
        )
    }

    /**
     * Marks the active live buffer cleared so previously saved archive files do not
     * automatically repopulate on the next app launch, while preserving older .tgxs archives.
     */
    suspend fun clearCurrentSessionAndRotate() = withContext(Dispatchers.IO) {
        mutex.withLock {
            writeLastClearedMs(System.currentTimeMillis())
            currentSessionFile = null
        }
    }

    /**
     * Permanently deletes all saved .tgxs / .jsonl auto-save sessions.
     */
    suspend fun deleteAllSessions(): Int = withContext(Dispatchers.IO) {
        mutex.withLock {
            val files = sessionsDir.listFiles { f ->
                f.isFile && (f.name.endsWith(".tgxs") || f.name.endsWith(".jsonl"))
            }.orEmpty()
            var deleted = 0
            for (f in files) {
                if (runCatching { f.delete() }.getOrDefault(false)) deleted++
            }
            currentSessionFile = null
            lineCountCache.clear()
            writeLastClearedMs(System.currentTimeMillis())
            deleted
        }
    }

    /**
     * Loads the most recently modified non-empty saved session created/updated after the last
     * explicit clear, returned newest-first and capped at [maxCount] packets.
     */
    suspend fun loadLatestSessionPackets(maxCount: Int): List<CapturedPacket> = withContext(Dispatchers.IO) {
        if (maxCount <= 0) return@withContext emptyList()
        mutex.withLock {
            val lastCleared = readLastClearedMs()
            val files = sessionsDir.listFiles { f ->
                f.isFile && f.length() > 0L && (f.name.endsWith(".tgxs") || f.name.endsWith(".jsonl"))
            }?.sortedByDescending { it.lastModified() } ?: return@withContext emptyList()

            val latest = files.firstOrNull { it.lastModified() > lastCleared } ?: return@withContext emptyList()
            val tail = readFileTailPackets(latest, maxCount)
            if (tail.isNotEmpty()) {
                currentSessionFile = latest
            }
            // Return newest-first
            tail.asReversed()
        }
    }

    /**
     * Reads packets from a specific saved .tgxs / .jsonl session file, returned newest-first.
     */
    suspend fun readSessionPackets(fileName: String, maxCount: Int = 50_000): List<CapturedPacket> =
        withContext(Dispatchers.IO) {
            if (maxCount <= 0) return@withContext emptyList()
            mutex.withLock {
                val target = resolveSafeChild(sessionsDir, fileName) ?: return@withLock emptyList()
                if (!target.isFile || target.length() <= 0L) return@withLock emptyList()
                readFileTailPackets(target, maxCount).asReversed()
            }
        }

    private fun readFileTailPackets(file: File, maxCount: Int): List<CapturedPacket> {
        val tail = ArrayDeque<CapturedPacket>(maxCount.coerceAtMost(512))
        var fallbackId = 1L
        runCatching {
            file.useLines { lines ->
                for (line in lines) {
                    val trimmed = line.trim()
                    if (trimmed.isEmpty()) continue
                    val parsed = parseSessionLine(trimmed, fallbackId) ?: continue
                    fallbackId = (parsed.id + 1L).coerceAtLeast(fallbackId + 1L)
                    tail.addLast(parsed)
                    if (tail.size > maxCount) {
                        tail.removeFirst()
                    }
                }
            }
        }
        return tail.toList()
    }

    private fun parseSessionLine(line: String, fallbackId: Long): CapturedPacket? {
        return runCatching {
            val o = JSONObject(line)
            val id = o.optLong("id", fallbackId).takeIf { it > 0L } ?: fallbackId
            val tsMs = o.optLong("tsMs", System.currentTimeMillis())
            val tsText = o.optString("ts", "").ifBlank { formatNow() }
            val proto = o.optString("proto", "TCP").ifBlank { "TCP" }
            val dir = runCatching { PacketDirection.valueOf(o.optString("dir", "OUTBOUND")) }
                .getOrDefault(PacketDirection.OUTBOUND)
            val (srcIp, srcPort) = splitHostPort(o.optString("src", "0.0.0.0:0"))
            val (dstIp, dstPort) = splitHostPort(o.optString("dst", "0.0.0.0:0"))
            val sni = if (o.isNull("sni")) null else o.optString("sni").takeIf { it.isNotBlank() }
            val hex = o.optString("hex", "")
            val rawBytes = if (hex.isNotEmpty()) PacketCaptureManager.hexToBytes(hex) else ByteArray(0)
            val len = o.optInt("len", rawBytes.size)
            val muxCh = if (o.isNull("muxCh")) null else o.optInt("muxCh", -1).takeIf { it >= 0 }
            val star = o.optBoolean("star", false)
            val srcType = runCatching { PacketSource.valueOf(o.optString("srcType", "ROOT_TCPDUMP")) }
                .getOrDefault(PacketSource.ROOT_TCPDUMP)
            val target = o.optBoolean("target", true)
            val uid = if (o.isNull("uid")) null else o.optInt("uid", -1).takeIf { it >= 0 }
            val magicKeyHex = if (o.isNull("magicKey")) null else o.optString("magicKey").takeIf { it.isNotBlank() }
            val magicKey = magicKeyHex?.removePrefix("0x")?.removePrefix("0X")?.toIntOrNull(16)
            val magicName = if (o.isNull("magicName")) null else o.optString("magicName").takeIf { it.isNotBlank() }
            val magicCatLabel = if (o.isNull("magicCategory")) null else o.optString("magicCategory").takeIf { it.isNotBlank() }
            val magicCat = magicCatLabel?.let { lbl ->
                MagicCategory.entries.firstOrNull { it.label.equals(lbl, ignoreCase = true) || it.name.equals(lbl, ignoreCase = true) }
            }
            val cmdId = if (o.isNull("cmdId")) null else o.optInt("cmdId", -1).takeIf { it >= 0 }
            val cmdName = if (o.isNull("cmdName")) null else o.optString("cmdName").takeIf { it.isNotBlank() }
            val tcpFlags = o.optInt("tcpFlags", 0)
            val tcpFlagsLabel = o.optString("tcpFlagsLabel", "")
                .ifBlank { if (tcpFlags != 0) TcpStreamReassembler.formatTcpFlags(tcpFlags) else "" }
            val tcpSeqNum = o.optLong("tcpSeq", 0L)
            val isReassembled = o.optBoolean("reasm", false)
            val streamKey = if (o.isNull("streamKey")) null else o.optString("streamKey").takeIf { it.isNotBlank() }
            val dnsSummary = if (o.isNull("dnsSummary")) null else o.optString("dnsSummary").takeIf { it.isNotBlank() }
            val summary = buildString {
                if (isReassembled) append("[REASM] ")
                append("$proto $srcIp:$srcPort -> $dstIp:$dstPort (${len}B)")
                if (tcpFlagsLabel.isNotEmpty()) append(" [$tcpFlagsLabel]")
                if (uid != null) append(" [uid=$uid]")
                if (!dnsSummary.isNullOrBlank()) append(" $dnsSummary")
                else if (!sni.isNullOrBlank()) append(" [$sni]")
            }
            CapturedPacket(
                id = id,
                timestampMs = tsMs,
                timestampText = tsText,
                protocol = proto,
                sourceIp = srcIp,
                sourcePort = srcPort,
                destIp = dstIp,
                destPort = dstPort,
                lengthBytes = len,
                rawBytes = rawBytes,
                summary = summary,
                source = srcType,
                matchesTargetFilter = target,
                muxChannelId = muxCh,
                direction = dir,
                sniOrDomain = sni,
                isStarred = star,
                matchedUid = uid,
                magicKey = magicKey,
                magicKeyHex = magicKeyHex,
                magicName = magicName,
                magicCategory = magicCat,
                cmdId = cmdId,
                cmdName = cmdName,
                tcpFlags = tcpFlags,
                tcpFlagsLabel = tcpFlagsLabel,
                tcpSeqNum = tcpSeqNum,
                isReassembled = isReassembled,
                streamKey = streamKey,
                dnsSummary = dnsSummary
            )
        }.getOrNull()
    }

    private fun splitHostPort(token: String): Pair<String, Int> {
        val idx = token.lastIndexOf(':')
        if (idx <= 0 || idx == token.lastIndex) return token.ifBlank { "0.0.0.0" } to 0
        val host = token.substring(0, idx).trim('[', ']').ifBlank { "0.0.0.0" }
        val port = token.substring(idx + 1).toIntOrNull() ?: 0
        return host to port
    }

    suspend fun listSavedSessions(): List<SavedCaptureSession> = withContext(Dispatchers.IO) {
        mutex.withLock {
            val files = sessionsDir.listFiles { f ->
                f.isFile && (f.name.endsWith(".tgxs") || f.name.endsWith(".jsonl"))
            } ?: return@withLock emptyList()
            if (lineCountCache.size > 200) {
                val activeNames = files.map { it.name }.toSet()
                lineCountCache.keys.removeIf { key -> key.substringBefore('|') !in activeNames }
            }
            files.sortedByDescending { it.lastModified() }.map { f ->
                val len = f.length()
                val mtime = f.lastModified()
                val cacheKey = "${f.name}|$len|$mtime"
                val lineCount = lineCountCache.getOrPut(cacheKey) {
                    runCatching { f.useLines { it.count() } }.getOrDefault(0)
                }
                SavedCaptureSession(
                    fileName = f.name,
                    absolutePath = f.absolutePath,
                    sizeBytes = len,
                    packetCount = lineCount,
                    modifiedAtMs = mtime
                )
            }
        }
    }

    suspend fun renameSession(oldName: String, newBaseName: String): Boolean = withContext(Dispatchers.IO) {
        val sanitized = newBaseName.trim()
            .replace(Regex("[^a-zA-Z0-9._-]"), "_")
            .removeSuffix(".tgxs")
            .removeSuffix(".jsonl")
        if (sanitized.isBlank()) return@withContext false
        val targetName = "$sanitized.tgxs"
        mutex.withLock {
            val src = resolveSafeChild(sessionsDir, oldName) ?: return@withContext false
            val dst = resolveSafeChild(sessionsDir, targetName) ?: return@withContext false
            if (!src.exists() || dst.exists()) return@withContext false
            val ok = src.renameTo(dst)
            if (ok && currentSessionFile?.absolutePath == src.absolutePath) {
                currentSessionFile = dst
            }
            ok
        }
    }

    suspend fun readSessionText(fileName: String, maxBytes: Int = MAX_READ_TEXT_BYTES): String =
        withContext(Dispatchers.IO) {
            val f = resolveSafeChild(sessionsDir, fileName) ?: return@withContext ""
            if (!f.isFile) return@withContext ""
            runCatching {
                val cap = maxBytes.coerceIn(1024, MAX_READ_TEXT_BYTES)
                f.inputStream().use { input ->
                    val buf = ByteArray(cap)
                    var readTotal = 0
                    while (readTotal < cap) {
                        val n = input.read(buf, readTotal, cap - readTotal)
                        if (n <= 0) break
                        readTotal += n
                    }
                    String(buf, 0, readTotal, Charsets.UTF_8)
                }
            }.getOrDefault("")
        }

    suspend fun deleteSession(fileName: String) = withContext(Dispatchers.IO) {
        mutex.withLock {
            val f = resolveSafeChild(sessionsDir, fileName) ?: return@withLock
            if (currentSessionFile?.absolutePath == f.absolutePath) {
                currentSessionFile = null
            }
            runCatching { f.delete() }
        }
    }

    suspend fun prepareShareFile(fileName: String, formatExt: String, packets: List<CapturedPacket>): File =
        withContext(Dispatchers.IO) {
            val cleanBase = sanitizeFileName(fileName)
                .removeSuffix(".tgxs")
                .removeSuffix(".jsonl")
                .replace(SAFE_NAME_REGEX, "_")
                .ifBlank { "capture_${formatNow()}" }
            val cleanExt = formatExt.lowercase(Locale.US)
                .replace(SAFE_EXT_REGEX, "")
                .ifBlank { "json" }
            val outFile = resolveSafeChild(exportsDir, "$cleanBase.$cleanExt")
                ?: File(exportsDir, "capture_${formatNow()}.$cleanExt")
            when (cleanExt) {
                "pcap" -> outFile.writeBytes(PacketCaptureManager.buildPcapBytes(packets))
                "json" -> outFile.writeText(buildPacketsJsonReport(packets))
                "txt" -> outFile.writeText(buildPacketsTextReport(packets))
                else -> {
                    val src = resolveSafeChild(sessionsDir, fileName)
                    if (src != null && src.isFile) src.copyTo(outFile, overwrite = true)
                    else outFile.writeText(buildPacketsJsonReport(packets))
                }
            }
            outFile
        }

    fun buildPacketsJsonReport(packets: List<CapturedPacket>): String {
        val arr = JSONArray()
        for (p in packets) {
            arr.put(JSONObject().apply {
                put("id", p.id)
                put("timestamp", p.timestampText)
                put("protocol", p.protocol)
                put("direction", p.direction.label)
                put("src", "${p.sourceIp}:${p.sourcePort}")
                put("dst", "${p.destIp}:${p.destPort}")
                put("sni", p.sniOrDomain ?: JSONObject.NULL)
                put("bytes", p.lengthBytes)
                put("uid", p.matchedUid ?: JSONObject.NULL)
                put("starred", p.isStarred)
                put("magicKey", p.magicKeyHex ?: JSONObject.NULL)
                put("magicName", p.magicName ?: JSONObject.NULL)
                put("magicCategory", p.magicCategory?.label ?: JSONObject.NULL)
                put("cmdId", p.cmdId ?: JSONObject.NULL)
                put("cmdName", p.cmdName ?: JSONObject.NULL)
                put("hex", MuxDecoderEngine.toHex(p.rawBytes))
            })
        }
        return JSONObject().apply {
            put("app", "TARGS CODE")
            put("count", packets.size)
            put("packets", arr)
        }.toString(2)
    }

    fun buildPacketsTextReport(packets: List<CapturedPacket>): String {
        return buildString {
            appendLine("TARGS CODE PACKET REPORT (${packets.size} packets)")
            appendLine("=".repeat(64))
            for (p in packets) {
                val star = if (p.isStarred) "*" else "-"
                val sni = p.sniOrDomain?.let { " [$it]" } ?: ""
                val magicTag = if (p.magicKeyHex != null || p.magicName != null) {
                    " [${p.magicKeyHex ?: ""} ${p.magicName ?: ""} ${p.magicCategory?.label ?: ""}]"
                } else ""
                appendLine("[$star] #${p.id} ${p.timestampText} ${p.direction.arrow} ${p.protocol} ${p.sourceIp}:${p.sourcePort} -> ${p.destIp}:${p.destPort} (${p.lengthBytes}B)$magicTag$sni")
                appendLine("    HEX: ${MuxDecoderEngine.toHex(p.rawBytes)}")
            }
        }
    }

    companion object {
        const val MAX_READ_TEXT_BYTES = 512 * 1024
        private val SAFE_NAME_REGEX = Regex("[^a-zA-Z0-9._-]")
        private val SAFE_EXT_REGEX = Regex("[^a-z0-9]")

        fun sanitizeFileName(raw: String): String {
            val normalized = raw.replace('\\', '/').trim()
            if (normalized.isEmpty()) return ""
            val leaf = File(normalized).name
            return if (leaf == "." || leaf == ".." || leaf.startsWith(".") && leaf == ".last_cleared_ms") "" else leaf
        }
    }
}
