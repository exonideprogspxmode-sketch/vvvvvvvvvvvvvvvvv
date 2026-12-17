package com.example.core

import com.example.model.CapturedPacket
import com.example.model.DirectionFilter
import com.example.model.PacketDirection
import com.example.model.PacketSource
import com.example.model.ProtocolFilter
import com.example.model.SocketEntry
import com.example.model.TargetAppInfo
import com.example.model.TrafficFilterRules
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.isActive
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.net.InetAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

class PacketCaptureManager(
    private val rootEngine: RootDiagnosticsEngine,
    private val uidTracker: UidSocketTracker? = null
) {
    private val packetIdCounter = AtomicLong(1L)
    private val activeProcessRef = AtomicReference<Process?>(null)
    private val stoppingRef = AtomicBoolean(false)
    private val timeFormatter = object : ThreadLocal<SimpleDateFormat>() {
        override fun initialValue(): SimpleDateFormat = SimpleDateFormat("HH:mm:ss.SSS", Locale.US)
    }

    private fun formatTs(timestampMs: Long): String =
        timeFormatter.get()?.format(Date(timestampMs)) ?: timestampMs.toString()

    fun ensureNextIdAbove(minId: Long) {
        if (minId <= 0L) return
        packetIdCounter.updateAndGet { cur -> maxOf(cur, minId + 1L) }
    }

    fun startRootTcpdumpCapture(
        tcpdumpPath: String,
        targetApp: TargetAppInfo,
        bpfOverride: String?,
        onUidCacheMiss: (() -> Unit)? = null,
        onOtherUidDropped: (() -> Unit)? = null,
        onUnresolvedUidPacket: ((CapturedPacket) -> Unit)? = null
    ): Flow<CapturedPacket> = flow {
        val cleanPath = tcpdumpPath.trim()
        if (cleanPath.isEmpty()) {
            throw IOException("tcpdump binary path is empty.")
        }
        val validUids = buildSet {
            addAll(targetApp.targetUids)
            targetApp.uid?.let { add(it) }
        }.filter { it >= 0 }.toSet()
        if (validUids.isEmpty()) {
            throw IOException("No valid target UID resolved for ${targetApp.displayName}.")
        }
        val safePath = cleanPath.replace("'", "'\\''")
        val envPrefix = TcpdumpInstaller.buildEnvPrefix(cleanPath)
        val filterExpr = bpfOverride?.trim()?.takeIf { it.isNotEmpty() } ?: "ip or ip6"
        val safeFilter = filterExpr.replace("'", "'\\''")

        stoppingRef.set(false)
        // Prefer binary PCAP stdout (-w - -U) for exact kernel timestamps, linkType, and zero last-packet stall.
        // Fall back automatically if an older tcpdump rejects -B or binary stdout.
        val attempts = listOf(
            CaptureAttempt(
                binaryPcap = true,
                cmd = "${envPrefix}exec '$safePath' -i any -nn -w - -U -s 0 -B 4096 '$safeFilter'"
            ),
            CaptureAttempt(
                binaryPcap = true,
                cmd = "${envPrefix}exec '$safePath' -i any -nn -w - -U -s 0 '$safeFilter'"
            ),
            CaptureAttempt(
                binaryPcap = false,
                cmd = "${envPrefix}exec '$safePath' -i any -nn -xx -U -l -s 0 '$safeFilter'"
            )
        )

        var lastError: IOException? = null
        for ((attemptIdx, attempt) in attempts.withIndex()) {
            if (stoppingRef.get() || !currentCoroutineContext().isActive) break
            val hasNextAttempt = attemptIdx < attempts.lastIndex
            var streamEstablished = false
            var emittedCount = 0L

            val process = rootEngine.startRootProcess(attempt.cmd, mergeErrorStream = false)
                ?: throw IOException("Failed to start root tcpdump process (su could not execute).")
            val prev = activeProcessRef.getAndSet(process)
            runCatching { prev?.destroyForcibly() }

            val stderrBuf = StringBuilder()
            val errorLines = mutableListOf<String>()
            val errLock = Any()

            fun recordDiagnosticLine(rawLine: String) {
                val trimmed = rawLine.trim()
                if (trimmed.isEmpty()) return
                synchronized(errLock) {
                    if (stderrBuf.length < 4096) {
                        if (stderrBuf.isNotEmpty()) stderrBuf.append('\n')
                        stderrBuf.append(trimmed.take(300))
                    }
                    if (!isBenignTcpdumpLine(trimmed) && errorLines.size < 12) {
                        errorLines.add(trimmed.take(220))
                    }
                }
            }

            val stderrThread = Thread({
                runCatching {
                    process.errorStream.bufferedReader().use { errReader ->
                        while (true) {
                            val errLine = errReader.readLine() ?: break
                            recordDiagnosticLine(errLine)
                        }
                    }
                }
            }, "targs-tcpdump-stderr").apply {
                isDaemon = true
                start()
            }

            suspend fun dispatchParsedPacket(pkt: CapturedPacket) {
                when {
                    pkt.matchesTargetFilter -> {
                        emit(pkt)
                        emittedCount++
                    }
                    pkt.matchedUid == null && onUnresolvedUidPacket != null && (pkt.sourcePort > 0 || pkt.destPort > 0) -> {
                        onUnresolvedUidPacket.invoke(pkt)
                    }
                    else -> {
                        onOtherUidDropped?.invoke()
                    }
                }
            }

            try {
                if (attempt.binaryPcap) {
                    val bis = BufferedInputStream(process.inputStream, 64 * 1024)
                    val dis = DataInputStream(bis)
                    val globalHdr = ByteArray(24)
                    val headerRead = try {
                        dis.readFully(globalHdr)
                        true
                    } catch (_: EOFException) {
                        false
                    } catch (_: IOException) {
                        false
                    }
                    val magicInfo = if (headerRead) parsePcapMagic(globalHdr) else null
                    if (magicInfo != null) {
                        streamEstablished = true
                        val (byteOrder, isNano) = magicInfo
                        val linkType = ByteBuffer.wrap(globalHdr, 20, 4).order(byteOrder).int
                        val recHdr = ByteArray(16)
                        val recBuf = ByteBuffer.wrap(recHdr).order(byteOrder)
                        while (currentCoroutineContext().isActive && !stoppingRef.get()) {
                            try {
                                dis.readFully(recHdr)
                            } catch (_: EOFException) {
                                break
                            }
                            val tsSec = recBuf.getInt(0).toLong() and 0xFFFFFFFFL
                            val tsFrac = recBuf.getInt(4).toLong() and 0xFFFFFFFFL
                            val inclLen = recBuf.getInt(8)
                            if (inclLen < 0 || inclLen > MAX_SINGLE_FRAME_BYTES) {
                                throw IOException("Corrupt PCAP frame length ($inclLen).")
                            }
                            val pktBytes = ByteArray(inclLen)
                            try {
                                dis.readFully(pktBytes)
                            } catch (_: EOFException) {
                                break
                            }
                            if (inclLen == 0) continue
                            val tsMs = if (tsSec > 0L) {
                                tsSec * 1000L + (tsFrac / if (isNano) 1_000_000L else 1_000L)
                            } else {
                                System.currentTimeMillis()
                            }
                            val (ipBytes, dirHint) = stripLinkLayer(pktBytes, linkType)
                            val pkt = runCatching {
                                buildPacketFromIpOrRaw(
                                    bytes = ipBytes,
                                    timestampMs = tsMs,
                                    source = PacketSource.ROOT_TCPDUMP,
                                    targetApp = targetApp,
                                    onUidCacheMiss = onUidCacheMiss,
                                    hintedDirection = dirHint
                                )
                            }.getOrNull()
                            if (pkt != null) dispatchParsedPacket(pkt)
                        }
                    }
                } else {
                    var currentHeader: String? = null
                    val hexAccumulator = StringBuilder(512)
                    process.inputStream.bufferedReader().use { reader ->
                        while (currentCoroutineContext().isActive && !stoppingRef.get()) {
                            val line = try {
                                reader.readLine()
                            } catch (e: CancellationException) {
                                throw e
                            } catch (_: IOException) {
                                null
                            } ?: break

                            if (line.isNotEmpty() && line[0].isWhitespace()) {
                                val trimmedLeft = line.trimStart()
                                if (trimmedLeft.startsWith("0x", ignoreCase = true)) {
                                    val colonIdx = trimmedLeft.indexOf(':')
                                    if (colonIdx > 0 && colonIdx + 1 < trimmedLeft.length) {
                                        val afterColon = trimmedLeft.substring(colonIdx + 1).trimStart()
                                        val hexPart = afterColon.split(DOUBLE_SPACE_REGEX, limit = 2)[0]
                                        for (ch in hexPart) {
                                            if (ch in '0'..'9' || ch in 'a'..'f' || ch in 'A'..'F') {
                                                hexAccumulator.append(ch)
                                            }
                                        }
                                    }
                                }
                            } else if (line.startsWith("tcpdump:")) {
                                recordDiagnosticLine(line)
                            } else if (line.isNotBlank()) {
                                streamEstablished = true
                                currentHeader?.let { hdr ->
                                    if (hexAccumulator.length >= 2) {
                                        val bytes = hexToBytes(hexAccumulator.toString())
                                        if (bytes.isNotEmpty()) {
                                            val pkt = runCatching {
                                                parseTcpdumpEntry(hdr, bytes, targetApp, onUidCacheMiss)
                                            }.getOrNull()
                                            if (pkt != null) dispatchParsedPacket(pkt)
                                        }
                                    }
                                }
                                currentHeader = line
                                hexAccumulator.clear()
                            }
                        }
                        currentHeader?.let { hdr ->
                            if (hexAccumulator.length >= 2) {
                                val bytes = hexToBytes(hexAccumulator.toString())
                                if (bytes.isNotEmpty()) {
                                    val pkt = runCatching {
                                        parseTcpdumpEntry(hdr, bytes, targetApp, onUidCacheMiss)
                                    }.getOrNull()
                                    if (pkt != null) dispatchParsedPacket(pkt)
                                }
                            }
                        }
                    }
                }

                val wasStopped = stoppingRef.get() || activeProcessRef.get() !== process || !currentCoroutineContext().isActive
                if (wasStopped) return@flow

                val exited = runCatching { process.waitFor(600L, TimeUnit.MILLISECONDS) }.getOrDefault(false)
                runCatching { stderrThread.join(400L) }
                val exitCode = if (exited) runCatching { process.exitValue() }.getOrDefault(-1) else -1
                val errSummary = synchronized(errLock) {
                    errorLines.lastOrNull()
                        ?: stderrBuf.toString().lines().lastOrNull { it.isNotBlank() && !isBenignTcpdumpLine(it) }
                }
                val detail = errSummary ?: "tcpdump stream ended unexpectedly (code $exitCode, $emittedCount pkts)."
                lastError = IOException(detail)
                // If binary stream failed before producing a header, fall through to simpler command
                if (!streamEstablished && hasNextAttempt && !isFatalRootOrFilterError(detail)) {
                    continue
                }
                throw lastError
            } catch (e: CancellationException) {
                throw e
            } catch (e: IOException) {
                val wasStopped = stoppingRef.get() || activeProcessRef.get() !== process || !currentCoroutineContext().isActive
                if (wasStopped) return@flow
                lastError = e
                if (!streamEstablished && hasNextAttempt && !isFatalRootOrFilterError(e.message.orEmpty())) {
                    continue
                }
                throw e
            } finally {
                runCatching { process.destroyForcibly() }
                runCatching { stderrThread.join(150L) }
                activeProcessRef.compareAndSet(process, null)
            }
        }
        if (!stoppingRef.get() && currentCoroutineContext().isActive && lastError != null) {
            throw lastError
        }
    }.flowOn(Dispatchers.IO)

    private data class CaptureAttempt(val binaryPcap: Boolean, val cmd: String)

    private fun isFatalRootOrFilterError(msg: String): Boolean {
        val lower = msg.lowercase(Locale.US)
        return lower.contains("syntax error in filter") ||
            lower.contains("can't parse filter") ||
            lower.contains("permission denied") ||
            lower.contains("no suitable device")
    }

    private fun isBenignTcpdumpLine(line: String): Boolean {
        val lower = line.lowercase(Locale.US)
        return lower.contains("listening on ") ||
            lower.contains("verbose output suppressed") ||
            lower.contains("suppressing") ||
            lower.contains("data link type") ||
            lower.contains("packets captured") ||
            lower.contains("packets received by filter") ||
            lower.contains("packets dropped by kernel") ||
            lower.contains("dropped privs") ||
            lower.contains("reading from file")
    }

    fun stopCapture(isRootActive: Boolean = false) {
        stoppingRef.set(true)
        val proc = activeProcessRef.getAndSet(null)
        runCatching { proc?.destroyForcibly() }
        if (isRootActive) {
            rootEngine.killProcessesMatching("targs_tcpdump")
            rootEngine.killProcessesMatching("tcpdump -i any")
        }
    }

    fun parseImportedStream(
        inputStream: InputStream,
        fileName: String,
        targetApp: TargetAppInfo
    ): List<CapturedPacket> {
        val raw = readBytesCapped(inputStream, MAX_IMPORT_BYTES)
        if (raw.size >= 24 && parsePcapMagic(raw) != null) {
            return parsePcapBytes(raw, targetApp)
        }
        val asText = raw.toString(Charsets.UTF_8)
        val rawLines = asText.lines()
        val hasOffsetDump = rawLines.count { HEX_OFFSET_LINE_REGEX.containsMatchIn(it.trimStart()) } >= 2
        val hexBlobs = ArrayList<String>()
        if (hasOffsetDump) {
            val current = StringBuilder()
            for (line in rawLines) {
                val cleaned = stripHexDumpDecorations(line)
                if (cleaned.isEmpty()) {
                    if (current.length >= 8) {
                        hexBlobs.add(current.toString())
                        current.setLength(0)
                    }
                } else {
                    current.append(cleaned)
                }
            }
            if (current.length >= 8) hexBlobs.add(current.toString())
        } else {
            for (line in rawLines) {
                val cleaned = stripHexDumpDecorations(line)
                if (cleaned.length >= 8 && cleaned.length % 2 == 0) {
                    hexBlobs.add(cleaned)
                }
            }
        }

        return if (hexBlobs.isNotEmpty()) {
            hexBlobs.mapIndexed { idx, hex ->
                val bytes = hexToBytes(hex)
                val (ipBytes, dirHint) = findIpStartWithDirection(bytes)
                buildPacketFromIpOrRaw(
                    bytes = ipBytes,
                    timestampMs = System.currentTimeMillis() + idx,
                    source = PacketSource.HEX_IMPORT,
                    targetApp = targetApp,
                    customSummary = "Imported Hex #$idx ($fileName)",
                    hintedDirection = dirHint
                )
            }
        } else if (raw.isNotEmpty()) {
            listOf(
                buildPacketFromIpOrRaw(
                    bytes = raw,
                    timestampMs = System.currentTimeMillis(),
                    source = PacketSource.HEX_IMPORT,
                    targetApp = targetApp,
                    customSummary = "Raw Payload ($fileName)"
                )
            )
        } else {
            emptyList()
        }
    }

    private fun readBytesCapped(input: InputStream, maxBytes: Int): ByteArray {
        val out = ByteArrayOutputStream(minOf(maxBytes, 64 * 1024))
        val buf = ByteArray(16 * 1024)
        var total = 0
        while (total < maxBytes) {
            val n = input.read(buf, 0, minOf(buf.size, maxBytes - total))
            if (n <= 0) break
            out.write(buf, 0, n)
            total += n
        }
        return out.toByteArray()
    }

    private fun stripHexDumpDecorations(line: String): String {
        val trimmed = line.trim()
        if (trimmed.isEmpty() || trimmed.startsWith("#") || trimmed.startsWith("//") || trimmed.startsWith("...")) {
            return ""
        }
        var body = HEX_OFFSET_LINE_REGEX.replaceFirst(trimmed, "")
        val pipeIdx = body.indexOf('|')
        if (pipeIdx >= 0) body = body.substring(0, pipeIdx)
        // Drop trailing ASCII column separated by 3+ spaces when hex groups are separated by 1–2 spaces
        val asciiIdx = TRIPLE_SPACE_REGEX.find(body)?.range?.first
        if (asciiIdx != null && asciiIdx >= 8) {
            body = body.substring(0, asciiIdx)
        }
        val sb = StringBuilder(body.length)
        for (ch in body) {
            if (ch in '0'..'9' || ch in 'a'..'f' || ch in 'A'..'F') sb.append(ch)
        }
        return sb.toString()
    }

    private fun parsePcapMagic(raw: ByteArray): Pair<ByteOrder, Boolean>? {
        if (raw.size < 4) return null
        val magicBe = ByteBuffer.wrap(raw, 0, 4).order(ByteOrder.BIG_ENDIAN).int.toLong() and 0xFFFFFFFFL
        return when (magicBe) {
            0xA1B2C3D4L -> ByteOrder.BIG_ENDIAN to false
            0xD4C3B2A1L -> ByteOrder.LITTLE_ENDIAN to false
            0xA1B23C4DL -> ByteOrder.BIG_ENDIAN to true
            0x4D3CB2A1L -> ByteOrder.LITTLE_ENDIAN to true
            else -> null
        }
    }

    private fun parsePcapBytes(raw: ByteArray, targetApp: TargetAppInfo): List<CapturedPacket> {
        val (byteOrder, isNano) = parsePcapMagic(raw) ?: return emptyList()
        val linkType = ByteBuffer.wrap(raw, 20, 4).order(byteOrder).int
        val fracDivisor = if (isNano) 1_000_000L else 1_000L
        val packets = mutableListOf<CapturedPacket>()
        var offset = 24
        while (offset + 16 <= raw.size) {
            val hdrBuf = ByteBuffer.wrap(raw, offset, 16).order(byteOrder)
            val tsSec = hdrBuf.int.toLong() and 0xFFFFFFFFL
            val tsFrac = hdrBuf.int.toLong() and 0xFFFFFFFFL
            val inclLen = hdrBuf.int
            hdrBuf.int // origLen
            offset += 16
            if (inclLen < 0 || offset + inclLen > raw.size) break
            if (inclLen == 0) continue
            val pktBytes = raw.copyOfRange(offset, offset + inclLen)
            offset += inclLen

            val (payloadSlice, dirHint) = stripLinkLayer(pktBytes, linkType)
            packets.add(
                buildPacketFromIpOrRaw(
                    bytes = payloadSlice,
                    timestampMs = tsSec * 1000L + (tsFrac / fracDivisor),
                    source = PacketSource.PCAP_IMPORT,
                    targetApp = targetApp,
                    hintedDirection = dirHint
                )
            )
        }
        return packets
    }

    private fun parseTcpdumpEntry(
        header: String,
        bytes: ByteArray,
        targetApp: TargetAppInfo,
        onUidCacheMiss: (() -> Unit)? = null
    ): CapturedPacket {
        val (ipBytes, dirHint) = findIpStartWithDirection(bytes)
        return buildPacketFromIpOrRaw(
            bytes = ipBytes,
            timestampMs = System.currentTimeMillis(),
            source = PacketSource.ROOT_TCPDUMP,
            targetApp = targetApp,
            customSummary = null,
            onUidCacheMiss = onUidCacheMiss,
            hintedDirection = dirHint
        )
    }

    private fun pktTypeToDirection(pktType: Int): PacketDirection? = when (pktType) {
        0 -> PacketDirection.INBOUND  // PACKET_HOST
        4 -> PacketDirection.OUTBOUND // PACKET_OUTGOING
        else -> null
    }

    private fun stripLinkLayer(pktBytes: ByteArray, linkType: Int): Pair<ByteArray, PacketDirection?> {
        return when (linkType) {
            0 -> { // LINKTYPE_NULL (BSD loopback, 4B family header)
                val slice = if (pktBytes.size > 4) pktBytes.copyOfRange(4, pktBytes.size) else pktBytes
                slice to null
            }
            1 -> { // Ethernet
                var off = 14
                if (pktBytes.size > 14) {
                    var et = readU16Be(pktBytes, 12)
                    while ((et == 0x8100 || et == 0x88A8) && off + 4 < pktBytes.size) {
                        et = readU16Be(pktBytes, off + 2)
                        off += 4
                    }
                }
                (if (off < pktBytes.size) pktBytes.copyOfRange(off, pktBytes.size) else pktBytes) to null
            }
            113 -> { // LINUX_SLL
                val dir = if (pktBytes.size >= 2) pktTypeToDirection(readU16Be(pktBytes, 0)) else null
                var off = 16
                if (pktBytes.size > 16) {
                    var et = readU16Be(pktBytes, 14)
                    while ((et == 0x8100 || et == 0x88A8) && off + 4 < pktBytes.size) {
                        et = readU16Be(pktBytes, off + 2)
                        off += 4
                    }
                }
                (if (off < pktBytes.size) pktBytes.copyOfRange(off, pktBytes.size) else pktBytes) to dir
            }
            276 -> { // LINUX_SLL2
                val dir = if (pktBytes.size >= 11) pktTypeToDirection(pktBytes[10].toInt() and 0xFF) else null
                var off = 20
                if (pktBytes.size > 20) {
                    var et = readU16Be(pktBytes, 0)
                    while ((et == 0x8100 || et == 0x88A8) && off + 4 < pktBytes.size) {
                        et = readU16Be(pktBytes, off + 2)
                        off += 4
                    }
                }
                (if (off < pktBytes.size) pktBytes.copyOfRange(off, pktBytes.size) else pktBytes) to dir
            }
            101, 228, 229 -> pktBytes to null // RAW, IPV4, IPV6
            else -> findIpStartWithDirection(pktBytes)
        }
    }

    private fun readU16Be(bytes: ByteArray, offset: Int): Int {
        return ((bytes[offset].toInt() and 0xFF) shl 8) or (bytes[offset + 1].toInt() and 0xFF)
    }

    private fun readU32Be(bytes: ByteArray, offset: Int): Long {
        return ((bytes[offset].toLong() and 0xFF) shl 24) or
            ((bytes[offset + 1].toLong() and 0xFF) shl 16) or
            ((bytes[offset + 2].toLong() and 0xFF) shl 8) or
            (bytes[offset + 3].toLong() and 0xFF)
    }

    private fun looksLikeIpHeader(bytes: ByteArray, offset: Int, expectedVersion: Int? = null): Boolean {
        if (offset < 0 || offset >= bytes.size) return false
        val remaining = bytes.size - offset
        val version = (bytes[offset].toInt() ushr 4) and 0x0F
        if (expectedVersion != null && version != expectedVersion) return false
        return when (version) {
            4 -> {
                if (remaining < 20) return false
                val ihl = (bytes[offset].toInt() and 0x0F) * 4
                if (ihl < 20 || ihl > remaining) return false
                val totalLen = readU16Be(bytes, offset + 2)
                val proto = bytes[offset + 9].toInt() and 0xFF
                // Allow totalLen == 0 on outbound TSO/GSO TCP/UDP offload frames captured via -i any
                if (totalLen == 0) {
                    (proto == 6 || proto == 17) && remaining >= ihl + 8
                } else {
                    totalLen >= ihl && totalLen <= remaining + 64
                }
            }
            6 -> {
                if (remaining < 40) return false
                val payloadLen = readU16Be(bytes, offset + 4)
                payloadLen == 0 || payloadLen <= (remaining - 40) + 64
            }
            else -> false
        }
    }

    private fun ethertypeVersion(etherType: Int): Int? = when (etherType) {
        0x0800 -> 4
        0x86DD -> 6
        else -> null
    }

    private fun findIpStartWithDirection(bytes: ByteArray): Pair<ByteArray, PacketDirection?> {
        // LINUX_SLL2 (20-byte header, ethertype at 0..1, pkttype at 10)
        if (bytes.size >= 40) {
            val et = readU16Be(bytes, 0)
            val dir = pktTypeToDirection(bytes[10].toInt() and 0xFF)
            val ver = ethertypeVersion(et)
            if (ver != null && looksLikeIpHeader(bytes, 20, ver)) {
                return bytes.copyOfRange(20, bytes.size) to dir
            }
            if ((et == 0x8100 || et == 0x88A8) && bytes.size >= 44) {
                val vlanVer = ethertypeVersion(readU16Be(bytes, 22))
                if (vlanVer != null && looksLikeIpHeader(bytes, 24, vlanVer)) {
                    return bytes.copyOfRange(24, bytes.size) to dir
                }
            }
            if (et == 0x000C && looksLikeIpHeader(bytes, 20)) {
                return bytes.copyOfRange(20, bytes.size) to dir
            }
        }
        // LINUX_SLL (16-byte header, pkttype at 0..1, ethertype at 14..15)
        if (bytes.size >= 36) {
            val et = readU16Be(bytes, 14)
            val dir = pktTypeToDirection(readU16Be(bytes, 0))
            val ver = ethertypeVersion(et)
            if (ver != null && looksLikeIpHeader(bytes, 16, ver)) {
                return bytes.copyOfRange(16, bytes.size) to dir
            }
            if ((et == 0x8100 || et == 0x88A8) && bytes.size >= 40) {
                val vlanVer = ethertypeVersion(readU16Be(bytes, 18))
                if (vlanVer != null && looksLikeIpHeader(bytes, 20, vlanVer)) {
                    return bytes.copyOfRange(20, bytes.size) to dir
                }
            }
            if (et == 0x000C && looksLikeIpHeader(bytes, 16)) {
                return bytes.copyOfRange(16, bytes.size) to dir
            }
        }
        // Ethernet (14-byte header, ethertype at 12..13)
        if (bytes.size >= 34) {
            val et = readU16Be(bytes, 12)
            val ver = ethertypeVersion(et)
            if (ver != null && looksLikeIpHeader(bytes, 14, ver)) {
                return bytes.copyOfRange(14, bytes.size) to null
            }
            if ((et == 0x8100 || et == 0x88A8) && bytes.size >= 38) {
                val vlanVer = ethertypeVersion(readU16Be(bytes, 16))
                if (vlanVer != null && looksLikeIpHeader(bytes, 18, vlanVer)) {
                    return bytes.copyOfRange(18, bytes.size) to null
                }
            }
        }
        for (offset in listOf(0, 20, 16, 14)) {
            if (looksLikeIpHeader(bytes, offset)) {
                return (if (offset == 0) bytes else bytes.copyOfRange(offset, bytes.size)) to null
            }
        }
        return bytes to null
    }

    fun buildPacketFromIpOrRaw(
        bytes: ByteArray,
        timestampMs: Long,
        source: PacketSource,
        targetApp: TargetAppInfo,
        customSummary: String? = null,
        latencyMs: Int? = null,
        onUidCacheMiss: (() -> Unit)? = null,
        hintedDirection: PacketDirection? = null
    ): CapturedPacket {
        var protocol = "RAW"
        var transportFamily = "RAW"
        var srcIp = "0.0.0.0"
        var dstIp = "0.0.0.0"
        var srcPort = 0
        var dstPort = 0
        var tcpFlags = 0
        var tcpSeqNum = 0L
        var appPayload = bytes

        if (bytes.size >= 20 && ((bytes[0].toInt() ushr 4) and 0x0F) == 4) {
            val ihl = (bytes[0].toInt() and 0x0F) * 4
            if (ihl in 20..bytes.size) {
                val protoNum = bytes[9].toInt() and 0xFF
                srcIp = InetAddress.getByAddress(bytes.copyOfRange(12, 16)).hostAddress ?: srcIp
                dstIp = InetAddress.getByAddress(bytes.copyOfRange(16, 20)).hostAddress ?: dstIp
                protocol = when (protoNum) {
                    6 -> "TCP"
                    17 -> "UDP"
                    1 -> "ICMP"
                    else -> "IP($protoNum)"
                }
                transportFamily = when (protoNum) {
                    6 -> "TCP"
                    17 -> "UDP"
                    else -> protocol
                }
                val declaredLen = readU16Be(bytes, 2)
                // TSO/GSO outbound frames set declaredLen == 0; retain full captured bytes
                val ipTotalLen = if (declaredLen == 0 || declaredLen !in ihl..bytes.size) bytes.size else declaredLen
                if ((protoNum == 6 || protoNum == 17) && ipTotalLen >= ihl + 4) {
                    srcPort = readU16Be(bytes, ihl)
                    dstPort = readU16Be(bytes, ihl + 2)
                    val transportHdrLen = if (protoNum == 6) {
                        if (ipTotalLen >= ihl + 8) tcpSeqNum = readU32Be(bytes, ihl + 4)
                        if (ipTotalLen >= ihl + 14) tcpFlags = bytes[ihl + 13].toInt() and 0x3F
                        if (ipTotalLen >= ihl + 13) {
                            (((bytes[ihl + 12].toInt() ushr 4) and 0x0F) * 4).coerceAtLeast(20)
                        } else 20
                    } else 8
                    val payloadOffset = ihl + transportHdrLen
                    appPayload = if (payloadOffset < ipTotalLen) {
                        bytes.copyOfRange(payloadOffset, ipTotalLen)
                    } else ByteArray(0)
                } else {
                    appPayload = if (ihl < ipTotalLen) bytes.copyOfRange(ihl, ipTotalLen) else ByteArray(0)
                }
            }
        } else if (bytes.size >= 40 && ((bytes[0].toInt() ushr 4) and 0x0F) == 6) {
            srcIp = runCatching {
                InetAddress.getByAddress(bytes.copyOfRange(8, 24)).hostAddress ?: "::"
            }.getOrDefault("::")
            dstIp = runCatching {
                InetAddress.getByAddress(bytes.copyOfRange(24, 40)).hostAddress ?: "::"
            }.getOrDefault("::")
            val payloadLen = readU16Be(bytes, 4)
            // GSO/jumbogram IPv6 outbound packets have payloadLen == 0
            val ipTotalLen = if (payloadLen == 0 && bytes.size > 40) {
                bytes.size
            } else {
                (40 + payloadLen).coerceAtMost(bytes.size)
            }
            var nextHdr = bytes[6].toInt() and 0xFF
            var transOffset = 40
            var extHops = 0
            while (extHops < 6 && transOffset + 2 <= ipTotalLen) {
                val advance = when (nextHdr) {
                    0, 43, 60 -> ((bytes[transOffset + 1].toInt() and 0xFF) + 1) * 8
                    44 -> 8
                    51 -> ((bytes[transOffset + 1].toInt() and 0xFF) + 2) * 4
                    else -> -1
                }
                if (advance <= 0 || transOffset + advance > ipTotalLen) break
                nextHdr = bytes[transOffset].toInt() and 0xFF
                transOffset += advance
                extHops++
            }
            protocol = when (nextHdr) {
                6 -> "TCP6"
                17 -> "UDP6"
                58 -> "ICMP6"
                else -> "IP6($nextHdr)"
            }
            transportFamily = when (nextHdr) {
                6 -> "TCP"
                17 -> "UDP"
                else -> protocol
            }
            if ((nextHdr == 6 || nextHdr == 17) && ipTotalLen >= transOffset + 4) {
                srcPort = readU16Be(bytes, transOffset)
                dstPort = readU16Be(bytes, transOffset + 2)
                val transportHdrLen = if (nextHdr == 6) {
                    if (ipTotalLen >= transOffset + 8) tcpSeqNum = readU32Be(bytes, transOffset + 4)
                    if (ipTotalLen >= transOffset + 14) tcpFlags = bytes[transOffset + 13].toInt() and 0x3F
                    if (ipTotalLen >= transOffset + 13) {
                        (((bytes[transOffset + 12].toInt() ushr 4) and 0x0F) * 4).coerceAtLeast(20)
                    } else 20
                } else 8
                val payloadOffset = transOffset + transportHdrLen
                appPayload = if (payloadOffset < ipTotalLen) {
                    bytes.copyOfRange(payloadOffset, ipTotalLen)
                } else ByteArray(0)
            } else {
                appPayload = if (transOffset < ipTotalLen) bytes.copyOfRange(transOffset, ipTotalLen) else ByteArray(0)
            }
        }

        val isTcp = transportFamily == "TCP"
        val isUdp = transportFamily == "UDP"
        val tlsInfo = if (isTcp && appPayload.size >= 5) DnsTlsParser.parseTlsRecord(appPayload) else null
        val tlsSni = if (isTcp) (tlsInfo?.sniHost ?: extractTlsSni(appPayload)) else null
        val isHttpPayload = isTcp && isHttpTraffic(protocol, srcPort, dstPort, appPayload)
        val httpHost = if (isHttpPayload) extractHttpHost(appPayload) else null
        val isDnsPort = (isTcp || isUdp) && (srcPort in DNS_PORTS || dstPort in DNS_PORTS)
        val parsedDns = if (isDnsPort && appPayload.size >= 12) DnsTlsParser.parseDns(appPayload, isTcp = isTcp) else null
        val dnsSummary = parsedDns?.toCompactSummary()
        val detectedDomain = tlsSni ?: httpHost ?: parsedDns?.primaryDomain

        if (isDnsPort && parsedDns != null) {
            protocol = "DNS"
        } else if (isHttpPayload || httpHost != null) {
            protocol = if (isWebSocketUpgrade(appPayload)) "WS" else "HTTP"
        } else if (tlsSni != null || (isTcp && (srcPort in TLS_PORTS || dstPort in TLS_PORTS || tlsInfo != null))) {
            protocol = "TLS"
        } else if (isUdp && (srcPort in TLS_PORTS || dstPort in TLS_PORTS || DnsTlsParser.isQuicLongHeader(appPayload))) {
            protocol = "QUIC"
        }

        // Always query UID tracker with raw transport family (TCP/UDP), not rewritten HTTP/TLS/DNS/QUIC
        var resolvedUid = uidTracker?.resolvePacketUid(transportFamily, srcIp, srcPort, dstIp, dstPort)
        if (resolvedUid == null && source == PacketSource.ROOT_TCPDUMP && onUidCacheMiss != null && (srcPort > 0 || dstPort > 0)) {
            onUidCacheMiss.invoke()
            resolvedUid = uidTracker?.resolvePacketUid(transportFamily, srcIp, srcPort, dstIp, dstPort)
        }
        val targetUids = buildSet {
            addAll(targetApp.targetUids)
            targetApp.uid?.let { add(it) }
        }.filter { it >= 0 }.toSet()
        val uidMatched = resolvedUid != null && resolvedUid in targetUids
        val direction = inferDirection(srcIp, dstIp, srcPort, dstPort, hintedDirection)
        val matchesTarget = when (source) {
            PacketSource.ROOT_TCPDUMP, PacketSource.KERNEL_SOCKET_FLOW -> uidMatched
            PacketSource.PCAP_IMPORT, PacketSource.HEX_IMPORT, PacketSource.REPLAY_TEST -> true
        }

        val muxChannel = if (appPayload.size >= 2) {
            ((appPayload[0].toInt() and 0xFF) shl 8) or (appPayload[1].toInt() and 0xFF)
        } else null

        val magicMeta = if (matchesTarget) {
            ProtoWireDecoder.classifyPacketMetadata(protocol, appPayload)
        } else {
            MagicPacketMetadata(isMagicPacket = false)
        }

        val tcpFlagsLabel = if (isTcp) TcpStreamReassembler.formatTcpFlags(tcpFlags) else ""
        val streamKey = if (srcPort > 0 && dstPort > 0 && (isTcp || isUdp)) {
            TcpStreamReassembler.canonicalFlowKey(srcIp, srcPort, dstIp, dstPort, transportFamily)
        } else null

        val generatedSummary = buildString {
            append("$protocol $srcIp:$srcPort -> $dstIp:$dstPort (${appPayload.size}B)")
            if (tcpFlagsLabel.isNotEmpty() && appPayload.isEmpty()) append(" [$tcpFlagsLabel]")
            if (magicMeta.isMagicPacket && !magicMeta.magicName.isNullOrBlank()) {
                val keyPart = magicMeta.magicKeyHex?.let { "$it " }.orEmpty()
                append(" [$keyPart${magicMeta.magicName}]")
            } else if (!dnsSummary.isNullOrBlank()) {
                append(" [$dnsSummary]")
            } else if (tlsInfo != null && protocol == "TLS") {
                append(" [${tlsInfo.toCompactSummary()}]")
            }
            if (resolvedUid != null) append(" [uid=$resolvedUid]")
            if (!detectedDomain.isNullOrBlank() && dnsSummary == null && tlsInfo?.sniHost == null) {
                append(" [$detectedDomain]")
            }
        }
        val summary = if (!customSummary.isNullOrBlank()) {
            if (protocol == "RAW") customSummary else "$generatedSummary • $customSummary"
        } else {
            generatedSummary
        }

        return CapturedPacket(
            id = packetIdCounter.getAndIncrement(),
            timestampMs = timestampMs,
            timestampText = formatTs(timestampMs),
            protocol = protocol,
            sourceIp = srcIp,
            sourcePort = srcPort,
            destIp = dstIp,
            destPort = dstPort,
            lengthBytes = bytes.size,
            rawBytes = appPayload,
            summary = summary,
            source = source,
            matchesTargetFilter = matchesTarget,
            muxChannelId = muxChannel,
            direction = direction,
            sniOrDomain = detectedDomain,
            isStarred = false,
            latencyMs = latencyMs,
            matchedUid = resolvedUid,
            magicKey = magicMeta.magicKey,
            magicKeyHex = magicMeta.magicKeyHex,
            magicName = magicMeta.magicName,
            magicCategory = magicMeta.magicCategory,
            cmdId = magicMeta.cmdId,
            cmdName = magicMeta.cmdName,
            magicConfidence = magicMeta.confidence,
            tcpFlags = tcpFlags,
            tcpFlagsLabel = tcpFlagsLabel,
            tcpSeqNum = tcpSeqNum,
            isReassembled = false,
            streamKey = streamKey,
            dnsSummary = dnsSummary
        )
    }

    /** Re-checks a previously UID-missed packet after an async socket-table refresh. */
    fun recheckUnresolvedPacket(packet: CapturedPacket, targetApp: TargetAppInfo): CapturedPacket? {
        val tracker = uidTracker ?: return null
        val fam = packet.streamKey?.substringBefore('|')?.takeIf { it == "TCP" || it == "UDP" }
            ?: TcpStreamReassembler.transportFamily(packet.protocol)
        val uid = tracker.resolvePacketUid(fam, packet.sourceIp, packet.sourcePort, packet.destIp, packet.destPort)
            ?: return null
        val targetUids = buildSet {
            addAll(targetApp.targetUids)
            targetApp.uid?.let { add(it) }
        }
        if (uid !in targetUids) return null
        val magicMeta = ProtoWireDecoder.classifyPacketMetadata(packet.protocol, packet.rawBytes)
        return packet.copy(
            matchedUid = uid,
            matchesTargetFilter = true,
            magicKey = magicMeta.magicKey,
            magicKeyHex = magicMeta.magicKeyHex,
            magicName = magicMeta.magicName,
            magicCategory = magicMeta.magicCategory,
            cmdId = magicMeta.cmdId,
            cmdName = magicMeta.cmdName,
            magicConfidence = magicMeta.confidence,
            summary = if (packet.summary.contains("[uid=")) packet.summary else "${packet.summary} [uid=$uid]"
        )
    }

    fun createReassembledPacket(
        anchor: CapturedPacket,
        payload: ByteArray,
        protocolHint: String,
        segmentCount: Int,
        flowKey: String
    ): CapturedPacket {
        val now = anchor.timestampMs.takeIf { it > 0L } ?: System.currentTimeMillis()
        val proto = if (protocolHint == "HTTP" || startsWithHttpMethodOrResponse(payload)) "HTTP" else anchor.protocol
        val magicMeta = ProtoWireDecoder.classifyPacketMetadata(proto, payload)
        val domain = anchor.sniOrDomain ?: if (proto == "HTTP") extractHttpHost(payload) else null
        val muxChannel = if (payload.size >= 2) {
            ((payload[0].toInt() and 0xFF) shl 8) or (payload[1].toInt() and 0xFF)
        } else null
        val tag = magicMeta.magicName?.takeIf { it.isNotBlank() }?.let { " [$it]" }.orEmpty()
        return anchor.copy(
            id = packetIdCounter.getAndIncrement(),
            timestampMs = now,
            timestampText = formatTs(now),
            protocol = proto,
            lengthBytes = payload.size,
            rawBytes = payload,
            muxChannelId = muxChannel,
            sniOrDomain = domain,
            isStarred = false,
            magicKey = magicMeta.magicKey,
            magicKeyHex = magicMeta.magicKeyHex,
            magicName = magicMeta.magicName,
            magicCategory = magicMeta.magicCategory,
            cmdId = magicMeta.cmdId,
            cmdName = magicMeta.cmdName,
            magicConfidence = magicMeta.confidence,
            isReassembled = true,
            streamKey = flowKey,
            summary = "REASM($segmentCount seg) $proto ${anchor.sourceIp}:${anchor.sourcePort} -> ${anchor.destIp}:${anchor.destPort} (${payload.size}B)$tag"
        )
    }

    fun socketToCapturedPacket(socket: SocketEntry, latencyMs: Int? = null): CapturedPacket {
        val now = System.currentTimeMillis()
        val proto = when {
            socket.remotePort in httpPorts || socket.localPort in httpPorts -> "HTTP"
            socket.remotePort in tlsPorts || socket.localPort in tlsPorts -> "TLS"
            else -> socket.protocol
        }
        val direction = inferDirection(socket.localAddress, socket.remoteAddress, socket.localPort, socket.remotePort)
        val descriptor = "$proto ${socket.state} UID=${socket.uid} ${socket.localAddress}:${socket.localPort}->${socket.remoteAddress}:${socket.remotePort}"
        val raw = descriptor.toByteArray(Charsets.UTF_8)
        return CapturedPacket(
            id = packetIdCounter.getAndIncrement(),
            timestampMs = now,
            timestampText = formatTs(now),
            protocol = proto,
            sourceIp = socket.localAddress,
            sourcePort = socket.localPort,
            destIp = socket.remoteAddress,
            destPort = socket.remotePort,
            lengthBytes = raw.size,
            rawBytes = raw,
            summary = descriptor,
            source = PacketSource.KERNEL_SOCKET_FLOW,
            matchesTargetFilter = socket.matchesTarget,
            muxChannelId = null,
            direction = direction,
            sniOrDomain = null,
            isStarred = false,
            latencyMs = latencyMs,
            matchedUid = socket.uid.takeIf { it >= 0 }
        )
    }

    fun createReplayPacket(
        protocol: String,
        host: String,
        port: Int,
        payload: ByteArray,
        rttMs: Int,
        direction: PacketDirection = PacketDirection.OUTBOUND
    ): CapturedPacket {
        val now = System.currentTimeMillis()
        val protoUpper = protocol.uppercase()
        val magicMeta = ProtoWireDecoder.classifyPacketMetadata(protoUpper, payload)
        val isIn = direction == PacketDirection.INBOUND
        return CapturedPacket(
            id = packetIdCounter.getAndIncrement(),
            timestampMs = now,
            timestampText = formatTs(now),
            protocol = protoUpper,
            sourceIp = if (isIn) host else "127.0.0.1",
            sourcePort = if (isIn) port else 0,
            destIp = if (isIn) "127.0.0.1" else host,
            destPort = if (isIn) 0 else port,
            lengthBytes = payload.size,
            rawBytes = payload,
            summary = if (isIn) {
                "REPLAY REPLY $protoUpper <- $host:$port (${payload.size}B, ${rttMs}ms)"
            } else {
                "REPLAY $protoUpper -> $host:$port (${payload.size}B, ${rttMs}ms)"
            },
            source = PacketSource.REPLAY_TEST,
            matchesTargetFilter = true,
            direction = direction,
            latencyMs = rttMs,
            magicKey = magicMeta.magicKey,
            magicKeyHex = magicMeta.magicKeyHex,
            magicName = magicMeta.magicName,
            magicCategory = magicMeta.magicCategory,
            cmdId = magicMeta.cmdId,
            cmdName = magicMeta.cmdName,
            magicConfidence = magicMeta.confidence
        )
    }

    private fun inferDirection(
        srcIp: String,
        dstIp: String,
        srcPort: Int,
        dstPort: Int,
        hintedDirection: PacketDirection? = null
    ): PacketDirection {
        if (hintedDirection != null) return hintedDirection
        val srcLocal = uidTracker?.isKnownLocalIp(srcIp) == true
        val dstLocal = uidTracker?.isKnownLocalIp(dstIp) == true
        if (srcLocal && !dstLocal) return PacketDirection.OUTBOUND
        if (!srcLocal && dstLocal) return PacketDirection.INBOUND
        val srcPrivate = isPrivateOrLocalIp(srcIp)
        val dstPrivate = isPrivateOrLocalIp(dstIp)
        return when {
            srcPrivate && !dstPrivate -> PacketDirection.OUTBOUND
            !srcPrivate && dstPrivate -> PacketDirection.INBOUND
            srcPort >= 32768 && dstPort in 1..32767 -> PacketDirection.OUTBOUND
            else -> PacketDirection.INBOUND
        }
    }

    private fun isPrivateOrLocalIp(ip: String): Boolean {
        val lower = ip.lowercase(Locale.US)
        if (lower.startsWith("10.") || lower.startsWith("192.168.") || lower.startsWith("127.") ||
            lower.startsWith("169.254.") || lower == "0.0.0.0" || lower == "::1" || lower == "::" ||
            lower.startsWith("fe80:") || lower.startsWith("fc") || lower.startsWith("fd")
        ) return true
        if (lower.startsWith("172.")) {
            val second = lower.substringAfter("172.").substringBefore('.').toIntOrNull()
            if (second != null && second in 16..31) return true
        }
        if (lower.startsWith("100.")) {
            val second = lower.substringAfter("100.").substringBefore('.').toIntOrNull()
            if (second != null && second in 64..127) return true
        }
        return false
    }

    private fun startsWithHttpMethodOrResponse(payload: ByteArray): Boolean {
        if (payload.size < 4) return false
        val head = String(payload, 0, payload.size.coerceAtMost(8), Charsets.US_ASCII)
        return head.startsWith("GET ") || head.startsWith("POST ") || head.startsWith("HEAD ") ||
            head.startsWith("PUT ") || head.startsWith("PATCH ") || head.startsWith("OPTIONS ") ||
            head.startsWith("DELETE ") || head.startsWith("HTTP/")
    }

    private fun isHttpTraffic(protocol: String, srcPort: Int, dstPort: Int, payload: ByteArray): Boolean {
        if (!protocol.startsWith("TCP")) return false
        if (startsWithHttpMethodOrResponse(payload)) return true
        if (srcPort in httpPorts || dstPort in httpPorts) {
            return payload.isEmpty() || startsWithHttpMethodOrResponse(payload)
        }
        return false
    }

    private fun isWebSocketUpgrade(payload: ByteArray): Boolean {
        if (payload.size < 24) return false
        val preview = String(payload, 0, payload.size.coerceAtMost(512), Charsets.US_ASCII)
        return preview.contains("Upgrade: websocket", ignoreCase = true)
    }

    private fun extractHttpHost(payload: ByteArray): String? {
        if (payload.size < 12 || !startsWithHttpMethodOrResponse(payload)) return null
        val preview = String(payload, 0, payload.size.coerceAtMost(1024), Charsets.US_ASCII)
        val line = preview.lines().firstOrNull { it.startsWith("Host:", ignoreCase = true) } ?: return null
        return line.substringAfter(':', "").trim().substringBefore(':').takeIf { it.isNotBlank() }
    }

    private val httpPorts = setOf(80, 8080, 8000, 8888, 3128)
    private val tlsPorts = setOf(443, 8443)

    private fun buildBpfFilter(targetApp: TargetAppInfo, overrideExpr: String?): String {
        if (!overrideExpr.isNullOrBlank()) return overrideExpr.trim()
        if (!targetApp.muxFilterEnabled || targetApp.customPorts.isEmpty()) return ""
        return targetApp.customPorts.joinToString(" or ") { "port $it" }.let { "($it)" }
    }

    companion object {
        private const val MAX_IMPORT_BYTES = 25 * 1024 * 1024
        private const val MAX_SINGLE_FRAME_BYTES = 512 * 1024
        private val DOUBLE_SPACE_REGEX = Regex("\\s{2,}")
        private val TRIPLE_SPACE_REGEX = Regex("\\s{3,}")
        private val HEX_OFFSET_LINE_REGEX = Regex("^(?:0x)?[0-9a-fA-F]{3,8}:\\s*")
        private val DNS_PORTS = setOf(53, 5353, 5355)

        /**
         * Parses TLS ClientHello record (0x16 Handshake, 0x01 ClientHello) to extract SNI hostname (ext 0x0000).
         */
        fun extractTlsSni(payload: ByteArray): String? {
            if (payload.size < 45) return null
            if ((payload[0].toInt() and 0xFF) != 0x16) return null // Handshake
            if ((payload[5].toInt() and 0xFF) != 0x01) return null // ClientHello
            var pos = 5 + 4 + 2 + 32 // Record(5) + HandshakeHdr(4) + ClientVer(2) + Random(32) = 43
            if (pos >= payload.size) return null

            val sessionIdLen = payload[pos].toInt() and 0xFF
            pos += 1 + sessionIdLen
            if (pos + 2 > payload.size) return null

            val cipherSuitesLen = ((payload[pos].toInt() and 0xFF) shl 8) or (payload[pos + 1].toInt() and 0xFF)
            pos += 2 + cipherSuitesLen
            if (pos + 1 > payload.size) return null

            val compLen = payload[pos].toInt() and 0xFF
            pos += 1 + compLen
            if (pos + 2 > payload.size) return null

            val extTotalLen = ((payload[pos].toInt() and 0xFF) shl 8) or (payload[pos + 1].toInt() and 0xFF)
            pos += 2
            val extEnd = (pos + extTotalLen).coerceAtMost(payload.size)
            while (pos + 4 <= extEnd) {
                val extType = ((payload[pos].toInt() and 0xFF) shl 8) or (payload[pos + 1].toInt() and 0xFF)
                val extLen = ((payload[pos + 2].toInt() and 0xFF) shl 8) or (payload[pos + 3].toInt() and 0xFF)
                pos += 4
                if (pos + extLen > extEnd) break
                if (extType == 0x0000 && extLen >= 5) {
                    val nameType = payload[pos + 2].toInt() and 0xFF
                    val nameLen = ((payload[pos + 3].toInt() and 0xFF) shl 8) or (payload[pos + 4].toInt() and 0xFF)
                    if (nameType == 0 && pos + 5 + nameLen <= extEnd && nameLen in 1..253) {
                        val sni = payload.copyOfRange(pos + 5, pos + 5 + nameLen).toString(Charsets.US_ASCII)
                        if (sni.all { it.isLetterOrDigit() || it == '.' || it == '-' }) {
                            return sni
                        }
                    }
                }
                pos += extLen
            }
            return null
        }

        private val HTTP_PORTS = setOf(80, 8080, 8000, 8888, 3128)
        private val TLS_PORTS = setOf(443, 8443)

        fun matchesProtocolFilter(packet: CapturedPacket, filter: ProtocolFilter): Boolean {
            return when (filter) {
                ProtocolFilter.ALL -> true
                ProtocolFilter.TCP -> packet.protocol.startsWith("TCP", ignoreCase = true) ||
                    packet.protocol.equals("HTTP", ignoreCase = true) ||
                    packet.protocol.equals("TLS", ignoreCase = true) ||
                    packet.protocol.equals("WS", ignoreCase = true) ||
                    (packet.protocol.equals("DNS", ignoreCase = true) && packet.streamKey?.startsWith("TCP|") == true)
                ProtocolFilter.UDP -> packet.protocol.startsWith("UDP", ignoreCase = true) ||
                    packet.protocol.equals("QUIC", ignoreCase = true) ||
                    (packet.protocol.equals("DNS", ignoreCase = true) && packet.streamKey?.startsWith("UDP|") != false)
                ProtocolFilter.TLS -> packet.protocol.equals("TLS", ignoreCase = true) ||
                    (packet.protocol.startsWith("TCP", ignoreCase = true) &&
                        (packet.sourcePort in TLS_PORTS || packet.destPort in TLS_PORTS))
                ProtocolFilter.HTTP -> packet.protocol.equals("HTTP", ignoreCase = true) ||
                    packet.protocol.equals("WS", ignoreCase = true) ||
                    (packet.protocol.startsWith("TCP", ignoreCase = true) &&
                        (packet.sourcePort in HTTP_PORTS || packet.destPort in HTTP_PORTS))
                ProtocolFilter.DNS -> packet.protocol.equals("DNS", ignoreCase = true) ||
                    packet.sourcePort in DNS_PORTS || packet.destPort in DNS_PORTS
                ProtocolFilter.STARRED -> packet.isStarred
            }
        }

        fun matchesSocketProtocol(socket: SocketEntry, filter: ProtocolFilter): Boolean {
            return when (filter) {
                ProtocolFilter.ALL -> true
                ProtocolFilter.TCP -> socket.protocol.startsWith("TCP", ignoreCase = true)
                ProtocolFilter.UDP -> socket.protocol.startsWith("UDP", ignoreCase = true)
                ProtocolFilter.TLS -> socket.protocol.startsWith("TCP", ignoreCase = true) &&
                    (socket.localPort in TLS_PORTS || socket.remotePort in TLS_PORTS)
                ProtocolFilter.HTTP -> socket.protocol.startsWith("TCP", ignoreCase = true) &&
                    (socket.localPort in HTTP_PORTS || socket.remotePort in HTTP_PORTS)
                ProtocolFilter.DNS -> socket.localPort in DNS_PORTS || socket.remotePort in DNS_PORTS
                ProtocolFilter.STARRED -> socket.matchesTarget
            }
        }

        fun matchesDirectionAndSize(
            packet: CapturedPacket,
            directionFilter: DirectionFilter,
            hideEmptyPayloads: Boolean
        ): Boolean {
            if (hideEmptyPayloads && packet.rawBytes.isEmpty()) return false
            return when (directionFilter) {
                DirectionFilter.ALL -> true
                DirectionFilter.IN -> packet.direction == PacketDirection.INBOUND
                DirectionFilter.OUT -> packet.direction == PacketDirection.OUTBOUND
            }
        }

        fun shouldIngestPacket(packet: CapturedPacket, rules: TrafficFilterRules): Boolean {
            if ((packet.source == PacketSource.ROOT_TCPDUMP || packet.source == PacketSource.KERNEL_SOCKET_FLOW) &&
                !packet.matchesTargetFilter
            ) {
                return false
            }
            if (rules.pauseInbound && packet.direction == PacketDirection.INBOUND) return false
            if (rules.pauseOutbound && packet.direction == PacketDirection.OUTBOUND) return false
            if (matchesRuleSet(packet, rules.blacklist)) return false
            if (rules.whitelist.isNotEmpty() && !matchesRuleSet(packet, rules.whitelist)) return false
            return true
        }

        fun matchesTrafficQuery(packet: CapturedPacket, rules: TrafficFilterRules): Boolean {
            if (matchesRuleSet(packet, rules.blacklist)) return false
            if (rules.whitelist.isNotEmpty() && !matchesRuleSet(packet, rules.whitelist)) return false
            val q = rules.searchQuery.trim()
            if (q.isEmpty()) return true
            if (q.startsWith("#")) {
                val idTarget = q.substring(1).toLongOrNull()
                if (idTarget != null && packet.id == idTarget) return true
            }
            if (q.equals("REASM", ignoreCase = true) && packet.isReassembled) return true
            if (packet.sourceIp.contains(q, ignoreCase = true) ||
                packet.destIp.contains(q, ignoreCase = true) ||
                packet.sourcePort.toString().contains(q) ||
                packet.destPort.toString().contains(q) ||
                packet.protocol.contains(q, ignoreCase = true) ||
                (packet.sniOrDomain?.contains(q, ignoreCase = true) == true) ||
                (packet.dnsSummary?.contains(q, ignoreCase = true) == true) ||
                packet.tcpFlagsLabel.contains(q, ignoreCase = true) ||
                (packet.magicKeyHex?.contains(q, ignoreCase = true) == true) ||
                (packet.magicName?.contains(q, ignoreCase = true) == true) ||
                (packet.magicCategory?.label?.contains(q, ignoreCase = true) == true) ||
                (packet.cmdName?.contains(q, ignoreCase = true) == true) ||
                packet.summary.contains(q, ignoreCase = true)
            ) {
                return true
            }
            if (packet.rawBytes.isNotEmpty()) {
                // Match printable payload substring (first 2KB)
                if (q.length >= 3) {
                    val scanLen = packet.rawBytes.size.coerceAtMost(2048)
                    val ascii = String(packet.rawBytes, 0, scanLen, Charsets.ISO_8859_1)
                    if (ascii.contains(q, ignoreCase = true)) return true
                }
                // Match hex byte needle when query looks like hex (e.g. "0502", "05 02", "0x0502")
                val cleanHex = q.removePrefix("0x").removePrefix("0X").replace(" ", "")
                if (cleanHex.length >= 4 && cleanHex.length % 2 == 0 &&
                    cleanHex.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
                ) {
                    val needle = hexToBytes(cleanHex)
                    if (needle.isNotEmpty() && containsByteSubarray(packet.rawBytes, needle, 4096)) {
                        return true
                    }
                }
            }
            return false
        }

        private fun containsByteSubarray(haystack: ByteArray, needle: ByteArray, maxScan: Int): Boolean {
            val limit = haystack.size.coerceAtMost(maxScan) - needle.size
            if (limit < 0) return false
            val first = needle[0]
            outer@ for (i in 0..limit) {
                if (haystack[i] != first) continue
                for (j in 1 until needle.size) {
                    if (haystack[i + j] != needle[j]) continue@outer
                }
                return true
            }
            return false
        }

        fun matchesMagicFilter(
            packet: CapturedPacket,
            magicModeEnabled: Boolean,
            selectedMagicCategory: MagicCategory?
        ): Boolean {
            if (!magicModeEnabled) return true
            val hasMagic = packet.magicKeyHex != null ||
                !packet.magicName.isNullOrBlank() ||
                packet.magicCategory != null ||
                packet.cmdId != null ||
                !packet.cmdName.isNullOrBlank()
            if (!hasMagic) return false
            return selectedMagicCategory == null || packet.magicCategory == selectedMagicCategory
        }

        private fun matchesRuleSet(packet: CapturedPacket, rules: Set<String>): Boolean {
            if (rules.isEmpty()) return false
            for (rule in rules) {
                val r = rule.trim()
                if (r.isEmpty()) continue
                if (packet.sourceIp.equals(r, ignoreCase = true) ||
                    packet.destIp.equals(r, ignoreCase = true) ||
                    packet.destPort.toString() == r ||
                    packet.sourcePort.toString() == r ||
                    (packet.sniOrDomain?.contains(r, ignoreCase = true) == true)
                ) {
                    return true
                }
            }
            return false
        }

        /**
         * Generates a standard libpcap (.pcap, LINKTYPE_RAW = 101) binary stream for captured packets.
         */
        fun buildPcapBytes(packets: List<CapturedPacket>): ByteArray {
            val out = ByteArrayOutputStream(packets.size * 128 + 24)
            val globalHdr = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN).apply {
                putInt(0xA1B2C3D4.toInt())
                putShort(2.toShort()) // major
                putShort(4.toShort()) // minor
                putInt(0) // thiszone
                putInt(0) // sigfigs
                putInt(65535) // snaplen
                putInt(101) // LINKTYPE_RAW (Raw IPv4/IPv6)
            }.array()
            out.write(globalHdr)

            for (p in packets) {
                val ipFrame = if (p.sourceIp.contains(':') || p.destIp.contains(':')) {
                    synthesizeIpv6Packet(p)
                } else {
                    synthesizeIpv4Packet(p)
                }
                val tsSec = (p.timestampMs / 1000L).toInt()
                val tsUsec = ((p.timestampMs % 1000L) * 1000L).toInt()
                val recHdr = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN).apply {
                    putInt(tsSec)
                    putInt(tsUsec)
                    putInt(ipFrame.size)
                    putInt(ipFrame.size)
                }.array()
                out.write(recHdr)
                out.write(ipFrame)
            }
            return out.toByteArray()
        }

        private fun synthesizeIpv4Packet(p: CapturedPacket): ByteArray {
            val isUdp = p.protocol.startsWith("UDP", ignoreCase = true) ||
                p.protocol.equals("QUIC", ignoreCase = true) ||
                (p.protocol.equals("DNS", ignoreCase = true) && p.streamKey?.startsWith("TCP|") != true)
            val transLen = if (isUdp) 8 else 20
            val payload = if (p.rawBytes.size > 65535 - 20 - transLen) {
                p.rawBytes.copyOfRange(0, 65535 - 20 - transLen)
            } else p.rawBytes
            val totalLen = 20 + transLen + payload.size
            val srcAddr = parseNumericIpv4(p.sourceIp)
            val dstAddr = parseNumericIpv4(p.destIp)

            val buf = ByteBuffer.allocate(totalLen).order(ByteOrder.BIG_ENDIAN)
            buf.put(0x45.toByte())
            buf.put(0x00.toByte())
            buf.putShort(totalLen.toShort())
            buf.putShort((p.id and 0xFFFFL).toShort())
            buf.putShort(0x4000.toShort())
            buf.put(64.toByte())
            buf.put((if (isUdp) 17 else 6).toByte())
            buf.putShort(0.toShort())
            buf.put(srcAddr)
            buf.put(dstAddr)
            val arr = buf.array()
            val csum = computeIpv4HeaderChecksum(arr)
            buf.putShort(10, csum.toShort())

            writeTransportHeader(buf, p, isUdp, payload.size)
            buf.put(payload)
            return arr
        }

        private fun synthesizeIpv6Packet(p: CapturedPacket): ByteArray {
            val isUdp = p.protocol.startsWith("UDP", ignoreCase = true) ||
                p.protocol.equals("QUIC", ignoreCase = true) ||
                (p.protocol.equals("DNS", ignoreCase = true) && p.streamKey?.startsWith("TCP|") != true)
            val transLen = if (isUdp) 8 else 20
            val maxPayload = 65535 - transLen
            val payload = if (p.rawBytes.size > maxPayload) p.rawBytes.copyOfRange(0, maxPayload) else p.rawBytes
            val payloadLen = transLen + payload.size
            val srcAddr = parseNumericIpv6(p.sourceIp)
            val dstAddr = parseNumericIpv6(p.destIp)

            val buf = ByteBuffer.allocate(40 + payloadLen).order(ByteOrder.BIG_ENDIAN)
            buf.putInt(0x60000000) // Version 6, TC=0, Flow=0
            buf.putShort(payloadLen.toShort())
            buf.put((if (isUdp) 17 else 6).toByte())
            buf.put(64.toByte())
            buf.put(srcAddr)
            buf.put(dstAddr)
            writeTransportHeader(buf, p, isUdp, payload.size)
            buf.put(payload)
            return buf.array()
        }

        private fun writeTransportHeader(buf: ByteBuffer, p: CapturedPacket, isUdp: Boolean, payloadLen: Int) {
            if (isUdp) {
                buf.putShort(p.sourcePort.toShort())
                buf.putShort(p.destPort.toShort())
                buf.putShort((8 + payloadLen).toShort())
                buf.putShort(0.toShort())
            } else {
                buf.putShort(p.sourcePort.toShort())
                buf.putShort(p.destPort.toShort())
                val seq = if (p.tcpSeqNum != 0L) p.tcpSeqNum else p.id
                buf.putInt((seq and 0xFFFFFFFFL).toInt())
                buf.putInt(0)
                buf.put(0x50.toByte())
                val flags = if (p.tcpFlags != 0) p.tcpFlags else 0x18
                buf.put((flags and 0x3F).toByte())
                buf.putShort(64240.toShort())
                buf.putShort(0.toShort())
                buf.putShort(0.toShort())
            }
        }

        private fun computeIpv4HeaderChecksum(hdr: ByteArray): Int {
            var sum = 0
            var i = 0
            while (i < 20) {
                if (i != 10) {
                    sum += ((hdr[i].toInt() and 0xFF) shl 8) or (hdr[i + 1].toInt() and 0xFF)
                }
                i += 2
            }
            while ((sum ushr 16) != 0) {
                sum = (sum and 0xFFFF) + (sum ushr 16)
            }
            return sum.inv() and 0xFFFF
        }

        private fun parseNumericIpv4(ip: String): ByteArray {
            val parts = ip.trim().split('.')
            if (parts.size == 4) {
                val out = ByteArray(4)
                var ok = true
                for (i in 0..3) {
                    val v = parts[i].toIntOrNull()
                    if (v == null || v !in 0..255) {
                        ok = false
                        break
                    }
                    out[i] = v.toByte()
                }
                if (ok) return out
            }
            return byteArrayOf(127, 0, 0, 1)
        }

        private fun parseNumericIpv6(ip: String): ByteArray {
            val clean = ip.trim().substringBefore('%').trim('[', ']')
            val out = ByteArray(16)
            if (clean == "::" || clean.isEmpty()) return out
            val dbl = clean.indexOf("::")
            val groups = IntArray(8)
            val valid = if (dbl >= 0) {
                val left = if (dbl == 0) emptyList() else clean.substring(0, dbl).split(':')
                val rightStr = clean.substring(dbl + 2)
                val right = if (rightStr.isEmpty()) emptyList() else rightStr.split(':')
                val missing = 8 - (left.size + right.size)
                if (missing >= 0) {
                    var ok = true
                    for (i in left.indices) {
                        val v = left[i].toIntOrNull(16)
                        if (v == null || v !in 0..0xFFFF) ok = false else groups[i] = v
                    }
                    for (i in right.indices) {
                        val v = right[i].toIntOrNull(16)
                        if (v == null || v !in 0..0xFFFF) ok = false else groups[left.size + missing + i] = v
                    }
                    ok
                } else false
            } else {
                val parts = clean.split(':')
                if (parts.size == 8) {
                    var ok = true
                    for (i in 0..7) {
                        val v = parts[i].toIntOrNull(16)
                        if (v == null || v !in 0..0xFFFF) ok = false else groups[i] = v
                    }
                    ok
                } else false
            }
            if (!valid) {
                out[15] = 1
                return out
            }
            for (i in 0..7) {
                out[i * 2] = ((groups[i] ushr 8) and 0xFF).toByte()
                out[i * 2 + 1] = (groups[i] and 0xFF).toByte()
            }
            return out
        }

        fun hexToBytes(hex: String): ByteArray {
            val clean = hex.filter { it.isDigit() || it.lowercaseChar() in 'a'..'f' }
            if (clean.length < 2) return ByteArray(0)
            val len = clean.length - (clean.length % 2)
            val out = ByteArrayOutputStream(len / 2)
            var i = 0
            while (i < len) {
                val b = clean.substring(i, i + 2).toInt(16)
                out.write(b)
                i += 2
            }
            return out.toByteArray()
        }
    }
}
