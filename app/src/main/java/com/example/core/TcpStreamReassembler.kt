package com.example.core

import com.example.model.CapturedPacket
import com.example.model.PacketDirection
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.util.TreeMap

/**
 * Lightweight, bounded TCP stream reassembler and bidirectional stream follower.
 *
 * Reorders out-of-order TCP segments by 32-bit sequence number, drops duplicate/overlapping
 * bytes, and emits complete framed application payloads (6-byte FF mux frames or HTTP/1.x
 * messages with Content-Length / Transfer-Encoding: chunked) only when spanning 2+ segments
 * or containing stacked trailing data.
 */
class TcpStreamReassembler(
    private val maxStreams: Int = 64,
    private val maxBytesPerStream: Int = 256 * 1024,
    private val idleTtlMs: Long = 30_000L
) {
    companion object {
        const val TCP_FIN = 0x01
        const val TCP_SYN = 0x02
        const val TCP_RST = 0x04
        const val TCP_PSH = 0x08
        const val TCP_ACK = 0x10
        const val TCP_URG = 0x20

        private const val SEQ_MASK = 0xFFFFFFFFL
        private const val HALF_SEQ_SPACE = 0x80000000L

        fun formatTcpFlags(flags: Int): String {
            if (flags == 0) return ""
            val parts = ArrayList<String>(4)
            if ((flags and TCP_SYN) != 0) parts.add("SYN")
            if ((flags and TCP_ACK) != 0) parts.add("ACK")
            if ((flags and TCP_PSH) != 0) parts.add("PSH")
            if ((flags and TCP_FIN) != 0) parts.add("FIN")
            if ((flags and TCP_RST) != 0) parts.add("RST")
            if ((flags and TCP_URG) != 0) parts.add("URG")
            return parts.joinToString(",")
        }

        /** Canonical bidirectional flow identifier grouping client->server and server->client packets. */
        fun canonicalFlowKey(srcIp: String, srcPort: Int, dstIp: String, dstPort: Int, protocol: String): String {
            val fam = transportFamily(protocol)
            val a = "$srcIp:$srcPort"
            val b = "$dstIp:$dstPort"
            return if (a <= b) "$fam|$a<->$b" else "$fam|$b<->$a"
        }

        fun transportFamily(protocol: String): String {
            val u = protocol.uppercase()
            return when {
                u.startsWith("UDP") || u == "QUIC" || u == "DNS" -> "UDP"
                else -> "TCP"
            }
        }

        /** Signed 32-bit TCP sequence difference (a - b), handling wrap-around. */
        fun seqDiff(a: Long, b: Long): Long {
            val diff = (a - b) and SEQ_MASK
            return if (diff >= HALF_SEQ_SPACE) diff - (SEQ_MASK + 1L) else diff
        }

        data class StreamSegment(
            val packetId: Long,
            val timestampText: String,
            val direction: PacketDirection,
            val endpointLabel: String,
            val bytes: ByteArray,
            val previewText: String,
            val magicLabel: String?
        )

        data class FollowedStream(
            val flowKey: String,
            val protocol: String,
            val segmentCount: Int,
            val clientBytes: Int,
            val serverBytes: Int,
            val segments: List<StreamSegment>,
            val formattedTranscript: String,
            val combinedHexPreview: String
        )

        /**
         * Reconstructs the ordered bidirectional conversation matching [anchor]'s 5-tuple
         * across a list of captured packets (live buffer or imported session).
         */
        fun followStream(
            allPackets: List<CapturedPacket>,
            anchor: CapturedPacket,
            maxSegments: Int = 200,
            maxTranscriptChars: Int = 48_000
        ): FollowedStream {
            val targetKey = anchor.streamKey ?: canonicalFlowKey(
                anchor.sourceIp, anchor.sourcePort, anchor.destIp, anchor.destPort, anchor.protocol
            )
            val fam = transportFamily(anchor.protocol)
            val matched = allPackets.asSequence()
                .filter { !it.isReassembled && it.rawBytes.isNotEmpty() }
                .filter { p ->
                    val k = p.streamKey ?: canonicalFlowKey(p.sourceIp, p.sourcePort, p.destIp, p.destPort, p.protocol)
                    k == targetKey
                }
                .sortedWith(compareBy<CapturedPacket> { it.timestampMs }.thenBy { it.id })
                .take(maxSegments)
                .toList()

            // For TCP with valid sequence numbers, reorder out-of-order segments per direction
            // into their original slot positions so cross-direction interleaving stays intact
            // without risking a non-transitive TimSort comparator.
            val ordered = if (fam == "TCP" && matched.size >= 2) {
                val result = matched.toMutableList()
                for (dir in listOf(PacketDirection.OUTBOUND, PacketDirection.INBOUND)) {
                    val slots = ArrayList<Int>()
                    for (idx in result.indices) {
                        if (result[idx].direction == dir) slots.add(idx)
                    }
                    for (i in 1 until slots.size) {
                        var j = i
                        while (j > 0) {
                            val prev = result[slots[j - 1]]
                            val curr = result[slots[j]]
                            if (prev.tcpSeqNum != 0L && curr.tcpSeqNum != 0L &&
                                kotlin.math.abs(curr.timestampMs - prev.timestampMs) <= 2_000L
                            ) {
                                val d = seqDiff(curr.tcpSeqNum, prev.tcpSeqNum)
                                if (d < 0L && kotlin.math.abs(d) < 512 * 1024L) {
                                    result[slots[j - 1]] = curr
                                    result[slots[j]] = prev
                                    j--
                                    continue
                                }
                            }
                            break
                        }
                    }
                }
                result
            } else {
                matched
            }

            var clientBytes = 0
            var serverBytes = 0
            val segments = ArrayList<StreamSegment>(ordered.size)
            val transcript = StringBuilder()
            val hexSb = StringBuilder()
            val maxHexBytes = 4096
            var hexBytesWritten = 0

            transcript.append("STREAM ").append(targetKey)
                .append("  (").append(ordered.size).append(" payload packets)\n")
            transcript.append("--------------------------------------------------\n")

            for (p in ordered) {
                if (p.direction == PacketDirection.OUTBOUND) clientBytes += p.rawBytes.size else serverBytes += p.rawBytes.size
                val dirTag = if (p.direction == PacketDirection.OUTBOUND) ">>> OUT" else "<<< IN "
                val endpoint = "${p.sourceIp}:${p.sourcePort} -> ${p.destIp}:${p.destPort}"
                val magicTag = p.magicName?.takeIf { it.isNotBlank() }?.let { " [$it]" }
                    ?: p.magicKeyHex?.let { " [$it]" }
                    ?: ""
                val preview = formatSegmentBody(p.rawBytes, 1024)
                segments.add(
                    StreamSegment(
                        packetId = p.id,
                        timestampText = p.timestampText,
                        direction = p.direction,
                        endpointLabel = endpoint,
                        bytes = p.rawBytes,
                        previewText = preview,
                        magicLabel = p.magicName ?: p.magicKeyHex
                    )
                )

                if (transcript.length < maxTranscriptChars) {
                    transcript.append(dirTag)
                        .append(" #").append(p.id)
                        .append("  ").append(p.timestampText)
                        .append("  ").append(p.rawBytes.size).append("B")
                        .append(magicTag)
                        .append('\n')
                        .append(preview)
                        .append("\n\n")
                }

                if (hexBytesWritten < maxHexBytes) {
                    val take = p.rawBytes.size.coerceAtMost(maxHexBytes - hexBytesWritten)
                    hexSb.append(dirTag).append(" #").append(p.id).append(" (").append(p.rawBytes.size).append("B): ")
                    for (i in 0 until take) {
                        if (i > 0) hexSb.append(' ')
                        hexSb.append("%02X".format(p.rawBytes[i]))
                    }
                    if (take < p.rawBytes.size) hexSb.append(" ...")
                    hexSb.append('\n')
                    hexBytesWritten += take
                }
            }

            if (ordered.isEmpty()) {
                transcript.append("No buffered payload segments matched this flow.\n")
            }

            return FollowedStream(
                flowKey = targetKey,
                protocol = fam,
                segmentCount = ordered.size,
                clientBytes = clientBytes,
                serverBytes = serverBytes,
                segments = segments,
                formattedTranscript = transcript.toString().trimEnd(),
                combinedHexPreview = hexSb.toString().trimEnd()
            )
        }

        private fun formatSegmentBody(bytes: ByteArray, maxChars: Int): String {
            if (bytes.isEmpty()) return "<empty>"
            val sample = bytes.size.coerceAtMost(maxChars)
            var printable = 0
            for (i in 0 until sample) {
                val b = bytes[i].toInt() and 0xFF
                if (b in 0x20..0x7E || b == 0x0A || b == 0x0D || b == 0x09) printable++
            }
            return if (printable.toFloat() / sample >= 0.72f) {
                val sb = StringBuilder(sample)
                for (i in 0 until sample) {
                    val b = bytes[i].toInt() and 0xFF
                    when {
                        b in 0x20..0x7E || b == 0x0A || b == 0x09 -> sb.append(b.toChar())
                        b == 0x0D -> Unit
                        else -> sb.append('.')
                    }
                }
                if (bytes.size > sample) sb.append("\n... (+${bytes.size - sample} B)")
                sb.toString()
            } else {
                val hexLimit = bytes.size.coerceAtMost(128)
                val sb = StringBuilder(hexLimit * 3 + 32)
                for (i in 0 until hexLimit) {
                    if (i > 0) sb.append(if (i % 16 == 0) '\n' else ' ')
                    sb.append("%02X".format(bytes[i]))
                }
                if (bytes.size > hexLimit) sb.append("\n... (+${bytes.size - hexLimit} B binary)")
                sb.toString()
            }
        }
    }

    data class ReassembledFrame(
        val payload: ByteArray,
        val protocolHint: String,
        val segmentCount: Int,
        val flowKey: String
    )

    private class UniStreamState(
        var nextSeq: Long,
        var lastUpdatedMs: Long
    ) {
        val contiguous = ByteArrayOutputStream()
        val outOfOrder = TreeMap<Long, ByteArray>()
        var segmentsInCurrentBuffer: Int = 0
        var totalBufferedBytes: Int = 0
    }

    private val lock = Any()
    private val streams = LinkedHashMap<String, UniStreamState>(32, 0.75f, true)

    fun activeStreamCount(): Int = synchronized(lock) { streams.size }

    fun reset() = synchronized(lock) { streams.clear() }

    /**
     * Feeds a single directional TCP packet and returns zero or more complete multi-segment
     * frames ready to be surfaced alongside the raw packet stream.
     */
    fun offerTcpSegment(packet: CapturedPacket): List<ReassembledFrame> {
        if (transportFamily(packet.protocol) != "TCP" || packet.isReassembled) return emptyList()
        if (packet.sourcePort <= 0 || packet.destPort <= 0) return emptyList()
        val uniKey = "${packet.sourceIp}:${packet.sourcePort}->${packet.destIp}:${packet.destPort}"
        val biKey = packet.streamKey ?: canonicalFlowKey(
            packet.sourceIp, packet.sourcePort, packet.destIp, packet.destPort, packet.protocol
        )
        val now = packet.timestampMs.takeIf { it > 0L } ?: System.currentTimeMillis()
        val flags = packet.tcpFlags

        synchronized(lock) {
            pruneIdleLocked(now)

            if ((flags and TCP_RST) != 0) {
                streams.remove(uniKey)
                return emptyList()
            }
            if ((flags and TCP_SYN) != 0) {
                val initSeq = (packet.tcpSeqNum + 1L) and SEQ_MASK
                streams[uniKey] = UniStreamState(nextSeq = initSeq, lastUpdatedMs = now)
                if (packet.rawBytes.isEmpty()) return emptyList()
            }

            if (packet.rawBytes.isEmpty()) {
                if ((flags and TCP_FIN) != 0) {
                    return drainOnCloseLocked(uniKey, biKey)
                }
                return emptyList()
            }

            val seq = packet.tcpSeqNum and SEQ_MASK
            val state = streams.getOrPut(uniKey) {
                // Skip starting mid-stream unless payload starts with a known framing signature
                if (!looksLikeFrameStart(packet.rawBytes)) {
                    return emptyList()
                }
                evictOldestIfFullLocked()
                UniStreamState(nextSeq = seq, lastUpdatedMs = now)
            }
            state.lastUpdatedMs = now

            insertSegmentLocked(state, seq, packet.rawBytes)

            val emitted = extractCompleteFramesLocked(state, biKey)

            if ((flags and TCP_FIN) != 0) {
                emitted.addAll(drainOnCloseLocked(uniKey, biKey))
            } else if (state.totalBufferedBytes > maxBytesPerStream) {
                streams.remove(uniKey)
            } else if (state.contiguous.size() == 0 && state.outOfOrder.isEmpty()) {
                streams.remove(uniKey)
            }

            return emitted
        }
    }

    private fun insertSegmentLocked(state: UniStreamState, seq: Long, data: ByteArray) {
        val diff = seqDiff(seq, state.nextSeq)
        when {
            diff == 0L -> {
                if (state.totalBufferedBytes + data.size <= maxBytesPerStream) {
                    state.contiguous.write(data)
                    state.totalBufferedBytes += data.size
                    state.nextSeq = (state.nextSeq + data.size) and SEQ_MASK
                    state.segmentsInCurrentBuffer++
                    mergePendingOutOfOrderLocked(state)
                }
            }
            diff < 0L -> {
                // Partial overlap or pure retransmission
                val overlap = (-diff).toInt()
                if (overlap < data.size) {
                    val fresh = data.copyOfRange(overlap, data.size)
                    if (state.totalBufferedBytes + fresh.size <= maxBytesPerStream) {
                        state.contiguous.write(fresh)
                        state.totalBufferedBytes += fresh.size
                        state.nextSeq = (state.nextSeq + fresh.size) and SEQ_MASK
                        state.segmentsInCurrentBuffer++
                        mergePendingOutOfOrderLocked(state)
                    }
                }
            }
            diff in 1L..maxBytesPerStream.toLong() -> {
                // Out-of-order future segment
                if (state.outOfOrder.size < 32 && state.totalBufferedBytes + data.size <= maxBytesPerStream) {
                    val prev = state.outOfOrder[seq]
                    if (prev == null || data.size > prev.size) {
                        state.outOfOrder[seq] = data
                        state.totalBufferedBytes += data.size - (prev?.size ?: 0)
                    }
                }
            }
            else -> Unit // Way outside window; ignore
        }
    }

    private fun mergePendingOutOfOrderLocked(state: UniStreamState) {
        var progressed = true
        while (progressed && state.outOfOrder.isNotEmpty()) {
            progressed = false
            val iter = state.outOfOrder.entries.iterator()
            while (iter.hasNext()) {
                val (segSeq, segBytes) = iter.next()
                val diff = seqDiff(segSeq, state.nextSeq)
                if (diff <= 0L) {
                    iter.remove()
                    val overlap = (-diff).toInt()
                    if (overlap < segBytes.size) {
                        state.contiguous.write(segBytes, overlap, segBytes.size - overlap)
                        state.totalBufferedBytes -= overlap
                        state.nextSeq = (state.nextSeq + (segBytes.size - overlap)) and SEQ_MASK
                        state.segmentsInCurrentBuffer++
                        progressed = true
                    } else {
                        state.totalBufferedBytes -= segBytes.size
                    }
                }
            }
        }
    }

    private fun extractCompleteFramesLocked(state: UniStreamState, biKey: String): MutableList<ReassembledFrame> {
        val out = ArrayList<ReassembledFrame>()
        var buf = state.contiguous.toByteArray()
        var consumed = 0
        val segCount = state.segmentsInCurrentBuffer

        while (consumed < buf.size) {
            val remaining = buf.size - consumed
            val slice = if (consumed == 0) buf else buf.copyOfRange(consumed, buf.size)

            val httpLen = tryMeasureCompleteHttp(slice)
            if (httpLen != null && httpLen in 16..remaining) {
                if (segCount >= 2 || consumed > 0) {
                    out.add(ReassembledFrame(slice.copyOfRange(0, httpLen), "HTTP", segCount.coerceAtLeast(2), biKey))
                }
                consumed += httpLen
                continue
            }

            val ffLen = tryMeasureCompleteFfFrame(slice)
            if (ffLen != null && ffLen in 7..remaining) {
                if (segCount >= 2 || consumed > 0) {
                    out.add(ReassembledFrame(slice.copyOfRange(0, ffLen), "TCP", segCount.coerceAtLeast(2), biKey))
                }
                consumed += ffLen
                continue
            }

            // If we didn't recognize any frame start and there's no incomplete HTTP/FF header, abort tracking
            if (!looksLikeFrameStart(slice)) {
                state.contiguous.reset()
                state.totalBufferedBytes = state.outOfOrder.values.sumOf { it.size }
                state.segmentsInCurrentBuffer = 0
                return out
            }
            break
        }

        if (consumed > 0) {
            state.contiguous.reset()
            if (consumed < buf.size) {
                state.contiguous.write(buf, consumed, buf.size - consumed)
                state.segmentsInCurrentBuffer = 1
            } else {
                state.segmentsInCurrentBuffer = 0
            }
            state.totalBufferedBytes = state.contiguous.size() + state.outOfOrder.values.sumOf { it.size }
        }
        return out
    }

    private fun drainOnCloseLocked(uniKey: String, biKey: String): MutableList<ReassembledFrame> {
        val state = streams.remove(uniKey) ?: return mutableListOf()
        if (state.segmentsInCurrentBuffer < 2 || state.contiguous.size() < 16) return mutableListOf()
        val data = state.contiguous.toByteArray()
        val proto = if (startsWithHttp(data)) "HTTP" else "TCP"
        return mutableListOf(ReassembledFrame(data, proto, state.segmentsInCurrentBuffer, biKey))
    }

    private fun looksLikeFrameStart(data: ByteArray): Boolean {
        if (startsWithHttp(data)) return true
        if (data.size >= 6) {
            val reserved = ((data[2].toInt() and 0xFF) shl 8) or (data[3].toInt() and 0xFF)
            if (reserved != 0) return false
            val magic = ((data[0].toInt() and 0xFF) shl 8) or (data[1].toInt() and 0xFF)
            val bodyLen = ((data[4].toInt() and 0xFF) shl 8) or (data[5].toInt() and 0xFF)
            if (bodyLen in 1..maxBytesPerStream &&
                (MagicByteCatalog.MSG_KEY_NAMES.containsKey(magic) || MagicByteCatalog.isPlausibleFfMagic(magic))
            ) {
                return true
            }
        }
        return false
    }

    private fun tryMeasureCompleteFfFrame(data: ByteArray): Int? {
        if (data.size < 6) return null
        val reserved = ((data[2].toInt() and 0xFF) shl 8) or (data[3].toInt() and 0xFF)
        if (reserved != 0) return null
        val magic = ((data[0].toInt() and 0xFF) shl 8) or (data[1].toInt() and 0xFF)
        if (!MagicByteCatalog.MSG_KEY_NAMES.containsKey(magic) && !MagicByteCatalog.isPlausibleFfMagic(magic)) {
            return null
        }
        val bodyLen = ((data[4].toInt() and 0xFF) shl 8) or (data[5].toInt() and 0xFF)
        if (bodyLen <= 0 || bodyLen > maxBytesPerStream) return null
        val total = 6 + bodyLen
        return if (data.size >= total) total else null
    }

    private fun startsWithHttp(data: ByteArray): Boolean {
        if (data.size < 4) return false
        val head = String(data, 0, data.size.coerceAtMost(8), StandardCharsets.ISO_8859_1)
        return head.startsWith("GET ") || head.startsWith("POST ") || head.startsWith("PUT ") ||
            head.startsWith("DELETE ") || head.startsWith("PATCH ") || head.startsWith("HEAD ") ||
            head.startsWith("OPTIONS ") || head.startsWith("HTTP/1.")
    }

    private fun tryMeasureCompleteHttp(data: ByteArray): Int? {
        if (!startsWithHttp(data)) return null
        val text = String(data, 0, data.size.coerceAtMost(16_384), StandardCharsets.ISO_8859_1)
        val sepIdx = text.indexOf("\r\n\r\n")
        if (sepIdx < 0) return null
        val bodyStart = sepIdx + 4
        val headers = text.substring(0, sepIdx)
        var contentLength: Int? = null
        var isChunked = false
        for (line in headers.split("\r\n")) {
            val colon = line.indexOf(':')
            if (colon <= 0) continue
            val k = line.substring(0, colon).trim()
            val v = line.substring(colon + 1).trim()
            if (k.equals("Content-Length", ignoreCase = true)) {
                contentLength = v.toIntOrNull()
            } else if (k.equals("Transfer-Encoding", ignoreCase = true) && v.contains("chunked", ignoreCase = true)) {
                isChunked = true
            }
        }
        if (contentLength != null) {
            if (contentLength < 0 || contentLength > maxBytesPerStream) return null
            val total = bodyStart + contentLength
            return if (data.size >= total) total else null
        }
        if (isChunked) {
            return measureChunkedEnd(data, bodyStart)
        }
        return if (headers.startsWith("GET ") || headers.startsWith("HEAD ") || headers.startsWith("OPTIONS ")) {
            bodyStart
        } else {
            null
        }
    }

    private fun measureChunkedEnd(data: ByteArray, bodyStart: Int): Int? {
        var pos = bodyStart
        while (pos < data.size) {
            var lineEnd = -1
            for (i in pos until data.size - 1) {
                if (data[i] == '\r'.code.toByte() && data[i + 1] == '\n'.code.toByte()) {
                    lineEnd = i
                    break
                }
            }
            if (lineEnd < 0) return null
            val sizeToken = String(data, pos, lineEnd - pos, StandardCharsets.ISO_8859_1)
                .substringBefore(';').trim()
            val chunkSize = sizeToken.toIntOrNull(16) ?: return null
            pos = lineEnd + 2
            if (chunkSize == 0) {
                return if (pos + 2 <= data.size) pos + 2 else null
            }
            if (pos + chunkSize + 2 > data.size) return null
            pos += chunkSize + 2
        }
        return null
    }

    private fun pruneIdleLocked(nowMs: Long) {
        val it = streams.entries.iterator()
        while (it.hasNext()) {
            if (nowMs - it.next().value.lastUpdatedMs > idleTtlMs) {
                it.remove()
            }
        }
    }

    private fun evictOldestIfFullLocked() {
        val it = streams.entries.iterator()
        while (streams.size >= maxStreams && it.hasNext()) {
            it.next()
            it.remove()
        }
    }
}
