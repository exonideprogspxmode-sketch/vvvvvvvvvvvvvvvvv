package com.example.core

import java.nio.charset.StandardCharsets

/**
 * Lightweight, allocation-conscious parsers for DNS packets, TLS record headers,
 * HTTP cURL reconstruction, and printable ASCII string extraction.
 *
 * Pure JVM/Kotlin with zero Android framework dependencies so it runs fast on
 * background packet-capture threads and in local JVM unit tests.
 */
object DnsTlsParser {

    data class DnsQuestion(
        val name: String,
        val type: Int,
        val typeName: String,
        val qClass: Int
    )

    data class DnsAnswer(
        val name: String,
        val type: Int,
        val typeName: String,
        val ttl: Long,
        val data: String
    )

    data class ParsedDns(
        val transactionId: Int,
        val isResponse: Boolean,
        val opcode: Int,
        val rcode: Int,
        val rcodeName: String,
        val isTruncated: Boolean,
        val isAuthoritative: Boolean,
        val questions: List<DnsQuestion>,
        val answers: List<DnsAnswer>,
        val authorityCount: Int,
        val additionalCount: Int
    ) {
        val primaryDomain: String? get() = questions.firstOrNull()?.name?.takeIf { it.isNotBlank() }

        fun toCompactSummary(): String {
            val q = questions.firstOrNull()
            return if (!isResponse) {
                if (q != null) "DNS Q ${q.typeName} ${q.name}" else "DNS Query #${transactionId.toString(16)}"
            } else {
                val target = q?.name ?: "#${transactionId.toString(16)}"
                val firstAns = answers.firstOrNull { it.type in listOf(1, 5, 28, 16, 33) } ?: answers.firstOrNull()
                when {
                    rcode != 0 -> "DNS $rcodeName $target"
                    firstAns != null -> {
                        val extra = if (answers.size > 1) " (+${answers.size - 1})" else ""
                        "DNS A $target -> ${firstAns.data}$extra"
                    }
                    else -> "DNS NOERROR $target (0 ans)"
                }
            }
        }
    }

    data class TlsRecordInfo(
        val contentType: Int,
        val contentTypeName: String,
        val versionMajor: Int,
        val versionMinor: Int,
        val versionLabel: String,
        val recordLength: Int,
        val handshakeType: Int? = null,
        val handshakeTypeName: String? = null,
        val sniHost: String? = null,
        val alpn: String? = null,
        val totalRecordsSeen: Int = 1
    ) {
        fun toCompactSummary(): String {
            val detail = handshakeTypeName ?: contentTypeName
            val hostPart = sniHost?.takeIf { it.isNotBlank() }?.let { " • $it" }.orEmpty()
            val alpnPart = alpn?.takeIf { it.isNotBlank() }?.let { " [$it]" }.orEmpty()
            val multi = if (totalRecordsSeen > 1) " (${totalRecordsSeen} rec)" else ""
            return "$versionLabel $detail$hostPart$alpnPart$multi"
        }
    }

    /**
     * Parses a UDP DNS message or TCP length-prefixed DNS message (port 53 / 5353 / 5355).
     */
    fun parseDns(bytes: ByteArray, isTcp: Boolean = false): ParsedDns? {
        if (bytes.size < 12) return null
        val baseOffset = if (isTcp && bytes.size >= 14) {
            val declaredLen = readU16(bytes, 0)
            if (declaredLen in 12..(bytes.size - 2)) 2 else 0
        } else {
            0
        }
        val len = bytes.size - baseOffset
        if (len < 12) return null

        val txId = readU16(bytes, baseOffset)
        val flags = readU16(bytes, baseOffset + 2)
        val isResponse = (flags and 0x8000) != 0
        val opcode = (flags ushr 11) and 0x0F
        val isAuth = (flags and 0x0400) != 0
        val isTc = (flags and 0x0200) != 0
        val rcode = flags and 0x0F
        val qdCount = readU16(bytes, baseOffset + 4)
        val anCount = readU16(bytes, baseOffset + 6)
        val nsCount = readU16(bytes, baseOffset + 8)
        val arCount = readU16(bytes, baseOffset + 10)

        // Sanity bounds to avoid mistaking random UDP payloads for DNS
        if (opcode > 5 || qdCount > 32 || anCount > 64 || nsCount > 64 || arCount > 64) return null
        if (qdCount == 0 && anCount == 0) return null

        var cursor = baseOffset + 12
        val questions = ArrayList<DnsQuestion>(qdCount.coerceAtMost(8))
        for (i in 0 until qdCount) {
            val (name, nextPos) = readDnsName(bytes, baseOffset, cursor) ?: return null
            if (nextPos + 4 > bytes.size) return null
            val qType = readU16(bytes, nextPos)
            val qClass = readU16(bytes, nextPos + 2)
            if (qType == 0 || (qClass and 0x7FFF) !in listOf(1, 3, 4, 255)) {
                // Allow unusual queries only when response flag is not random
                if (qClass > 255 && (qClass and 0x7FFF) != 1) return null
            }
            questions.add(DnsQuestion(name, qType, dnsTypeName(qType), qClass and 0x7FFF))
            cursor = nextPos + 4
        }

        val answers = ArrayList<DnsAnswer>(anCount.coerceAtMost(16))
        for (i in 0 until anCount) {
            if (cursor >= bytes.size) break
            val (name, afterName) = readDnsName(bytes, baseOffset, cursor) ?: break
            if (afterName + 10 > bytes.size) break
            val rType = readU16(bytes, afterName)
            val ttl = readU32(bytes, afterName + 4)
            val rdLen = readU16(bytes, afterName + 8)
            val rDataStart = afterName + 10
            if (rDataStart + rdLen > bytes.size) break
            val rData = formatDnsRdata(bytes, baseOffset, rType, rDataStart, rdLen)
            answers.add(DnsAnswer(name, rType, dnsTypeName(rType), ttl, rData))
            cursor = rDataStart + rdLen
        }

        return ParsedDns(
            transactionId = txId,
            isResponse = isResponse,
            opcode = opcode,
            rcode = rcode,
            rcodeName = dnsRcodeName(rcode),
            isTruncated = isTc,
            isAuthoritative = isAuth,
            questions = questions,
            answers = answers,
            authorityCount = nsCount,
            additionalCount = arCount
        )
    }

    private fun readDnsName(buf: ByteArray, base: Int, start: Int): Pair<String, Int>? {
        val sb = StringBuilder()
        var pos = start
        var jumped = false
        var endPos = start
        var jumps = 0
        val maxJumps = 16
        val visited = HashSet<Int>()

        while (pos < buf.size) {
            if (!visited.add(pos)) return null // pointer cycle protection
            val labelLen = buf[pos].toInt() and 0xFF
            when {
                labelLen == 0 -> {
                    if (!jumped) endPos = pos + 1
                    return sb.toString() to endPos
                }
                (labelLen and 0xC0) == 0xC0 -> {
                    if (pos + 1 >= buf.size) return null
                    if (++jumps > maxJumps) return null
                    val ptr = ((labelLen and 0x3F) shl 8) or (buf[pos + 1].toInt() and 0xFF)
                    val target = base + ptr
                    if (target < base || target >= buf.size) return null
                    if (!jumped) {
                        endPos = pos + 2
                        jumped = true
                    }
                    pos = target
                }
                (labelLen and 0xC0) != 0 -> return null
                else -> {
                    pos++
                    if (pos + labelLen > buf.size) return null
                    if (sb.isNotEmpty()) sb.append('.')
                    for (k in 0 until labelLen) {
                        val c = buf[pos + k].toInt() and 0xFF
                        if (c < 0x20 || c > 0x7E) return null
                        sb.append(c.toChar())
                    }
                    pos += labelLen
                }
            }
        }
        return null
    }

    private fun formatDnsRdata(buf: ByteArray, base: Int, type: Int, start: Int, len: Int): String {
        return when (type) {
            1 -> if (len == 4) {
                "${u8(buf, start)}.${u8(buf, start + 1)}.${u8(buf, start + 2)}.${u8(buf, start + 3)}"
            } else hexSnippet(buf, start, len)
            28 -> if (len == 16) {
                (0 until 16 step 2).joinToString(":") {
                    readU16(buf, start + it).toString(16)
                }
            } else hexSnippet(buf, start, len)
            2, 5, 12 -> readDnsName(buf, base, start)?.first ?: hexSnippet(buf, start, len)
            15 -> if (len >= 3) {
                val pref = readU16(buf, start)
                val exch = readDnsName(buf, base, start + 2)?.first ?: ""
                "$pref $exch".trim()
            } else hexSnippet(buf, start, len)
            16 -> {
                val parts = ArrayList<String>()
                var p = start
                val end = start + len
                while (p < end) {
                    val segLen = u8(buf, p++)
                    if (p + segLen > end) break
                    parts.add(String(buf, p, segLen, StandardCharsets.UTF_8))
                    p += segLen
                }
                parts.joinToString(" ").take(200)
            }
            33 -> if (len >= 7) {
                val prio = readU16(buf, start)
                val weight = readU16(buf, start + 2)
                val port = readU16(buf, start + 4)
                val target = readDnsName(buf, base, start + 6)?.first ?: ""
                "$target:$port (p=$prio w=$weight)"
            } else hexSnippet(buf, start, len)
            65 -> "HTTPS/SVCB ($len B)"
            else -> hexSnippet(buf, start, len)
        }
    }

    private fun dnsTypeName(type: Int): String = when (type) {
        1 -> "A"
        2 -> "NS"
        5 -> "CNAME"
        6 -> "SOA"
        12 -> "PTR"
        15 -> "MX"
        16 -> "TXT"
        28 -> "AAAA"
        33 -> "SRV"
        64 -> "SVCB"
        65 -> "HTTPS"
        255 -> "ANY"
        else -> "TYPE$type"
    }

    private fun dnsRcodeName(rcode: Int): String = when (rcode) {
        0 -> "NOERROR"
        1 -> "FORMERR"
        2 -> "SERVFAIL"
        3 -> "NXDOMAIN"
        4 -> "NOTIMP"
        5 -> "REFUSED"
        else -> "RCODE$rcode"
    }

    /**
     * Parses the leading TLS record header (and counts stacked records inside the packet).
     */
    fun parseTlsRecord(bytes: ByteArray): TlsRecordInfo? {
        if (bytes.size < 5) return null
        val contentType = u8(bytes, 0)
        if (contentType !in 20..23) return null
        val major = u8(bytes, 1)
        val minor = u8(bytes, 2)
        if (major != 3 || minor !in 0..4) return null
        val recLen = readU16(bytes, 3)
        if (recLen <= 0 || recLen > 18432) return null

        val typeName = when (contentType) {
            20 -> "ChangeCipherSpec"
            21 -> "Alert"
            22 -> "Handshake"
            23 -> "ApplicationData"
            else -> "Record($contentType)"
        }

        var hsType: Int? = null
        var hsName: String? = null
        var sni: String? = null
        var alpn: String? = null
        var negotiatedLabel: String? = null

        if (contentType == 22 && bytes.size >= 6) {
            hsType = u8(bytes, 5)
            hsName = when (hsType) {
                0 -> "HelloRequest"
                1 -> "ClientHello"
                2 -> "ServerHello"
                4 -> "NewSessionTicket"
                8 -> "EncryptedExtensions"
                11 -> "Certificate"
                12 -> "ServerKeyExchange"
                13 -> "CertificateRequest"
                14 -> "ServerHelloDone"
                15 -> "CertificateVerify"
                16 -> "ClientKeyExchange"
                20 -> "Finished"
                else -> "Handshake($hsType)"
            }
            if (hsType == 1 && bytes.size >= 43) {
                val parsedExt = parseClientHelloExtensions(bytes, (5 + recLen).coerceAtMost(bytes.size))
                sni = parsedExt.first
                alpn = parsedExt.second
                if (parsedExt.third) negotiatedLabel = "TLS 1.3"
            }
        } else if (contentType == 21 && bytes.size >= 7) {
            val level = if (u8(bytes, 5) == 2) "Fatal" else "Warn"
            val desc = tlsAlertName(u8(bytes, 6))
            hsName = "Alert($level/$desc)"
        }

        val versionLabel = negotiatedLabel ?: when (minor) {
            0 -> "SSL 3.0"
            1 -> "TLS 1.0"
            2 -> "TLS 1.1"
            3 -> "TLS 1.2/1.3"
            4 -> "TLS 1.3"
            else -> "TLS 3.$minor"
        }

        var totalRecords = 1
        var cursor = 5 + recLen
        while (cursor + 5 <= bytes.size && totalRecords < 16) {
            val ct = u8(bytes, cursor)
            val mj = u8(bytes, cursor + 1)
            val mn = u8(bytes, cursor + 2)
            val rl = readU16(bytes, cursor + 3)
            if (ct !in 20..23 || mj != 3 || mn !in 0..4 || rl <= 0) break
            totalRecords++
            cursor += 5 + rl
        }

        return TlsRecordInfo(
            contentType = contentType,
            contentTypeName = typeName,
            versionMajor = major,
            versionMinor = minor,
            versionLabel = versionLabel,
            recordLength = recLen,
            handshakeType = hsType,
            handshakeTypeName = hsName,
            sniHost = sni,
            alpn = alpn,
            totalRecordsSeen = totalRecords
        )
    }

    private fun parseClientHelloExtensions(buf: ByteArray, limit: Int): Triple<String?, String?, Boolean> {
        var pos = 5 + 4 + 2 + 32 // record hdr + hs hdr + client_version + random
        if (pos >= limit) return Triple(null, null, false)
        val sessionIdLen = u8(buf, pos++)
        pos += sessionIdLen
        if (pos + 2 > limit) return Triple(null, null, false)
        val cipherLen = readU16(buf, pos)
        pos += 2 + cipherLen
        if (pos >= limit) return Triple(null, null, false)
        val compLen = u8(buf, pos++)
        pos += compLen
        if (pos + 2 > limit) return Triple(null, null, false)
        val extLen = readU16(buf, pos)
        pos += 2
        val extEnd = (pos + extLen).coerceAtMost(limit)

        var sni: String? = null
        var alpn: String? = null
        var hasTls13 = false

        while (pos + 4 <= extEnd) {
            val extType = readU16(buf, pos)
            val eLen = readU16(buf, pos + 2)
            val eStart = pos + 4
            if (eStart + eLen > extEnd) break
            when (extType) {
                0x0000 -> if (eLen >= 5 && sni == null) {
                    val nameType = u8(buf, eStart + 2)
                    val nameLen = readU16(buf, eStart + 3)
                    if (nameType == 0 && eStart + 5 + nameLen <= eStart + eLen) {
                        sni = String(buf, eStart + 5, nameLen, StandardCharsets.US_ASCII)
                    }
                }
                0x0010 -> if (eLen >= 3 && alpn == null) {
                    val pLen = u8(buf, eStart + 2)
                    if (eStart + 3 + pLen <= eStart + eLen) {
                        alpn = String(buf, eStart + 3, pLen, StandardCharsets.US_ASCII)
                    }
                }
                0x002B -> if (eLen >= 3) {
                    val listLen = u8(buf, eStart)
                    var vp = eStart + 1
                    val vEnd = (vp + listLen).coerceAtMost(eStart + eLen)
                    while (vp + 1 < vEnd) {
                        if (u8(buf, vp) == 3 && u8(buf, vp + 1) == 4) {
                            hasTls13 = true
                            break
                        }
                        vp += 2
                    }
                }
            }
            pos = eStart + eLen
        }
        return Triple(sni, alpn, hasTls13)
    }

    private fun tlsAlertName(code: Int): String = when (code) {
        0 -> "close_notify"
        10 -> "unexpected_message"
        20 -> "bad_record_mac"
        40 -> "handshake_failure"
        42 -> "bad_certificate"
        45 -> "certificate_expired"
        46 -> "certificate_unknown"
        48 -> "unknown_ca"
        50 -> "decode_error"
        51 -> "decrypt_error"
        70 -> "protocol_version"
        80 -> "internal_error"
        112 -> "unrecognized_name"
        else -> "code_$code"
    }

    /**
     * Checks whether a UDP payload looks like a QUIC v1/v2 long-header packet.
     */
    fun isQuicLongHeader(bytes: ByteArray): Boolean {
        if (bytes.size < 7) return false
        val first = u8(bytes, 0)
        // Long header (0x80) + fixed bit (0x40)
        if ((first and 0xC0) != 0xC0) return false
        val version = readU32(bytes, 1)
        return version == 0x00000001L || version == 0x6B3343CFL || (version and 0xFFFFFF00L) == 0xFF000000L
    }

    /**
     * Extracts readable ASCII string runs of at least [minLen] printable characters.
     */
    fun extractPrintableStrings(
        bytes: ByteArray,
        minLen: Int = 4,
        maxResults: Int = 80,
        maxScanBytes: Int = 65_536
    ): List<String> {
        if (bytes.size < minLen) return emptyList()
        val limit = bytes.size.coerceAtMost(maxScanBytes)
        val results = ArrayList<String>()
        val seen = LinkedHashSet<String>()
        val sb = StringBuilder()

        fun flush() {
            if (sb.length >= minLen) {
                val candidate = sb.toString().trim()
                if (candidate.length >= minLen && seen.add(candidate)) {
                    results.add(candidate.take(240))
                }
            }
            sb.setLength(0)
        }

        for (i in 0 until limit) {
            val b = bytes[i].toInt() and 0xFF
            if (b in 0x20..0x7E || b == 0x09) {
                sb.append(b.toChar())
                if (sb.length >= 256) flush()
            } else {
                flush()
                if (results.size >= maxResults) break
            }
        }
        if (results.size < maxResults) flush()
        return results
    }

    /**
     * Builds a safe, copy-ready `curl` command for an HTTP/1.x request payload, or null if not HTTP.
     */
    fun buildCurlCommand(rawBytes: ByteArray, hostFallback: String, portFallback: Int): String? {
        if (rawBytes.size < 14) return null
        val preview = String(rawBytes, 0, rawBytes.size.coerceAtMost(12), StandardCharsets.ISO_8859_1)
        val isReq = preview.startsWith("GET ") || preview.startsWith("POST ") ||
            preview.startsWith("PUT ") || preview.startsWith("DELETE ") ||
            preview.startsWith("PATCH ") || preview.startsWith("HEAD ") ||
            preview.startsWith("OPTIONS ")
        if (!isReq) return null

        val text = String(rawBytes, 0, rawBytes.size.coerceAtMost(16_384), StandardCharsets.ISO_8859_1)
        val sepIdx = text.indexOf("\r\n\r\n").let { if (it >= 0) it else text.indexOf("\n\n") }
        val headerBlock = if (sepIdx >= 0) text.substring(0, sepIdx) else text
        val lines = headerBlock.split("\r\n", "\n")
        val firstParts = lines.firstOrNull()?.trim()?.split(' ', limit = 3) ?: return null
        if (firstParts.size < 2) return null
        val method = firstParts[0].uppercase()
        val path = firstParts[1]

        var hostHeader = ""
        val headers = ArrayList<Pair<String, String>>()
        for (i in 1 until lines.size) {
            val line = lines[i]
            val colon = line.indexOf(':')
            if (colon <= 0) continue
            val k = line.substring(0, colon).trim()
            val v = line.substring(colon + 1).trim()
            if (k.equals("Host", ignoreCase = true)) {
                hostHeader = v
            } else if (!k.equals("Content-Length", ignoreCase = true)) {
                headers.add(k to v)
            }
        }

        val scheme = if (portFallback == 443 || portFallback == 8443) "https" else "http"
        val host = hostHeader.ifBlank {
            val isDefaultPort = (scheme == "http" && portFallback == 80) || (scheme == "https" && portFallback == 443)
            if (isDefaultPort) hostFallback else "$hostFallback:$portFallback"
        }
        val url = if (path.startsWith("http://") || path.startsWith("https://")) path else "$scheme://$host$path"

        val sb = StringBuilder()
        sb.append("curl -X ").append(method).append(" '").append(shellEscape(url)).append("'")
        headers.forEach { (k, v) ->
            sb.append(" \\\n  -H '").append(shellEscape("$k: $v")).append("'")
        }
        if (sepIdx >= 0) {
            val bodyStart = if (text.startsWith("\r\n\r\n", sepIdx)) sepIdx + 4 else sepIdx + 2
            val bodyLen = (rawBytes.size - bodyStart).coerceAtLeast(0)
            if (bodyLen > 0) {
                val printableBody = (bodyStart until rawBytes.size.coerceAtMost(bodyStart + 2048)).all { idx ->
                    val b = rawBytes[idx].toInt() and 0xFF
                    b in 0x20..0x7E || b == 0x0A || b == 0x0D || b == 0x09
                }
                if (printableBody && bodyLen <= 8192) {
                    val bodyStr = String(rawBytes, bodyStart, bodyLen, StandardCharsets.UTF_8)
                    sb.append(" \\\n  --data-raw '").append(shellEscape(bodyStr)).append("'")
                } else {
                    val hexSample = rawBytes.copyOfRange(bodyStart, (bodyStart + bodyLen.coerceAtMost(4096)))
                        .joinToString("") { "%02x".format(it) }
                    sb.append(" \\\n  --data-binary \"\$(echo '").append(hexSample).append("' | xxd -r -p)\"")
                }
            }
        }
        return sb.toString()
    }

    private fun shellEscape(s: String): String = s.replace("'", "'\"'\"'")
    private fun u8(buf: ByteArray, idx: Int): Int = buf[idx].toInt() and 0xFF
    private fun readU16(buf: ByteArray, idx: Int): Int = ((buf[idx].toInt() and 0xFF) shl 8) or (buf[idx + 1].toInt() and 0xFF)
    private fun readU32(buf: ByteArray, idx: Int): Long =
        ((buf[idx].toLong() and 0xFF) shl 24) or
            ((buf[idx + 1].toLong() and 0xFF) shl 16) or
            ((buf[idx + 2].toLong() and 0xFF) shl 8) or
            (buf[idx + 3].toLong() and 0xFF)

    private fun hexSnippet(buf: ByteArray, start: Int, len: Int): String =
        (start until (start + len.coerceAtMost(24))).joinToString("") { "%02X".format(buf[it]) } +
            if (len > 24) "..." else ""
}
