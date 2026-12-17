package com.example.core

import com.example.model.CapturedPacket
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.URLDecoder
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Locale
import java.util.zip.GZIPInputStream
import java.util.zip.Inflater
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

data class FfFrameHeader(
    val msgKey: Int,
    val msgName: String?,
    val reserved: Int,
    val declaredLength: Int,
    val body: ByteArray,
    val nextOffset: Int,
    val isTruncated: Boolean = false
)

data class PbFieldEntry(
    val fn: Int,
    val wireType: String,
    val value: Any?,
    val raw: ByteArray? = null,
    val nested: List<PbFieldEntry>? = null
)

data class PbParseResult(
    val fields: List<PbFieldEntry>,
    val remainHex: String?,
    val remainByteCount: Int
)

data class MagicPacketMetadata(
    val isMagicPacket: Boolean,
    val magicKey: Int? = null,
    val magicKeyHex: String? = null,
    val magicName: String? = null,
    val magicCategory: MagicCategory? = null,
    val cmdId: Int? = null,
    val cmdName: String? = null,
    val confidence: String = "none",
    val httpMethod: String? = null,
    val httpPath: String? = null,
    val httpApiName: String? = null
)

data class MagicPacketDecodeResult(
    val isMagicPacket: Boolean,
    val magicKey: Int? = null,
    val magicKeyHex: String? = null,
    val magicName: String? = null,
    val magicCategory: MagicCategory? = null,
    val cmdId: Int? = null,
    val cmdName: String? = null,
    val schemaName: String? = null,
    val decodeMode: String = "raw",
    val confidence: String = "none",
    val httpMethod: String? = null,
    val httpPath: String? = null,
    val httpApiName: String? = null,
    val decryptedHex: String? = null,
    val decodedMap: LinkedHashMap<String, Any?>? = null,
    val prettyJson: String = "{}"
)

object ProtoWireDecoder {

    private const val MAX_PB_DEPTH = 10
    private const val MAX_PLAUSIBLE_FIELD = 4096
    private const val MAX_DECOMPRESS_BYTES = 2 * 1024 * 1024
    private const val MAX_JSON_DEPTH = 64
    private val LENGTH_DELIM_TYPES = setOf("bytes", "string", "length_delimited")
    private val LINE_SPLIT_REGEX = Regex("\r?\n")
    private val WS_SPLIT_REGEX = Regex("\\s+")

    // Static AES-128-CBC keys ("Yg&tc%DEuh6%Zc^8" / "6oyZDr22E3ychjM%")
    val STATIC_KEY: ByteArray = byteArrayOf(
        89, 103, 38, 116, 99, 37, 68, 69,
        117, 104, 54, 37, 90, 99, 94, 56
    )
    val STATIC_IV: ByteArray = byteArrayOf(
        54, 111, 121, 90, 68, 114, 50, 50,
        69, 51, 121, 99, 104, 106, 77, 37
    )

    @Volatile private var sessionKey: ByteArray? = null
    @Volatile private var sessionIv: ByteArray? = null
    @Volatile var sessionKeySource: String = "STATIC"
        private set

    fun setSessionAesKey(key: ByteArray, iv: ByteArray, source: String = "MANUAL"): Boolean {
        if ((key.size != 16 && key.size != 24 && key.size != 32) || iv.size != 16) return false
        sessionKey = key.copyOf()
        sessionIv = iv.copyOf()
        sessionKeySource = source
        return true
    }

    fun clearSessionAesKey() {
        sessionKey = null
        sessionIv = null
        sessionKeySource = "STATIC"
    }

    fun hasSessionAesKey(): Boolean = sessionKey != null && sessionIv != null
    fun getSessionKeyHex(): String = sessionKey?.joinToString("") { "%02X".format(Locale.US, it) }.orEmpty()
    fun getSessionIvHex(): String = sessionIv?.joinToString("") { "%02X".format(Locale.US, it) }.orEmpty()

    private fun aesDecryptWith(data: ByteArray, key: ByteArray, iv: ByteArray): ByteArray? {
        if (data.isEmpty() || data.size % 16 != 0) return null
        return try {
            val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
            cipher.doFinal(data)
        } catch (_: Throwable) {
            null
        }
    }

    private fun aesDecryptPartialWith(data: ByteArray, key: ByteArray, iv: ByteArray): ByteArray? {
        val alignedLen = (data.size / 16) * 16
        if (alignedLen < 16) return null
        return try {
            val slice = if (alignedLen == data.size) data else data.copyOfRange(0, alignedLen)
            val cipher = Cipher.getInstance("AES/CBC/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
            cipher.doFinal(slice)
        } catch (_: Throwable) {
            null
        }
    }

    fun aesDecryptStatic(data: ByteArray): ByteArray? = aesDecryptWith(data, STATIC_KEY, STATIC_IV)

    fun aesDecryptStaticPartial(data: ByteArray): ByteArray? = aesDecryptPartialWith(data, STATIC_KEY, STATIC_IV)

    private fun candidateAesPairs(): List<Pair<ByteArray, ByteArray>> {
        val sk = sessionKey
        val si = sessionIv
        return if (sk != null && si != null) {
            listOf(sk to si, STATIC_KEY to STATIC_IV)
        } else {
            listOf(STATIC_KEY to STATIC_IV)
        }
    }

    private fun aesDecryptFirstPlausible(
        data: ByteArray,
        allowPartial: Boolean = true
    ): Pair<ByteArray, PbParseResult>? {
        for ((key, iv) in candidateAesPairs()) {
            val dec = aesDecryptWith(data, key, iv) ?: continue
            val parsed = parseProtobufWire(dec) ?: continue
            if (isPlausible(parsed, dec.size, allowPartial = allowPartial)) {
                return dec to parsed
            }
        }
        return null
    }

    private fun aesDecryptAny(data: ByteArray): ByteArray? =
        aesDecryptFirstPlausible(data, allowPartial = true)?.first
            ?: candidateAesPairs().firstNotNullOfOrNull { (key, iv) -> aesDecryptWith(data, key, iv) }

    /** Attempts to extract a 16-byte session AES key & IV from a decoded LoginRes/MajorLogin payload. */
    fun tryExtractSessionAesKey(decoded: MagicPacketDecodeResult): Pair<ByteArray, ByteArray>? {
        val name = (decoded.magicName ?: decoded.schemaName ?: "").lowercase(Locale.US)
        if (!name.contains("login") && !name.contains("auth")) return null
        val body = decoded.decodedMap?.get("body") as? Map<*, *> ?: return null
        val keyRaw = body["key"] ?: body["aes_key"] ?: body["session_key"]
        val ivRaw = body["iv"] ?: body["aes_iv"] ?: body["session_iv"]
        val kBytes = coerceAes16Bytes(keyRaw) ?: return null
        val iBytes = coerceAes16Bytes(ivRaw) ?: return null
        if (kBytes.contentEquals(STATIC_KEY) && iBytes.contentEquals(STATIC_IV)) return null
        return kBytes to iBytes
    }

    private fun coerceAes16Bytes(raw: Any?): ByteArray? = when (raw) {
        is ByteArray -> raw.takeIf { it.size == 16 }
        is String -> {
            val trimmed = raw.trim()
            val cleanHex = trimmed.removePrefix("0x").replace(" ", "")
            when {
                cleanHex.length == 32 && cleanHex.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' } ->
                    PacketCaptureManager.hexToBytes(cleanHex).takeIf { it.size == 16 }
                trimmed.length == 16 -> trimmed.toByteArray(Charsets.ISO_8859_1)
                else -> null
            }
        }
        else -> null
    }

    fun aesEncryptStatic(data: ByteArray): ByteArray? {
        return try {
            val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
            cipher.init(
                Cipher.ENCRYPT_MODE,
                SecretKeySpec(STATIC_KEY, "AES"),
                IvParameterSpec(STATIC_IV)
            )
            cipher.doFinal(data)
        } catch (_: Throwable) {
            null
        }
    }

    fun ffHeaderOk(msgKey: Int, reserved: Int, declaredLength: Int): Boolean {
        if (reserved != 0) return false
        if (msgKey == 0) return declaredLength == 0
        return msgKey in MagicByteCatalog.MSG_KEY_NAMES ||
            declaredLength <= MagicByteCatalog.MAX_FF_UNKNOWN_LEN
    }

    fun parseFfPacket(buf: ByteArray, offset: Int = 0, allowPartial: Boolean = false): FfFrameHeader? {
        if (offset < 0 || buf.size - offset < 6) return null
        val msgKey = ((buf[offset].toInt() and 0xFF) shl 8) or (buf[offset + 1].toInt() and 0xFF)
        val reserved = ((buf[offset + 2].toInt() and 0xFF) shl 8) or (buf[offset + 3].toInt() and 0xFF)
        val declaredLen = ((buf[offset + 4].toInt() and 0xFF) shl 8) or (buf[offset + 5].toInt() and 0xFF)
        if (!ffHeaderOk(msgKey, reserved, declaredLen)) return null
        if (declaredLen < 0) return null
        val endOffset = offset + 6 + declaredLen
        if (declaredLen > 0 && buf.size < endOffset) {
            if (allowPartial && msgKey in MagicByteCatalog.MSG_KEY_NAMES && buf.size > offset + 6) {
                return FfFrameHeader(
                    msgKey = msgKey,
                    msgName = MagicByteCatalog.MSG_KEY_NAMES[msgKey],
                    reserved = reserved,
                    declaredLength = declaredLen,
                    body = buf.copyOfRange(offset + 6, buf.size),
                    nextOffset = buf.size,
                    isTruncated = true
                )
            }
            return null
        }
        val body = if (declaredLen == 0) ByteArray(0) else buf.copyOfRange(offset + 6, endOffset)
        return FfFrameHeader(
            msgKey = msgKey,
            msgName = MagicByteCatalog.MSG_KEY_NAMES[msgKey],
            reserved = reserved,
            declaredLength = declaredLen,
            body = body,
            nextOffset = endOffset
        )
    }

    fun classifyPacketMetadata(protocol: String, payload: ByteArray): MagicPacketMetadata {
        return try {
            classifyPacketMetadataInternal(protocol, payload)
        } catch (_: Throwable) {
            MagicPacketMetadata(isMagicPacket = false)
        }
    }

    private fun classifyPacketMetadataInternal(protocol: String, payload: ByteArray): MagicPacketMetadata {
        if (payload.isEmpty()) return MagicPacketMetadata(isMagicPacket = false)

        // 1. Check HTTP request / API route
        val httpInfo = parseHttpInfo(payload)
        if (httpInfo != null) {
            val apiPair = httpInfo.apiId?.let { it to (httpInfo.apiName ?: "") }
            val isKnownApi = apiPair != null
            val cat = if (isKnownApi) {
                MagicByteCatalog.categorizeMagic(
                    msgKey = null,
                    msgName = httpInfo.apiName,
                    cmdId = httpInfo.apiId,
                    cmdName = httpInfo.apiName,
                    isHttpApi = true
                )
            } else {
                MagicCategory.HTTP_API
            }
            val hexKey = httpInfo.apiId?.let { "HTTP:%03d".format(Locale.US, it) }
            val fallbackName = if (httpInfo.isResponse) {
                "HTTP ${httpInfo.statusCode ?: httpInfo.path} ${httpInfo.statusText}".trim()
            } else {
                "${httpInfo.method} ${httpInfo.path}"
            }
            return MagicPacketMetadata(
                isMagicPacket = isKnownApi || protocol.equals("HTTP", ignoreCase = true) || protocol.equals("WS", ignoreCase = true),
                magicKey = httpInfo.apiId,
                magicKeyHex = hexKey,
                magicName = httpInfo.apiName ?: fallbackName,
                magicCategory = cat,
                cmdId = httpInfo.apiId,
                cmdName = httpInfo.apiName,
                confidence = if (isKnownApi) "high" else "low",
                httpMethod = httpInfo.method,
                httpPath = if (httpInfo.isResponse) "${httpInfo.statusCode ?: ""} ${httpInfo.statusText}".trim() else httpInfo.path,
                httpApiName = httpInfo.apiName
            )
        }

        // Ignore opaque TLS ciphertext records unless explicitly HTTP
        if (protocol.equals("TLS", ignoreCase = true) && isLikelyTlsRecord(payload)) {
            return MagicPacketMetadata(isMagicPacket = false)
        }

        // 2. Check 6-byte FF Magic Frame Header: [2B key BE][0x0000 reserved][2B len BE]
        val ff = parseFfPacket(payload, 0, allowPartial = true)
        if (ff != null) {
            val knownMsg = ff.msgName != null
            val exactMatch = ff.declaredLength == payload.size - 6
            val hasProtoOrAes = if (ff.body.isNotEmpty()) {
                aesDecryptFirstPlausible(ff.body, allowPartial = true) != null ||
                    parseProtobufWire(ff.body)?.let { isPlausible(it, ff.body.size, allowPartial = true) } == true
            } else false

            if (knownMsg || (exactMatch && ff.msgKey != 0 && (hasProtoOrAes || ff.declaredLength == 0))) {
                val protoReqCmd = if (ff.body.isNotEmpty()) peekProtoReqCmd(ff.body) else null
                val cmdId = protoReqCmd?.first
                val cmdName = protoReqCmd?.second
                val keyHex = "0x%04X".format(Locale.US, ff.msgKey)
                val resolvedName = ff.msgName ?: cmdName ?: "Msg_$keyHex"
                val cat = MagicByteCatalog.categorizeMagic(
                    msgKey = ff.msgKey,
                    msgName = resolvedName,
                    cmdId = cmdId,
                    cmdName = cmdName,
                    isHttpApi = false
                )
                return MagicPacketMetadata(
                    isMagicPacket = true,
                    magicKey = ff.msgKey,
                    magicKeyHex = keyHex,
                    magicName = resolvedName,
                    magicCategory = cat,
                    cmdId = cmdId,
                    cmdName = cmdName,
                    confidence = if (knownMsg) "high" else "medium"
                )
            }
        }

        // 3. UDP / RUDP fallbacks (2-byte / 1-byte msg key or RUDP CMD_NAMES >= 100)
        val isUdp = protocol.startsWith("UDP", ignoreCase = true) || protocol == "RAW"
        if (isUdp && payload.size >= 2) {
            val k2 = ((payload[0].toInt() and 0xFF) shl 8) or (payload[1].toInt() and 0xFF)
            val k1 = payload[0].toInt() and 0xFF
            val twoByteName = MagicByteCatalog.MSG_KEY_NAMES[k2]
            if (twoByteName != null && (payload.size == 2 || hasDecodableBody(payload, 2))) {
                val cat = MagicByteCatalog.categorizeMagic(k2, twoByteName, null, null)
                return MagicPacketMetadata(
                    isMagicPacket = true,
                    magicKey = k2,
                    magicKeyHex = "0x%04X".format(Locale.US, k2),
                    magicName = twoByteName,
                    magicCategory = cat,
                    confidence = "medium"
                )
            }
            val oneByteName = MagicByteCatalog.MSG_KEY_NAMES[k1]
            if (oneByteName != null && (payload.size == 1 || hasDecodableBody(payload, 1))) {
                val cat = MagicByteCatalog.categorizeMagic(k1, oneByteName, null, null)
                return MagicPacketMetadata(
                    isMagicPacket = true,
                    magicKey = k1,
                    magicKeyHex = "0x%02X".format(Locale.US, k1),
                    magicName = oneByteName,
                    magicCategory = cat,
                    confidence = "medium"
                )
            }
            val rudp = detectRudpCommand(payload)
            if (rudp != null) {
                val cat = MagicByteCatalog.categorizeMagic(rudp.cmdId, null, rudp.cmdId, rudp.cmdName)
                return MagicPacketMetadata(
                    isMagicPacket = true,
                    magicKey = rudp.cmdId,
                    magicKeyHex = "0x%04X".format(Locale.US, rudp.cmdId),
                    magicName = rudp.cmdName,
                    magicCategory = cat,
                    cmdId = rudp.cmdId,
                    cmdName = rudp.cmdName,
                    confidence = "medium"
                )
            }
        }

        // 4. Direct AES or raw Protobuf body without header (only when strongly plausible)
        if (!protocol.equals("TLS", ignoreCase = true) && payload.size >= 4) {
            val aesHit = aesDecryptFirstPlausible(payload, allowPartial = false)
            if (aesHit != null) {
                val p = aesHit.second
                val schema = findBestSchema(p.fields, null, minKnown = 2)
                val protoCmd = unwrapProtoReqCmd(schema, p.fields)
                val label = protoCmd?.second ?: schema ?: "AES-Protobuf"
                val cat = MagicByteCatalog.categorizeMagic(protoCmd?.first, label, protoCmd?.first, protoCmd?.second)
                return MagicPacketMetadata(
                    isMagicPacket = true,
                    magicKey = protoCmd?.first,
                    magicKeyHex = protoCmd?.first?.let { "0x%04X".format(Locale.US, it) } ?: "AES",
                    magicName = label,
                    magicCategory = cat,
                    cmdId = protoCmd?.first,
                    cmdName = protoCmd?.second,
                    confidence = if (schema != null) "high" else "medium"
                )
            } else {
                val rawPb = parseProtobufWire(payload)
                if (rawPb != null && isPlausible(rawPb, payload.size, allowPartial = false)) {
                    val schema = findBestSchema(rawPb.fields, null, minKnown = 2)
                    if (schema != null) {
                        val protoCmd = unwrapProtoReqCmd(schema, rawPb.fields)
                        val label = protoCmd?.second ?: schema
                        val cat = MagicByteCatalog.categorizeMagic(protoCmd?.first, label, protoCmd?.first, protoCmd?.second)
                        return MagicPacketMetadata(
                            isMagicPacket = true,
                            magicKey = protoCmd?.first,
                            magicKeyHex = protoCmd?.first?.let { "0x%04X".format(Locale.US, it) } ?: "PB",
                            magicName = label,
                            magicCategory = cat,
                            cmdId = protoCmd?.first,
                            cmdName = protoCmd?.second,
                            confidence = "medium"
                        )
                    }
                }
            }
        }

        return MagicPacketMetadata(isMagicPacket = false)
    }

    fun decodePacket(packet: CapturedPacket): MagicPacketDecodeResult {
        return decodeRawBytes(
            bytes = packet.rawBytes,
            protocol = packet.protocol,
            srcInfo = "${packet.sourceIp}:${packet.sourcePort}",
            dstInfo = "${packet.destIp}:${packet.destPort}",
            packetId = packet.id,
            timestamp = packet.timestampText
        )
    }

    fun decodeRawBytes(
        bytes: ByteArray,
        protocol: String = "RAW",
        srcInfo: String = "",
        dstInfo: String = "",
        packetId: Long? = null,
        timestamp: String? = null
    ): MagicPacketDecodeResult {
        return try {
            decodeRawBytesInternal(bytes, protocol, srcInfo, dstInfo, packetId, timestamp)
        } catch (t: Throwable) {
            val errMap = linkedMapOf<String, Any?>(
                "status" to "decode_error",
                "error" to (t.message ?: t.javaClass.simpleName),
                "byte_count" to bytes.size
            )
            MagicPacketDecodeResult(
                isMagicPacket = false,
                decodeMode = "raw_hex",
                confidence = "none",
                decodedMap = errMap,
                prettyJson = runCatching { toPrettyJson(errMap) }.getOrDefault("{}")
            )
        }
    }

    private fun decodeRawBytesInternal(
        bytes: ByteArray,
        protocol: String = "RAW",
        srcInfo: String = "",
        dstInfo: String = "",
        packetId: Long? = null,
        timestamp: String? = null
    ): MagicPacketDecodeResult {
        if (bytes.isEmpty()) {
            val emptyMap = linkedMapOf<String, Any?>(
                "status" to "empty_payload",
                "byte_count" to 0
            )
            return MagicPacketDecodeResult(
                isMagicPacket = false,
                decodeMode = "empty",
                confidence = "none",
                decodedMap = emptyMap,
                prettyJson = toPrettyJson(emptyMap)
            )
        }

        // 1. HTTP Packet Analysis
        val httpInfo = parseHttpInfo(bytes)
        if (httpInfo != null) {
            val transferEnc = httpInfo.headers.entries
                .firstOrNull { it.key.equals("Transfer-Encoding", ignoreCase = true) }?.value.orEmpty()
            val contentEnc = httpInfo.headers.entries
                .firstOrNull { it.key.equals("Content-Encoding", ignoreCase = true) }?.value.orEmpty()
            val contentType = httpInfo.headers.entries
                .firstOrNull { it.key.equals("Content-Type", ignoreCase = true) }?.value.orEmpty()
            val unchunked = if (transferEnc.contains("chunked", ignoreCase = true)) {
                dechunkHttpBody(httpInfo.body)
            } else httpInfo.body
            val rawBody = decompressIfNeeded(unchunked, contentEnc)
            val formDecoded = if (contentType.contains("application/x-www-form-urlencoded", ignoreCase = true)) {
                tryParseFormUrlEncoded(rawBody)
            } else null
            val bodyDecoded = if (formDecoded != null) {
                BodyDecodeInternal(formDecoded, "FormUrlEncoded", "form_urlencoded", "high")
            } else {
                decodeGenericPayload(rawBody, httpInfo.apiName?.let { listOf(it) })
            }
            val apiCat = MagicByteCatalog.categorizeMagic(
                msgKey = null,
                msgName = httpInfo.apiName,
                cmdId = httpInfo.apiId,
                cmdName = httpInfo.apiName,
                isHttpApi = true
            )
            val statusDisplay = "${httpInfo.statusCode ?: ""} ${httpInfo.statusText}".trim()
            val root = linkedMapOf<String, Any?>().apply {
                packetId?.let { put("packet_id", it) }
                timestamp?.let { put("timestamp", it) }
                put("transport", if (protocol.equals("WS", true)) "WS" else "HTTP")
                if (srcInfo.isNotEmpty()) put("endpoint", "$srcInfo -> $dstInfo")
                if (httpInfo.isResponse) {
                    put("http_version", httpInfo.method)
                    httpInfo.statusCode?.let { put("status_code", it) }
                    if (httpInfo.statusText.isNotBlank()) put("status_text", httpInfo.statusText)
                } else {
                    put("method", httpInfo.method)
                    put("path", httpInfo.path)
                }
                httpInfo.apiId?.let { put("http_api_id", it) }
                httpInfo.apiName?.let { put("http_api_name", it) }
                put("category", apiCat.label)
                if (httpInfo.headers.isNotEmpty()) put("headers", httpInfo.headers)
                put("decode_mode", bodyDecoded.mode)
                bodyDecoded.schema?.let { put("schema", it) }
                put("confidence", bodyDecoded.confidence)
                put("body", bodyDecoded.value)
            }
            val fallbackName = if (httpInfo.isResponse) "HTTP $statusDisplay".trim() else "${httpInfo.method} ${httpInfo.path}"
            return MagicPacketDecodeResult(
                isMagicPacket = httpInfo.apiId != null || protocol.equals("HTTP", ignoreCase = true) || protocol.equals("WS", ignoreCase = true),
                magicKey = httpInfo.apiId,
                magicKeyHex = httpInfo.apiId?.let { "HTTP:%03d".format(Locale.US, it) },
                magicName = httpInfo.apiName ?: fallbackName,
                magicCategory = apiCat,
                cmdId = httpInfo.apiId,
                cmdName = httpInfo.apiName,
                schemaName = bodyDecoded.schema,
                decodeMode = bodyDecoded.mode,
                confidence = if (httpInfo.apiId != null) "high" else bodyDecoded.confidence,
                httpMethod = httpInfo.method,
                httpPath = if (httpInfo.isResponse) statusDisplay else httpInfo.path,
                httpApiName = httpInfo.apiName,
                decryptedHex = bodyDecoded.decryptedBytes?.let(::toCompactHex),
                decodedMap = root,
                prettyJson = toPrettyJson(root)
            )
        }

        // 1b. DNS & TLS record inspection (non-magic protocol views)
        if (protocol.equals("DNS", ignoreCase = true)) {
            val dns = DnsTlsParser.parseDns(bytes, isTcp = false) ?: DnsTlsParser.parseDns(bytes, isTcp = true)
            if (dns != null) {
                val root = linkedMapOf<String, Any?>().apply {
                    packetId?.let { put("packet_id", it) }
                    timestamp?.let { put("timestamp", it) }
                    put("protocol", "DNS")
                    if (srcInfo.isNotEmpty()) put("endpoint", "$srcInfo -> $dstInfo")
                    put("tx_id", "0x%04X".format(Locale.US, dns.transactionId))
                    put("type", if (dns.isResponse) "RESPONSE" else "QUERY")
                    put("rcode", dns.rcodeName)
                    if (dns.isTruncated) put("truncated", true)
                    put("questions", dns.questions.map { "${it.typeName} ${it.name}" })
                    if (dns.answers.isNotEmpty()) {
                        put("answers", dns.answers.map { "${it.name} ${it.typeName} -> ${it.data} (TTL ${it.ttl}s)" })
                    }
                    put("summary", dns.toCompactSummary())
                }
                return MagicPacketDecodeResult(
                    isMagicPacket = false,
                    decodeMode = "dns",
                    confidence = "high",
                    decodedMap = root,
                    prettyJson = toPrettyJson(root)
                )
            }
        }
        if (protocol.equals("TLS", ignoreCase = true)) {
            val tls = DnsTlsParser.parseTlsRecord(bytes)
            if (tls != null) {
                val root = linkedMapOf<String, Any?>().apply {
                    packetId?.let { put("packet_id", it) }
                    timestamp?.let { put("timestamp", it) }
                    put("protocol", "TLS")
                    if (srcInfo.isNotEmpty()) put("endpoint", "$srcInfo -> $dstInfo")
                    put("version", tls.versionLabel)
                    put("content_type", "${tls.contentTypeName} (${tls.contentType})")
                    tls.handshakeTypeName?.let { put("handshake", it) }
                    tls.sniHost?.let { put("sni", it) }
                    tls.alpn?.let { put("alpn", it) }
                    put("record_length", tls.recordLength)
                    put("records_in_packet", tls.totalRecordsSeen)
                    put("summary", tls.toCompactSummary())
                }
                return MagicPacketDecodeResult(
                    isMagicPacket = false,
                    decodeMode = "tls_record",
                    confidence = "high",
                    decodedMap = root,
                    prettyJson = toPrettyJson(root)
                )
            }
        }

        // 2. 6-Byte FF Header Framing (supports single or back-to-back frames in TCP segment)
        val firstFf = parseFfPacket(bytes, 0, allowPartial = true)
        val firstFfCandidate = firstFf?.takeIf {
            it.msgName != null || (it.declaredLength == bytes.size - 6 && it.msgKey != 0)
        }
        val firstFfBodyDecoded = firstFfCandidate?.let { ff ->
            if (ff.body.isEmpty()) {
                BodyDecodeInternal(
                    value = linkedMapOf<String, Any?>("note" to "empty_frame_body"),
                    schema = null,
                    mode = "ff_header_only",
                    confidence = "high"
                )
            } else {
                decodeBody(ff.body, MagicByteCatalog.KEY_SCHEMA_HINTS[ff.msgKey], allowPartialAes = ff.isTruncated)
            }
        }
        val firstFfAccepted = firstFfCandidate != null && firstFfBodyDecoded != null && (
            firstFfCandidate.msgName != null ||
                firstFfCandidate.declaredLength == 0 ||
                (firstFfBodyDecoded.mode != "raw_hex" &&
                    firstFfBodyDecoded.mode != "utf8_text" &&
                    firstFfBodyDecoded.mode != "json")
            )
        if (firstFf != null && firstFfBodyDecoded != null && firstFfAccepted) {
            val bodyDecoded = firstFfBodyDecoded

            // Check trailing concatenated FF frames in the same buffer (allowPartial for final segmented frame)
            val extraFrames = mutableListOf<LinkedHashMap<String, Any?>>()
            var cursor = firstFf.nextOffset
            while (cursor + 6 <= bytes.size && extraFrames.size < 16) {
                val nextFf = parseFfPacket(bytes, cursor, allowPartial = true) ?: break
                val nextHints = MagicByteCatalog.KEY_SCHEMA_HINTS[nextFf.msgKey]
                val nextDecoded = if (nextFf.body.isEmpty()) {
                    BodyDecodeInternal(linkedMapOf<String, Any?>(), null, "ff_header_only", "high")
                } else {
                    decodeBody(nextFf.body, nextHints, allowPartialAes = nextFf.isTruncated)
                }
                extraFrames.add(
                    linkedMapOf<String, Any?>().apply {
                        put("msg_key", "0x%04X".format(Locale.US, nextFf.msgKey))
                        put("msg_name", nextFf.msgName ?: "Unknown")
                        put("declared_len", nextFf.declaredLength)
                        if (nextFf.isTruncated) put("truncated_frame", true)
                        nextDecoded.schema?.let { put("schema", it) }
                        put("body", nextDecoded.value)
                    }
                )
                if (nextFf.nextOffset <= cursor) break
                cursor = nextFf.nextOffset
            }

            val unwrappedCmdId = ((bodyDecoded.value as? Map<*, *>)?.get("cmd") as? Number)?.toInt()
            val unwrappedCmdName = (bodyDecoded.value as? Map<*, *>)?.get("cmd_name") as? String
            val keyHex = "0x%04X".format(Locale.US, firstFf.msgKey)
            val resolvedName = firstFf.msgName ?: unwrappedCmdName ?: "Msg_$keyHex"
            val cat = MagicByteCatalog.categorizeMagic(firstFf.msgKey, resolvedName, unwrappedCmdId, unwrappedCmdName)

            val root = linkedMapOf<String, Any?>().apply {
                packetId?.let { put("packet_id", it) }
                timestamp?.let { put("timestamp", it) }
                put("protocol", protocol)
                if (srcInfo.isNotEmpty()) put("endpoint", "$srcInfo -> $dstInfo")
                put("msg_key", keyHex)
                put("msg_name", resolvedName)
                put("category", cat.label)
                put("declared_len", firstFf.declaredLength)
                put("actual_len", firstFf.body.size)
                if (firstFf.isTruncated) put("truncated_frame", true)
                unwrappedCmdId?.let { put("cmd", it) }
                unwrappedCmdName?.let { put("cmd_name", it) }
                bodyDecoded.schema?.let { put("schema", it) }
                put("decode_mode", bodyDecoded.mode)
                put("confidence", bodyDecoded.confidence)
                put("body", bodyDecoded.value)
                if (extraFrames.isNotEmpty()) {
                    put("trailing_frames", extraFrames)
                } else if (cursor < bytes.size) {
                    put("trailing_hex", toCompactHex(bytes.copyOfRange(cursor, bytes.size), 256))
                }
            }
            return MagicPacketDecodeResult(
                isMagicPacket = true,
                magicKey = firstFf.msgKey,
                magicKeyHex = keyHex,
                magicName = resolvedName,
                magicCategory = cat,
                cmdId = unwrappedCmdId,
                cmdName = unwrappedCmdName,
                schemaName = bodyDecoded.schema,
                decodeMode = bodyDecoded.mode,
                confidence = bodyDecoded.confidence,
                decryptedHex = bodyDecoded.decryptedBytes?.let(::toCompactHex),
                decodedMap = root,
                prettyJson = toPrettyJson(root)
            )
        }

        // 3. UDP / RUDP Key or CMD prefix
        if ((protocol.startsWith("UDP", ignoreCase = true) || protocol == "RAW") && bytes.size >= 2) {
            val k2 = ((bytes[0].toInt() and 0xFF) shl 8) or (bytes[1].toInt() and 0xFF)
            val k1 = bytes[0].toInt() and 0xFF
            val name2 = MagicByteCatalog.MSG_KEY_NAMES[k2]
            if (name2 != null && (bytes.size == 2 || hasDecodableBody(bytes, 2))) {
                val sub = if (bytes.size > 2) bytes.copyOfRange(2, bytes.size) else ByteArray(0)
                val dec = if (sub.isNotEmpty()) decodeBody(sub, MagicByteCatalog.KEY_SCHEMA_HINTS[k2]) else BodyDecodeInternal(linkedMapOf<String, Any?>(), null, "udp_key_only", "medium")
                val cat = MagicByteCatalog.categorizeMagic(k2, name2, null, null)
                val keyHex = "0x%04X".format(Locale.US, k2)
                val root = linkedMapOf<String, Any?>().apply {
                    packetId?.let { put("packet_id", it) }
                    timestamp?.let { put("timestamp", it) }
                    put("protocol", "UDP")
                    if (srcInfo.isNotEmpty()) put("endpoint", "$srcInfo -> $dstInfo")
                    put("msg_key", keyHex)
                    put("msg_name", name2)
                    put("category", cat.label)
                    dec.schema?.let { put("schema", it) }
                    put("decode_mode", dec.mode)
                    put("confidence", dec.confidence)
                    put("body", dec.value)
                }
                return MagicPacketDecodeResult(
                    isMagicPacket = true,
                    magicKey = k2,
                    magicKeyHex = keyHex,
                    magicName = name2,
                    magicCategory = cat,
                    schemaName = dec.schema,
                    decodeMode = dec.mode,
                    confidence = dec.confidence,
                    decryptedHex = dec.decryptedBytes?.let(::toCompactHex),
                    decodedMap = root,
                    prettyJson = toPrettyJson(root)
                )
            }

            val name1 = MagicByteCatalog.MSG_KEY_NAMES[k1]
            if (name1 != null && (bytes.size == 1 || hasDecodableBody(bytes, 1))) {
                val sub = if (bytes.size > 1) bytes.copyOfRange(1, bytes.size) else ByteArray(0)
                val dec = if (sub.isNotEmpty()) decodeBody(sub, MagicByteCatalog.KEY_SCHEMA_HINTS[k1]) else BodyDecodeInternal(linkedMapOf<String, Any?>(), null, "udp_1b_key", "medium")
                val cat = MagicByteCatalog.categorizeMagic(k1, name1, null, null)
                val keyHex = "0x%02X".format(Locale.US, k1)
                val root = linkedMapOf<String, Any?>().apply {
                    packetId?.let { put("packet_id", it) }
                    timestamp?.let { put("timestamp", it) }
                    put("protocol", "UDP")
                    if (srcInfo.isNotEmpty()) put("endpoint", "$srcInfo -> $dstInfo")
                    put("msg_key", keyHex)
                    put("msg_name", name1)
                    put("category", cat.label)
                    dec.schema?.let { put("schema", it) }
                    put("decode_mode", dec.mode)
                    put("confidence", dec.confidence)
                    put("body", dec.value)
                }
                return MagicPacketDecodeResult(
                    isMagicPacket = true,
                    magicKey = k1,
                    magicKeyHex = keyHex,
                    magicName = name1,
                    magicCategory = cat,
                    schemaName = dec.schema,
                    decodeMode = dec.mode,
                    confidence = dec.confidence,
                    decryptedHex = dec.decryptedBytes?.let(::toCompactHex),
                    decodedMap = root,
                    prettyJson = toPrettyJson(root)
                )
            }

            val rudp = detectRudpCommand(bytes)
            if (rudp != null) {
                val dec = decodeBody(rudp.body, null)
                val cat = MagicByteCatalog.categorizeMagic(rudp.cmdId, null, rudp.cmdId, rudp.cmdName)
                val keyHex = "0x%04X".format(Locale.US, rudp.cmdId)
                val root = linkedMapOf<String, Any?>().apply {
                    packetId?.let { put("packet_id", it) }
                    timestamp?.let { put("timestamp", it) }
                    put("protocol", "UDP/RUDP")
                    if (srcInfo.isNotEmpty()) put("endpoint", "$srcInfo -> $dstInfo")
                    put("msg_key", keyHex)
                    put("cmd", rudp.cmdId)
                    put("cmd_name", rudp.cmdName)
                    put("category", cat.label)
                    dec.schema?.let { put("schema", it) }
                    put("decode_mode", dec.mode)
                    put("confidence", dec.confidence)
                    put("body", dec.value)
                }
                return MagicPacketDecodeResult(
                    isMagicPacket = true,
                    magicKey = rudp.cmdId,
                    magicKeyHex = keyHex,
                    magicName = rudp.cmdName,
                    magicCategory = cat,
                    cmdId = rudp.cmdId,
                    cmdName = rudp.cmdName,
                    schemaName = dec.schema,
                    decodeMode = dec.mode,
                    confidence = dec.confidence,
                    decryptedHex = dec.decryptedBytes?.let(::toCompactHex),
                    decodedMap = root,
                    prettyJson = toPrettyJson(root)
                )
            }
        }

        // 4. Generic fallback: gzip/deflate / JSON / AES-128-CBC / Protobuf / ASCII / Hex
        val gunzipped = decompressIfNeeded(bytes, "")
        val generic = decodeGenericPayload(gunzipped, null)
        val bodyMap = generic.value as? Map<*, *>
        val unwrappedCmdId = (bodyMap?.get("cmd") as? Number)?.toInt()
        val unwrappedCmdName = bodyMap?.get("cmd_name") as? String
        val isRecognized = generic.confidence == "high" || generic.confidence == "medium"
        val isGenericMagic = isRecognized &&
            !protocol.equals("TLS", ignoreCase = true) &&
            (unwrappedCmdId != null ||
                (generic.schema != null && generic.schema != "JSON") ||
                generic.mode.startsWith("aes_cbc"))
        val cat = if (isGenericMagic) {
            MagicByteCatalog.categorizeMagic(unwrappedCmdId, generic.schema, unwrappedCmdId, unwrappedCmdName)
        } else null

        val root = linkedMapOf<String, Any?>().apply {
            packetId?.let { put("packet_id", it) }
            timestamp?.let { put("timestamp", it) }
            put("protocol", protocol)
            if (srcInfo.isNotEmpty()) put("endpoint", "$srcInfo -> $dstInfo")
            put("byte_count", bytes.size)
            unwrappedCmdId?.let { put("cmd", it) }
            unwrappedCmdName?.let { put("cmd_name", it) }
            generic.schema?.let { put("schema", it) }
            cat?.let { put("category", it.label) }
            put("decode_mode", generic.mode)
            put("confidence", generic.confidence)
            put("body", generic.value)
        }

        return MagicPacketDecodeResult(
            isMagicPacket = isGenericMagic,
            magicKey = unwrappedCmdId,
            magicKeyHex = unwrappedCmdId?.let { "0x%04X".format(Locale.US, it) },
            magicName = unwrappedCmdName ?: generic.schema,
            magicCategory = cat,
            cmdId = unwrappedCmdId,
            cmdName = unwrappedCmdName,
            schemaName = generic.schema,
            decodeMode = generic.mode,
            confidence = generic.confidence,
            decryptedHex = generic.decryptedBytes?.let(::toCompactHex),
            decodedMap = root,
            prettyJson = toPrettyJson(root)
        )
    }

    private data class BodyDecodeInternal(
        val value: Any?,
        val schema: String?,
        val mode: String,
        val confidence: String,
        val decryptedBytes: ByteArray? = null
    )

    private fun decodeBody(
        body: ByteArray,
        hints: List<String>?,
        allowPartialAes: Boolean = false
    ): BodyDecodeInternal {
        // 1) Try AES-128-CBC decryption (session key if configured, then static key)
        for ((key, iv) in candidateAesPairs()) {
            val aesOut = aesDecryptWith(body, key, iv)
            if (aesOut != null && aesOut.isNotEmpty()) {
                val parsed = interpretPlaintext(aesOut, hints, modePrefix = "aes_cbc", allowLoosePartial = true)
                if (parsed != null) return parsed
            }
        }
        // 1b) If the FF frame was truncated across TCP segments, decrypt full 16B leading blocks with NoPadding
        if (allowPartialAes && body.size >= 16) {
            for ((key, iv) in candidateAesPairs()) {
                val partialOut = aesDecryptPartialWith(body, key, iv)
                if (partialOut != null && partialOut.isNotEmpty()) {
                    val parsed = interpretPlaintext(partialOut, hints, modePrefix = "aes_cbc_partial", allowLoosePartial = true)
                    if (parsed != null) return parsed
                }
            }
        }

        // 2) Try direct Protobuf on raw body
        val rawPb = parseProtobufWire(body)
        if (rawPb != null && isPlausible(rawPb, body.size, allowPartial = true)) {
            val schema = findBestSchema(rawPb.fields, hints, minKnown = if (hints != null) 1 else 2)
            val map = renameAndUnwrap(rawPb.fields, schema)
            return BodyDecodeInternal(
                value = map,
                schema = schema,
                mode = if (schema != null) "protobuf+schema" else "protobuf_raw",
                confidence = if (schema != null || rawPb.remainByteCount == 0) "high" else "medium"
            )
        }

        // 3) Check JSON
        val rawJson = tryParseTextJson(body)
        if (rawJson != null) {
            return BodyDecodeInternal(rawJson, "JSON", "json", "high")
        }

        // 4) Printable UTF-8
        if (isPrintableText(body)) {
            return BodyDecodeInternal(body.toString(Charsets.UTF_8), null, "utf8_text", "medium")
        }

        // 5) Fallback hex
        return BodyDecodeInternal(
            value = linkedMapOf(
                "raw_hex" to toCompactHex(body, 1024),
                "ascii_preview" to MuxDecoderEngine.buildPrintablePreview(body.take(192).toByteArray())
            ),
            schema = null,
            mode = "raw_hex",
            confidence = "low"
        )
    }

    private fun interpretPlaintext(
        plain: ByteArray,
        hints: List<String>?,
        modePrefix: String,
        allowLoosePartial: Boolean
    ): BodyDecodeInternal? {
        val jsonTry = tryParseTextJson(plain)
        if (jsonTry != null) {
            return BodyDecodeInternal(
                value = jsonTry,
                schema = "JSON",
                mode = "$modePrefix+json",
                confidence = "high",
                decryptedBytes = plain
            )
        }
        val pb = parseProtobufWire(plain)
        val pbOk = pb != null && (
            isPlausible(pb, plain.size, allowPartial = true) ||
                (allowLoosePartial && modePrefix.contains("partial") && pb.fields.size >= 2 &&
                    pb.fields.all { it.fn in 1..MAX_PLAUSIBLE_FIELD })
            )
        if (pb != null && pbOk) {
            val schema = findBestSchema(pb.fields, hints, minKnown = if (hints != null) 1 else 2)
            val map = renameAndUnwrap(pb.fields, schema)
            return BodyDecodeInternal(
                value = map,
                schema = schema,
                mode = if (schema != null) "$modePrefix+protobuf+schema" else "$modePrefix+protobuf",
                confidence = if (modePrefix.contains("partial")) "medium" else if (schema != null || pb.remainByteCount == 0) "high" else "medium",
                decryptedBytes = plain
            )
        }
        if (isPrintableText(plain)) {
            return BodyDecodeInternal(
                value = plain.toString(Charsets.UTF_8),
                schema = null,
                mode = "$modePrefix+text",
                confidence = "medium",
                decryptedBytes = plain
            )
        }
        return null
    }

    private fun decodeGenericPayload(data: ByteArray, hints: List<String>?): BodyDecodeInternal {
        if (data.isEmpty()) return BodyDecodeInternal("", null, "empty", "none")
        val jsonTry = tryParseTextJson(data)
        if (jsonTry != null) {
            return BodyDecodeInternal(jsonTry, "JSON", "json", "high")
        }
        return decodeBody(data, hints)
    }

    private fun peekProtoReqCmd(body: ByteArray): Pair<Int, String>? {
        val aesHit = aesDecryptFirstPlausible(body, allowPartial = true)
        if (aesHit != null) {
            val pb = aesHit.second
            val schema = findBestSchema(pb.fields, null, minKnown = 2)
            return unwrapProtoReqCmd(schema, pb.fields)
        }
        val pb = parseProtobufWire(body) ?: return null
        if (!isPlausible(pb, body.size, allowPartial = true)) return null
        val schema = findBestSchema(pb.fields, null, minKnown = 2)
        return unwrapProtoReqCmd(schema, pb.fields)
    }

    private fun unwrapProtoReqCmd(schema: String?, fields: List<PbFieldEntry>): Pair<Int, String>? {
        val isProtoReq = schema == "ProtoReq" || (
            schema == null &&
                fields.size == 2 &&
                fields[0].fn == 1 &&
                fields[0].wireType == "varint" &&
                fields[1].fn == 2 &&
                fields[1].raw != null
            )
        if (!isProtoReq) return null
        val cmdId = (fields.firstOrNull { it.fn == 1 }?.value as? Number)?.toInt() ?: return null
        val cmdName = MagicByteCatalog.CMD_NAMES[cmdId]
            ?: MagicByteCatalog.LEGACY_RUDP_CMD_NAMES[cmdId]
            ?: MagicByteCatalog.HTTP_API_BY_ID[cmdId]
            ?: "CMD_$cmdId"
        return cmdId to cmdName
    }

    private fun renameAndUnwrap(fields: List<PbFieldEntry>, schema: String?): LinkedHashMap<String, Any?> {
        val cmdInfo = unwrapProtoReqCmd(schema, fields)
        if (cmdInfo != null) {
            val innerRaw = fields.firstOrNull { it.fn == 2 }?.raw ?: ByteArray(0)
            val decrypted = aesDecryptFirstPlausible(innerRaw, allowPartial = true)?.first
                ?: aesDecryptAny(innerRaw)
                ?: innerRaw
            val innerPb = parseProtobufWire(decrypted)
            val innerSchema = if (innerPb != null && isPlausible(innerPb, decrypted.size, allowPartial = true)) {
                findBestSchema(innerPb.fields, null, minKnown = 2)
            } else null
            val innerData: Any? = if (innerPb != null) {
                renameFields(innerPb.fields, innerSchema)
            } else {
                toCompactHex(decrypted, 256)
            }
            return linkedMapOf<String, Any?>(
                "cmd" to cmdInfo.first,
                "cmd_name" to cmdInfo.second,
                "inner_schema" to innerSchema,
                "data" to innerData
            )
        }
        return renameFields(fields, schema)
    }

    private fun renameFields(fields: List<PbFieldEntry>, schemaName: String?): LinkedHashMap<String, Any?> {
        val out = LinkedHashMap<String, Any?>()
        val msgDef = schemaName?.let { FfProtoSchema.MESSAGES[it] }

        for (entry in fields) {
            val fdef = msgDef?.get(entry.fn)
            if (fdef != null) {
                val isPackedCandidate = fdef.isRepeated &&
                    entry.wireType in LENGTH_DELIM_TYPES &&
                    (fdef.type in FfProtoSchema.PACKED_VARINT_TYPES ||
                        fdef.type in FfProtoSchema.PACKED_FIXED32_TYPES ||
                        fdef.type in FfProtoSchema.PACKED_FIXED64_TYPES) &&
                    entry.raw != null && entry.raw.isNotEmpty()

                if (isPackedCandidate) {
                    val unpacked = unpackPackedField(entry.raw!!, fdef)
                    @Suppress("UNCHECKED_CAST")
                    val existing = out[fdef.name] as? MutableList<Any?> ?: mutableListOf<Any?>().also {
                        out[fdef.name] = it
                    }
                    existing.addAll(unpacked)
                } else {
                    val converted = convertEntryValue(entry, fdef)
                    if (fdef.isRepeated) {
                        @Suppress("UNCHECKED_CAST")
                        val existing = out[fdef.name] as? MutableList<Any?> ?: mutableListOf<Any?>().also {
                            out[fdef.name] = it
                        }
                        existing.add(converted)
                    } else {
                        val existing = out[fdef.name]
                        if (existing == null) {
                            out[fdef.name] = converted
                        } else if (existing is MutableList<*>) {
                            @Suppress("UNCHECKED_CAST")
                            (existing as MutableList<Any?>).add(converted)
                        } else {
                            out[fdef.name] = mutableListOf(existing, converted)
                        }
                    }
                }
            } else {
                val key = "unknown_f${entry.fn}"
                val value = if (entry.nested != null) {
                    renameFields(entry.nested, null)
                } else {
                    entry.value
                }
                val existing = out[key]
                if (existing == null) {
                    out[key] = value
                } else if (existing is MutableList<*>) {
                    @Suppress("UNCHECKED_CAST")
                    (existing as MutableList<Any?>).add(value)
                } else {
                    out[key] = mutableListOf(existing, value)
                }
            }
        }
        return out
    }

    private fun convertEntryValue(entry: PbFieldEntry, fdef: ProtoFieldDef): Any? {
        if (fdef.type == 11 && entry.nested != null) {
            val childSchema = fdef.typeName.takeIf { it in FfProtoSchema.MESSAGES }
            return renameFields(entry.nested, childSchema)
        }
        return when (fdef.type) {
            8 -> ((entry.value as? Number)?.toLong() ?: 0L) != 0L // bool
            17 -> { // sint32
                val n = (entry.value as? Number)?.toInt() ?: 0
                (n ushr 1) xor -(n and 1)
            }
            18 -> { // sint64
                val n = (entry.value as? Number)?.toLong() ?: 0L
                (n ushr 1) xor -(n and 1L)
            }
            14 -> { // enum
                val n = (entry.value as? Number)?.toInt() ?: 0
                val enumMap = FfProtoSchema.ENUMS[fdef.typeName]
                    ?: FfProtoSchema.ENUMS[fdef.typeName.substringAfterLast('.')]
                val label = enumMap?.get(n)
                if (label != null) "$label ($n)" else n
            }
            2 -> { // float
                val raw = entry.raw
                if (raw != null && raw.size == 4) {
                    val f = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN).float
                    if (f.isFinite()) roundFloat(f) else entry.value
                } else entry.value
            }
            1 -> { // double
                val raw = entry.raw
                if (raw != null && raw.size == 8) {
                    val d = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN).double
                    if (d.isFinite()) d else entry.value
                } else entry.value
            }
            15 -> { // sfixed32
                val raw = entry.raw
                if (raw != null && raw.size == 4) {
                    ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN).int
                } else entry.value
            }
            7 -> { // fixed32
                val raw = entry.raw
                if (raw != null && raw.size == 4) {
                    ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN).int.toLong() and 0xFFFFFFFFL
                } else entry.value
            }
            16 -> { // sfixed64
                val raw = entry.raw
                if (raw != null && raw.size == 8) {
                    ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN).long
                } else entry.value
            }
            else -> entry.value
        }
    }

    private fun unpackPackedField(raw: ByteArray, fdef: ProtoFieldDef): List<Any?> {
        val out = mutableListOf<Any?>()
        if (fdef.type in FfProtoSchema.PACKED_VARINT_TYPES) {
            var pos = 0
            while (pos < raw.size) {
                val (v, next) = readVarint(raw, pos) ?: break
                pos = next
                val fakeEntry = PbFieldEntry(fdef.name.hashCode(), "varint", v)
                out.add(convertEntryValue(fakeEntry, fdef))
            }
        } else if (fdef.type in FfProtoSchema.PACKED_FIXED32_TYPES) {
            var pos = 0
            while (pos + 4 <= raw.size) {
                val slice = raw.copyOfRange(pos, pos + 4)
                val fakeEntry = PbFieldEntry(fdef.name.hashCode(), "fixed32", 0, slice)
                out.add(convertEntryValue(fakeEntry, fdef))
                pos += 4
            }
        } else if (fdef.type in FfProtoSchema.PACKED_FIXED64_TYPES) {
            var pos = 0
            while (pos + 8 <= raw.size) {
                val slice = raw.copyOfRange(pos, pos + 8)
                val fakeEntry = PbFieldEntry(fdef.name.hashCode(), "fixed64", 0L, slice)
                out.add(convertEntryValue(fakeEntry, fdef))
                pos += 8
            }
        }
        return if (out.isNotEmpty()) out else listOf(toCompactHex(raw, 128))
    }

    fun parseProtobufWire(data: ByteArray, depth: Int = 0): PbParseResult? {
        if (data.isEmpty() || depth > MAX_PB_DEPTH) return null
        val fields = mutableListOf<PbFieldEntry>()
        var pos = 0
        var stoppedEarly = false

        while (pos < data.size) {
            val tagPair = readVarint(data, pos)
            if (tagPair == null) {
                stoppedEarly = true
                break
            }
            val (tag, afterTag) = tagPair
            if (tag <= 0L) {
                stoppedEarly = true
                break
            }
            val fn = (tag ushr 3).toInt()
            val wt = (tag and 0x07L).toInt()
            if (fn <= 0) {
                stoppedEarly = true
                break
            }

            when (wt) {
                0 -> {
                    val vPair = readVarint(data, afterTag)
                    if (vPair == null) {
                        stoppedEarly = true
                        break
                    }
                    fields.add(PbFieldEntry(fn, "varint", vPair.first))
                    pos = vPair.second
                }
                1 -> {
                    if (afterTag + 8 > data.size) {
                        stoppedEarly = true
                        break
                    }
                    val slice = data.copyOfRange(afterTag, afterTag + 8)
                    val v = ByteBuffer.wrap(slice).order(ByteOrder.LITTLE_ENDIAN).long
                    fields.add(PbFieldEntry(fn, "fixed64", v, slice))
                    pos = afterTag + 8
                }
                5 -> {
                    if (afterTag + 4 > data.size) {
                        stoppedEarly = true
                        break
                    }
                    val slice = data.copyOfRange(afterTag, afterTag + 4)
                    val v = ByteBuffer.wrap(slice).order(ByteOrder.LITTLE_ENDIAN).int.toLong() and 0xFFFFFFFFL
                    fields.add(PbFieldEntry(fn, "fixed32", v, slice))
                    pos = afterTag + 4
                }
                2 -> {
                    val lenPair = readVarint(data, afterTag)
                    if (lenPair == null) {
                        stoppedEarly = true
                        break
                    }
                    val lenLong = lenPair.first
                    val start = lenPair.second
                    if (lenLong < 0L || lenLong > (data.size - start).toLong()) {
                        stoppedEarly = true
                        break
                    }
                    val len = lenLong.toInt()
                    val slice = data.copyOfRange(start, start + len)
                    pos = start + len

                    if (slice.isEmpty()) {
                        fields.add(PbFieldEntry(fn, "string", "", slice))
                    } else if (looksLikeWordlikeString(slice)) {
                        fields.add(PbFieldEntry(fn, "string", slice.toString(Charsets.UTF_8), slice))
                    } else {
                        val nested = tryNestedProtobuf(slice, depth + 1)
                        if (nested != null) {
                            fields.add(PbFieldEntry(fn, "length_delimited", null, slice, nested.fields))
                        } else if (isPrintableText(slice)) {
                            fields.add(PbFieldEntry(fn, "string", slice.toString(Charsets.UTF_8), slice))
                        } else {
                            fields.add(PbFieldEntry(fn, "bytes", toCompactHex(slice, 256), slice))
                        }
                    }
                }
                else -> {
                    stoppedEarly = true
                    break
                }
            }
            if (stoppedEarly) break
        }

        if (fields.isEmpty()) return null
        val remainBytes = (data.size - pos).coerceAtLeast(0)
        val remainHex = if (remainBytes > 0) {
            toCompactHex(data.copyOfRange(pos, data.size), 128)
        } else null
        return PbParseResult(fields, remainHex, remainBytes)
    }

    private fun tryNestedProtobuf(slice: ByteArray, depth: Int): PbParseResult? {
        if (slice.size < 2 || depth > MAX_PB_DEPTH) return null
        val parsed = parseProtobufWire(slice, depth) ?: return null
        return if (isPlausible(parsed, slice.size, allowPartial = false)) parsed else null
    }

    fun isPlausible(parsed: PbParseResult, bodyLen: Int, allowPartial: Boolean): Boolean {
        if (parsed.fields.isEmpty()) return false
        if (parsed.fields.any { it.fn <= 0 || it.fn > MAX_PLAUSIBLE_FIELD }) return false
        if (parsed.remainByteCount == 0) return true
        if (!allowPartial || bodyLen <= 0) return false
        val consumedRatio = (bodyLen - parsed.remainByteCount).toDouble() / bodyLen.toDouble()
        return consumedRatio >= 0.8
    }

    private data class SchemaScore(val known: Int, val unknown: Int, val mismatch: Int)

    private fun scoreSchema(fields: List<PbFieldEntry>, msgName: String, depth: Int = 0): SchemaScore {
        val msgDef = FfProtoSchema.MESSAGES[msgName] ?: return SchemaScore(0, fields.size, 0)
        var known = 0
        var unknown = 0
        var mismatch = 0

        for (entry in fields) {
            val fdef = msgDef[entry.fn]
            if (fdef == null) {
                unknown++
                continue
            }
            val compatTypes = FfProtoSchema.WT_COMPAT[entry.wireType]
            val packedOk = fdef.isRepeated &&
                entry.wireType in LENGTH_DELIM_TYPES &&
                (fdef.type in FfProtoSchema.PACKED_VARINT_TYPES ||
                    fdef.type in FfProtoSchema.PACKED_FIXED32_TYPES ||
                    fdef.type in FfProtoSchema.PACKED_FIXED64_TYPES)

            val wtOk = packedOk || (compatTypes != null && fdef.type in compatTypes)
            if (!wtOk) {
                mismatch++
                continue
            }
            known++
            if (fdef.type == 11 && fdef.typeName.isNotEmpty() && entry.nested != null && depth < 6) {
                val sub = scoreSchema(entry.nested, fdef.typeName, depth + 1)
                known += sub.known
                unknown += sub.unknown
                mismatch += sub.mismatch
            }
        }
        return SchemaScore(known, unknown, mismatch)
    }

    fun findBestSchema(
        fields: List<PbFieldEntry>,
        candidates: List<String>?,
        minKnown: Int = 2
    ): String? {
        if (!candidates.isNullOrEmpty()) {
            val hinted = findBestSchemaInPool(fields, candidates, minKnown)
            if (hinted != null) return hinted
            // Fall back to full catalog when hint list did not match (e.g. rotated/unknown version schema)
            return findBestSchemaInPool(fields, FfProtoSchema.MESSAGES.keys, minKnown.coerceAtLeast(2))
        }
        return findBestSchemaInPool(fields, FfProtoSchema.MESSAGES.keys, minKnown)
    }

    private fun findBestSchemaInPool(
        fields: List<PbFieldEntry>,
        pool: Collection<String>,
        minKnown: Int
    ): String? {
        var bestName: String? = null
        var bestKnown = -1
        var bestNegUnknown = Int.MIN_VALUE
        var bestIsTopLevel = false

        for (name in pool) {
            val s = scoreSchema(fields, name)
            val total = s.known + s.unknown
            if (s.known < minKnown || s.mismatch > 0 || s.unknown > s.known || total == 0) continue
            if (s.known.toDouble() / total.toDouble() < 0.6) continue

            val isTop = name in MagicByteCatalog.TOP_LEVEL_SCHEMAS
            val negUnknown = -s.unknown
            val better = when {
                s.known > bestKnown -> true
                s.known == bestKnown && negUnknown > bestNegUnknown -> true
                s.known == bestKnown && negUnknown == bestNegUnknown && isTop && !bestIsTopLevel -> true
                else -> false
            }
            if (better) {
                bestName = name
                bestKnown = s.known
                bestNegUnknown = negUnknown
                bestIsTopLevel = isTop
            }
        }
        return bestName
    }

    private fun readVarint(data: ByteArray, startPos: Int): Pair<Long, Int>? {
        var result = 0L
        var shift = 0
        var pos = startPos
        while (pos < data.size) {
            val b = data[pos].toInt() and 0xFF
            pos++
            result = result or ((b and 0x7F).toLong() shl shift)
            if ((b and 0x80) == 0) return result to pos
            shift += 7
            if (shift > 63) return null
        }
        return null
    }

    private data class RudpDetection(
        val offset: Int,
        val cmdId: Int,
        val cmdName: String,
        val body: ByteArray
    )

    private fun detectRudpCommand(payload: ByteArray): RudpDetection? {
        if (payload.size < 4) return null
        val cands = listOf(
            0 to (((payload[0].toInt() and 0xFF) shl 8) or (payload[1].toInt() and 0xFF)),
            0 to (((payload[1].toInt() and 0xFF) shl 8) or (payload[0].toInt() and 0xFF)),
            1 to (((payload[1].toInt() and 0xFF) shl 8) or (payload[2].toInt() and 0xFF))
        )
        for ((off, cid) in cands) {
            val name = MagicByteCatalog.CMD_NAMES[cid] ?: continue
            if (cid < 100 || off + 2 >= payload.size) continue
            val sub = payload.copyOfRange(off + 2, payload.size)
            val pb = parseProtobufWire(sub)
            if (pb != null && isPlausible(pb, sub.size, allowPartial = true)) {
                return RudpDetection(off, cid, name, sub)
            }
            if (aesDecryptFirstPlausible(sub, allowPartial = true) != null) {
                return RudpDetection(off, cid, name, sub)
            }
        }
        return null
    }

    private fun hasDecodableBody(payload: ByteArray, headerLen: Int): Boolean {
        if (payload.size <= headerLen) return false
        val sub = payload.copyOfRange(headerLen, payload.size)
        if (aesDecryptFirstPlausible(sub, allowPartial = true) != null) return true
        val pb = parseProtobufWire(sub)
        return pb != null && isPlausible(pb, sub.size, allowPartial = false)
    }

    private data class ParsedHttp(
        val method: String,
        val path: String,
        val headers: LinkedHashMap<String, String>,
        val body: ByteArray,
        val apiId: Int?,
        val apiName: String?,
        val isResponse: Boolean = false,
        val statusCode: Int? = null,
        val statusText: String = ""
    )

    private fun parseHttpInfo(payload: ByteArray): ParsedHttp? {
        if (payload.size < 8) return null
        val prefix = String(payload, 0, payload.size.coerceAtMost(16), Charsets.US_ASCII)
        val isHttpStart = prefix.startsWith("GET ") ||
            prefix.startsWith("POST ") ||
            prefix.startsWith("PUT ") ||
            prefix.startsWith("DELETE ") ||
            prefix.startsWith("HEAD ") ||
            prefix.startsWith("PATCH ") ||
            prefix.startsWith("OPTIONS ") ||
            prefix.startsWith("HTTP/")
        if (!isHttpStart) return null

        val crlfSplit = indexOfBytes(payload, byteArrayOf(13, 10, 13, 10))
        val lfSplit = if (crlfSplit < 0) indexOfBytes(payload, byteArrayOf(10, 10)) else -1
        val headerEnd = when {
            crlfSplit >= 0 -> crlfSplit
            lfSplit >= 0 -> lfSplit
            else -> payload.size
        }
        val bodyStart = when {
            crlfSplit >= 0 -> crlfSplit + 4
            lfSplit >= 0 -> lfSplit + 2
            else -> payload.size
        }

        val headerText = String(payload, 0, headerEnd, Charsets.UTF_8)
        val lines = headerText.split(LINE_SPLIT_REGEX).filter { it.isNotBlank() }
        if (lines.isEmpty()) return null

        val firstLine = lines.first().trim()
        val firstParts = firstLine.split(WS_SPLIT_REGEX, limit = 3)
        val method = firstParts.getOrNull(0)?.uppercase(Locale.US) ?: "HTTP"
        val isResponse = method.startsWith("HTTP/")
        val statusCode = if (isResponse) firstParts.getOrNull(1)?.toIntOrNull() else null
        val statusText = if (isResponse) firstParts.getOrNull(2).orEmpty() else ""
        val path = if (isResponse) "" else (firstParts.getOrNull(1) ?: "/")

        val headers = LinkedHashMap<String, String>()
        for (line in lines.drop(1)) {
            val colon = line.indexOf(':')
            if (colon > 0) {
                headers[line.substring(0, colon).trim()] = line.substring(colon + 1).trim()
            }
        }

        val body = if (bodyStart < payload.size) payload.copyOfRange(bodyStart, payload.size) else ByteArray(0)
        val apiMatch = if (!isResponse) {
            val cleanPath = path.substringBefore('?').trimEnd('/')
            val tail = cleanPath.substringAfterLast('/').lowercase(Locale.US)
            MagicByteCatalog.HTTP_API_LOOKUP[tail]
                ?: tail.toIntOrNull()?.let { id -> MagicByteCatalog.HTTP_API_BY_ID[id]?.let { name -> id to name } }
        } else null

        return ParsedHttp(
            method = method,
            path = path,
            headers = headers,
            body = body,
            apiId = apiMatch?.first,
            apiName = apiMatch?.second,
            isResponse = isResponse,
            statusCode = statusCode,
            statusText = statusText
        )
    }

    private fun indexOfBytes(haystack: ByteArray, needle: ByteArray): Int {
        outer@ for (i in 0..(haystack.size - needle.size)) {
            for (j in needle.indices) {
                if (haystack[i + j] != needle[j]) continue@outer
            }
            return i
        }
        return -1
    }

    private fun dechunkHttpBody(data: ByteArray): ByteArray {
        if (data.isEmpty()) return data
        val out = ByteArrayOutputStream(data.size)
        var pos = 0
        while (pos < data.size && out.size() < MAX_DECOMPRESS_BYTES) {
            val lineEnd = indexOfBytesFrom(data, pos, 13, 10)
            if (lineEnd < 0) break
            val sizeStr = String(data, pos, lineEnd - pos, Charsets.ISO_8859_1).substringBefore(';').trim()
            val chunkSize = sizeStr.toIntOrNull(16) ?: return data
            pos = lineEnd + 2
            if (chunkSize == 0) break
            val avail = (data.size - pos).coerceAtMost(chunkSize).coerceAtMost(MAX_DECOMPRESS_BYTES - out.size())
            if (avail > 0) out.write(data, pos, avail)
            if (pos + chunkSize > data.size) break
            pos += chunkSize
            if (pos + 1 < data.size && data[pos] == 13.toByte() && data[pos + 1] == 10.toByte()) pos += 2
        }
        return if (out.size() > 0) out.toByteArray() else data
    }

    private fun indexOfBytesFrom(buf: ByteArray, start: Int, b0: Byte, b1: Byte): Int {
        for (i in start until buf.size - 1) {
            if (buf[i] == b0 && buf[i + 1] == b1) return i
        }
        return -1
    }

    private fun decompressIfNeeded(data: ByteArray, contentEncoding: String): ByteArray {
        if (data.size < 2) return data
        val enc = contentEncoding.lowercase(Locale.US)
        val b0 = data[0].toInt() and 0xFF
        val b1 = data[1].toInt() and 0xFF
        val isGzipMagic = b0 == 0x1F && b1 == 0x8B
        val isZlibMagic = b0 == 0x78 && (b1 == 0x01 || b1 == 0x5E || b1 == 0x9C || b1 == 0xDA)

        if (isGzipMagic || enc.contains("gzip")) {
            val res = runCatching {
                GZIPInputStream(ByteArrayInputStream(data)).use { readCapped(it, MAX_DECOMPRESS_BYTES) }
            }.getOrNull()
            if (res != null && res.isNotEmpty()) return res
        }
        if (isZlibMagic || enc.contains("deflate")) {
            inflateCapped(data, nowrap = false, MAX_DECOMPRESS_BYTES)?.let { if (it.isNotEmpty()) return it }
            if (enc.contains("deflate")) {
                inflateCapped(data, nowrap = true, MAX_DECOMPRESS_BYTES)?.let { if (it.isNotEmpty()) return it }
            }
        }
        return data
    }

    private fun readCapped(input: InputStream, maxBytes: Int): ByteArray {
        val out = ByteArrayOutputStream(minOf(maxBytes, 16 * 1024))
        val buf = ByteArray(8192)
        var total = 0
        while (total < maxBytes) {
            val n = input.read(buf, 0, minOf(buf.size, maxBytes - total))
            if (n <= 0) break
            out.write(buf, 0, n)
            total += n
        }
        return out.toByteArray()
    }

    private fun inflateCapped(data: ByteArray, nowrap: Boolean, maxBytes: Int): ByteArray? {
        val inflater = Inflater(nowrap)
        return try {
            inflater.setInput(data)
            val out = ByteArrayOutputStream(minOf(maxBytes, data.size * 2))
            val buf = ByteArray(4096)
            while (!inflater.finished() && out.size() < maxBytes) {
                val n = inflater.inflate(buf, 0, minOf(buf.size, maxBytes - out.size()))
                if (n == 0) {
                    if (inflater.needsInput() || inflater.needsDictionary()) break
                } else {
                    out.write(buf, 0, n)
                }
            }
            out.toByteArray().takeIf { it.isNotEmpty() }
        } catch (_: Throwable) {
            null
        } finally {
            inflater.end()
        }
    }

    private fun tryParseFormUrlEncoded(data: ByteArray): LinkedHashMap<String, Any?>? {
        if (data.isEmpty() || data.size > 128 * 1024) return null
        val text = runCatching { data.toString(Charsets.UTF_8).trim() }.getOrNull() ?: return null
        if (!text.contains('=')) return null
        val map = LinkedHashMap<String, Any?>()
        for (pair in text.split('&')) {
            if (pair.isEmpty()) continue
            val eq = pair.indexOf('=')
            if (eq <= 0) continue
            val k = runCatching { URLDecoder.decode(pair.substring(0, eq), "UTF-8") }.getOrDefault(pair.substring(0, eq))
            val v = runCatching { URLDecoder.decode(pair.substring(eq + 1), "UTF-8") }.getOrDefault(pair.substring(eq + 1))
            map[k] = v
        }
        return map.takeIf { it.isNotEmpty() }
    }

    private fun isLikelyTlsRecord(payload: ByteArray): Boolean {
        if (payload.size < 5) return false
        val recType = payload[0].toInt() and 0xFF
        val verMajor = payload[1].toInt() and 0xFF
        val verMinor = payload[2].toInt() and 0xFF
        return recType in 0x14..0x17 && verMajor == 0x03 && verMinor in 0x00..0x04
    }

    private fun looksLikeWordlikeString(slice: ByteArray): Boolean {
        if (!isPrintableText(slice)) return false
        val text = slice.toString(Charsets.UTF_8)
        val trimmed = text.trim()
        if (trimmed.startsWith("{") && trimmed.endsWith("}")) return true
        if (trimmed.startsWith("[") && trimmed.endsWith("]")) return true
        val safeChars = text.count {
            it.isLetterOrDigit() || it in " _-./:@=+,!?()[]{}'\";&#%"
        }
        return safeChars.toDouble() / text.length.toDouble() >= 0.90
    }

    private fun isPrintableText(slice: ByteArray): Boolean {
        if (slice.isEmpty()) return false
        val s = try {
            slice.toString(Charsets.UTF_8)
        } catch (_: Throwable) {
            return false
        }
        if (s.contains('\uFFFD')) return false
        var printable = 0
        for (ch in s) {
            val code = ch.code
            if (code < 0x20 && ch != '\t' && ch != '\n' && ch != '\r') return false
            if (code in 0x20..0x7E || ch == '\t' || ch == '\n' || ch == '\r' || code >= 0xA0) {
                printable++
            }
        }
        return printable.toDouble() / s.length.toDouble() >= 0.85
    }

    private fun tryParseTextJson(bytes: ByteArray): Any? {
        if (bytes.isEmpty()) return null
        val text = try {
            bytes.toString(Charsets.UTF_8).trim()
        } catch (_: Throwable) {
            return null
        }
        if (!(text.startsWith("{") && text.endsWith("}")) && !(text.startsWith("[") && text.endsWith("]"))) {
            return null
        }
        return try {
            JsonParser(text).parseRoot()
        } catch (_: Throwable) {
            null
        }
    }

    private fun roundFloat(f: Float): Double {
        return Math.round(f.toDouble() * 10000.0) / 10000.0
    }

    fun toCompactHex(bytes: ByteArray, maxBytes: Int = bytes.size): String {
        val count = bytes.size.coerceAtMost(maxBytes)
        val sb = StringBuilder(count * 2 + 12)
        for (i in 0 until count) {
            sb.append("%02x".format(Locale.US, bytes[i]))
        }
        if (bytes.size > maxBytes) {
            sb.append("...(+").append(bytes.size - maxBytes).append("B)")
        }
        return sb.toString()
    }

    fun toPrettyJson(value: Any?, indentLevel: Int = 0): String {
        val sb = StringBuilder()
        appendJson(sb, value, indentLevel)
        return sb.toString()
    }

    private fun appendJson(sb: StringBuilder, value: Any?, indent: Int) {
        when (value) {
            null -> sb.append("null")
            is Boolean -> sb.append(if (value) "true" else "false")
            is Number -> sb.append(value.toString())
            is String -> appendJsonString(sb, value)
            is Map<*, *> -> {
                if (value.isEmpty()) {
                    sb.append("{}")
                    return
                }
                sb.append("{\n")
                val entries = value.entries.toList()
                entries.forEachIndexed { idx, (k, v) ->
                    repeat(indent + 2) { sb.append(' ') }
                    appendJsonString(sb, k?.toString() ?: "null")
                    sb.append(": ")
                    appendJson(sb, v, indent + 2)
                    if (idx < entries.lastIndex) sb.append(',')
                    sb.append('\n')
                }
                repeat(indent) { sb.append(' ') }
                sb.append('}')
            }
            is Iterable<*> -> {
                val items = value.toList()
                if (items.isEmpty()) {
                    sb.append("[]")
                    return
                }
                sb.append("[\n")
                items.forEachIndexed { idx, item ->
                    repeat(indent + 2) { sb.append(' ') }
                    appendJson(sb, item, indent + 2)
                    if (idx < items.lastIndex) sb.append(',')
                    sb.append('\n')
                }
                repeat(indent) { sb.append(' ') }
                sb.append(']')
            }
            is ByteArray -> appendJsonString(sb, toCompactHex(value, 256))
            else -> appendJsonString(sb, value.toString())
        }
    }

    private fun appendJsonString(sb: StringBuilder, text: String) {
        sb.append('"')
        for (ch in text) {
            when (ch) {
                '"' -> sb.append("\\\"")
                '\\' -> sb.append("\\\\")
                '\b' -> sb.append("\\b")
                '\u000C' -> sb.append("\\f")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                else -> if (ch.code < 0x20) {
                    sb.append("\\u%04x".format(Locale.US, ch.code))
                } else {
                    sb.append(ch)
                }
            }
        }
        sb.append('"')
    }

    /**
     * Minimal pure-Kotlin recursive descent JSON parser preserving key order for pretty formatting.
     */
    private class JsonParser(private val src: String) {
        private var idx = 0
        private var depth = 0

        fun parseRoot(): Any? {
            skipWs()
            val v = parseValue()
            skipWs()
            if (idx != src.length) throw IllegalArgumentException("Trailing JSON")
            return v
        }

        private fun parseValue(): Any? {
            if (depth > MAX_JSON_DEPTH) throw IllegalArgumentException("JSON nesting depth exceeded")
            skipWs()
            if (idx >= src.length) throw IllegalArgumentException("EOF")
            return when (val c = src[idx]) {
                '{' -> parseObject()
                '[' -> parseArray()
                '"' -> parseString()
                't', 'f' -> parseBoolean()
                'n' -> parseNull()
                '-', in '0'..'9' -> parseNumber()
                else -> throw IllegalArgumentException("Unexpected '$c'")
            }
        }

        private fun parseObject(): LinkedHashMap<String, Any?> {
            depth++
            idx++ // '{'
            val map = LinkedHashMap<String, Any?>()
            skipWs()
            if (idx < src.length && src[idx] == '}') {
                idx++
                depth--
                return map
            }
            while (true) {
                skipWs()
                val key = parseString()
                skipWs()
                if (idx >= src.length || src[idx] != ':') throw IllegalArgumentException("Expected ':'")
                idx++
                val value = parseValue()
                map[key] = value
                skipWs()
                if (idx >= src.length) throw IllegalArgumentException("Unclosed object")
                when (src[idx]) {
                    ',' -> idx++
                    '}' -> {
                        idx++
                        depth--
                        return map
                    }
                    else -> throw IllegalArgumentException("Expected ',' or '}'")
                }
            }
        }

        private fun parseArray(): List<Any?> {
            depth++
            idx++ // '['
            val list = ArrayList<Any?>()
            skipWs()
            if (idx < src.length && src[idx] == ']') {
                idx++
                depth--
                return list
            }
            while (true) {
                list.add(parseValue())
                skipWs()
                if (idx >= src.length) throw IllegalArgumentException("Unclosed array")
                when (src[idx]) {
                    ',' -> idx++
                    ']' -> {
                        idx++
                        depth--
                        return list
                    }
                    else -> throw IllegalArgumentException("Expected ',' or ']'")
                }
            }
        }

        private fun parseString(): String {
            if (idx >= src.length || src[idx] != '"') throw IllegalArgumentException("Expected '\"'")
            idx++
            val sb = StringBuilder()
            while (idx < src.length) {
                val c = src[idx++]
                when (c) {
                    '"' -> return sb.toString()
                    '\\' -> {
                        if (idx >= src.length) throw IllegalArgumentException("Bad escape")
                        when (val esc = src[idx++]) {
                            '"', '\\', '/' -> sb.append(esc)
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                if (idx + 4 > src.length) throw IllegalArgumentException("Bad unicode")
                                val hex = src.substring(idx, idx + 4).toInt(16)
                                sb.append(hex.toChar())
                                idx += 4
                            }
                            else -> sb.append(esc)
                        }
                    }
                    else -> sb.append(c)
                }
            }
            throw IllegalArgumentException("Unclosed string")
        }

        private fun parseBoolean(): Boolean {
            return if (src.startsWith("true", idx)) {
                idx += 4
                true
            } else if (src.startsWith("false", idx)) {
                idx += 5
                false
            } else {
                throw IllegalArgumentException("Bad bool")
            }
        }

        private fun parseNull(): Any? {
            if (src.startsWith("null", idx)) {
                idx += 4
                return null
            }
            throw IllegalArgumentException("Bad null")
        }

        private fun parseNumber(): Number {
            val start = idx
            if (src[idx] == '-') idx++
            var isFloat = false
            while (idx < src.length) {
                val c = src[idx]
                if (c in '0'..'9') {
                    idx++
                } else if (c == '.' || c == 'e' || c == 'E' || c == '+' || c == '-') {
                    if (c == '-' && idx == start) break
                    if ((c == '+' || c == '-') && src.getOrNull(idx - 1)?.lowercaseChar() != 'e') break
                    isFloat = true
                    idx++
                } else {
                    break
                }
            }
            val tok = src.substring(start, idx)
            return if (isFloat) tok.toDouble() else (tok.toLongOrNull() ?: tok.toDouble())
        }

        private fun skipWs() {
            while (idx < src.length && src[idx].isWhitespace()) idx++
        }
    }
}
