package com.example.model

enum class ByteOrderMode(val label: String) {
    BIG_ENDIAN("Big-Endian"),
    LITTLE_ENDIAN("Little-Endian")
}

enum class PreTransformType(val label: String) {
    NONE("None (Raw)"),
    XOR_KEY("XOR Key (Hex)"),
    BASE64_DECODE("Base64 Unwrap"),
    ZLIB_INFLATE("Zlib / Raw Deflate"),
    BITWISE_NOT("Bitwise Invert (~)")
}

enum class FieldType(val label: String, val defaultLength: Int) {
    UINT8("UInt8", 1),
    UINT16("UInt16", 2),
    UINT32("UInt32", 4),
    INT32("Int32", 4),
    FLOAT32("Float32", 4),
    VARINT("Protobuf Varint", 0),
    UTF8_STRING("UTF-8 Text", 16),
    HEX_BYTES("Hex Slice", 8),
    IPV4("IPv4 Addr", 4),
    TIMESTAMP_MS("Timestamp (ms)", 8)
}

data class DecoderFieldRule(
    val id: String,
    val label: String,
    val type: FieldType,
    val offset: Int,
    val length: Int = type.defaultLength
)

data class DecoderProfile(
    val id: String,
    val name: String,
    val description: String,
    val byteOrder: ByteOrderMode = ByteOrderMode.BIG_ENDIAN,
    val preTransform: PreTransformType = PreTransformType.NONE,
    val transformKeyHex: String = "",
    val magicHeaderHex: String = "",
    val muxChannelOffset: Int = 0,
    val muxChannelLength: Int = 2,
    val payloadLengthOffset: Int = 2,
    val payloadLengthSize: Int = 2,
    val headerSize: Int = 4,
    val fields: List<DecoderFieldRule> = emptyList(),
    val isBuiltIn: Boolean = false
)

data class DecodedFieldResult(
    val label: String,
    val type: FieldType,
    val offset: Int,
    val byteCount: Int,
    val formattedValue: String,
    val rawHex: String
)

data class MuxDecodeOutput(
    val profileName: String,
    val transformApplied: String,
    val magicMatched: Boolean?,
    val muxChannelId: Long?,
    val declaredPayloadLength: Int?,
    val transformedByteCount: Int,
    val transformedBytes: ByteArray,
    val decodedFields: List<DecodedFieldResult>,
    val utf8Preview: String,
    val errorNote: String? = null
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is MuxDecodeOutput) return false
        return profileName == other.profileName &&
            transformedBytes.contentEquals(other.transformedBytes) &&
            decodedFields == other.decodedFields
    }

    override fun hashCode(): Int {
        var result = profileName.hashCode()
        result = 31 * result + transformedBytes.contentHashCode()
        result = 31 * result + decodedFields.hashCode()
        return result
    }
}
