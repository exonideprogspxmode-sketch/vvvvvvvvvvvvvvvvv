package com.example.core

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.zip.Deflater
import java.util.zip.Inflater
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

enum class TgcxPayloadType(val code: Byte) {
    MODULE_CONFIG(0x01),
    SESSION_ARCHIVE(0x02),
    DECODER_BUNDLE(0x03);

    companion object {
        fun fromCode(code: Byte): TgcxPayloadType? = entries.firstOrNull { it.code == code }
    }
}

data class TgcxDecodedContainer(
    val success: Boolean,
    val payloadType: TgcxPayloadType? = null,
    val usesCustomPassphrase: Boolean = false,
    val createdAtMs: Long = 0L,
    val sha256Hex: String = "",
    val jsonText: String = "",
    val error: String? = null
)

/**
 * Proprietary Targs Code encrypted binary container (.tgcx).
 *
 * Binary Layout (Version 1):
 * - Bytes  0..3  (4B): Magic bytes "TGCX" (0x54, 0x47, 0x43, 0x58)
 * - Bytes  4..7  (4B): Format sub-signature (0xA7, 0x52, 0x4F, 0x4F)
 * - Byte   8     (1B): Format version (1)
 * - Byte   9     (1B): Payload type enum code
 * - Byte   10    (1B): Flags (bit0=deflate, bit1=custom passphrase, bit2=nibble/sha256 obfuscation)
 * - Byte   11    (1B): PBKDF2 iterations in thousands (e.g., 60 => 60,000 rounds)
 * - Bytes 12..15 (4B): Creation epoch seconds (uint32 big-endian)
 * - Bytes 16..31 (16B): Random cryptographic salt
 * - Bytes 32..43 (12B): Random AES-GCM nonce/IV
 * - Bytes 44..N-33: Obfuscated AES-256-GCM ciphertext (with 44B header as AAD)
 * - Bytes N-32..N-1 (32B): HMAC-SHA256 over bytes [0..N-33] using derived 256-bit MAC key
 */
object TgcxBinaryCodec {

    const val VERSION: Byte = 1
    const val HEADER_SIZE: Int = 44
    private const val HMAC_SIZE: Int = 32

    private val MAGIC = byteArrayOf(0x54, 0x47, 0x43, 0x58) // "TGCX"
    private val SUB_SIG = byteArrayOf(0xA7.toByte(), 0x52, 0x4F, 0x4F)

    private const val FLAG_DEFLATE: Int = 0x01
    private const val FLAG_CUSTOM_PASS: Int = 0x02
    private const val FLAG_OBFUSCATED: Int = 0x04

    private const val INTERNAL_ENVELOPE_KEY = "TARGS-CODEX-PROPRIETARY-TGCX-ENVELOPE-V1"

    fun encode(
        jsonPayload: String,
        payloadType: TgcxPayloadType,
        passphrase: String? = null,
        kdfKiloIterations: Int = 60,
        createdAtMs: Long = System.currentTimeMillis()
    ): ByteArray {
        val cleanPass = passphrase?.takeIf { it.isNotBlank() }
        val usesCustomPass = cleanPass != null
        val kdfK = kdfKiloIterations.coerceIn(1, 255)
        val compressed = deflateUtf8(jsonPayload.toByteArray(Charsets.UTF_8))

        val rng = SecureRandom()
        val salt = ByteArray(16).also { rng.nextBytes(it) }
        val iv = ByteArray(12).also { rng.nextBytes(it) }
        val flags = (FLAG_DEFLATE or FLAG_OBFUSCATED or if (usesCustomPass) FLAG_CUSTOM_PASS else 0).toByte()
        val epochSec = (createdAtMs / 1000L).toInt()

        val header = ByteBuffer.allocate(HEADER_SIZE).order(ByteOrder.BIG_ENDIAN).apply {
            put(MAGIC)
            put(SUB_SIG)
            put(VERSION)
            put(payloadType.code)
            put(flags)
            put(kdfK.toByte())
            putInt(epochSec)
            put(salt)
            put(iv)
        }.array()

        val (encKey, macKey) = deriveKeys(cleanPass ?: INTERNAL_ENVELOPE_KEY, salt, kdfK * 1000)

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, encKey, GCMParameterSpec(128, iv))
        cipher.updateAAD(header)
        val rawCiphertext = cipher.doFinal(compressed)

        val mask = deriveObfuscationMask(salt, iv)
        val scrambled = scrambleBytes(rawCiphertext, mask)

        val body = ByteArray(HEADER_SIZE + scrambled.size)
        System.arraycopy(header, 0, body, 0, HEADER_SIZE)
        System.arraycopy(scrambled, 0, body, HEADER_SIZE, scrambled.size)

        val hmac = computeHmacSha256(macKey, body)
        return body + hmac
    }

    fun decode(rawBytes: ByteArray, passphrase: String? = null): TgcxDecodedContainer {
        if (rawBytes.size < HEADER_SIZE + HMAC_SIZE + 16) {
            return TgcxDecodedContainer(
                success = false,
                error = "Invalid .tgcx file: container truncated (${rawBytes.size} bytes)"
            )
        }

        if (!rawBytes.copyOfRange(0, 4).contentEquals(MAGIC) ||
            !rawBytes.copyOfRange(4, 8).contentEquals(SUB_SIG)
        ) {
            return TgcxDecodedContainer(
                success = false,
                error = "Unrecognized file header: not a valid Targs Code .tgcx container"
            )
        }

        val buf = ByteBuffer.wrap(rawBytes, 0, HEADER_SIZE).order(ByteOrder.BIG_ENDIAN)
        buf.position(8)
        val version = buf.get()
        if (version != VERSION) {
            return TgcxDecodedContainer(
                success = false,
                error = "Unsupported .tgcx format version: $version"
            )
        }

        val payloadType = TgcxPayloadType.fromCode(buf.get()) ?: return TgcxDecodedContainer(
            success = false,
            error = "Unknown .tgcx payload type"
        )

        val flags = buf.get().toInt() and 0xFF
        val kdfK = (buf.get().toInt() and 0xFF).coerceAtLeast(1)
        val createdAtMs = (buf.int.toLong() and 0xFFFFFFFFL) * 1000L

        val salt = ByteArray(16).also { buf.get(it) }
        val iv = ByteArray(12).also { buf.get(it) }

        val usesCustomPass = (flags and FLAG_CUSTOM_PASS) != 0
        val cleanPass = passphrase?.takeIf { it.isNotBlank() }
        if (usesCustomPass && cleanPass == null) {
            return TgcxDecodedContainer(
                success = false,
                payloadType = payloadType,
                usesCustomPassphrase = true,
                createdAtMs = createdAtMs,
                error = "Passphrase required to unlock encrypted .tgcx container"
            )
        }

        val bodyEnd = rawBytes.size - HMAC_SIZE
        val signedBody = rawBytes.copyOfRange(0, bodyEnd)
        val expectedHmac = rawBytes.copyOfRange(bodyEnd, rawBytes.size)
        val header = rawBytes.copyOfRange(0, HEADER_SIZE)

        val (encKey, macKey) = deriveKeys(cleanPass ?: INTERNAL_ENVELOPE_KEY, salt, kdfK * 1000)
        val actualHmac = computeHmacSha256(macKey, signedBody)
        if (!MessageDigest.isEqual(expectedHmac, actualHmac)) {
            return TgcxDecodedContainer(
                success = false,
                payloadType = payloadType,
                usesCustomPassphrase = usesCustomPass,
                createdAtMs = createdAtMs,
                error = if (usesCustomPass) {
                    "Integrity check failed: wrong passphrase or tampered .tgcx file"
                } else {
                    "HMAC-SHA256 integrity check failed: .tgcx container is corrupted or modified"
                }
            )
        }

        return try {
            val scrambledCipher = rawBytes.copyOfRange(HEADER_SIZE, bodyEnd)
            val cipherBytes = if ((flags and FLAG_OBFUSCATED) != 0) {
                unscrambleBytes(scrambledCipher, deriveObfuscationMask(salt, iv))
            } else {
                scrambledCipher
            }

            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, encKey, GCMParameterSpec(128, iv))
            cipher.updateAAD(header)
            val plainCompressed = cipher.doFinal(cipherBytes)

            val plainBytes = if ((flags and FLAG_DEFLATE) != 0) {
                inflateUtf8(plainCompressed)
            } else {
                plainCompressed
            }

            val digest = MessageDigest.getInstance("SHA-256").digest(rawBytes)
            val shaHex = digest.joinToString("") { "%02x".format(it) }

            TgcxDecodedContainer(
                success = true,
                payloadType = payloadType,
                usesCustomPassphrase = usesCustomPass,
                createdAtMs = createdAtMs,
                sha256Hex = shaHex,
                jsonText = plainBytes.toString(Charsets.UTF_8)
            )
        } catch (t: Throwable) {
            TgcxDecodedContainer(
                success = false,
                payloadType = payloadType,
                usesCustomPassphrase = usesCustomPass,
                createdAtMs = createdAtMs,
                error = "AES-GCM decryption failed: ${t.message}"
            )
        }
    }

    private fun deriveKeys(secret: String, salt: ByteArray, iterations: Int): Pair<SecretKeySpec, SecretKeySpec> {
        val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
        val spec = PBEKeySpec(secret.toCharArray(), salt, iterations, 512)
        val raw512 = try {
            factory.generateSecret(spec).encoded
        } finally {
            spec.clearPassword()
        }
        return try {
            val aesKey = SecretKeySpec(raw512.copyOfRange(0, 32), "AES")
            val hmacKey = SecretKeySpec(raw512.copyOfRange(32, 64), "HmacSHA256")
            aesKey to hmacKey
        } finally {
            raw512.fill(0)
        }
    }

    private fun computeHmacSha256(key: SecretKeySpec, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(key)
        return mac.doFinal(data)
    }

    private fun deriveObfuscationMask(salt: ByteArray, iv: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        md.update(salt)
        md.update(iv)
        md.update("TGCX-NIBBLE-MASK-V1".toByteArray(Charsets.US_ASCII))
        return md.digest()
    }

    private fun scrambleBytes(input: ByteArray, mask: ByteArray): ByteArray {
        val out = ByteArray(input.size)
        for (i in input.indices) {
            val v = (input[i].toInt() and 0xFF) xor (mask[i % mask.size].toInt() and 0xFF)
            out[i] = (((v shl 4) and 0xF0) or ((v ushr 4) and 0x0F)).toByte()
        }
        return out
    }

    private fun unscrambleBytes(input: ByteArray, mask: ByteArray): ByteArray {
        val out = ByteArray(input.size)
        for (i in input.indices) {
            val v = input[i].toInt() and 0xFF
            val unswapped = ((v shl 4) and 0xF0) or ((v ushr 4) and 0x0F)
            out[i] = (unswapped xor (mask[i % mask.size].toInt() and 0xFF)).toByte()
        }
        return out
    }

    private fun deflateUtf8(input: ByteArray): ByteArray {
        val deflater = Deflater(Deflater.BEST_SPEED)
        return try {
            deflater.setInput(input)
            deflater.finish()
            val out = ByteArrayOutputStream(input.size)
            val buf = ByteArray(1024)
            while (!deflater.finished()) {
                val count = deflater.deflate(buf)
                if (count <= 0) break
                out.write(buf, 0, count)
            }
            out.toByteArray()
        } finally {
            deflater.end()
        }
    }

    private fun inflateUtf8(input: ByteArray): ByteArray {
        val inflater = Inflater()
        return try {
            inflater.setInput(input)
            val out = ByteArrayOutputStream(input.size * 2)
            val buf = ByteArray(1024)
            while (!inflater.finished() && out.size() < 8 * 1024 * 1024) {
                val count = inflater.inflate(buf)
                if (count <= 0) break
                out.write(buf, 0, count)
            }
            out.toByteArray()
        } finally {
            inflater.end()
        }
    }
}
