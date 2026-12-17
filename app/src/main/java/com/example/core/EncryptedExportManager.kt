package com.example.core

import com.example.model.CapturedPacket
import com.example.model.CpuSnapshot
import com.example.model.DecoderProfile
import com.example.model.DiagnosticAlert
import com.example.model.LogEntry
import com.example.model.NetworkThroughput
import com.example.model.RootStatus
import com.example.model.SocketEntry
import com.example.model.TargetAppInfo
import org.json.JSONArray
import org.json.JSONObject
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

data class ExportResult(
    val success: Boolean,
    val summary: String,
    val byteCount: Int = 0
)

data class DecryptedBundleResult(
    val success: Boolean,
    val exportedAt: String = "",
    val packetCount: Int = 0,
    val logCount: Int = 0,
    val alertCount: Int = 0,
    val previewJson: String = "",
    val error: String? = null
)

class EncryptedExportManager {

    private val iterations = 120_000
    private val keyLengthBits = 256
    private val gcmTagBits = 128

    fun buildEncryptedBundleJson(
        passphrase: String,
        rootStatus: RootStatus,
        targetApp: TargetAppInfo,
        cpuSnapshot: CpuSnapshot,
        throughput: NetworkThroughput,
        sockets: List<SocketEntry>,
        packets: List<CapturedPacket>,
        logs: List<LogEntry>,
        alerts: List<DiagnosticAlert>,
        decoders: List<DecoderProfile>
    ): String {
        val payload = JSONObject().apply {
            put("brand", "TARGS CODE")
            put("schemaVersion", 1)
            put("exportedAtMs", System.currentTimeMillis())
            put("rootMode", rootStatus.mode.name)
            put("isRoot", rootStatus.isRootAvailable)
            put("targetPackage", targetApp.packageName)
            put("targetUid", targetApp.uid ?: JSONObject.NULL)
            put("cpu", JSONObject().apply {
                put("totalPercent", cpuSnapshot.totalUsagePercent)
                put("ramUsedMb", cpuSnapshot.ramUsedMb)
                put("ramTotalMb", cpuSnapshot.ramTotalMb)
                put("batteryTempC", cpuSnapshot.batteryTempC)
                put("source", cpuSnapshot.sourceLabel)
            })
            put("network", JSONObject().apply {
                put("totalRxBytes", throughput.totalRxBytes)
                put("totalTxBytes", throughput.totalTxBytes)
                put("rxBytesPerSec", throughput.rxBytesPerSec)
                put("txBytesPerSec", throughput.txBytesPerSec)
                put("activeSockets", throughput.activeSocketCount)
                put("targetSockets", throughput.targetSocketCount)
            })
            put("sockets", JSONArray().apply {
                sockets.forEach { s ->
                    put(JSONObject().apply {
                        put("protocol", s.protocol)
                        put("local", "${s.localAddress}:${s.localPort}")
                        put("remote", "${s.remoteAddress}:${s.remotePort}")
                        put("state", s.state)
                        put("uid", s.uid)
                        put("matchesTarget", s.matchesTarget)
                    })
                }
            })
            put("packets", JSONArray().apply {
                packets.forEach { p ->
                    put(JSONObject().apply {
                        put("id", p.id)
                        put("ts", p.timestampText)
                        put("protocol", p.protocol)
                        put("src", "${p.sourceIp}:${p.sourcePort}")
                        put("dst", "${p.destIp}:${p.destPort}")
                        put("length", p.lengthBytes)
                        put("muxChannel", p.muxChannelId ?: JSONObject.NULL)
                        put("magicKey", p.magicKeyHex ?: JSONObject.NULL)
                        put("magicName", p.magicName ?: JSONObject.NULL)
                        put("magicCategory", p.magicCategory?.label ?: JSONObject.NULL)
                        put("source", p.source.name)
                        put("hex", MuxDecoderEngine.toHex(p.rawBytes))
                    })
                }
            })
            put("logs", JSONArray().apply {
                logs.forEach { l ->
                    put(JSONObject().apply {
                        put("ts", l.timestamp)
                        put("pid", l.pid)
                        put("severity", l.severity.code)
                        put("tag", l.tag)
                        put("msg", l.message)
                    })
                }
            })
            put("alerts", JSONArray().apply {
                alerts.forEach { a ->
                    put(JSONObject().apply {
                        put("ts", a.timestampMs)
                        put("severity", a.severity.name)
                        put("title", a.title)
                        put("detail", a.detail)
                    })
                }
            })
            put("decoderCount", decoders.size)
        }

        val plaintext = payload.toString(2)
        val (saltB64, ivB64, ciphertextB64) = encryptText(plaintext, passphrase)

        val envelope = JSONObject().apply {
            put("format", "TARGS_CODE_ENC_V1")
            put("cipher", "AES-256-GCM")
            put("kdf", "PBKDF2WithHmacSHA256")
            put("iterations", iterations)
            put("saltB64", saltB64)
            put("ivB64", ivB64)
            put("ciphertextB64", ciphertextB64)
        }
        return envelope.toString(2)
    }

    fun encryptText(plaintext: String, passphrase: String): Triple<String, String, String> {
        val plaintextBytes = plaintext.toByteArray(Charsets.UTF_8)
        val rng = SecureRandom()
        val salt = ByteArray(16).also { rng.nextBytes(it) }
        val iv = ByteArray(12).also { rng.nextBytes(it) }
        val keySpec = deriveKey(passphrase, salt)

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, GCMParameterSpec(gcmTagBits, iv))
        val ciphertext = cipher.doFinal(plaintextBytes)
        return Triple(
            Base64Compat.encodeNoWrap(salt),
            Base64Compat.encodeNoWrap(iv),
            Base64Compat.encodeNoWrap(ciphertext)
        )
    }

    fun decryptText(
        saltB64: String,
        ivB64: String,
        ciphertextB64: String,
        passphrase: String,
        iters: Int = iterations
    ): String {
        val salt = Base64Compat.decode(saltB64)
        val iv = Base64Compat.decode(ivB64)
        val ciphertext = Base64Compat.decode(ciphertextB64)
        val keySpec = deriveKey(passphrase, salt, iters)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, keySpec, GCMParameterSpec(gcmTagBits, iv))
        return cipher.doFinal(ciphertext).toString(Charsets.UTF_8)
    }

    fun decryptBundleJson(envelopeJson: String, passphrase: String): DecryptedBundleResult {
        return try {
            val env = JSONObject(envelopeJson)
            val fmt = env.optString("format")
            if (fmt != "TARGS_CODE_ENC_V1" && fmt != "TARGS_CODEX_ENC_V1") {
                return DecryptedBundleResult(false, error = "Unsupported bundle format")
            }
            val iters = env.optInt("iterations", iterations).coerceIn(1_000, 500_000)
            val plain = decryptText(
                saltB64 = env.getString("saltB64"),
                ivB64 = env.getString("ivB64"),
                ciphertextB64 = env.getString("ciphertextB64"),
                passphrase = passphrase,
                iters = iters
            )

            val payload = JSONObject(plain)
            val exportedMs = payload.optLong("exportedAtMs", 0L)
            val formattedTs = java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss", java.util.Locale.US)
                .format(java.util.Date(exportedMs))

            DecryptedBundleResult(
                success = true,
                exportedAt = formattedTs,
                packetCount = payload.optJSONArray("packets")?.length() ?: 0,
                logCount = payload.optJSONArray("logs")?.length() ?: 0,
                alertCount = payload.optJSONArray("alerts")?.length() ?: 0,
                previewJson = plain.take(2000)
            )
        } catch (t: Throwable) {
            DecryptedBundleResult(
                success = false,
                error = "Decryption failed (wrong passphrase or corrupted file): ${t.message}"
            )
        }
    }

    private fun deriveKey(
        passphrase: String,
        salt: ByteArray,
        iters: Int = iterations
    ): SecretKeySpec {
        val safeIters = iters.coerceIn(1_000, 500_000)
        val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
        val spec = PBEKeySpec(passphrase.toCharArray(), salt, safeIters, keyLengthBits)
        return try {
            val secret = factory.generateSecret(spec)
            SecretKeySpec(secret.encoded, "AES")
        } finally {
            spec.clearPassword()
        }
    }
}
