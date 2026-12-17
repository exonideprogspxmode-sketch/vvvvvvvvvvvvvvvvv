package com.example.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

data class ReplayResult(
    val success: Boolean,
    val message: String,
    val rttMs: Int = 0,
    val responseBytes: ByteArray = ByteArray(0)
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is ReplayResult) return false
        return success == other.success &&
            message == other.message &&
            rttMs == other.rttMs &&
            responseBytes.contentEquals(other.responseBytes)
    }

    override fun hashCode(): Int {
        var result = success.hashCode()
        result = 31 * result + message.hashCode()
        result = 31 * result + rttMs
        result = 31 * result + responseBytes.contentHashCode()
        return result
    }
}

/**
 * Replays or sends custom diagnostic TCP/UDP probes directly to live endpoints
 * on Dispatchers.IO and captures real round-trip timing & response bytes.
 */
class PacketReplayManager {

    suspend fun sendTestPacket(
        protocol: String,
        host: String,
        port: Int,
        payloadBytes: ByteArray
    ): ReplayResult = withContext(Dispatchers.IO) {
        val cleanHost = host.trim()
        if (cleanHost.isEmpty() || port !in 1..65535) {
            return@withContext ReplayResult(
                success = false,
                message = "Invalid target host or port ($cleanHost:$port)"
            )
        }

        val startNs = System.nanoTime()
        val isUdp = protocol.startsWith("UDP", ignoreCase = true) || protocol.equals("QUIC", ignoreCase = true)
        return@withContext if (isUdp) {
            sendUdpProbe(cleanHost, port, payloadBytes, startNs)
        } else {
            sendTcpProbe(cleanHost, port, payloadBytes, startNs)
        }
    }

    private fun sendTcpProbe(
        host: String,
        port: Int,
        payload: ByteArray,
        startNs: Long
    ): ReplayResult {
        return try {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(host, port), 3500)
                socket.soTimeout = 2000
                if (payload.isNotEmpty()) {
                    socket.getOutputStream().apply {
                        write(payload)
                        flush()
                    }
                }
                val buf = ByteArray(8192)
                val readCount = runCatching { socket.getInputStream().read(buf) }.getOrDefault(-1)
                val rttMs = ((System.nanoTime() - startNs) / 1_000_000L).toInt().coerceAtLeast(1)
                val respBytes = if (readCount > 0) buf.copyOfRange(0, readCount) else ByteArray(0)
                ReplayResult(
                    success = true,
                    message = "TCP replay -> $host:$port (${rttMs}ms, ${respBytes.size}B reply)",
                    rttMs = rttMs,
                    responseBytes = respBytes
                )
            }
        } catch (t: Throwable) {
            ReplayResult(
                success = false,
                message = "TCP replay error: ${t.message ?: t.javaClass.simpleName}"
            )
        }
    }

    private fun sendUdpProbe(
        host: String,
        port: Int,
        payload: ByteArray,
        startNs: Long
    ): ReplayResult {
        return try {
            DatagramSocket().use { socket ->
                socket.soTimeout = 1800
                val addr = InetAddress.getByName(host)
                val outBytes = if (payload.isNotEmpty()) payload else byteArrayOf(0x00, 0x01)
                socket.send(DatagramPacket(outBytes, outBytes.size, addr, port))
                val recvBuf = ByteArray(8192)
                val recvPkt = DatagramPacket(recvBuf, recvBuf.size)
                val gotReply = runCatching {
                    socket.receive(recvPkt)
                    recvPkt.length
                }.getOrDefault(0)
                val rttMs = ((System.nanoTime() - startNs) / 1_000_000L).toInt().coerceAtLeast(1)
                val respBytes = if (gotReply > 0) recvBuf.copyOfRange(0, gotReply) else ByteArray(0)
                ReplayResult(
                    success = true,
                    message = "UDP replay -> $host:$port (${rttMs}ms, ${respBytes.size}B reply)",
                    rttMs = rttMs,
                    responseBytes = respBytes
                )
            }
        } catch (t: Throwable) {
            ReplayResult(
                success = false,
                message = "UDP replay error: ${t.message ?: t.javaClass.simpleName}"
            )
        }
    }
}
