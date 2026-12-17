package com.example.core

import com.example.model.AlertRule
import com.example.model.AlertRuleType
import com.example.model.AlertSeverity
import com.example.model.CapturedPacket
import com.example.model.CpuSnapshot
import com.example.model.DiagnosticAlert
import com.example.model.LogEntry
import com.example.model.LogSeverity
import com.example.model.NetworkThroughput
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

class AlertEvaluator {

    private val alertIdGen = AtomicLong(1L)
    private val lastTriggeredMap = ConcurrentHashMap<String, Long>()
    private val hexNeedleCache = ConcurrentHashMap<String, ByteArray>()
    private val cooldownMs = 6000L

    fun evaluateTelemetry(
        rules: List<AlertRule>,
        cpu: CpuSnapshot,
        net: NetworkThroughput
    ): List<DiagnosticAlert> {
        val now = System.currentTimeMillis()
        val alerts = mutableListOf<DiagnosticAlert>()

        for (rule in rules) {
            if (!rule.enabled || !canFire(rule.id, now)) continue
            when (rule.type) {
                AlertRuleType.CPU_THRESHOLD -> {
                    if (cpu.totalUsagePercent >= rule.thresholdValue) {
                        markFired(rule.id, now)
                        alerts.add(
                            DiagnosticAlert(
                                id = alertIdGen.getAndIncrement(),
                                timestampMs = now,
                                title = rule.name,
                                detail = "CPU reached ${cpu.totalUsagePercent.toInt()}% (threshold ${rule.thresholdValue.toInt()}%)",
                                severity = if (cpu.totalUsagePercent >= 95f) AlertSeverity.CRITICAL else AlertSeverity.WARNING,
                                ruleId = rule.id
                            )
                        )
                    }
                }
                AlertRuleType.NET_RATE_KBPS -> {
                    val totalKbps = ((net.rxBytesPerSec + net.txBytesPerSec) * 8f) / 1000f
                    if (totalKbps >= rule.thresholdValue) {
                        markFired(rule.id, now)
                        alerts.add(
                            DiagnosticAlert(
                                id = alertIdGen.getAndIncrement(),
                                timestampMs = now,
                                title = rule.name,
                                detail = "Throughput ${totalKbps.toInt()} kbps exceeded ${rule.thresholdValue.toInt()} kbps",
                                severity = AlertSeverity.WARNING,
                                ruleId = rule.id
                            )
                        )
                    }
                }
                else -> Unit
            }
        }
        return alerts
    }

    fun evaluateLogEntry(rules: List<AlertRule>, log: LogEntry): DiagnosticAlert? {
        val now = System.currentTimeMillis()
        for (rule in rules) {
            if (!rule.enabled || rule.type != AlertRuleType.LOG_CRITICAL) continue
            if (!canFire(rule.id, now)) continue
            val isCriticalSeverity = log.severity == LogSeverity.FATAL || log.severity == LogSeverity.ERROR
            val matchesPattern = rule.pattern.isNotBlank() &&
                rule.pattern.split("|").any { kw -> kw.isNotBlank() && log.message.contains(kw, ignoreCase = true) }
            if (isCriticalSeverity && (rule.pattern.isBlank() || matchesPattern)) {
                markFired(rule.id, now)
                return DiagnosticAlert(
                    id = alertIdGen.getAndIncrement(),
                    timestampMs = now,
                    title = "${rule.name}: ${log.tag}",
                    detail = log.message.take(140),
                    severity = if (log.severity == LogSeverity.FATAL) AlertSeverity.CRITICAL else AlertSeverity.WARNING,
                    ruleId = rule.id
                )
            }
        }
        return null
    }

    fun evaluatePacket(rules: List<AlertRule>, packet: CapturedPacket): DiagnosticAlert? {
        val now = System.currentTimeMillis()
        for (rule in rules) {
            if (!rule.enabled || rule.type != AlertRuleType.MUX_PATTERN_HEX) continue
            if (!canFire(rule.id, now)) continue
            if (hexNeedleCache.size > 128) hexNeedleCache.clear()
            val needle = hexNeedleCache.getOrPut(rule.pattern) {
                PacketCaptureManager.hexToBytes(rule.pattern)
            }
            if (needle.isNotEmpty() && containsSubsequence(packet.rawBytes, needle)) {
                markFired(rule.id, now)
                return DiagnosticAlert(
                    id = alertIdGen.getAndIncrement(),
                    timestampMs = now,
                    title = "${rule.name} Matched",
                    detail = "Hex '${rule.pattern}' detected in ${packet.protocol} ${packet.sourceIp}:${packet.sourcePort}",
                    severity = AlertSeverity.CRITICAL,
                    ruleId = rule.id
                )
            }
        }
        return null
    }

    private fun canFire(ruleId: String, now: Long): Boolean {
        val prev = lastTriggeredMap[ruleId] ?: return true
        return now - prev >= cooldownMs
    }

    private fun markFired(ruleId: String, now: Long) {
        lastTriggeredMap[ruleId] = now
    }

    private fun containsSubsequence(haystack: ByteArray, needle: ByteArray): Boolean {
        if (needle.isEmpty() || haystack.size < needle.size) return false
        outer@ for (i in 0..(haystack.size - needle.size)) {
            for (j in needle.indices) {
                if (haystack[i + j] != needle[j]) continue@outer
            }
            return true
        }
        return false
    }
}
