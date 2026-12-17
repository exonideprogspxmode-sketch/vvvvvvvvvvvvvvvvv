package com.example.core

import com.example.model.LogEntry
import com.example.model.LogSeverity
import com.example.model.TargetAppInfo
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.isActive
import java.io.IOException
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

class LogcatMonitor(
    private val rootEngine: RootDiagnosticsEngine
) {
    private val logIdCounter = AtomicLong(1L)
    private val activeProcessRef = AtomicReference<Process?>(null)

    private val threadTimeRegex = Regex(
        """^(\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d{3})\s+(\d+)\s+(\d+)\s+([VDIWEF])\s+([^:]+):\s*(.*)$"""
    )

    fun streamSystemLogs(
        isRootAvailable: Boolean,
        targetApp: TargetAppInfo,
        selectedPackages: Set<String> = setOf(targetApp.packageName)
    ): Flow<LogEntry> = flow {
        val process = if (isRootAvailable) {
            rootEngine.startRootProcess("exec logcat -v threadtime -T 80")
        } else {
            rootEngine.startStandardProcess("logcat", "-v", "threadtime", "-T", "80")
        } ?: return@flow

        val previous = activeProcessRef.getAndSet(process)
        runCatching { previous?.destroyForcibly() }

        try {
            process.inputStream.bufferedReader().use { reader ->
                while (currentCoroutineContext().isActive) {
                    val line = try {
                        reader.readLine()
                    } catch (e: CancellationException) {
                        throw e
                    } catch (_: IOException) {
                        // Pipe closed via destroyForcibly() or stop()
                        null
                    } ?: break
                    val parsed = parseLogLine(line, targetApp, selectedPackages) ?: continue
                    emit(parsed)
                }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (_: IOException) {
            // Expected when stream is interrupted by stop/close
        } finally {
            runCatching { process.destroyForcibly() }
            activeProcessRef.compareAndSet(process, null)
        }
    }.catch { e ->
        if (e is CancellationException) throw e
    }.flowOn(Dispatchers.IO)

    fun stop() {
        val proc = activeProcessRef.getAndSet(null)
        runCatching { proc?.destroyForcibly() }
    }

    private fun parseLogLine(
        line: String,
        targetApp: TargetAppInfo,
        selectedPackages: Set<String>
    ): LogEntry? {
        val match = threadTimeRegex.find(line) ?: return null
        val (ts, pid, tid, levelStr, tagRaw, msg) = match.destructured
        val tag = tagRaw.trim()
        val severity = when (levelStr) {
            "V" -> LogSeverity.VERBOSE
            "D" -> LogSeverity.DEBUG
            "I" -> LogSeverity.INFO
            "W" -> LogSeverity.WARN
            "E" -> LogSeverity.ERROR
            "F" -> LogSeverity.FATAL
            else -> LogSeverity.INFO
        }
        val targetPid = targetApp.pid?.toString()
        val pkgs = if (selectedPackages.isEmpty()) setOf(targetApp.packageName) else selectedPackages
        val isFreeFireTarget = pkgs.any {
            it.contains("freefire", ignoreCase = true) || it.contains("garena", ignoreCase = true)
        }
        val matchesTarget = (targetPid != null && pid == targetPid) ||
            pkgs.any { pkg -> pkg.isNotBlank() && line.contains(pkg, ignoreCase = true) } ||
            (isFreeFireTarget && (
                line.contains("freefire", ignoreCase = true) ||
                    tag.contains("Garena", ignoreCase = true) ||
                    tag.contains("Unity", ignoreCase = true)
                ))

        return LogEntry(
            id = logIdCounter.getAndIncrement(),
            timestamp = ts,
            pid = pid,
            tid = tid,
            severity = severity,
            tag = tag,
            message = msg,
            matchesTarget = matchesTarget
        )
    }
}
