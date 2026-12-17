package com.example.core

import android.content.Context
import android.os.Build
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File

sealed class TcpdumpInstallResult {
    data class Ready(val path: String, val source: String) : TcpdumpInstallResult()
    data class Missing(val reason: String) : TcpdumpInstallResult()
}

/**
 * Discovers, stages, and verifies an executable root tcpdump ELF binary strictly from
 * local device paths (never downloads executables from the internet):
 *  1. Checks /data/local/tmp/targs_tcpdump for ELF magic AND actual execution (`--version`/`-h`).
 *  2. Checks nativeLibraryDir/libtcpdump.so or bundled asset assets/bin/<abi>/tcpdump if present.
 *  3. Scans system, Magisk/KernelSU/APatch module paths, Termux, and PATH.
 */
class TcpdumpInstaller(
    private val context: Context,
    private val rootEngine: RootDiagnosticsEngine
) {
    private val targetTmpPath = "/data/local/tmp/targs_tcpdump"

    private val systemCandidatePaths = listOf(
        "/data/local/tmp/targs_tcpdump",
        "/data/local/tmp/tcpdump",
        "/system/bin/tcpdump",
        "/system/xbin/tcpdump",
        "/vendor/bin/tcpdump",
        "/sbin/tcpdump",
        "/data/adb/ksu/bin/tcpdump",
        "/data/adb/ap/bin/tcpdump",
        "/data/data/com.termux/files/usr/bin/tcpdump"
    )

    suspend fun ensureTcpdumpReady(isRootAvailable: Boolean): TcpdumpInstallResult = withContext(Dispatchers.IO) {
        if (!isRootAvailable) {
            return@withContext TcpdumpInstallResult.Missing(
                "Root permission required for tcpdump raw capture."
            )
        }

        var lastFailureNote: String? = null

        // a) Existing binary already staged at /data/local/tmp/targs_tcpdump
        if (verifyElfViaRoot(targetTmpPath)) {
            rootEngine.runRootCommand("chmod 755 '$targetTmpPath' 2>/dev/null || true", timeoutMs = 1500L)
            val exec = verifyExecutableViaRoot(targetTmpPath)
            if (exec.first) {
                return@withContext TcpdumpInstallResult.Ready(targetTmpPath, "Verified /data/local/tmp")
            } else {
                lastFailureNote = "Cached binary failed exec check: ${exec.second}"
                rootEngine.runRootCommand("rm -f '$targetTmpPath' 2>/dev/null || true", timeoutMs = 1200L)
            }
        }

        // b) Bundled nativeLibraryDir/libtcpdump.so if shipped
        val nativeDir = context.applicationInfo.nativeLibraryDir
        if (!nativeDir.isNullOrBlank()) {
            val nativeSo = File(nativeDir, "libtcpdump.so")
            if (nativeSo.exists() && isLocalFileValidElf(nativeSo)) {
                val staged = stageFileViaRoot(nativeSo.absolutePath, targetTmpPath)
                if (staged && verifyExecutableViaRoot(targetTmpPath).first) {
                    return@withContext TcpdumpInstallResult.Ready(targetTmpPath, "Staged from native libs")
                }
                val direct = verifyExecutableViaRoot(nativeSo.absolutePath)
                if (direct.first) {
                    return@withContext TcpdumpInstallResult.Ready(nativeSo.absolutePath, "Native library binary")
                }
                lastFailureNote = "Native libtcpdump.so failed exec: ${direct.second}"
            }
        }

        // c) Bundled asset binary extraction (assets/bin/<abi>/tcpdump or assets/tcpdump)
        val assetBinary = extractBundledAssetIfPresent()
        if (assetBinary != null) {
            val staged = stageFileViaRoot(assetBinary.absolutePath, targetTmpPath)
            if (staged) {
                val exec = verifyExecutableViaRoot(targetTmpPath)
                if (exec.first) {
                    return@withContext TcpdumpInstallResult.Ready(targetTmpPath, "Bundled asset")
                }
                lastFailureNote = "Bundled asset failed exec: ${exec.second}"
                rootEngine.runRootCommand("rm -f '$targetTmpPath' 2>/dev/null || true", timeoutMs = 1200L)
            }
        }

        // d) System, Magisk/KernelSU/APatch module, Termux, or PATH discovery
        val discovered = discoverSystemTcpdumpPaths()
        for (candidate in discovered) {
            if (!verifyElfViaRoot(candidate)) continue
            if (candidate == targetTmpPath) {
                rootEngine.runRootCommand("chmod 755 '$targetTmpPath' 2>/dev/null || true", timeoutMs = 1500L)
                val exec = verifyExecutableViaRoot(targetTmpPath)
                if (exec.first) {
                    return@withContext TcpdumpInstallResult.Ready(targetTmpPath, "Existing tmp binary")
                }
                lastFailureNote = "$candidate failed exec: ${exec.second}"
                continue
            }
            if (candidate.contains("com.termux")) {
                // Termux tcpdump links dynamically against Termux's libpcap.so; run in place with LD_LIBRARY_PATH
                val inPlaceExec = verifyExecutableViaRoot(candidate)
                if (inPlaceExec.first) {
                    return@withContext TcpdumpInstallResult.Ready(candidate, "Termux binary ($candidate)")
                }
                lastFailureNote = "$candidate failed exec: ${inPlaceExec.second}"
                continue
            }
            if (stageFileViaRoot(candidate, targetTmpPath)) {
                val stagedExec = verifyExecutableViaRoot(targetTmpPath)
                if (stagedExec.first) {
                    return@withContext TcpdumpInstallResult.Ready(targetTmpPath, "Staged from $candidate")
                }
                rootEngine.runRootCommand("rm -f '$targetTmpPath' 2>/dev/null || true", timeoutMs = 1200L)
            }
            // Fallback: execute in place (handles noexec /data/local/tmp or Termux/module LD path)
            val safe = candidate.shEscape()
            rootEngine.runRootCommand("chmod 755 '$safe' 2>/dev/null || true", timeoutMs = 1200L)
            val inPlaceExec = verifyExecutableViaRoot(candidate)
            if (inPlaceExec.first) {
                return@withContext TcpdumpInstallResult.Ready(candidate, "System binary ($candidate)")
            }
            lastFailureNote = "$candidate failed exec: ${inPlaceExec.second}"
        }

        val hint = if (lastFailureNote != null) {
            "No runnable tcpdump found ($lastFailureNote). Install a static arm64 tcpdump via Magisk/KernelSU module, Termux (pkg install tcpdump), or push to /data/local/tmp/tcpdump."
        } else {
            "No tcpdump binary found on device. Install tcpdump via a Magisk/KernelSU module, Termux (pkg install tcpdump), or place a static binary at /data/local/tmp/tcpdump."
        }
        TcpdumpInstallResult.Missing(hint)
    }

    private fun extractBundledAssetIfPresent(): File? {
        val abis = Build.SUPPORTED_ABIS?.toList().orEmpty() + listOf("arm64-v8a", "armeabi-v7a", "x86_64")
        val assetCandidates = abis.distinct().map { "bin/$it/tcpdump" } + listOf("tcpdump")

        for (assetPath in assetCandidates) {
            val stream = runCatching { context.assets.open(assetPath) }.getOrNull() ?: continue
            val outFile = File(context.filesDir, "targs_tcpdump_staged")
            val copied = runCatching {
                stream.use { input ->
                    outFile.outputStream().use { output -> input.copyTo(output) }
                }
                true
            }.getOrDefault(false)

            if (copied && isLocalFileValidElf(outFile)) {
                runCatching { outFile.setExecutable(true, false) }
                return outFile
            } else {
                runCatching { outFile.delete() }
            }
        }
        return null
    }

    private fun discoverSystemTcpdumpPaths(): List<String> {
        val list = LinkedHashSet<String>()
        list.addAll(systemCandidatePaths)

        val scanCmd = buildString {
            append("ls /data/adb/modules/*/system/bin/tcpdump ")
            append("/data/adb/modules/*/system/xbin/tcpdump ")
            append("/data/adb/modules/*/system/vendor/bin/tcpdump ")
            append("/data/adb/modules/*/bin/tcpdump ")
            append("/data/data/com.termux/files/usr/bin/tcpdump 2>/dev/null; ")
            append("which tcpdump 2>/dev/null; command -v tcpdump 2>/dev/null; true")
        }
        val moduleScan = rootEngine.runRootCommand(scanCmd, timeoutMs = 2500L)
        moduleScan.stdout.lines()
            .map { it.trim() }
            .filter { it.startsWith("/") }
            .forEach { list.add(it) }

        return list.toList()
    }

    private fun stageFileViaRoot(sourcePath: String, destPath: String): Boolean {
        val src = sourcePath.shEscape()
        val dst = destPath.shEscape()
        val cmd = "cp '$src' '$dst' && chmod 755 '$dst'"
        return rootEngine.runRootCommand(cmd, timeoutMs = 2500L).exitCode == 0
    }

    private fun verifyElfViaRoot(path: String): Boolean {
        val local = File(path)
        if (local.exists() && local.canRead()) {
            return isLocalFileValidElf(local)
        }
        val safe = path.shEscape()
        val hexHdr = rootEngine.runRootCommand(
            "[ -f '$safe' ] && dd if='$safe' bs=4 count=1 2>/dev/null | od -An -tx1 2>/dev/null",
            timeoutMs = 1500L
        ).stdout.lowercase().replace(Regex("\\s+"), "")
        if (hexHdr.startsWith("7f454c46")) return true

        val fileCheck = rootEngine.runRootCommand(
            "[ -f '$safe' ] && head -c 4 '$safe' 2>/dev/null | tr -dc 'ELF'",
            timeoutMs = 1500L
        ).stdout
        return fileCheck.contains("ELF")
    }

    private fun verifyExecutableViaRoot(path: String): Pair<Boolean, String> {
        val safe = path.shEscape()
        val envPrefix = buildEnvPrefix(path)
        val res = rootEngine.runRootCommand(
            "[ -x '$safe' ] && (${envPrefix}'$safe' --version 2>&1 || ${envPrefix}'$safe' -h 2>&1)",
            timeoutMs = 2500L
        )
        val combined = (res.stdout + "\n" + res.stderr).trim()
        val firstLine = combined.lines().firstOrNull { it.isNotBlank() }?.take(120) ?: "exit ${res.exitCode}"
        val fatalMarkers = listOf(
            "CANNOT LINK EXECUTABLE",
            "Exec format error",
            "not found",
            "No such file",
            "Permission denied",
            "Syntax error",
            "inaccessible",
            "cannot execute",
            "Bad address",
            "Segmentation fault",
            "Illegal instruction"
        )
        if (fatalMarkers.any { combined.contains(it, ignoreCase = true) }) {
            return false to firstLine
        }
        val recognized = combined.contains("tcpdump", ignoreCase = true) ||
            combined.contains("libpcap", ignoreCase = true) ||
            combined.contains("usage:", ignoreCase = true)
        return if (res.exitCode == 0 || recognized) {
            true to firstLine
        } else {
            false to firstLine
        }
    }

    private fun String.shEscape(): String = replace("'", "'\\''")

    companion object {
        fun buildEnvPrefix(path: String): String {
            return if (path.contains("com.termux")) {
                "LD_LIBRARY_PATH=\"/data/data/com.termux/files/usr/lib:\${LD_LIBRARY_PATH:-}\" "
            } else {
                ""
            }
        }
        fun isLocalFileValidElf(file: File): Boolean {
            if (!file.exists() || file.length() < 64L) return false
            return runCatching {
                file.inputStream().use { input ->
                    val hdr = ByteArray(4)
                    val read = input.read(hdr)
                    read == 4 &&
                        hdr[0] == 0x7F.toByte() &&
                        hdr[1] == 'E'.code.toByte() &&
                        hdr[2] == 'L'.code.toByte() &&
                        hdr[3] == 'F'.code.toByte()
                }
            }.getOrDefault(false)
        }
    }
}
