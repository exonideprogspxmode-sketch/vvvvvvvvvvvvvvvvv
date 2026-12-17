package com.example.core

import android.content.Context
import android.content.Intent
import com.example.model.RootAvailabilityStatus
import com.example.model.RootStatus
import com.example.model.TelemetryMode
import com.topjohnwu.superuser.Shell
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.io.InputStream
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

data class ShellCommandResult(
    val exitCode: Int,
    val stdout: String,
    val stderr: String,
    val timedOut: Boolean = false
)

/**
 * libsu-backed multi-manager root shell abstraction supporting Magisk, KernelSU,
 * APatch, and standard su binaries with streaming capture process support.
 */
class RootDiagnosticsEngine {

    private val candidateSuPaths = listOf(
        "su",
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/su/bin/su",
        "/debug_ramdisk/su",
        "/data/local/xbin/su",
        "/data/local/bin/su",
        "/vendor/bin/su",
        "/data/adb/ksu/bin/su",
        "/data/adb/ap/bin/su"
    )

    private val candidateTcpdumpPaths = listOf(
        "/data/local/tmp/targs_tcpdump",
        "/data/local/tmp/tcpdump",
        "/system/bin/tcpdump",
        "/system/xbin/tcpdump",
        "/vendor/bin/tcpdump",
        "/sbin/tcpdump",
        "/data/adb/ksu/bin/tcpdump",
        "/data/adb/ap/bin/tcpdump"
    )

    private val resolvedSuExecutable = AtomicReference("su")

    init {
        ensureLibsuInitialized()
    }

    suspend fun probeRootEnvironment(nativeLibraryDir: String? = null): RootStatus = withContext(Dispatchers.IO) {
        ensureLibsuInitialized()

        // Close stale cached non-root shell so newly granted Magisk/KernelSU/APatch root is picked up
        val cached = runCatching { Shell.getCachedShell() }.getOrNull()
        if (cached != null && !cached.isRoot) {
            runCatching { cached.close() }
        }

        // 1. Primary root acquisition via libsu
        val libsuShell = runCatching { Shell.getShell() }.getOrNull()
        val libsuRoot = libsuShell?.isRoot == true

        val existingSuPath = candidateSuPaths.drop(1).firstOrNull { File(it).exists() }
        var verifiedSu: String? = null
        var lastIdResult = ShellCommandResult(-1, "", "")
        var suBinaryRespondedDenied = false

        if (libsuRoot) {
            val idRes = runViaLibsu("id")
            lastIdResult = idRes
            if (idRes.exitCode == 0 && idRes.stdout.contains("uid=0")) {
                verifiedSu = runViaLibsu("command -v su 2>/dev/null").stdout
                    .trim()
                    .lines()
                    .firstOrNull { it.isNotBlank() }
                    ?: existingSuPath
                    ?: "su"
                resolvedSuExecutable.set(verifiedSu)
            }
        }

        // 2. Fallback scan if libsu didn't return root directly (e.g. custom su paths or test env)
        if (verifiedSu == null) {
            for (candidate in candidateSuPaths) {
                if (candidate != "su" && !File(candidate).exists()) continue
                val res = runWithSuBinary(candidate, "id", timeoutMs = 2200L)
                lastIdResult = res
                if (res.exitCode == 0 && res.stdout.contains("uid=0")) {
                    verifiedSu = candidate
                    resolvedSuExecutable.set(candidate)
                    break
                } else if (res.exitCode != -1 || existingSuPath != null ||
                    res.stderr.contains("denied", ignoreCase = true) ||
                    res.stderr.contains("permission", ignoreCase = true)
                ) {
                    suBinaryRespondedDenied = true
                }
            }
        }

        val isRoot = verifiedSu != null || libsuRoot
        val availability = when {
            isRoot -> RootAvailabilityStatus.ROOT_AVAILABLE
            suBinaryRespondedDenied || existingSuPath != null -> RootAvailabilityStatus.PERMISSION_DENIED
            else -> RootAvailabilityStatus.NOT_AVAILABLE
        }

        val rootManagerName = detectRootManager(isRoot, verifiedSu ?: existingSuPath)

        val nativeCandidate = nativeLibraryDir?.takeIf { it.isNotBlank() }?.let { "$it/libtcpdump.so" }
        val directCandidates = buildList {
            addAll(candidateTcpdumpPaths)
            if (nativeCandidate != null) add(nativeCandidate)
        }
        val tcpdumpDirect = directCandidates.firstOrNull { File(it).exists() }
        val tcpdumpWhich = if (isRoot) {
            val nativeProbe = nativeCandidate?.let {
                val safe = it.replace("'", "'\\''")
                "([ -f '$safe' ] && echo '$safe'); "
            }.orEmpty()
            val probeCmd = buildString {
                append("([ -x /data/local/tmp/targs_tcpdump ] && echo /data/local/tmp/targs_tcpdump); ")
                append("([ -f /data/local/tmp/tcpdump ] && echo /data/local/tmp/tcpdump); ")
                append(nativeProbe)
                append("ls /data/adb/modules/*/system/bin/tcpdump /data/adb/modules/*/system/xbin/tcpdump ")
                append("/data/adb/modules/*/system/vendor/bin/tcpdump ")
                append("/data/adb/modules/*/bin/tcpdump /data/adb/ksu/bin/tcpdump /data/adb/ap/bin/tcpdump ")
                append("/data/data/com.termux/files/usr/bin/tcpdump 2>/dev/null; ")
                append("which tcpdump 2>/dev/null; command -v tcpdump 2>/dev/null; true")
            }
            runRootCommand(probeCmd, timeoutMs = 2500L)
                .stdout.lines()
                .map { it.trim() }
                .firstOrNull { it.startsWith("/") }
        } else null
        val tcpdumpPath = tcpdumpWhich ?: tcpdumpDirect

        val (hasSs, kernelRel, selinux) = if (isRoot) {
            val envOut = runRootCommand(
                "echo ===SS===; (which ss 2>/dev/null || command -v ss 2>/dev/null); " +
                    "echo ===UNAME===; uname -r 2>/dev/null; " +
                    "echo ===SE===; getenforce 2>/dev/null; true",
                timeoutMs = 2200L
            ).stdout
            val ssLine = envOut.substringAfter("===SS===", "").substringBefore("===UNAME===").trim()
            val unameLine = envOut.substringAfter("===UNAME===", "").substringBefore("===SE===").trim()
            val seLine = envOut.substringAfter("===SE===", "").trim()
            Triple(ssLine.isNotEmpty(), unameLine, seLine)
        } else {
            Triple(File("/system/bin/ss").exists(), runStandardCommand("uname -r").stdout.trim(), "")
        }

        val note = when (availability) {
            RootAvailabilityStatus.ROOT_AVAILABLE -> if (tcpdumpPath != null) {
                "$rootManagerName uid=0 - tcpdump raw capture ready"
            } else {
                "$rootManagerName uid=0 - tcpdump missing (tap Install)"
            }
            RootAvailabilityStatus.PERMISSION_DENIED ->
                "Root denied ($rootManagerName). Allow Superuser access in Root Manager."
            RootAvailabilityStatus.NOT_AVAILABLE ->
                "No su binary found. Grant access in KernelSU / Magisk or disable DenyList."
        }

        val guide = when (availability) {
            RootAvailabilityStatus.ROOT_AVAILABLE -> ""
            RootAvailabilityStatus.PERMISSION_DENIED ->
                "Open Magisk / KernelSU / APatch -> Superuser tab -> enable Targs Code (or grant in KernelSU App Profile), then tap Probe."
            RootAvailabilityStatus.NOT_AVAILABLE ->
                "Device is unrooted or su is hidden (Zygisk/DenyList). Disable DenyList for Targs Code or use kernel socket capture."
        }

        RootStatus(
            isRootAvailable = isRoot,
            availability = availability,
            rootManagerName = rootManagerName,
            suBinaryPath = verifiedSu ?: existingSuPath,
            uidOutput = lastIdResult.stdout.trim().ifBlank {
                "uid=${android.os.Process.myUid()}"
            },
            kernelRelease = kernelRel,
            selinuxMode = selinux,
            hasTcpdump = tcpdumpPath != null,
            tcpdumpPath = tcpdumpPath,
            hasSs = hasSs,
            checkedAtMs = System.currentTimeMillis(),
            mode = if (isRoot) TelemetryMode.ROOT_KERNEL else TelemetryMode.USER_SPACE,
            diagnosticNote = note,
            troubleshootingGuide = guide
        )
    }

    private fun detectRootManager(isRoot: Boolean, suPath: String?): String {
        if (isRoot) {
            val magiskCheck = runRootCommand("magisk -V 2>/dev/null || ([ -d /data/adb/magisk ] && echo MAGISK)", timeoutMs = 1200L)
            if (magiskCheck.stdout.contains("MAGISK") || magiskCheck.stdout.trim().toIntOrNull() != null) {
                return "Magisk"
            }
            val ksuCheck = runRootCommand("([ -f /data/adb/ksud ] && echo KSU) || ksud -V 2>/dev/null", timeoutMs = 1200L)
            if (ksuCheck.stdout.contains("KSU") || ksuCheck.stdout.contains("ksud", ignoreCase = true)) {
                return "KernelSU"
            }
            val apCheck = runRootCommand("([ -f /data/adb/apd ] && echo APATCH) || apd -V 2>/dev/null", timeoutMs = 1200L)
            if (apCheck.stdout.contains("APATCH") || apCheck.stdout.contains("apatch", ignoreCase = true)) {
                return "APatch"
            }
            return "Superuser (libsu)"
        }
        return when {
            suPath?.contains("ksu") == true -> "KernelSU"
            suPath?.contains("ap") == true -> "APatch"
            suPath != null -> "Superuser/su"
            else -> "None"
        }
    }

    fun runRootCommand(command: String, timeoutMs: Long = 3500L): ShellCommandResult {
        ensureLibsuInitialized()
        val libsuActive = runCatching { Shell.getCachedShell()?.isRoot == true }.getOrDefault(false)
        if (libsuActive) {
            val res = runViaLibsu(command, timeoutMs)
            if (res.exitCode != -1) return res
        }
        return runWithSuBinary(resolvedSuExecutable.get(), command, timeoutMs)
    }

    fun killProcessesMatching(pattern: String) {
        val cleaned = pattern.replace("'", "").trim()
        if (cleaned.isEmpty()) return
        // Bracket first literal alphanumeric char so pkill -f never matches its own shell command line
        val safePattern = if (cleaned[0].isLetterOrDigit()) {
            "[${cleaned[0]}]${cleaned.substring(1)}"
        } else {
            cleaned
        }
        runRootCommand("pkill -f '$safePattern' 2>/dev/null || true", timeoutMs = 1500L)
    }

    private fun runViaLibsu(command: String, timeoutMs: Long = 3500L): ShellCommandResult {
        return try {
            val latch = CountDownLatch(1)
            val resultRef = AtomicReference<Shell.Result?>(null)
            Shell.cmd(command).submit { res ->
                resultRef.set(res)
                latch.countDown()
            }
            val finished = latch.await(timeoutMs.coerceAtLeast(250L), TimeUnit.MILLISECONDS)
            val res = resultRef.get()
            if (!finished || res == null) {
                ShellCommandResult(-1, "", "libsu command timed out after ${timeoutMs}ms", timedOut = true)
            } else {
                ShellCommandResult(
                    exitCode = res.code,
                    stdout = res.out.joinToString("\n"),
                    stderr = res.err.joinToString("\n")
                )
            }
        } catch (t: Throwable) {
            ShellCommandResult(-1, "", t.message ?: "libsu error")
        }
    }

    private fun readStreamAsync(stream: InputStream): Pair<Thread, StringBuilder> {
        val sb = StringBuilder()
        val t = Thread({
            runCatching {
                stream.bufferedReader().use { reader ->
                    val buf = CharArray(4096)
                    var total = 0
                    while (true) {
                        val n = reader.read(buf)
                        if (n <= 0) break
                        if (total < MAX_CAPTURE_CHARS) {
                            val keep = (MAX_CAPTURE_CHARS - total).coerceAtMost(n)
                            synchronized(sb) { sb.append(buf, 0, keep) }
                            total += keep
                        }
                    }
                }
            }
        }, "targs-sh-drain").apply {
            isDaemon = true
            start()
        }
        return t to sb
    }

    private fun runProcessWithTimeout(process: Process, timeoutMs: Long): ShellCommandResult {
        val (outThread, outBuf) = readStreamAsync(process.inputStream)
        val (errThread, errBuf) = readStreamAsync(process.errorStream)
        val finished = try {
            waitForProcessCompat(process, timeoutMs)
        } catch (e: InterruptedException) {
            destroyProcessCompat(process)
            Thread.currentThread().interrupt()
            throw e
        }
        if (!finished) {
            destroyProcessCompat(process)
            runCatching { outThread.join(150L) }
            runCatching { errThread.join(150L) }
            return ShellCommandResult(
                exitCode = -1,
                stdout = synchronized(outBuf) { outBuf.toString() },
                stderr = "Command timed out after ${timeoutMs}ms",
                timedOut = true
            )
        }
        runCatching { outThread.join(400L) }
        runCatching { errThread.join(400L) }
        return ShellCommandResult(
            exitCode = process.exitValue(),
            stdout = synchronized(outBuf) { outBuf.toString() },
            stderr = synchronized(errBuf) { errBuf.toString() }
        )
    }

    private fun runStandardCommand(command: String): ShellCommandResult {
        return try {
            val process = ProcessBuilder("sh", "-c", command).start()
            runProcessWithTimeout(process, 1500L)
        } catch (t: Throwable) {
            ShellCommandResult(-1, "", t.message ?: "")
        }
    }

    private fun runWithSuBinary(suBinary: String, command: String, timeoutMs: Long): ShellCommandResult {
        return try {
            val process = ProcessBuilder(suBinary, "-c", command)
                .redirectErrorStream(false)
                .start()
            runProcessWithTimeout(process, timeoutMs)
        } catch (t: Throwable) {
            ShellCommandResult(
                exitCode = -1,
                stdout = "",
                stderr = t.message ?: "su execution unavailable"
            )
        }
    }

    fun startRootProcess(command: String, mergeErrorStream: Boolean = true): Process? {
        val preferred = resolvedSuExecutable.get()
        val attempts = LinkedHashSet<String>(candidateSuPaths.size + 1).apply {
            add(preferred)
            addAll(candidateSuPaths)
        }
        for (suBin in attempts) {
            if (suBin != preferred && suBin != "su" && !File(suBin).exists()) continue
            val proc = try {
                ProcessBuilder(suBin, "-c", command)
                    .redirectErrorStream(mergeErrorStream)
                    .start()
            } catch (_: Throwable) {
                null
            }
            if (proc != null) {
                if (suBin != preferred) resolvedSuExecutable.set(suBin)
                return proc
            }
        }
        return null
    }

    fun startStandardProcess(vararg args: String): Process? {
        return try {
            ProcessBuilder(*args)
                .redirectErrorStream(true)
                .start()
        } catch (_: Throwable) {
            null
        }
    }

    companion object {
        private const val MAX_CAPTURE_CHARS = 512 * 1024
        private val libsuConfigured = AtomicBoolean(false)

        val ROOT_MANAGER_PACKAGES = listOf(
            "me.weishu.kernelsu",
            "com.rifsxd.ksunext",
            "com.sukisu.ultra",
            "com.topjohnwu.magisk",
            "me.bmax.apatch"
        )

        fun openRootManager(context: Context): Boolean {
            val pm = context.packageManager
            for (pkg in ROOT_MANAGER_PACKAGES) {
                val launch = runCatching { pm.getLaunchIntentForPackage(pkg) }.getOrNull()
                if (launch != null) {
                    launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    val started = runCatching {
                        context.startActivity(launch)
                        true
                    }.getOrDefault(false)
                    if (started) return true
                }
            }
            return false
        }

        fun ensureLibsuInitialized() {
            if (libsuConfigured.compareAndSet(false, true)) {
                runCatching {
                    Shell.enableVerboseLogging = false
                    Shell.setDefaultBuilder(
                        Shell.Builder.create()
                            .setFlags(Shell.FLAG_MOUNT_MASTER)
                            .setTimeout(10L)
                    )
                }
            }
        }
    }
}
