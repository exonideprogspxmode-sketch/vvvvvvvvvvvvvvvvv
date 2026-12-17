package com.example.core

import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.BitmapDrawable
import android.net.TrafficStats
import android.os.BatteryManager
import android.os.Build
import android.os.Process
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import com.example.model.CpuSnapshot
import com.example.model.InstalledAppEntry
import com.example.model.NetworkThroughput
import com.example.model.SocketEntry
import com.example.model.TargetAppInfo
import java.io.File
import java.net.InetAddress

class ProcTelemetryReader(
    private val context: Context,
    private val rootEngine: RootDiagnosticsEngine
) {
    private var prevTotalCpu: LongArray? = null
    private var prevIdleCpu: LongArray? = null
    private var prevAppCpuMs: Long = Process.getElapsedCpuTime()
    private var prevCpuTimestampMs: Long = System.currentTimeMillis()

    private var prevRxBytes: Long = TrafficStats.getTotalRxBytes().coerceAtLeast(0L)
    private var prevTxBytes: Long = TrafficStats.getTotalTxBytes().coerceAtLeast(0L)
    private var prevNetTimestampMs: Long = System.currentTimeMillis()

    fun queryInstalledLauncherApps(): List<InstalledAppEntry> {
        val pm = context.packageManager
        val mainIntent = Intent(Intent.ACTION_MAIN, null).apply {
            addCategory(Intent.CATEGORY_LAUNCHER)
        }
        val resolveInfos = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.queryIntentActivities(mainIntent, PackageManager.ResolveInfoFlags.of(0))
            } else {
                @Suppress("DEPRECATION")
                pm.queryIntentActivities(mainIntent, 0)
            }
        }.getOrDefault(emptyList())

        val seen = HashSet<String>()
        val list = mutableListOf<InstalledAppEntry>()
        for (ri in resolveInfos) {
            val appInfo = ri.activityInfo?.applicationInfo ?: continue
            val pkg = appInfo.packageName ?: continue
            if (pkg == context.packageName || !seen.add(pkg)) continue
            val label = runCatching { pm.getApplicationLabel(appInfo).toString() }.getOrDefault(pkg)
            val isGame = (appInfo.flags and ApplicationInfo.FLAG_IS_GAME) != 0 ||
                pkg.contains("freefire", ignoreCase = true) ||
                pkg.contains("game", ignoreCase = true) ||
                (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && appInfo.category == ApplicationInfo.CATEGORY_GAME)
            list.add(
                InstalledAppEntry(
                    packageName = pkg,
                    displayName = label,
                    uid = appInfo.uid,
                    isGame = isGame
                )
            )
        }

        // Ensure Free Fire presets remain quickly selectable even if uninstalled on emulator
        listOf("com.dts.freefireth" to "Free Fire", "com.dts.freefiremax" to "Free Fire MAX").forEach { (pkg, label) ->
            if (seen.add(pkg)) {
                val installedUid = runCatching { pm.getApplicationInfo(pkg, 0).uid }.getOrNull()
                if (installedUid != null) {
                    list.add(InstalledAppEntry(pkg, label, installedUid, isGame = true))
                }
            }
        }

        return list.sortedWith(
            compareByDescending<InstalledAppEntry> { it.packageName.contains("freefire", ignoreCase = true) }
                .thenByDescending { it.isGame }
                .thenBy { it.displayName.lowercase() }
        )
    }

    fun resolveTargetApps(
        selectedPackages: Set<String>,
        fallbackPackage: String,
        customPorts: List<Int>,
        muxEnabled: Boolean
    ): TargetAppInfo {
        val effectiveSet = selectedPackages.ifEmpty { setOf(fallbackPackage) }
        val primaryPkg = effectiveSet.first()
        val pm = context.packageManager

        val displayNames = mutableListOf<String>()
        val resolvedUids = mutableSetOf<Int>()
        var primaryInstalled = false
        var primaryUid: Int? = null
        var primaryDisplay = when (primaryPkg) {
            "com.dts.freefireth" -> "Free Fire"
            "com.dts.freefiremax" -> "Free Fire MAX"
            else -> primaryPkg.substringAfterLast('.')
        }

        for (pkg in effectiveSet) {
            val info = runCatching {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getApplicationInfo(pkg, PackageManager.ApplicationInfoFlags.of(0))
                } else {
                    @Suppress("DEPRECATION")
                    pm.getApplicationInfo(pkg, 0)
                }
            }.getOrNull()
            if (info != null) {
                val label = pm.getApplicationLabel(info).toString()
                displayNames.add(label)
                resolvedUids.add(info.uid)
                if (pkg == primaryPkg) {
                    primaryInstalled = true
                    primaryUid = info.uid
                    primaryDisplay = label
                }
            } else {
                val fallbackName = when (pkg) {
                    "com.dts.freefireth" -> "Free Fire"
                    "com.dts.freefiremax" -> "Free Fire MAX"
                    else -> pkg.substringAfterLast('.')
                }
                displayNames.add(fallbackName)
            }
        }

        val combinedDisplay = if (displayNames.size <= 1) {
            primaryDisplay
        } else {
            "${displayNames.first()} +${displayNames.size - 1}"
        }

        return TargetAppInfo(
            packageName = primaryPkg,
            displayName = combinedDisplay,
            selectedPackages = effectiveSet,
            selectedDisplayNames = displayNames,
            targetUids = resolvedUids,
            isInstalled = primaryInstalled || resolvedUids.isNotEmpty(),
            uid = primaryUid ?: resolvedUids.firstOrNull(),
            muxFilterEnabled = muxEnabled,
            customPorts = customPorts
        )
    }

    fun resolveTargetApp(preferredPackage: String, customPorts: List<Int>, muxEnabled: Boolean): TargetAppInfo {
        return resolveTargetApps(setOf(preferredPackage), preferredPackage, customPorts, muxEnabled)
    }

    fun loadTargetAppIcon(packageName: String): ImageBitmap? {
        return try {
            val drawable = context.packageManager.getApplicationIcon(packageName)
            val bmp = if (drawable is BitmapDrawable && drawable.bitmap != null) {
                drawable.bitmap
            } else {
                val w = drawable.intrinsicWidth.coerceIn(64, 256)
                val h = drawable.intrinsicHeight.coerceIn(64, 256)
                Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888).also { bitmap ->
                    val canvas = Canvas(bitmap)
                    drawable.setBounds(0, 0, w, h)
                    drawable.draw(canvas)
                }
            }
            bmp.asImageBitmap()
        } catch (_: Throwable) {
            null
        }
    }

    fun resolveTargetPid(packageName: String, isRootAvailable: Boolean): Int? {
        if (!isRootAvailable) return null
        val clean = packageName.trim()
        if (!PKG_NAME_REGEX.matches(clean)) return null
        val out = rootEngine.runRootCommand("pidof '$clean' 2>/dev/null", timeoutMs = 1200L)
        return out.stdout.trim().split(WHITESPACE_REGEX).firstOrNull()?.toIntOrNull()
    }

    fun isAnyTargetRunning(packages: Set<String>, isRootAvailable: Boolean): Int? {
        if (!isRootAvailable || packages.isEmpty()) return null
        val safePkgs = packages.map { it.trim() }.filter { PKG_NAME_REGEX.matches(it) }
        if (safePkgs.isEmpty()) return null
        val args = safePkgs.joinToString(" ") { "'$it'" }
        val out = rootEngine.runRootCommand("pidof $args 2>/dev/null", timeoutMs = 1200L)
        return out.stdout.trim().split(WHITESPACE_REGEX).firstOrNull()?.toIntOrNull()
    }

    fun readCpuSnapshot(isRootAvailable: Boolean): CpuSnapshot {
        val now = System.currentTimeMillis()
        var statText: String? = null
        var loadAvgRaw: String? = null
        var tempRaw: String? = null
        if (isRootAvailable) {
            val batched = rootEngine.runRootCommand(
                "echo ===STAT===; cat /proc/stat 2>/dev/null; " +
                    "echo ===LOAD===; cat /proc/loadavg 2>/dev/null; " +
                    "echo ===TEMP===; cat /sys/class/thermal/thermal_zone0/temp 2>/dev/null; true",
                timeoutMs = 2000L
            )
            if (batched.stdout.isNotBlank()) {
                val sections = splitSections(batched.stdout)
                statText = sections["STAT"]?.takeIf { it.isNotBlank() }
                loadAvgRaw = sections["LOAD"]?.takeIf { it.isNotBlank() }
                tempRaw = sections["TEMP"]?.takeIf { it.isNotBlank() }
            }
        }
        if (statText == null) statText = readDirectFile("/proc/stat")
        if (loadAvgRaw == null) loadAvgRaw = readDirectFile("/proc/loadavg")
        if (tempRaw == null) tempRaw = readDirectFile("/sys/class/thermal/thermal_zone0/temp")

        val coreFreqs = readCoreFrequencies()
        val (ramUsedMb, ramTotalMb) = readMemoryMb()
        val socTemp = tempRaw?.trim()?.toFloatOrNull()
        val tempC = if (socTemp != null && socTemp > 0f) {
            if (socTemp > 1000f) socTemp / 1000f else socTemp
        } else {
            readBatteryTempC()
        }
        val loadAvg = loadAvgRaw?.trim()?.split(WHITESPACE_REGEX)?.take(3)?.joinToString(" ").orEmpty()
        val appCpuMs = Process.getElapsedCpuTime()

        if (!statText.isNullOrBlank()) {
            val parsed = parseProcStat(statText)
            if (parsed.isNotEmpty()) {
                val totalUsage = parsed.first()
                val coreUsages = if (parsed.size > 1) parsed.drop(1) else listOf(totalUsage)
                prevAppCpuMs = appCpuMs
                prevCpuTimestampMs = now
                return CpuSnapshot(
                    totalUsagePercent = totalUsage,
                    coreUsages = coreUsages,
                    coreFrequenciesMhz = coreFreqs,
                    appCpuMs = appCpuMs,
                    ramUsedMb = ramUsedMb,
                    ramTotalMb = ramTotalMb,
                    batteryTempC = tempC,
                    loadAvg = loadAvg,
                    sourceLabel = if (isRootAvailable) "/proc/stat (Root)" else "/proc/stat",
                    timestampMs = now
                )
            }
        }

        val dtMs = (now - prevCpuTimestampMs).coerceAtLeast(1L)
        val dAppCpu = (appCpuMs - prevAppCpuMs).coerceAtLeast(0L)
        val cores = Runtime.getRuntime().availableProcessors().coerceAtLeast(1)
        val freqDerivedLoad = if (coreFreqs.isNotEmpty()) {
            val maxFreq = (readMaxCoreFrequencyMhz() ?: 2400).coerceAtLeast(1)
            ((coreFreqs.average() / maxFreq) * 100.0).toFloat().coerceIn(2f, 100f)
        } else {
            ((dAppCpu.toFloat() / (dtMs * cores)) * 100f).coerceIn(1f, 100f)
        }
        prevAppCpuMs = appCpuMs
        prevCpuTimestampMs = now

        val perCoreApprox = if (coreFreqs.isNotEmpty()) {
            val maxFreq = (readMaxCoreFrequencyMhz() ?: 2400).coerceAtLeast(1)
            coreFreqs.map { ((it.toFloat() / maxFreq) * 100f).coerceIn(1f, 100f) }
        } else {
            List(cores) { freqDerivedLoad }
        }

        return CpuSnapshot(
            totalUsagePercent = freqDerivedLoad,
            coreUsages = perCoreApprox,
            coreFrequenciesMhz = coreFreqs,
            appCpuMs = appCpuMs,
            ramUsedMb = ramUsedMb,
            ramTotalMb = ramTotalMb,
            batteryTempC = tempC,
            loadAvg = loadAvg,
            sourceLabel = if (coreFreqs.isNotEmpty()) "CPUFreq (User)" else "ProcCPU (User)",
            timestampMs = now
        )
    }

    fun readNetworkThroughput(targetUid: Int?, sockets: List<SocketEntry>): NetworkThroughput {
        val now = System.currentTimeMillis()
        val rx = TrafficStats.getTotalRxBytes().let { if (it == TrafficStats.UNSUPPORTED.toLong()) 0L else it }
        val tx = TrafficStats.getTotalTxBytes().let { if (it == TrafficStats.UNSUPPORTED.toLong()) 0L else it }
        val dtSec = ((now - prevNetTimestampMs).coerceAtLeast(250L)) / 1000.0

        val rxRate = if (rx >= prevRxBytes) ((rx - prevRxBytes) / dtSec).toLong() else 0L
        val txRate = if (tx >= prevTxBytes) ((tx - prevTxBytes) / dtSec).toLong() else 0L

        prevRxBytes = rx
        prevTxBytes = tx
        prevNetTimestampMs = now

        val uidRx = targetUid?.let { uid ->
            TrafficStats.getUidRxBytes(uid).takeIf { it >= 0L }
        }
        val uidTx = targetUid?.let { uid ->
            TrafficStats.getUidTxBytes(uid).takeIf { it >= 0L }
        }

        val measuredLatency = measureSampleLatencyMs(sockets)

        return NetworkThroughput(
            totalRxBytes = rx,
            totalTxBytes = tx,
            rxBytesPerSec = rxRate,
            txBytesPerSec = txRate,
            targetUidRxBytes = uidRx,
            targetUidTxBytes = uidTx,
            activeSocketCount = sockets.size,
            targetSocketCount = sockets.count { it.matchesTarget },
            latencyMs = measuredLatency,
            timestampMs = now
        )
    }

    private val cachedLatencyMs = java.util.concurrent.atomic.AtomicInteger(0)
    private val lastLatencyProbeMs = java.util.concurrent.atomic.AtomicLong(0L)
    private val latencyProbeInFlight = java.util.concurrent.atomic.AtomicBoolean(false)
    private val latencyExecutor = java.util.concurrent.Executors.newSingleThreadExecutor()

    private fun measureSampleLatencyMs(sockets: List<SocketEntry>): Int {
        val now = System.currentTimeMillis()
        val currentCached = cachedLatencyMs.get()
        if (now - lastLatencyProbeMs.get() >= 5000L && latencyProbeInFlight.compareAndSet(false, true)) {
            lastLatencyProbeMs.set(now)
            // Probe neutral public TCP endpoint instead of opening unsolicited connects to the target game/app server
            val probeHost = "1.1.1.1"
            val probePort = 443
            latencyExecutor.execute {
                try {
                    val startNs = System.nanoTime()
                    java.net.Socket().use { s ->
                        s.connect(java.net.InetSocketAddress(probeHost, probePort), 350)
                    }
                    val rtt = ((System.nanoTime() - startNs) / 1_000_000L).toInt().coerceIn(1, 999)
                    cachedLatencyMs.set(rtt)
                } catch (_: Throwable) {
                    // Keep last valid RTT
                } finally {
                    latencyProbeInFlight.set(false)
                }
            }
        }
        return currentCached
    }

    fun readActiveSockets(
        isRootAvailable: Boolean,
        targetApp: TargetAppInfo,
        timeoutMs: Long = 2500L
    ): List<SocketEntry> {
        val results = mutableListOf<SocketEntry>()
        val procSources = listOf(
            "TCP" to "/proc/net/tcp",
            "UDP" to "/proc/net/udp",
            "TCP6" to "/proc/net/tcp6",
            "UDP6" to "/proc/net/udp6"
        )

        val contentsByProto = HashMap<String, String>(4)
        if (isRootAvailable) {
            val batched = rootEngine.runRootCommand(
                "echo ===TCP===; cat /proc/net/tcp 2>/dev/null; " +
                    "echo ===UDP===; cat /proc/net/udp 2>/dev/null; " +
                    "echo ===TCP6===; cat /proc/net/tcp6 2>/dev/null; " +
                    "echo ===UDP6===; cat /proc/net/udp6 2>/dev/null; true",
                timeoutMs = timeoutMs
            )
            if (batched.stdout.isNotBlank()) {
                val sections = splitSections(batched.stdout)
                for ((proto, _) in procSources) {
                    sections[proto]?.takeIf { it.isNotBlank() }?.let { contentsByProto[proto] = it }
                }
            }
        }
        for ((proto, path) in procSources) {
            if (proto !in contentsByProto) {
                readDirectFile(path)?.let { contentsByProto[proto] = it }
            }
        }

        for ((proto, _) in procSources) {
            val content = contentsByProto[proto] ?: continue
            val isIpv6 = proto.endsWith("6")
            val isUdp = proto.startsWith("UDP")
            val lines = content.lines()
            for (i in 1 until lines.size) {
                val trimmed = lines[i].trim()
                if (trimmed.isEmpty()) continue
                val parts = trimmed.split(WHITESPACE_REGEX)
                if (parts.size < 8) continue
                val localPair = parseProcHexAddrPort(parts[1], isIpv6) ?: continue
                val remPair = parseProcHexAddrPort(parts[2], isIpv6) ?: continue
                val stateCode = parts[3]
                val uid = parts[7].toIntOrNull() ?: -1
                val matchesTarget = isTargetSocket(
                    uid = uid,
                    localPort = localPair.second,
                    remotePort = remPair.second,
                    targetApp = targetApp
                )
                results.add(
                    SocketEntry(
                        protocol = proto,
                        localAddress = localPair.first,
                        localPort = localPair.second,
                        remoteAddress = remPair.first,
                        remotePort = remPair.second,
                        state = mapTcpState(stateCode, isUdp),
                        uid = uid,
                        matchesTarget = matchesTarget
                    )
                )
            }
        }

        // Fallback to ss -tunaen under root if /proc/net/* yielded nothing
        if (results.isEmpty() && isRootAvailable) {
            val ssRes = rootEngine.runRootCommand("ss -tunaen 2>/dev/null", timeoutMs = 2000L)
            if (ssRes.exitCode == 0 && ssRes.stdout.isNotBlank()) {
                parseSsOutput(ssRes.stdout, targetApp, results)
            }
        }

        return results.sortedWith(
            compareByDescending<SocketEntry> { it.matchesTarget }
                .thenBy { it.protocol }
                .thenByDescending { it.remotePort }
        )
    }

    private fun parseSsOutput(raw: String, targetApp: TargetAppInfo, out: MutableList<SocketEntry>) {
        for (line in raw.lines().drop(1)) {
            val trimmed = line.trim()
            if (trimmed.isEmpty()) continue
            val parts = trimmed.split(WHITESPACE_REGEX)
            if (parts.size < 6) continue
            val netid = parts.getOrNull(0)?.uppercase() ?: continue
            if (!netid.startsWith("TCP") && !netid.startsWith("UDP")) continue
            val state = parts.getOrNull(1)?.uppercase() ?: "UNKNOWN"
            val localToken = parts.getOrNull(4) ?: continue
            val remoteToken = parts.getOrNull(5) ?: continue
            val local = parseEndpointAddrPort(localToken) ?: continue
            val remote = parseEndpointAddrPort(remoteToken) ?: continue
            val uidMatch = SS_UID_REGEX.find(trimmed)
            val uid = uidMatch?.groupValues?.getOrNull(1)?.toIntOrNull() ?: -1
            val isV6 = local.first.contains(':') || remote.first.contains(':')
            val proto = when {
                netid.startsWith("UDP") && isV6 -> "UDP6"
                netid.startsWith("UDP") -> "UDP"
                isV6 -> "TCP6"
                else -> "TCP"
            }
            out.add(
                SocketEntry(
                    protocol = proto,
                    localAddress = local.first,
                    localPort = local.second,
                    remoteAddress = remote.first,
                    remotePort = remote.second,
                    state = state,
                    uid = uid,
                    matchesTarget = isTargetSocket(uid, local.second, remote.second, targetApp)
                )
            )
        }
    }

    private fun parseEndpointAddrPort(token: String): Pair<String, Int>? {
        val lastColon = token.lastIndexOf(':')
        if (lastColon <= 0 || lastColon == token.lastIndex) return null
        val portStr = token.substring(lastColon + 1)
        val port = if (portStr == "*") 0 else portStr.toIntOrNull() ?: return null
        var host = token.substring(0, lastColon).trim('[', ']')
        val pctIdx = host.indexOf('%')
        if (pctIdx > 0) host = host.substring(0, pctIdx)
        if (host.startsWith("::ffff:", ignoreCase = true)) host = host.substring(7)
        if (host == "*") host = "0.0.0.0"
        return host to port
    }

    private fun splitSections(raw: String): Map<String, String> {
        val map = HashMap<String, String>()
        var currentKey: String? = null
        val currentBuf = StringBuilder()
        for (line in raw.lines()) {
            if (line.startsWith("===") && line.endsWith("===") && line.length > 6) {
                currentKey?.let { map[it] = currentBuf.toString() }
                currentKey = line.substring(3, line.length - 3)
                currentBuf.setLength(0)
            } else if (currentKey != null) {
                currentBuf.append(line).append('\n')
            }
        }
        currentKey?.let { map[it] = currentBuf.toString() }
        return map
    }

    private fun isTargetSocket(
        uid: Int,
        localPort: Int,
        remotePort: Int,
        targetApp: TargetAppInfo
    ): Boolean {
        if (uid < 0) return false
        return uid in targetApp.targetUids || (targetApp.uid != null && uid == targetApp.uid)
    }

    private fun readDirectFile(path: String): String? {
        return try {
            val file = File(path)
            if (file.canRead()) {
                file.readText().takeIf { it.isNotBlank() }
            } else null
        } catch (_: Throwable) {
            null
        }
    }

    private fun parseProcStat(statText: String): List<Float> {
        val cpuLines = statText.lines().filter { it.startsWith("cpu") }
        if (cpuLines.isEmpty()) return emptyList()

        val newTotals = LongArray(cpuLines.size)
        val newIdles = LongArray(cpuLines.size)
        val usages = mutableListOf<Float>()

        cpuLines.forEachIndexed { idx, line ->
            val tokens = line.trim().split(WHITESPACE_REGEX).drop(1)
            val nums = tokens.mapNotNull { it.toLongOrNull() }
            if (nums.size >= 4) {
                val idle = nums[3] + (nums.getOrNull(4) ?: 0L)
                val total = nums.sum()
                newTotals[idx] = total
                newIdles[idx] = idle

                val prevT = prevTotalCpu?.getOrNull(idx) ?: 0L
                val prevI = prevIdleCpu?.getOrNull(idx) ?: 0L
                val diffTotal = (total - prevT).coerceAtLeast(0L)
                val diffIdle = (idle - prevI).coerceAtLeast(0L)
                val pct = if (prevT > 0L && diffTotal > 0L) {
                    (((diffTotal - diffIdle).toFloat() / diffTotal.toFloat()) * 100f).coerceIn(0f, 100f)
                } else {
                    0f
                }
                usages.add(pct)
            }
        }
        prevTotalCpu = newTotals
        prevIdleCpu = newIdles
        return usages
    }

    private fun readCoreFrequencies(): List<Int> {
        val freqs = mutableListOf<Int>()
        val coreCount = Runtime.getRuntime().availableProcessors().coerceIn(1, 16)
        for (i in 0 until coreCount) {
            val f = File("/sys/devices/system/cpu/cpu$i/cpufreq/scaling_cur_freq")
            val khz = try {
                if (f.canRead()) f.readText().trim().toIntOrNull() else null
            } catch (_: Throwable) {
                null
            }
            if (khz != null && khz > 0) {
                freqs.add(khz / 1000)
            }
        }
        return freqs
    }

    private fun readMaxCoreFrequencyMhz(): Int? {
        val f = File("/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq")
        return try {
            if (f.canRead()) f.readText().trim().toIntOrNull()?.div(1000) else null
        } catch (_: Throwable) {
            null
        }
    }

    private fun readMemoryMb(): Pair<Long, Long> {
        val am = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager ?: return 0L to 0L
        val info = ActivityManager.MemoryInfo()
        am.getMemoryInfo(info)
        val totalMb = info.totalMem / (1024L * 1024L)
        val availMb = info.availMem / (1024L * 1024L)
        return (totalMb - availMb).coerceAtLeast(0L) to totalMb
    }



    private fun readBatteryTempC(): Float {
        return try {
            val intent = context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
            val tenths = intent?.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, 0) ?: 0
            tenths / 10f
        } catch (_: Throwable) {
            0f
        }
    }

    private fun parseProcHexAddrPort(token: String, isIpv6: Boolean): Pair<String, Int>? {
        val parts = token.split(":")
        if (parts.size != 2) return null
        val hexIp = parts[0]
        val port = parts[1].toIntOrNull(16) ?: return null
        val ip = try {
            if (!isIpv6 && hexIp.length == 8) {
                val bytes = byteArrayOf(
                    hexIp.substring(6, 8).toInt(16).toByte(),
                    hexIp.substring(4, 6).toInt(16).toByte(),
                    hexIp.substring(2, 4).toInt(16).toByte(),
                    hexIp.substring(0, 2).toInt(16).toByte()
                )
                InetAddress.getByAddress(bytes).hostAddress ?: "0.0.0.0"
            } else if (isIpv6 && hexIp.length == 32) {
                val raw = ByteArray(16)
                for (w in 0 until 4) {
                    val wordHex = hexIp.substring(w * 8, (w + 1) * 8)
                    raw[w * 4 + 0] = wordHex.substring(6, 8).toInt(16).toByte()
                    raw[w * 4 + 1] = wordHex.substring(4, 6).toInt(16).toByte()
                    raw[w * 4 + 2] = wordHex.substring(2, 4).toInt(16).toByte()
                    raw[w * 4 + 3] = wordHex.substring(0, 2).toInt(16).toByte()
                }
                InetAddress.getByAddress(raw).hostAddress ?: "::"
            } else {
                hexIp
            }
        } catch (_: Throwable) {
            hexIp
        }
        return ip to port
    }

    private fun mapTcpState(codeHex: String, isUdp: Boolean): String {
        if (isUdp) return if (codeHex == "07") "UNCONN" else "ESTABLISHED"
        return when (codeHex.uppercase()) {
            "01" -> "ESTABLISHED"
            "02" -> "SYN_SENT"
            "03" -> "SYN_RECV"
            "04" -> "FIN_WAIT1"
            "05" -> "FIN_WAIT2"
            "06" -> "TIME_WAIT"
            "07" -> "CLOSE"
            "08" -> "CLOSE_WAIT"
            "09" -> "LAST_ACK"
            "0A" -> "LISTEN"
            "0B" -> "CLOSING"
            else -> "STATE_$codeHex"
        }
    }

    companion object {
        private val WHITESPACE_REGEX = Regex("\\s+")
        private val SS_UID_REGEX = Regex("uid:(\\d+)")
        private val PKG_NAME_REGEX = Regex("^[a-zA-Z0-9._:]+$")
    }
}
