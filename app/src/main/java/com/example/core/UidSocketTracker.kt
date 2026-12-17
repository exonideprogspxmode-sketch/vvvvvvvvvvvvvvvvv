package com.example.core

import com.example.model.SocketEntry
import com.example.model.TargetAppInfo
import java.net.NetworkInterface
import java.util.concurrent.ConcurrentHashMap

data class UidSocketSnapshot(
    val uids: Set<Int>,
    val activeLocalPorts: Set<Int>,
    val activeRemotePorts: Set<Int>,
    val portToUid: Map<String, Int>,
    val endpointToUid: Map<String, Int>,
    val updatedAtMs: Long = System.currentTimeMillis()
)

private data class TimedUid(
    val uid: Int,
    val seenAtMs: Long
)

/**
 * Tracks live /proc/net/tcp, tcp6, udp, udp6 socket mappings per UID with strict protocol-family
 * isolation (TCP vs UDP) and short TTL expiry for closing packets. Replaces stale port ownership
 * immediately when another UID binds the same local port so cross-app traffic never leaks.
 */
class UidSocketTracker {

    @Volatile
    private var activeAddrPortUid: Map<String, Int> = emptyMap()
    @Volatile
    private var activePortUid: Map<String, Int> = emptyMap()
    @Volatile
    private var knownLocalIps: Set<String> = emptySet()
    @Volatile
    private var interfaceLocalIps: Set<String> = emptySet()
    private val recentAddrPortUid = ConcurrentHashMap<String, TimedUid>()
    private val recentPortUid = ConcurrentHashMap<String, TimedUid>()
    private val endpointUidMap = ConcurrentHashMap<String, TimedUid>()

    @Volatile
    private var lastSnapshot = UidSocketSnapshot(emptySet(), emptySet(), emptySet(), emptyMap(), emptyMap())

    fun clear() {
        activeAddrPortUid = emptyMap()
        activePortUid = emptyMap()
        knownLocalIps = interfaceLocalIps
        recentAddrPortUid.clear()
        recentPortUid.clear()
        endpointUidMap.clear()
        lastSnapshot = UidSocketSnapshot(emptySet(), emptySet(), emptySet(), emptyMap(), emptyMap())
    }

    /** Seeds device-local interface IPv4/IPv6 addresses without blocking on DNS. */
    fun refreshInterfaceLocalIps() {
        val discovered = HashSet<String>(16)
        runCatching {
            val ifaces = NetworkInterface.getNetworkInterfaces() ?: return@runCatching
            while (ifaces.hasMoreElements()) {
                val iface = ifaces.nextElement()
                val addrs = iface.inetAddresses
                while (addrs.hasMoreElements()) {
                    val raw = addrs.nextElement().hostAddress ?: continue
                    val norm = normalizeIp(raw)
                    if (norm.isNotEmpty() && norm != "0.0.0.0" && norm != "::") {
                        discovered.add(norm)
                    }
                }
            }
        }
        if (discovered.isNotEmpty()) {
            interfaceLocalIps = discovered
            knownLocalIps = knownLocalIps + discovered
        }
    }

    fun isKnownLocalIp(ip: String): Boolean {
        val norm = normalizeIp(ip)
        return norm in knownLocalIps || norm in interfaceLocalIps
    }

    fun updateFromSockets(
        targetApp: TargetAppInfo,
        sockets: List<SocketEntry>,
        allowEmpty: Boolean = false
    ): UidSocketSnapshot {
        if (sockets.isEmpty() && !allowEmpty && activeAddrPortUid.isNotEmpty()) {
            // Preserve last valid snapshot across transient su timeouts / partial /proc/net reads
            return lastSnapshot
        }
        val now = System.currentTimeMillis()
        val targetUids = buildSet {
            addAll(targetApp.targetUids)
            targetApp.uid?.let { add(it) }
        }

        val localPorts = HashSet<Int>()
        val remotePorts = HashSet<Int>()
        val freshAddrPort = HashMap<String, Int>(sockets.size * 2)
        val freshPort = HashMap<String, Int>(sockets.size * 2)
        val freshEndpoints = HashMap<String, Int>(sockets.size * 2)
        val freshLocalIps = HashSet<String>(interfaceLocalIps)

        for (s in sockets) {
            if (s.uid < 0 || s.localPort <= 0) continue
            val family = normalizeFamily(s.protocol)
            val localIp = normalizeIp(s.localAddress)
            val remoteIp = normalizeIp(s.remoteAddress)

            if (localIp.isNotEmpty() && localIp != "0.0.0.0" && localIp != "::") {
                freshLocalIps.add(localIp)
            }

            val addrPortKey = "$family:$localIp:${s.localPort}"
            val portKey = "$family:${s.localPort}"
            val prevAddrUid = freshAddrPort[addrPortKey]
            freshAddrPort[addrPortKey] = when {
                prevAddrUid == null || prevAddrUid == s.uid -> s.uid
                else -> AMBIGUOUS_UID
            }
            val prevPortUid = freshPort[portKey]
            freshPort[portKey] = when {
                prevPortUid == null || prevPortUid == s.uid -> s.uid
                else -> AMBIGUOUS_UID
            }

            // Immediately overwrite recent cache on port reuse by a different UID (drop if ambiguous)
            val timed = TimedUid(s.uid, now)
            if (freshAddrPort[addrPortKey] != AMBIGUOUS_UID) {
                recentAddrPortUid[addrPortKey] = timed
            } else {
                recentAddrPortUid.remove(addrPortKey)
            }
            if (freshPort[portKey] != AMBIGUOUS_UID) {
                recentPortUid[portKey] = timed
            } else {
                recentPortUid.remove(portKey)
            }

            if (s.remotePort > 0 && remoteIp != "0.0.0.0" && remoteIp != "::") {
                val epFwd = "$family:${s.localPort}->$remoteIp:${s.remotePort}"
                val epRev = "$family:$remoteIp:${s.remotePort}->${s.localPort}"
                freshEndpoints[epFwd] = s.uid
                freshEndpoints[epRev] = s.uid
                endpointUidMap[epFwd] = timed
                endpointUidMap[epRev] = timed
            }

            if (s.uid in targetUids) {
                localPorts.add(s.localPort)
                if (s.remotePort > 0) remotePorts.add(s.remotePort)
            }
        }

        // Atomic reference swaps eliminate empty-map windows during concurrent tcpdump reads
        activeAddrPortUid = freshAddrPort
        activePortUid = freshPort
        knownLocalIps = freshLocalIps

        // Prune expired closing-socket entries
        val portCutoff = now - RECENT_PORT_TTL_MS
        val epCutoff = now - ENDPOINT_TTL_MS
        if (recentPortUid.size > 2000 || recentAddrPortUid.size > 2000) {
            recentPortUid.entries.removeIf { it.value.seenAtMs < portCutoff }
            recentAddrPortUid.entries.removeIf { it.value.seenAtMs < portCutoff }
        }
        if (endpointUidMap.size > 3000) {
            endpointUidMap.entries.removeIf { it.value.seenAtMs < epCutoff }
        }

        val snap = UidSocketSnapshot(
            uids = targetUids,
            activeLocalPorts = localPorts,
            activeRemotePorts = remotePorts,
            portToUid = freshPort,
            endpointToUid = freshEndpoints,
            updatedAtMs = now
        )
        lastSnapshot = snap
        return snap
    }

    fun resolvePacketUid(
        protocol: String,
        srcIp: String,
        srcPort: Int,
        dstIp: String,
        dstPort: Int
    ): Int? {
        if (srcPort <= 0 && dstPort <= 0) return null
        val now = System.currentTimeMillis()
        val family = normalizeFamily(protocol)
        val nSrcIp = normalizeIp(srcIp)
        val nDstIp = normalizeIp(dstIp)

        // 1. Exact protocol + 4-tuple endpoint match (within TTL)
        val outKey = "$family:$srcPort->$nDstIp:$dstPort"
        endpointUidMap[outKey]?.takeIf { now - it.seenAtMs <= ENDPOINT_TTL_MS }?.let { return it.uid }
        val inKey = "$family:$nSrcIp:$srcPort->$dstPort"
        endpointUidMap[inKey]?.takeIf { now - it.seenAtMs <= ENDPOINT_TTL_MS }?.let { return it.uid }

        val addrPortSnapshot = activeAddrPortUid
        val portSnapshot = activePortUid
        val localIps = knownLocalIps
        val srcIsLocal = isLocalOrPrivate(nSrcIp, localIps)
        val dstIsLocal = isLocalOrPrivate(nDstIp, localIps)

        // 2. Exact active local (family, ip, port) match
        addrPortSnapshot["$family:$nSrcIp:$srcPort"]?.takeIf { it >= 0 }?.let { return it }
        addrPortSnapshot["$family:$nDstIp:$dstPort"]?.takeIf { it >= 0 }?.let { return it }

        // 3. Active local wildcard port match — restricted strictly to local-side endpoints
        // and non-ambiguous ports (AMBIGUOUS_UID sentinel rejects shared SO_REUSEPORT/dual-stack).
        if (srcIsLocal && srcPort >= 1024) {
            portSnapshot["$family:$srcPort"]?.takeIf { it >= 0 }?.let { return it }
        }
        if (dstIsLocal && dstPort >= 1024) {
            portSnapshot["$family:$dstPort"]?.takeIf { it >= 0 }?.let { return it }
        }

        // 4. Short-lived recent closing-socket cache (handles final FIN/ACK/RST)
        recentAddrPortUid["$family:$nSrcIp:$srcPort"]?.takeIf { it.uid >= 0 && now - it.seenAtMs <= RECENT_PORT_TTL_MS }?.let { return it.uid }
        recentAddrPortUid["$family:$nDstIp:$dstPort"]?.takeIf { it.uid >= 0 && now - it.seenAtMs <= RECENT_PORT_TTL_MS }?.let { return it.uid }
        if (srcIsLocal && srcPort >= 1024) {
            recentPortUid["$family:$srcPort"]?.takeIf { it.uid >= 0 && now - it.seenAtMs <= RECENT_PORT_TTL_MS }?.let { return it.uid }
        }
        if (dstIsLocal && dstPort >= 1024) {
            recentPortUid["$family:$dstPort"]?.takeIf { it.uid >= 0 && now - it.seenAtMs <= RECENT_PORT_TTL_MS }?.let { return it.uid }
        }

        return null
    }

    fun getTrackedLocalPorts(): Set<Int> = lastSnapshot.activeLocalPorts

    private fun isLocalOrPrivate(ip: String, localIps: Set<String>): Boolean {
        if (ip.isEmpty()) return false
        if (ip in localIps) return true
        if (ip == "0.0.0.0" || ip == "::" || ip == "::1") return true
        if (ip.startsWith("10.") || ip.startsWith("192.168.") || ip.startsWith("127.") || ip.startsWith("169.254.")) return true
        if (ip.startsWith("172.")) {
            val second = ip.substringAfter("172.").substringBefore('.').toIntOrNull()
            if (second != null && second in 16..31) return true
        }
        if (ip.startsWith("100.")) {
            val second = ip.substringAfter("100.").substringBefore('.').toIntOrNull()
            if (second != null && second in 64..127) return true
        }
        return ip.startsWith("fe80:") || ip.startsWith("fc") || ip.startsWith("fd")
    }

    private fun normalizeFamily(protocol: String): String {
        val upper = protocol.uppercase()
        return when {
            upper.startsWith("UDP") || upper == "QUIC" || upper == "DNS" -> "UDP"
            upper.startsWith("TCP") || upper == "TLS" || upper == "HTTP" || upper == "WS" -> "TCP"
            else -> upper
        }
    }

    internal fun normalizeIp(ip: String): String {
        var clean = ip.trim().lowercase().trim('[', ']')
        val pct = clean.indexOf('%')
        if (pct > 0) clean = clean.substring(0, pct)
        if (!clean.contains(':')) return clean
        return canonicalizeIpv6(clean)
    }

    /** Zero-DNS canonicalizer mapping any compressed/expanded IPv6 literal to 8 zero-stripped lowercase hextets (or :: / ::1 / IPv4 for ::ffff:). */
    private fun canonicalizeIpv6(raw: String): String {
        if (raw.startsWith("::ffff:") && raw.indexOf('.', 7) > 0) {
            return raw.substring(7)
        }
        val expanded = if (raw.contains('.')) {
            val lastColon = raw.lastIndexOf(':')
            if (lastColon <= 0) return raw
            val v4Parts = raw.substring(lastColon + 1).split('.')
            if (v4Parts.size != 4) return raw
            val octets = v4Parts.map { it.toIntOrNull()?.takeIf { o -> o in 0..255 } ?: return raw }
            val hi = ((octets[0] shl 8) or octets[1]).toString(16)
            val lo = ((octets[2] shl 8) or octets[3]).toString(16)
            raw.substring(0, lastColon + 1) + "$hi:$lo"
        } else {
            raw
        }

        val groups = IntArray(8)
        val dbl = expanded.indexOf("::")
        if (dbl >= 0) {
            if (expanded.indexOf("::", dbl + 2) >= 0) return raw
            val left = if (dbl == 0) emptyList() else expanded.substring(0, dbl).split(':')
            val rightStr = expanded.substring(dbl + 2)
            val right = if (rightStr.isEmpty()) emptyList() else rightStr.split(':')
            val missing = 8 - (left.size + right.size)
            if (missing < 0) return raw
            for (i in left.indices) {
                groups[i] = left[i].toIntOrNull(16)?.takeIf { it in 0..0xFFFF } ?: return raw
            }
            for (i in right.indices) {
                groups[left.size + missing + i] = right[i].toIntOrNull(16)?.takeIf { it in 0..0xFFFF } ?: return raw
            }
        } else {
            val parts = expanded.split(':')
            if (parts.size != 8) return raw
            for (i in 0 until 8) {
                groups[i] = parts[i].toIntOrNull(16)?.takeIf { it in 0..0xFFFF } ?: return raw
            }
        }

        // Convert IPv4-mapped ::ffff:xxxx:yyyy to dotted IPv4
        if (groups[0] == 0 && groups[1] == 0 && groups[2] == 0 && groups[3] == 0 &&
            groups[4] == 0 && groups[5] == 0xFFFF
        ) {
            return "${groups[6] ushr 8}.${groups[6] and 0xFF}.${groups[7] ushr 8}.${groups[7] and 0xFF}"
        }
        val allZero = groups.all { it == 0 }
        if (allZero) return "::"
        if (groups[0] == 0 && groups[1] == 0 && groups[2] == 0 && groups[3] == 0 &&
            groups[4] == 0 && groups[5] == 0 && groups[6] == 0 && groups[7] == 1
        ) {
            return "::1"
        }
        return groups.joinToString(":") { it.toString(16) }
    }

    companion object {
        private const val AMBIGUOUS_UID = -1
        private const val RECENT_PORT_TTL_MS = 6_000L
        private const val ENDPOINT_TTL_MS = 10_000L
    }
}
