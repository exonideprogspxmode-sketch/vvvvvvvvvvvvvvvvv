package com.example.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.Collections

/**
 * Per-UID & IP root firewall controller using iptables/ip6tables via libsu.
 * Always tracks applied rules so Stop/Destroy cleanly removes every rule.
 */
class FirewallController(
    private val rootEngine: RootDiagnosticsEngine
) {
    private val appliedInboundUids = Collections.synchronizedSet(mutableSetOf<Int>())
    private val appliedOutboundUids = Collections.synchronizedSet(mutableSetOf<Int>())
    private val appliedBlockedIps = Collections.synchronizedSet(mutableSetOf<String>())
    private val appliedInboundPorts = Collections.synchronizedSet(mutableSetOf<Int>())

    suspend fun setPauseOutgoing(uids: Set<Int>, enabled: Boolean): Boolean = withContext(Dispatchers.IO) {
        if (uids.isEmpty()) return@withContext false
        var allOk = true
        for (uid in uids) {
            if (uid < 0) continue
            if (enabled) {
                val cmd = "(iptables -C OUTPUT -m owner --uid-owner $uid -j DROP 2>/dev/null || " +
                    "iptables -I OUTPUT 1 -m owner --uid-owner $uid -j DROP) && " +
                    "(ip6tables -C OUTPUT -m owner --uid-owner $uid -j DROP 2>/dev/null || " +
                    "ip6tables -I OUTPUT 1 -m owner --uid-owner $uid -j DROP 2>/dev/null || true)"
                val res = rootEngine.runRootCommand(cmd, timeoutMs = 2000L)
                if (res.exitCode == 0) {
                    appliedOutboundUids.add(uid)
                } else {
                    allOk = false
                }
            } else {
                rootEngine.runRootCommand(
                    "iptables -D OUTPUT -m owner --uid-owner $uid -j DROP 2>/dev/null; " +
                        "ip6tables -D OUTPUT -m owner --uid-owner $uid -j DROP 2>/dev/null; true",
                    timeoutMs = 2000L
                )
                appliedOutboundUids.remove(uid)
            }
        }
        allOk
    }

    suspend fun setPauseIncoming(
        uids: Set<Int>,
        trackedPorts: Set<Int>,
        enabled: Boolean
    ): Boolean = withContext(Dispatchers.IO) {
        var applied = false
        for (uid in uids) {
            if (uid < 0) continue
            if (enabled) {
                // Attempt xt_owner on INPUT first (supported on BPF/patched Android kernels)
                val ownerCmd = "(iptables -C INPUT -m owner --uid-owner $uid -j DROP 2>/dev/null || " +
                    "iptables -I INPUT 1 -m owner --uid-owner $uid -j DROP 2>/dev/null) && " +
                    "(ip6tables -C INPUT -m owner --uid-owner $uid -j DROP 2>/dev/null || " +
                    "ip6tables -I INPUT 1 -m owner --uid-owner $uid -j DROP 2>/dev/null || true)"
                val ownerRes = rootEngine.runRootCommand(ownerCmd, timeoutMs = 2000L)
                if (ownerRes.exitCode == 0) {
                    appliedInboundUids.add(uid)
                    applied = true
                }
            } else {
                rootEngine.runRootCommand(
                    "iptables -D INPUT -m owner --uid-owner $uid -j DROP 2>/dev/null; " +
                        "ip6tables -D INPUT -m owner --uid-owner $uid -j DROP 2>/dev/null; true",
                    timeoutMs = 1500L
                )
                appliedInboundUids.remove(uid)
                applied = true
            }
        }
        // Fallback port-scoped INPUT rule if kernel doesn't support --uid-owner on INPUT
        val validPorts = trackedPorts.filter { it in 1..65535 }.take(8)
        if (enabled && !applied && validPorts.isNotEmpty()) {
            for (port in validPorts) {
                val cmd = "(iptables -C INPUT -p udp --dport $port -j DROP 2>/dev/null || iptables -I INPUT 1 -p udp --dport $port -j DROP 2>/dev/null) && " +
                    "(iptables -C INPUT -p tcp --dport $port -j DROP 2>/dev/null || iptables -I INPUT 1 -p tcp --dport $port -j DROP 2>/dev/null) && " +
                    "(ip6tables -C INPUT -p udp --dport $port -j DROP 2>/dev/null || ip6tables -I INPUT 1 -p udp --dport $port -j DROP 2>/dev/null || true) && " +
                    "(ip6tables -C INPUT -p tcp --dport $port -j DROP 2>/dev/null || ip6tables -I INPUT 1 -p tcp --dport $port -j DROP 2>/dev/null || true)"
                val res = rootEngine.runRootCommand(cmd, timeoutMs = 1500L)
                if (res.exitCode == 0) {
                    appliedInboundPorts.add(port)
                    applied = true
                }
            }
        } else if (!enabled) {
            val portsToClear = synchronized(appliedInboundPorts) {
                (appliedInboundPorts + validPorts).toSet().also { appliedInboundPorts.clear() }
            }
            if (portsToClear.isNotEmpty()) {
                val cmd = buildString {
                    for (port in portsToClear) {
                        append("iptables -D INPUT -p udp --dport $port -j DROP 2>/dev/null; ")
                        append("iptables -D INPUT -p tcp --dport $port -j DROP 2>/dev/null; ")
                        append("ip6tables -D INPUT -p udp --dport $port -j DROP 2>/dev/null; ")
                        append("ip6tables -D INPUT -p tcp --dport $port -j DROP 2>/dev/null; ")
                    }
                    append("true")
                }
                rootEngine.runRootCommand(cmd, timeoutMs = 2000L)
            }
        }
        applied
    }

    suspend fun setBlockedIp(ip: String, blocked: Boolean): Boolean = withContext(Dispatchers.IO) {
        val clean = ip.trim()
        if (!clean.matches(Regex("^[0-9a-fA-F:.]+$"))) return@withContext false
        val bin = if (clean.contains(":")) "ip6tables" else "iptables"
        return@withContext if (blocked) {
            val res = rootEngine.runRootCommand(
                "($bin -C OUTPUT -d $clean -j DROP 2>/dev/null || $bin -I OUTPUT 1 -d $clean -j DROP) && " +
                    "($bin -C INPUT -s $clean -j DROP 2>/dev/null || $bin -I INPUT 1 -s $clean -j DROP)",
                timeoutMs = 2000L
            )
            if (res.exitCode == 0) appliedBlockedIps.add(clean)
            res.exitCode == 0
        } else {
            rootEngine.runRootCommand(
                "$bin -D OUTPUT -d $clean -j DROP 2>/dev/null; $bin -D INPUT -s $clean -j DROP 2>/dev/null; true",
                timeoutMs = 2000L
            )
            appliedBlockedIps.remove(clean)
            true
        }
    }

    suspend fun clearAllRules() = withContext(Dispatchers.IO) {
        val inUids = synchronized(appliedInboundUids) { appliedInboundUids.toList().also { appliedInboundUids.clear() } }
        val outUids = synchronized(appliedOutboundUids) { appliedOutboundUids.toList().also { appliedOutboundUids.clear() } }
        val ips = synchronized(appliedBlockedIps) { appliedBlockedIps.toList().also { appliedBlockedIps.clear() } }
        val inPorts = synchronized(appliedInboundPorts) { appliedInboundPorts.toList().also { appliedInboundPorts.clear() } }

        if (inUids.isEmpty() && outUids.isEmpty() && ips.isEmpty() && inPorts.isEmpty()) return@withContext

        val batched = buildString {
            for (uid in outUids) {
                append("iptables -D OUTPUT -m owner --uid-owner $uid -j DROP 2>/dev/null; ")
                append("ip6tables -D OUTPUT -m owner --uid-owner $uid -j DROP 2>/dev/null; ")
            }
            for (uid in inUids) {
                append("iptables -D INPUT -m owner --uid-owner $uid -j DROP 2>/dev/null; ")
                append("ip6tables -D INPUT -m owner --uid-owner $uid -j DROP 2>/dev/null; ")
            }
            for (port in inPorts) {
                append("iptables -D INPUT -p udp --dport $port -j DROP 2>/dev/null; ")
                append("iptables -D INPUT -p tcp --dport $port -j DROP 2>/dev/null; ")
                append("ip6tables -D INPUT -p udp --dport $port -j DROP 2>/dev/null; ")
                append("ip6tables -D INPUT -p tcp --dport $port -j DROP 2>/dev/null; ")
            }
            for (ip in ips) {
                val bin = if (ip.contains(":")) "ip6tables" else "iptables"
                append("$bin -D OUTPUT -d $ip -j DROP 2>/dev/null; ")
                append("$bin -D INPUT -s $ip -j DROP 2>/dev/null; ")
            }
            append("true")
        }
        rootEngine.runRootCommand(batched, timeoutMs = 3000L)
    }
}
