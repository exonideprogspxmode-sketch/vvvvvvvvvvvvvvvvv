package com.example.model

enum class TelemetryMode {
    ROOT_KERNEL,
    USER_SPACE
}

enum class RootAvailabilityStatus(val label: String) {
    ROOT_AVAILABLE("Root Available"),
    PERMISSION_DENIED("Permission Denied"),
    NOT_AVAILABLE("Not Available")
}

data class RootStatus(
    val isRootAvailable: Boolean = false,
    val availability: RootAvailabilityStatus = RootAvailabilityStatus.NOT_AVAILABLE,
    val rootManagerName: String = "Checking...",
    val suBinaryPath: String? = null,
    val uidOutput: String = "Checking...",
    val kernelRelease: String = "",
    val selinuxMode: String = "",
    val hasTcpdump: Boolean = false,
    val tcpdumpPath: String? = null,
    val hasSs: Boolean = false,
    val checkedAtMs: Long = 0L,
    val mode: TelemetryMode = TelemetryMode.USER_SPACE,
    val diagnosticNote: String = "Probing su & root manager...",
    val troubleshootingGuide: String = ""
)

data class InstalledAppEntry(
    val packageName: String,
    val displayName: String,
    val uid: Int,
    val isGame: Boolean = false
)

data class TargetAppInfo(
    val packageName: String = "com.dts.freefireth",
    val displayName: String = "Free Fire",
    val selectedPackages: Set<String> = setOf("com.dts.freefireth"),
    val selectedDisplayNames: List<String> = listOf("Free Fire"),
    val targetUids: Set<Int> = emptySet(),
    val trackedUidPorts: Set<Int> = emptySet(),
    val isInstalled: Boolean = false,
    val uid: Int? = null,
    val pid: Int? = null,
    val muxFilterEnabled: Boolean = true,
    val customPorts: List<Int> = listOf(39698, 39700, 39800, 10001, 443, 80)
)

data class ExternalModuleInfo(
    val isLoaded: Boolean = false,
    val moduleId: String = "",
    val name: String = "No Module Imported",
    val version: String = "-",
    val author: String = "-",
    val targetPackage: String = "com.dts.freefireth",
    val targetPorts: List<Int> = emptyList(),
    val decoderCount: Int = 0,
    val fileSizeBytes: Long = 0L,
    val sha256Short: String = "",
    val importedAtMs: Long = 0L,
    val statusMessage: String = "Import a .tgcx module or load assets module in Settings"
)

data class TrafficFilterRules(
    val blacklist: Set<String> = emptySet(),
    val whitelist: Set<String> = emptySet(),
    val pauseInbound: Boolean = false,
    val pauseOutbound: Boolean = false,
    val searchQuery: String = ""
)

data class CpuSnapshot(
    val totalUsagePercent: Float = 0f,
    val coreUsages: List<Float> = emptyList(),
    val coreFrequenciesMhz: List<Int> = emptyList(),
    val appCpuMs: Long = 0L,
    val ramUsedMb: Long = 0L,
    val ramTotalMb: Long = 0L,
    val batteryTempC: Float = 0f,
    val loadAvg: String = "",
    val sourceLabel: String = "User-space",
    val timestampMs: Long = System.currentTimeMillis()
)

data class NetworkThroughput(
    val totalRxBytes: Long = 0L,
    val totalTxBytes: Long = 0L,
    val rxBytesPerSec: Long = 0L,
    val txBytesPerSec: Long = 0L,
    val targetUidRxBytes: Long? = null,
    val targetUidTxBytes: Long? = null,
    val activeSocketCount: Int = 0,
    val targetSocketCount: Int = 0,
    val latencyMs: Int = 0,
    val timestampMs: Long = System.currentTimeMillis()
)

data class TelemetryHistoryPoint(
    val timestampMs: Long,
    val cpuPercent: Float,
    val rxKbps: Float,
    val txKbps: Float
)

data class SocketEntry(
    val protocol: String,
    val localAddress: String,
    val localPort: Int,
    val remoteAddress: String,
    val remotePort: Int,
    val state: String,
    val uid: Int,
    val matchesTarget: Boolean
)

enum class PacketSource {
    ROOT_TCPDUMP,
    KERNEL_SOCKET_FLOW,
    PCAP_IMPORT,
    HEX_IMPORT,
    REPLAY_TEST
}

enum class PacketDirection(val arrow: String, val label: String) {
    INBOUND("↓", "IN"),
    OUTBOUND("↑", "OUT")
}

enum class ProtocolFilter(val label: String) {
    ALL("ALL"),
    TCP("TCP"),
    UDP("UDP"),
    TLS("TLS"),
    HTTP("HTTP"),
    DNS("DNS"),
    STARRED("STARRED")
}

enum class DirectionFilter(val label: String) {
    ALL("BOTH"),
    IN("IN"),
    OUT("OUT")
}

data class CapturedPacket(
    val id: Long,
    val timestampMs: Long,
    val timestampText: String,
    val protocol: String,
    val sourceIp: String,
    val sourcePort: Int,
    val destIp: String,
    val destPort: Int,
    val lengthBytes: Int,
    val rawBytes: ByteArray,
    val summary: String,
    val source: PacketSource,
    val matchesTargetFilter: Boolean,
    val muxChannelId: Int? = null,
    val direction: PacketDirection = PacketDirection.OUTBOUND,
    val sniOrDomain: String? = null,
    val isStarred: Boolean = false,
    val latencyMs: Int? = null,
    val matchedUid: Int? = null,
    val magicKey: Int? = null,
    val magicKeyHex: String? = null,
    val magicName: String? = null,
    val magicCategory: com.example.core.MagicCategory? = null,
    val cmdId: Int? = null,
    val cmdName: String? = null,
    val magicConfidence: String = "none",
    val tcpFlags: Int = 0,
    val tcpFlagsLabel: String = "",
    val tcpSeqNum: Long = 0L,
    val isReassembled: Boolean = false,
    val streamKey: String? = null,
    val dnsSummary: String? = null
) {
    /** Remote server/peer IP accounting for packet direction so inbound rows never display or block the device's own IP. */
    val remoteIp: String
        get() = if (direction == PacketDirection.INBOUND) sourceIp else destIp

    /** Remote server/peer port accounting for packet direction. */
    val remotePort: Int
        get() = if (direction == PacketDirection.INBOUND) sourcePort else destPort

    /** Preferred display label for the remote endpoint (SNI/domain when known, else remote IP). */
    val remoteHost: String
        get() = sniOrDomain?.takeIf { it.isNotBlank() } ?: remoteIp

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is CapturedPacket) return false
        return id == other.id &&
            timestampMs == other.timestampMs &&
            protocol == other.protocol &&
            sourceIp == other.sourceIp &&
            sourcePort == other.sourcePort &&
            destIp == other.destIp &&
            destPort == other.destPort &&
            direction == other.direction &&
            lengthBytes == other.lengthBytes &&
            isStarred == other.isStarred &&
            sniOrDomain == other.sniOrDomain &&
            summary == other.summary &&
            matchedUid == other.matchedUid &&
            magicKey == other.magicKey &&
            magicKeyHex == other.magicKeyHex &&
            magicName == other.magicName &&
            magicCategory == other.magicCategory &&
            cmdId == other.cmdId &&
            cmdName == other.cmdName &&
            tcpFlags == other.tcpFlags &&
            tcpSeqNum == other.tcpSeqNum &&
            isReassembled == other.isReassembled &&
            streamKey == other.streamKey &&
            dnsSummary == other.dnsSummary &&
            rawBytes.contentEquals(other.rawBytes)
    }

    override fun hashCode(): Int {
        var result = id.hashCode()
        result = 31 * result + timestampMs.hashCode()
        result = 31 * result + protocol.hashCode()
        result = 31 * result + sourceIp.hashCode()
        result = 31 * result + sourcePort
        result = 31 * result + destIp.hashCode()
        result = 31 * result + destPort
        result = 31 * result + direction.hashCode()
        result = 31 * result + lengthBytes
        result = 31 * result + isStarred.hashCode()
        result = 31 * result + (sniOrDomain?.hashCode() ?: 0)
        result = 31 * result + summary.hashCode()
        result = 31 * result + (matchedUid ?: 0)
        result = 31 * result + (magicKey ?: 0)
        result = 31 * result + (magicKeyHex?.hashCode() ?: 0)
        result = 31 * result + (magicName?.hashCode() ?: 0)
        result = 31 * result + (magicCategory?.hashCode() ?: 0)
        result = 31 * result + (cmdId ?: 0)
        result = 31 * result + (cmdName?.hashCode() ?: 0)
        result = 31 * result + tcpFlags
        result = 31 * result + tcpSeqNum.hashCode()
        result = 31 * result + isReassembled.hashCode()
        result = 31 * result + (streamKey?.hashCode() ?: 0)
        result = 31 * result + (dnsSummary?.hashCode() ?: 0)
        result = 31 * result + rawBytes.contentHashCode()
        return result
    }
}

enum class LogSeverity(val code: String) {
    VERBOSE("V"),
    DEBUG("D"),
    INFO("I"),
    WARN("W"),
    ERROR("E"),
    FATAL("F")
}

data class LogEntry(
    val id: Long,
    val timestamp: String,
    val pid: String,
    val tid: String,
    val severity: LogSeverity,
    val tag: String,
    val message: String,
    val matchesTarget: Boolean
)

enum class AlertRuleType {
    CPU_THRESHOLD,
    NET_RATE_KBPS,
    LOG_CRITICAL,
    MUX_PATTERN_HEX
}

data class AlertRule(
    val id: String,
    val name: String,
    val type: AlertRuleType,
    val thresholdValue: Float,
    val pattern: String = "",
    val enabled: Boolean = true
)

enum class AlertSeverity {
    INFO,
    WARNING,
    CRITICAL
}

data class DiagnosticAlert(
    val id: Long,
    val timestampMs: Long,
    val title: String,
    val detail: String,
    val severity: AlertSeverity,
    val ruleId: String,
    val acknowledged: Boolean = false
)
