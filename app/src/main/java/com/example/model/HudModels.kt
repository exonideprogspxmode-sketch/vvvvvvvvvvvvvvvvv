package com.example.model

enum class HudMode(val label: String) {
    COMPACT_PILL("Compact Pill"),
    EXPANDED_CONSOLE("Expanded Console")
}

enum class HudTab(val label: String) {
    PACKETS("PACKETS"),
    CPU_NET("TELEMETRY"),
    LOGS("LOGS"),
    ALERTS("ALERTS")
}

enum class PayloadInspectorTab(val label: String) {
    STRUCTURED("VIEW"),
    JSON_BODY("JSON"),
    HEX_DUMP("HEX"),
    UTF8("TEXT"),
    STREAM("STREAM"),
    STRINGS("STRINGS"),
    DECODER("MUX"),
    MULTI("JSON/B64"),
    META("META")
}

data class HudSettings(
    val overlayActive: Boolean = false,
    val mode: HudMode = HudMode.EXPANDED_CONSOLE,
    val activeTab: HudTab = HudTab.PACKETS,
    val opacity: Float = 0.92f,
    val edgeSnap: Boolean = true,
    val positionLocked: Boolean = false,
    val widthDp: Int = 316,
    val heightDp: Int = 360,
    val viewerWidthDp: Int = 336,
    val viewerHeightDp: Int = 420,
    val keepAlivePriority: Boolean = true,
    val dualWindowOnPlay: Boolean = false,
    val packetViewerOnPlay: Boolean = true,
    val voiceCommandsEnabled: Boolean = false
)
