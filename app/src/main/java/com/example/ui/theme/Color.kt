package com.example.ui.theme

import androidx.compose.ui.graphics.Color

// Dark Terminal / Network Console Palette (Phosphor Emerald + Terminal Cyan on Deep Slate)

// Background / Surface
val ObsidianBg = Color(0xFF060A0E)
val ObsidianSurface = Color(0xFF0B1218)
val ObsidianElevated = Color(0xFF14202B)
val ObsidianBright = Color(0xFF1B2B38)
val ObsidianOutline = Color(0xFF233847)
val ObsidianCard = Color(0xFF0F171F)

// Compatibility aliases pointing to terminal slate surface tokens
val ObsidianSurfaceElevated = ObsidianElevated
val ObsidianSurfaceBright = ObsidianBright

// Primary Accent — Phosphor Emerald (existing token names preserved)
val GoldPrimary = Color(0xFF00E676)
val GoldContainer = Color(0xFF062B19)
val GoldStroke = Color(0x9900E676)
val GoldMuted = Color(0x6600E676)
val GoldSoft = Color(0x2400E676)

// Secondary Accent — Terminal Cyan
val TerminalCyan = Color(0xFF22D3EE)
val TerminalCyanBright = Color(0xFF67E8F9)
val TerminalCyanContainer = Color(0xFF072B33)
val TerminalCyanStroke = Color(0x9922D3EE)
val TerminalCyanMuted = Color(0x6622D3EE)
val TerminalCyanSoft = Color(0x2422D3EE)

// Semantic Status
val GreenLive = Color(0xFF00E676)
val GreenContainer = Color(0xFF062B19)
val RedStop = Color(0xFFFF4D6D)
val RedContainer = Color(0xFF380B14)
val AmberWarning = Color(0xFFFFB020)
val AmberContainer = Color(0xFF332305)

// Semantic aliases
val EmeraldSignal = GreenLive
val EmeraldContainer = GreenContainer
val AmberAlert = AmberWarning
val CrimsonCritical = RedStop
val CrimsonContainer = RedContainer

// Text
val TextPrimary = Color(0xFFE8F4F8)
val TextSecondary = Color(0xFF91AAB8)
val TextMuted = Color(0xFF5C7685)
val TextOnGold = Color(0xFF04120A)
val TextDisabled = Color(0xFF415562)
