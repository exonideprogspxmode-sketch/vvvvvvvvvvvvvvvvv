package com.example.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.unit.dp

private val TargsDarkColorScheme = darkColorScheme(
    primary = GoldPrimary,
    onPrimary = TextOnGold,
    primaryContainer = GoldContainer,
    onPrimaryContainer = GoldPrimary,
    secondary = TerminalCyan,
    onSecondary = TextOnGold,
    secondaryContainer = TerminalCyanContainer,
    onSecondaryContainer = TerminalCyan,
    tertiary = AmberWarning,
    onTertiary = TextOnGold,
    tertiaryContainer = AmberContainer,
    onTertiaryContainer = AmberWarning,
    error = RedStop,
    onError = TextPrimary,
    errorContainer = RedContainer,
    onErrorContainer = RedStop,
    background = ObsidianBg,
    onBackground = TextPrimary,
    surface = ObsidianSurface,
    onSurface = TextPrimary,
    surfaceVariant = ObsidianElevated,
    onSurfaceVariant = TextSecondary,
    surfaceContainerLowest = ObsidianBg,
    surfaceContainerLow = ObsidianSurface,
    surfaceContainer = ObsidianCard,
    surfaceContainerHigh = ObsidianElevated,
    surfaceContainerHighest = ObsidianBright,
    surfaceTint = TerminalCyan,
    outline = ObsidianOutline,
    outlineVariant = ObsidianOutline,
    scrim = ObsidianBg
)

private val TargsShapes = Shapes(
    extraSmall = RoundedCornerShape(4.dp),
    small = RoundedCornerShape(10.dp),
    medium = RoundedCornerShape(14.dp),
    large = RoundedCornerShape(18.dp),
    extraLarge = RoundedCornerShape(20.dp)
)

@Composable
fun TargsCodexTheme(
    content: @Composable () -> Unit
) {
    MaterialTheme(
        colorScheme = TargsDarkColorScheme,
        typography = TargsTypography,
        shapes = TargsShapes
    ) {
        CompositionLocalProvider(LocalContentColor provides TargsDarkColorScheme.onBackground) {
            content()
        }
    }
}
