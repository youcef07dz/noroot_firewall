package com.example.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp

/** Semantic firewall status tokens not covered by standard M3 ColorScheme slots. */
@Immutable
data class FirewallSemanticColors(
    val allow: Color,
    val allowContainer: Color,
    val block: Color,
    val blockContainer: Color,
    val warning: Color,
    val warningContainer: Color,
    val activeGlow: Color,
    val subtleBorder: Color,
)

private val DarkSemanticColors = FirewallSemanticColors(
    allow = EmeraldBright,
    allowContainer = EmeraldContainerDark,
    block = RoseBright,
    blockContainer = RoseContainerDark,
    warning = AmberBright,
    warningContainer = AmberContainerDark,
    activeGlow = CyanBright,
    subtleBorder = SlateOutline,
)

private val LightSemanticColors = FirewallSemanticColors(
    allow = EmeraldDeep,
    allowContainer = EmeraldContainerLight,
    block = RoseDeep,
    blockContainer = RoseContainerLight,
    warning = AmberDeep,
    warningContainer = AmberContainerLight,
    activeGlow = CyanDeep,
    subtleBorder = LightOutline,
)

val LocalFirewallColors = staticCompositionLocalOf { DarkSemanticColors }

private val DarkColorScheme = darkColorScheme(
    primary = CyanBright,
    onPrimary = Color(0xFF002027),
    primaryContainer = CyanContainerDark,
    onPrimaryContainer = CyanOnContainerDark,
    secondary = EmeraldBright,
    onSecondary = Color(0xFF022C22),
    secondaryContainer = EmeraldContainerDark,
    onSecondaryContainer = Color(0xFFA7F3D0),
    tertiary = AmberBright,
    onTertiary = Color(0xFF2B1A00),
    tertiaryContainer = AmberContainerDark,
    onTertiaryContainer = Color(0xFFFDE68A),
    error = RoseBright,
    onError = Color(0xFF310712),
    errorContainer = RoseContainerDark,
    onErrorContainer = Color(0xFFFECDD3),
    background = ObsidianBg,
    onBackground = TextPrimaryDark,
    surface = SlateSurface,
    onSurface = TextPrimaryDark,
    surfaceVariant = SlateCard,
    onSurfaceVariant = TextSecondaryDark,
    surfaceContainerLowest = ObsidianBg,
    surfaceContainerLow = SlateSurface,
    surfaceContainer = SlateCard,
    surfaceContainerHigh = SlateCardHigh,
    surfaceContainerHighest = Color(0xFF223042),
    outline = SlateOutline,
    outlineVariant = SlateOutlineSoft,
)

private val LightColorScheme = lightColorScheme(
    primary = CyanDeep,
    onPrimary = Color.White,
    primaryContainer = CyanContainerLight,
    onPrimaryContainer = CyanOnContainerLight,
    secondary = EmeraldDeep,
    onSecondary = Color.White,
    secondaryContainer = EmeraldContainerLight,
    onSecondaryContainer = Color(0xFF065F46),
    tertiary = AmberDeep,
    onTertiary = Color.White,
    tertiaryContainer = AmberContainerLight,
    onTertiaryContainer = Color(0xFF92400E),
    error = RoseDeep,
    onError = Color.White,
    errorContainer = RoseContainerLight,
    onErrorContainer = Color(0xFF9F1239),
    background = LightBg,
    onBackground = TextPrimaryLight,
    surface = LightSurface,
    onSurface = TextPrimaryLight,
    surfaceVariant = LightCardHigh,
    onSurfaceVariant = TextSecondaryLight,
    surfaceContainerLowest = LightSurface,
    surfaceContainerLow = Color(0xFFF8FAFC),
    surfaceContainer = LightCard,
    surfaceContainerHigh = LightCardHigh,
    surfaceContainerHighest = Color(0xFFDCE5F0),
    outline = LightOutline,
    outlineVariant = Color(0xFFE2E8F0),
)

private val NetShieldShapes = Shapes(
    extraSmall = RoundedCornerShape(6.dp),
    small = RoundedCornerShape(10.dp),
    medium = RoundedCornerShape(14.dp),
    large = RoundedCornerShape(20.dp),
    extraLarge = RoundedCornerShape(28.dp),
)

@Composable
fun NetShieldTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit,
) {
    val colorScheme = if (darkTheme) DarkColorScheme else LightColorScheme
    val semanticColors = if (darkTheme) DarkSemanticColors else LightSemanticColors

    CompositionLocalProvider(LocalFirewallColors provides semanticColors) {
        MaterialTheme(
            colorScheme = colorScheme,
            typography = NetShieldTypography,
            shapes = NetShieldShapes,
            content = content,
        )
    }
}

object NetShieldColors {
    val current: FirewallSemanticColors
        @Composable get() = LocalFirewallColors.current
}
