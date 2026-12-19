package dev.netforge.netshift.ui

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

data class NsPalette(
    val bgRoot: Color,
    val bgSurface: Color,
    val bgElevated: Color,
    val bgActive: Color,
    val border: Color,
    val primary: Color,
    val accent: Color,
    val success: Color,
    val warning: Color,
    val danger: Color,
    val textPrimary: Color,
    val textMuted: Color,
    val isLight: Boolean = false
)

fun paletteForTheme(name: String): NsPalette = when (name) {
    "true_dark" -> NsPalette(
        bgRoot = Color(0xFF000000),
        bgSurface = Color(0xFF0A0A0E),
        bgElevated = Color(0xFF14141A),
        bgActive = Color(0xFF061D16),
        border = Color(0xFF23232E),
        primary = Color(0xFF3B82F6),
        accent = Color(0xFF60A5FA),
        success = Color(0xFF34D399),
        warning = Color(0xFFFBBF24),
        danger = Color(0xFFF87171),
        textPrimary = Color(0xFFFFFFFF),
        textMuted = Color(0xFFC2CBD8)
    )
    "fluent_light" -> NsPalette(
        bgRoot = Color(0xFFF3F6FA),
        bgSurface = Color(0xFFFFFFFF),
        bgElevated = Color(0xFFEEF2F7),
        bgActive = Color(0xFFE4F7EF),
        border = Color(0xFFCBD5E1),
        primary = Color(0xFF0067C0),
        accent = Color(0xFF0369A1),
        success = Color(0xFF047857),
        warning = Color(0xFFB45309),
        danger = Color(0xFFBE123C),
        textPrimary = Color(0xFF0B1220),
        textMuted = Color(0xFF334155),
        isLight = true
    )
    "midnight" -> NsPalette(
        bgRoot = Color(0xFF090F1D),
        bgSurface = Color(0xFF131E33),
        bgElevated = Color(0xFF1A2842),
        bgActive = Color(0xFF0C2C2B),
        border = Color(0xFF273754),
        primary = Color(0xFF0EA5E9),
        accent = Color(0xFF38BDF8),
        success = Color(0xFF34D399),
        warning = Color(0xFFFBBF24),
        danger = Color(0xFFF87171),
        textPrimary = Color(0xFFFFFFFF),
        textMuted = Color(0xFFB6C5D9)
    )
    "nord" -> NsPalette(
        bgRoot = Color(0xFF242933),
        bgSurface = Color(0xFF323947),
        bgElevated = Color(0xFF3B4252),
        bgActive = Color(0xFF273B36),
        border = Color(0xFF4C566A),
        primary = Color(0xFF5E81AC),
        accent = Color(0xFF88C0D0),
        success = Color(0xFFA3BE8C),
        warning = Color(0xFFEBCB8B),
        danger = Color(0xFFD07079),
        textPrimary = Color(0xFFF1F5F9),
        textMuted = Color(0xFFD8DEE9)
    )
    else -> NsPalette(
        bgRoot = Color(0xFF111318),
        bgSurface = Color(0xFF1B1E26),
        bgElevated = Color(0xFF232733),
        bgActive = Color(0xFF112A23),
        border = Color(0xFF2E3342),
        primary = Color(0xFF3B82F6),
        accent = Color(0xFF60A5FA),
        success = Color(0xFF34D399),
        warning = Color(0xFFFBBF24),
        danger = Color(0xFFF87171),
        textPrimary = Color(0xFFFFFFFF),
        textMuted = Color(0xFFBCC5D3)
    )
}

@Composable
fun NetShiftMobileTheme(themeName: String, content: @Composable (NsPalette) -> Unit) {
    val p = paletteForTheme(themeName)
    val scheme = if (p.isLight) {
        lightColorScheme(
            primary = p.primary,
            onPrimary = Color.White,
            secondaryContainer = p.primary.copy(alpha = 0.14f),
            onSecondaryContainer = p.primary,
            background = p.bgRoot,
            onBackground = p.textPrimary,
            surface = p.bgSurface,
            onSurface = p.textPrimary,
            surfaceVariant = p.bgElevated,
            onSurfaceVariant = p.textMuted,
            surfaceContainerLowest = p.bgRoot,
            surfaceContainerLow = p.bgSurface,
            surfaceContainer = p.bgSurface,
            surfaceContainerHigh = p.bgSurface,
            surfaceContainerHighest = p.bgElevated,
            outline = p.border,
            outlineVariant = p.border.copy(alpha = 0.65f),
            error = p.danger
        )
    } else {
        darkColorScheme(
            primary = p.primary,
            onPrimary = Color.White,
            secondaryContainer = p.primary.copy(alpha = 0.24f),
            onSecondaryContainer = Color.White,
            background = p.bgRoot,
            onBackground = p.textPrimary,
            surface = p.bgSurface,
            onSurface = p.textPrimary,
            surfaceVariant = p.bgElevated,
            onSurfaceVariant = p.textMuted,
            surfaceContainerLowest = p.bgRoot,
            surfaceContainerLow = p.bgSurface,
            surfaceContainer = p.bgSurface,
            surfaceContainerHigh = p.bgSurface,
            surfaceContainerHighest = p.bgElevated,
            outline = p.border,
            outlineVariant = p.border.copy(alpha = 0.65f),
            error = p.danger
        )
    }
    MaterialTheme(colorScheme = scheme) {
        content(p)
    }
}