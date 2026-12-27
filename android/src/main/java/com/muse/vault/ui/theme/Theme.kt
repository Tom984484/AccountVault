package com.muse.vault.ui.theme

import android.app.Activity
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp
import androidx.core.view.WindowCompat
import com.muse.vault.core.AppTheme

/**
 * 应用主题：浅色 / 深色 / 跟随系统三套配色与等宽数字字体 [MonoNumeric]。
 * [LocalMuseColors] 提供自定义色板；[MuseVaultTheme] 按 [AppTheme] 选择色板并设置系统栏图标颜色。
 */
data class MuseColors(
    val background: Color,
    val card: Color,
    val secondarySurface: Color,
    val border: Color,
    val accent: Color,
    val accentSoft: Color,
    val accentBorder: Color,
    val onAccent: Color,
    val textPrimary: Color,
    val textSecondary: Color,
    val danger: Color,
    val dangerSoft: Color,
    val warning: Color,
    val isDark: Boolean,
)

val LightMuseColors = MuseColors(
    background = Color(0xFFF6F5F3),
    card = Color(0xFFFFFFFF),
    secondarySurface = Color(0xFFFBFAF8),
    border = Color(0xFFE5E2DC),
    accent = Color(0xFF0F766E),
    accentSoft = Color(0xFFE9F6F3),
    accentBorder = Color(0xFFB9EBE3),
    onAccent = Color(0xFFFFFFFF),
    textPrimary = Color(0xFF1A1917),
    textSecondary = Color(0xFF57534E),
    danger = Color(0xFFB42318),
    dangerSoft = Color(0xFFFEF3F2),
    warning = Color(0xFFB54708),
    isDark = false,
)

val DarkMuseColors = MuseColors(
    background = Color(0xFF0E0F10),
    card = Color(0xFF15171A),
    secondarySurface = Color(0xFF191C1F),
    border = Color(0xFF272B30),
    accent = Color(0xFF35C9B7),
    accentSoft = Color(0xFF123B36),
    accentBorder = Color(0xFF1F5A52),
    onAccent = Color(0xFF06231F),
    textPrimary = Color(0xFFEAE8E4),
    textSecondary = Color(0xFFB3AFA8),
    danger = Color(0xFFF97066),
    dangerSoft = Color(0xFF3A1E1C),
    warning = Color(0xFFF5B544),
    isDark = true,
)

val LocalMuseColors = staticCompositionLocalOf { LightMuseColors }

val MonoNumeric = TextStyle(
    fontFamily = FontFamily.Monospace,
    fontFeatureSettings = "tnum",
    fontWeight = FontWeight.Medium,
)

private val MuseTypography = Typography(
    headlineMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Bold,
        fontSize = 25.sp,
        lineHeight = 32.sp,
        letterSpacing = (-0.3f).sp,
    ),
    headlineSmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Bold,
        fontSize = 21.sp,
        lineHeight = 28.sp,
        letterSpacing = (-0.2f).sp,
    ),
    titleLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 18.sp,
        lineHeight = 24.sp,
    ),
    titleMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 15.sp,
        lineHeight = 21.sp,
    ),
    titleSmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 13.sp,
        lineHeight = 18.sp,
    ),
    bodyLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 15.sp,
        lineHeight = 23.sp,
    ),
    bodyMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 14.sp,
        lineHeight = 21.sp,
    ),
    bodySmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 12.sp,
        lineHeight = 18.sp,
    ),
    labelLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 14.sp,
        lineHeight = 20.sp,
    ),
    labelMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 12.sp,
        lineHeight = 16.sp,
    ),
    labelSmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 11.sp,
        lineHeight = 15.sp,
    ),
)

private fun MuseColors.toColorScheme(dark: Boolean) = if (dark) {
    darkColorScheme(
        primary = accent,
        onPrimary = onAccent,
        primaryContainer = accentSoft,
        onPrimaryContainer = accent,
        secondary = accent,
        onSecondary = onAccent,
        background = background,
        onBackground = textPrimary,
        surface = card,
        onSurface = textPrimary,
        surfaceVariant = secondarySurface,
        onSurfaceVariant = textSecondary,
        outline = border,
        outlineVariant = border,
        error = danger,
        onError = Color.White,
        surfaceTint = Color.Transparent,
    )
} else {
    lightColorScheme(
        primary = accent,
        onPrimary = onAccent,
        primaryContainer = accentSoft,
        onPrimaryContainer = accent,
        secondary = accent,
        onSecondary = onAccent,
        background = background,
        onBackground = textPrimary,
        surface = card,
        onSurface = textPrimary,
        surfaceVariant = secondarySurface,
        onSurfaceVariant = textSecondary,
        outline = border,
        outlineVariant = border,
        error = danger,
        onError = Color.White,
        surfaceTint = Color.Transparent,
    )
}

@Composable
fun MuseVaultTheme(theme: AppTheme, content: @Composable () -> Unit) {
    val dark = when (theme) {
        AppTheme.Light -> false
        AppTheme.Dark -> true
        AppTheme.System -> isSystemInDarkTheme()
    }
    val colors = if (dark) DarkMuseColors else LightMuseColors
    val view = LocalView.current
    if (!view.isInEditMode) {
        SideEffect {
            val window = (view.context as? Activity)?.window ?: return@SideEffect
            val controller = WindowCompat.getInsetsController(window, view)
            controller.isAppearanceLightStatusBars = !dark
            controller.isAppearanceLightNavigationBars = !dark
        }
    }
    CompositionLocalProvider(LocalMuseColors provides colors) {
        MaterialTheme(
            colorScheme = colors.toColorScheme(dark),
            typography = MuseTypography,
            content = content,
        )
    }
}
