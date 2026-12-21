package dev.passwowld.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * Semantic Passwowld brand & status color tokens from `SPEC/DESIGN_SYSTEM.md` §3 & §7.
 * Calm 3-level surface hierarchy: `#F6F8FB` backdrop, `#FFFFFF` elevated cards,
 * and soft `#F4F8FF` focused TOTP / suggestion cards.
 */
object PasswowldColors {
    val OwlBlue = Color(0xFF5068FC)
    val PrimaryBlue = Color(0xFF2345E6)
    val PrimaryBlueHover = Color(0xFF1C38C4)
    val PrimaryBlueActive = Color(0xFF172FA6)
    val SoftBrandBg = Color(0xFFEEF2FF)
    val PageBackground = Color(0xFFF6F8FB)
    val IceSurface = Color(0xFFF4F8FF)
    val SkySurface = Color(0xFFF0F4F8)
    val TotpSurface = Color(0xFFF4F8FF)
    val TotpBorder = Color(0xFFD8E4FF)
    val TotpSurfaceDark = Color(0xFF192440)
    val TotpBorderDark = Color(0xFF2B3E6B)
    val DividerSubtle = Color(0xFFEFF3F8)
    val DividerSubtleDark = Color(0xFF202B46)
    val TextInk = Color(0xFF1A1B24)
    val TextMuted = Color(0xFF5B6478)
    val TextSubtle = Color(0xFF8A94A6)
    val BorderHairline = Color(0xFFE6EBF2)
    val BorderBlue = Color(0xFFD8E4FF)
    val SafeGreen = Color(0xFF16A34A)
    val SafeGreenBg = Color(0xFFECFDF5)
    val SafeGreenBorder = Color(0xFFBBF7D0)
    val WarnAmber = Color(0xFFD97706)
    val WarnAmberBg = Color(0xFFFFFBEB)
    val WarnAmberBorder = Color(0xFFFDE68A)
    val DangerRed = Color(0xFFDC2626)
    val DangerRedBg = Color(0xFFFEF2F2)
    val DangerRedBorder = Color(0xFFFECACA)
}

private val LightColorScheme = lightColorScheme(
    primary = Color(0xFF2345E6),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFEEF2FF),
    onPrimaryContainer = Color(0xFF2345E6),
    secondary = Color(0xFF5068FC),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFF3F5F8),
    onSecondaryContainer = Color(0xFF1A1B24),
    tertiary = Color(0xFF16A34A),
    onTertiary = Color(0xFFFFFFFF),
    tertiaryContainer = Color(0xFFECFDF5),
    onTertiaryContainer = Color(0xFF166534),
    background = Color(0xFFF6F8FB),
    onBackground = Color(0xFF1A1B24),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF1A1B24),
    surfaceVariant = Color(0xFFF0F4F8),
    onSurfaceVariant = Color(0xFF5B6478),
    surfaceContainerLowest = Color(0xFFFFFFFF),
    surfaceContainerLow = Color(0xFFF9FBFD),
    surfaceContainer = Color(0xFFF6F8FB),
    surfaceContainerHigh = Color(0xFFF0F4F8),
    surfaceContainerHighest = Color(0xFFE6EBF2),
    outline = Color(0xFFE6EBF2),
    outlineVariant = Color(0xFFD8E4FF),
    error = Color(0xFFDC2626),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFFEF2F2),
    onErrorContainer = Color(0xFF991B1B),
)

private val DarkColorScheme = darkColorScheme(
    primary = Color(0xFF6F8BFF),
    onPrimary = Color(0xFF0E1322),
    primaryContainer = Color(0xFF1D2948),
    onPrimaryContainer = Color(0xFFC7D5FF),
    secondary = Color(0xFF5068FC),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFF1E2842),
    onSecondaryContainer = Color(0xFFF4F7FF),
    tertiary = Color(0xFF34D399),
    onTertiary = Color(0xFF0E1322),
    tertiaryContainer = Color(0xFF0F2F28),
    onTertiaryContainer = Color(0xFFA7F3D0),
    background = Color(0xFF0E1322),
    onBackground = Color(0xFFF4F7FF),
    surface = Color(0xFF151C2F),
    onSurface = Color(0xFFF4F7FF),
    surfaceVariant = Color(0xFF1E2842),
    onSurfaceVariant = Color(0xFF9BA8C4),
    surfaceContainerLowest = Color(0xFF0B101D),
    surfaceContainerLow = Color(0xFF12192B),
    surfaceContainer = Color(0xFF151C2F),
    surfaceContainerHigh = Color(0xFF1E2842),
    surfaceContainerHighest = Color(0xFF263352),
    outline = Color(0xFF263352),
    outlineVariant = Color(0xFF33446B),
    error = Color(0xFFF87171),
    onError = Color(0xFF2C0B10),
    errorContainer = Color(0xFF3B1820),
    onErrorContainer = Color(0xFFFECACA),
)

/**
 * Refined Material 3 typography per `SPEC/DESIGN_SYSTEM.md` §7:
 * restrained weights (`SemiBold` headings, `Medium` labels/titles, `Normal` body),
 * optical tight tracking on headings, and comfortable line heights.
 */
val PasswowldTypography = Typography(
    displaySmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 28.sp,
        lineHeight = 34.sp,
        letterSpacing = (-0.3).sp,
    ),
    headlineMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 24.sp,
        lineHeight = 30.sp,
        letterSpacing = (-0.25).sp,
    ),
    headlineSmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 20.sp,
        lineHeight = 26.sp,
        letterSpacing = (-0.2).sp,
    ),
    titleLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 18.sp,
        lineHeight = 24.sp,
        letterSpacing = (-0.15).sp,
    ),
    titleMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 15.sp,
        lineHeight = 21.sp,
        letterSpacing = (-0.1).sp,
    ),
    titleSmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 14.sp,
        lineHeight = 20.sp,
        letterSpacing = 0.sp,
    ),
    bodyLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 15.sp,
        lineHeight = 22.sp,
        letterSpacing = 0.sp,
    ),
    bodyMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 14.sp,
        lineHeight = 20.sp,
        letterSpacing = 0.sp,
    ),
    bodySmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 13.sp,
        lineHeight = 18.sp,
        letterSpacing = 0.sp,
    ),
    labelLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 14.sp,
        lineHeight = 20.sp,
        letterSpacing = 0.sp,
    ),
    labelMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 12.5.sp,
        lineHeight = 16.sp,
        letterSpacing = 0.sp,
    ),
    labelSmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 11.sp,
        lineHeight = 14.sp,
        letterSpacing = 0.4.sp,
    ),
)

private val PasswowldShapes = Shapes(
    extraSmall = RoundedCornerShape(8.dp),
    small = RoundedCornerShape(8.dp),
    medium = RoundedCornerShape(12.dp),
    large = RoundedCornerShape(16.dp),
    extraLarge = RoundedCornerShape(20.dp),
)

@Composable
fun PasswowldTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit,
) {
    MaterialTheme(
        colorScheme = if (darkTheme) DarkColorScheme else LightColorScheme,
        typography = PasswowldTypography,
        shapes = PasswowldShapes,
        content = content,
    )
}
