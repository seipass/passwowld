package dev.passwowld.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp

/**
 * Semantic Passwowld brand & status color tokens from `SPEC/DESIGN_SYSTEM.md`.
 */
object PasswowldColors {
    val OwlBlue = Color(0xFF5068FC)
    val PrimaryBlue = Color(0xFF2345E6)
    val PrimaryBlueHover = Color(0xFF1C38C4)
    val PrimaryBlueActive = Color(0xFF172FA6)
    val SoftBrandBg = Color(0xFFEEF2FF)
    val PageBackground = Color(0xFFF7FBFF)
    val IceSurface = Color(0xFFF2FAFE)
    val SkySurface = Color(0xFFEAF6FD)
    val TextInk = Color(0xFF1A1B24)
    val TextMuted = Color(0xFF5B6478)
    val TextSubtle = Color(0xFF8A94A6)
    val BorderHairline = Color(0xFFE5ECF4)
    val BorderBlue = Color(0xFFC7DCFF)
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
    onPrimaryContainer = Color(0xFF172FA6),
    secondary = Color(0xFF5068FC),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFEAF6FD),
    onSecondaryContainer = Color(0xFF1A1B24),
    tertiary = Color(0xFF16A34A),
    onTertiary = Color(0xFFFFFFFF),
    tertiaryContainer = Color(0xFFECFDF5),
    onTertiaryContainer = Color(0xFF14532D),
    background = Color(0xFFF7FBFF),
    onBackground = Color(0xFF1A1B24),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF1A1B24),
    surfaceVariant = Color(0xFFF2FAFE),
    onSurfaceVariant = Color(0xFF5B6478),
    surfaceContainerLowest = Color(0xFFFFFFFF),
    surfaceContainerLow = Color(0xFFF2FAFE),
    surfaceContainer = Color(0xFFEAF6FD),
    surfaceContainerHigh = Color(0xFFE3EFFA),
    surfaceContainerHighest = Color(0xFFDCE8F6),
    outline = Color(0xFFE5ECF4),
    outlineVariant = Color(0xFFC7DCFF),
    error = Color(0xFFDC2626),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFFEF2F2),
    onErrorContainer = Color(0xFF991B1B),
)

private val DarkColorScheme = darkColorScheme(
    primary = Color(0xFF6F8BFF),
    onPrimary = Color(0xFF0E1322),
    primaryContainer = Color(0xFF22305A),
    onPrimaryContainer = Color(0xFFDCE4FF),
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
        shapes = PasswowldShapes,
        content = content,
    )
}
