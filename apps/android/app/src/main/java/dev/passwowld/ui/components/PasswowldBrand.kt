package dev.passwowld.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.withTransform
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.TextUnit
import androidx.compose.ui.unit.sp
import dev.passwowld.ui.theme.PasswowldColors

private const val OWL_VIEWPORT_WIDTH = 88f
private const val OWL_VIEWPORT_HEIGHT = 80f

private fun buildOwlBodyPath(): Path = Path().apply {
    moveTo(27.5f, 2f)
    cubicTo(34f, 1f, 54f, 1f, 60.5f, 2f)
    lineTo(59.5f, 11.2f)
    lineTo(67.2f, 3.8f)
    cubicTo(78.5f, 8.5f, 85.5f, 20.5f, 85.5f, 39.5f)
    cubicTo(85.5f, 68f, 75.5f, 78.2f, 44f, 78.2f)
    cubicTo(12.5f, 78.2f, 2.5f, 68f, 2.5f, 39.5f)
    cubicTo(2.5f, 20.5f, 9.5f, 8.5f, 20.8f, 3.8f)
    lineTo(28.5f, 11.2f)
    close()
}

private fun buildOwlBeakPath(): Path = Path().apply {
    moveTo(44f, 48.2f)
    lineTo(48.8f, 53.6f)
    lineTo(44f, 61.5f)
    lineTo(39.2f, 53.6f)
    close()
}

/**
 * Canonical Passwowld Owl Mark (`viewBox="0 0 88 80"`) per `SPEC/DESIGN_SYSTEM.md`.
 *
 * When [inverted] is true, renders a white owl body with [invertedAccentColor]
 * cutouts for use on vivid blue buttons or dark banners.
 */
@Composable
fun PasswowldOwlIcon(
    modifier: Modifier = Modifier,
    inverted: Boolean = false,
    invertedAccentColor: Color = PasswowldColors.PrimaryBlue,
    contentDescription: String? = null,
) {
    val bodyPath = remember { buildOwlBodyPath() }
    val beakPath = remember { buildOwlBeakPath() }
    val bodyColor = if (inverted) Color.White else PasswowldColors.OwlBlue
    val cutoutColor = if (inverted) invertedAccentColor else Color.White

    val semanticsModifier = if (contentDescription != null) {
        modifier.semantics { this.contentDescription = contentDescription }
    } else {
        modifier
    }

    Canvas(modifier = semanticsModifier) {
        val scale = minOf(size.width / OWL_VIEWPORT_WIDTH, size.height / OWL_VIEWPORT_HEIGHT)
        val dx = (size.width - OWL_VIEWPORT_WIDTH * scale) / 2f
        val dy = (size.height - OWL_VIEWPORT_HEIGHT * scale) / 2f

        withTransform({
            translate(left = dx, top = dy)
            scale(scaleX = scale, scaleY = scale, pivot = Offset.Zero)
        }) {
            drawPath(path = bodyPath, color = bodyColor)
            drawCircle(color = cutoutColor, radius = 13.4f, center = Offset(26.5f, 36f))
            drawCircle(color = bodyColor, radius = 6.3f, center = Offset(32.2f, 35f))
            drawCircle(color = cutoutColor, radius = 13.4f, center = Offset(61.5f, 36f))
            drawCircle(color = bodyColor, radius = 6.3f, center = Offset(67.2f, 35f))
            drawPath(path = beakPath, color = cutoutColor)
        }
    }
}

/**
 * Canonical `Passw[owl]wld` wordmark per `SPEC/DESIGN_SYSTEM.md`.
 */
@Composable
fun PasswowldWordmark(
    modifier: Modifier = Modifier,
    fontSize: TextUnit = 22.sp,
    color: Color = MaterialTheme.colorScheme.onBackground,
    owlInverted: Boolean = false,
) {
    val density = LocalDensity.current
    val owlWidth = with(density) { (fontSize.value * 0.86f).sp.toDp() }
    val owlHeight = with(density) { (fontSize.value * 0.78f).sp.toDp() }
    val horizontalGap = with(density) { (fontSize.value * 0.04f).sp.toDp() }
    val opticalTopOffset = with(density) { (fontSize.value * 0.05f).sp.toDp() }
    val letterSpacing = (-0.03f * fontSize.value).sp

    Row(
        modifier = modifier.clearAndSetSemantics {
            contentDescription = "Passwowld"
        },
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(horizontalGap),
    ) {
        Text(
            text = "Passw",
            color = color,
            fontSize = fontSize,
            fontWeight = FontWeight.ExtraBold,
            letterSpacing = letterSpacing,
            maxLines = 1,
        )
        PasswowldOwlIcon(
            modifier = Modifier
                .padding(top = opticalTopOffset)
                .size(width = owlWidth, height = owlHeight),
            inverted = owlInverted,
        )
        Text(
            text = "wld",
            color = color,
            fontSize = fontSize,
            fontWeight = FontWeight.ExtraBold,
            letterSpacing = letterSpacing,
            maxLines = 1,
        )
    }
}
