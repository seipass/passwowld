package dev.passwowld.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Badge
import androidx.compose.material.icons.filled.Code
import androidx.compose.material.icons.filled.CreditCard
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.Folder
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Layers
import androidx.compose.material.icons.filled.Terminal
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.passwowld.core.Item
import dev.passwowld.core.ItemKind
import dev.passwowld.core.VaultMetadata
import dev.passwowld.ui.theme.PasswowldColors

fun iconForItemKind(kind: ItemKind): ImageVector = when (kind) {
    is ItemKind.Login -> Icons.Filled.Key
    is ItemKind.SecureNote -> Icons.Filled.Description
    is ItemKind.Card -> Icons.Filled.CreditCard
    is ItemKind.Identity -> Icons.Filled.Badge
    is ItemKind.SshKey -> Icons.Filled.Terminal
    is ItemKind.ApiCredential -> Icons.Filled.Code
}

@Composable
fun itemBadgeColors(kind: ItemKind): Pair<Color, Color> {
    val dark = isSystemInDarkTheme()
    return when (kind) {
        is ItemKind.Login -> if (dark) {
            Color(0xFF1F2B52) to Color(0xFF93ADFF)
        } else {
            PasswowldColors.SoftBrandBg to PasswowldColors.PrimaryBlue
        }

        is ItemKind.SecureNote -> if (dark) {
            Color(0xFF3A2A12) to Color(0xFFFBBF24)
        } else {
            PasswowldColors.WarnAmberBg to PasswowldColors.WarnAmber
        }

        is ItemKind.Card -> if (dark) {
            Color(0xFF0F2F28) to Color(0xFF34D399)
        } else {
            PasswowldColors.SafeGreenBg to PasswowldColors.SafeGreen
        }

        is ItemKind.Identity -> if (dark) {
            Color(0xFF172C47) to Color(0xFF60A5FA)
        } else {
            PasswowldColors.SkySurface to Color(0xFF2563EB)
        }

        is ItemKind.SshKey -> if (dark) {
            Color(0xFF24244E) to Color(0xFFA5B4FC)
        } else {
            Color(0xFFEEF2FF) to Color(0xFF4338CA)
        }

        is ItemKind.ApiCredential -> if (dark) {
            Color(0xFF2E1E4A) to Color(0xFFC4B5FD)
        } else {
            Color(0xFFF5F3FF) to Color(0xFF7C3AED)
        }
    }
}

/**
 * Parses an optional `#RRGGBB` / `#AARRGGBB` vault color string without
 * relying on Android framework stubs so it stays safe everywhere.
 */
fun vaultBadgeColor(vault: VaultMetadata?): Color {
    val raw = vault?.color?.trim()?.removePrefix("#") ?: return PasswowldColors.OwlBlue
    val parsed = runCatching {
        when (raw.length) {
            6 -> 0xFF000000L or raw.toLong(16)
            8 -> raw.toLong(16)
            else -> null
        }
    }.getOrNull() ?: return PasswowldColors.OwlBlue
    return Color(parsed)
}

/**
 * Proton Pass-inspired squircle leading badge: displays a bold uppercase
 * monogram for Login items with an alphanumeric title, and the semantic
 * category icon for all other item kinds.
 */
@Composable
fun ItemIconBadge(
    item: Item,
    size: Dp = 40.dp,
    cornerRadius: Dp = 12.dp,
    modifier: Modifier = Modifier,
) {
    val (bgColor, fgColor) = itemBadgeColors(item.kind)
    val monogram = if (item.kind is ItemKind.Login) {
        item.title.trim().firstOrNull { it.isLetterOrDigit() }?.uppercaseChar()?.toString()
    } else {
        null
    }

    Surface(
        modifier = modifier.size(size),
        shape = RoundedCornerShape(cornerRadius),
        color = bgColor,
        border = BorderStroke(1.dp, fgColor.copy(alpha = 0.14f)),
    ) {
        Box(contentAlignment = Alignment.Center) {
            if (monogram != null) {
                Text(
                    text = monogram,
                    color = fgColor,
                    fontSize = (size.value * 0.42f).sp,
                    fontWeight = FontWeight.Bold,
                    maxLines = 1,
                )
            } else {
                Icon(
                    imageVector = iconForItemKind(item.kind),
                    contentDescription = null,
                    tint = fgColor,
                    modifier = Modifier.size(size * 0.52f),
                )
            }
        }
    }
}

/**
 * Colored vault badge used in the Modal Navigation Drawer, Top Bar, and
 * Item Detail vault pill.
 */
@Composable
fun VaultIconBadge(
    vault: VaultMetadata?,
    size: Dp = 28.dp,
    isAllItems: Boolean = false,
    modifier: Modifier = Modifier,
) {
    val tint = if (isAllItems) MaterialTheme.colorScheme.primary else vaultBadgeColor(vault)
    val bg = tint.copy(alpha = 0.14f)

    Surface(
        modifier = modifier.size(size),
        shape = CircleShape,
        color = bg,
        border = BorderStroke(1.dp, tint.copy(alpha = 0.25f)),
    ) {
        Box(contentAlignment = Alignment.Center) {
            Icon(
                imageVector = if (isAllItems) Icons.Filled.Layers else Icons.Filled.Folder,
                contentDescription = null,
                tint = tint,
                modifier = Modifier.size(size * 0.56f),
            )
        }
    }
}
