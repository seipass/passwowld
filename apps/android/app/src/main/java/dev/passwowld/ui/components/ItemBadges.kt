package dev.passwowld.ui.components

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

/**
 * Cohesive neutral-slate squircle colors per `SPEC/DESIGN_SYSTEM.md` §7.3.
 * Avoids rainbow pastel badge clutter across the item list.
 */
@Composable
fun itemBadgeColors(kind: ItemKind): Pair<Color, Color> {
    val dark = isSystemInDarkTheme()
    return if (dark) {
        Color(0xFF1E2842) to Color(0xFFCBD5E1)
    } else {
        Color(0xFFF3F5F8) to Color(0xFF4B5565)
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
 * Borderless neutral-slate squircle leading badge: displays a crisp uppercase
 * monogram for Login items with an alphanumeric title, and the semantic
 * category icon for all other item kinds.
 */
@Composable
fun ItemIconBadge(
    item: Item,
    size: Dp = 40.dp,
    cornerRadius: Dp = 10.dp,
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
    ) {
        Box(contentAlignment = Alignment.Center) {
            if (monogram != null) {
                Text(
                    text = monogram,
                    color = fgColor,
                    fontSize = (size.value * 0.40f).sp,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                )
            } else {
                Icon(
                    imageVector = iconForItemKind(item.kind),
                    contentDescription = null,
                    tint = fgColor,
                    modifier = Modifier.size(size * 0.48f),
                )
            }
        }
    }
}

/**
 * Quiet borderless vault badge used in the Modal Navigation Drawer and Top Bar.
 */
@Composable
fun VaultIconBadge(
    vault: VaultMetadata?,
    size: Dp = 28.dp,
    isAllItems: Boolean = false,
    modifier: Modifier = Modifier,
) {
    val dark = isSystemInDarkTheme()
    val tint = if (isAllItems) {
        MaterialTheme.colorScheme.primary
    } else if (dark) {
        Color(0xFFCBD5E1)
    } else {
        vaultBadgeColor(vault)
    }
    val bg = if (isAllItems) {
        MaterialTheme.colorScheme.primaryContainer
    } else {
        tint.copy(alpha = 0.12f)
    }

    Surface(
        modifier = modifier.size(size),
        shape = CircleShape,
        color = bg,
    ) {
        Box(contentAlignment = Alignment.Center) {
            Icon(
                imageVector = if (isAllItems) Icons.Filled.Layers else Icons.Filled.Folder,
                contentDescription = null,
                tint = tint,
                modifier = Modifier.size(size * 0.54f),
            )
        }
    }
}
