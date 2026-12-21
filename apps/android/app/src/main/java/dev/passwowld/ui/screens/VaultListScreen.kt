package dev.passwowld.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Casino
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Star
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.passwowld.core.Item
import dev.passwowld.core.ItemKind
import dev.passwowld.core.VaultMetadata
import dev.passwowld.ui.ItemTypeFilter
import dev.passwowld.ui.MainUiState
import dev.passwowld.ui.components.ItemIconBadge
import dev.passwowld.ui.components.PasswowldOwlIcon
import dev.passwowld.ui.components.VaultIconBadge
import dev.passwowld.ui.theme.PasswowldColors

@Composable
fun VaultListScreen(
    state: MainUiState,
    onSearchChange: (String) -> Unit,
    onSelectTypeFilter: (ItemTypeFilter) -> Unit,
    onOpenDrawer: () -> Unit,
    onOpenItem: (Item) -> Unit,
    onSync: () -> Unit,
    onOpenGenerator: () -> Unit,
) {
    val selectedVault = remember(state.vaults, state.selectedVaultId) {
        state.vaults.firstOrNull { it.id == state.selectedVaultId }
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            VaultSearchTopBar(
                selectedVault = selectedVault,
                searchQuery = state.searchQuery,
                isLoading = state.isLoading,
                onSearchChange = onSearchChange,
                onOpenDrawer = onOpenDrawer,
                onSync = onSync,
            )
        },
        floatingActionButton = {
            FloatingActionButton(
                onClick = onOpenGenerator,
                shape = CircleShape,
                containerColor = MaterialTheme.colorScheme.primary,
                contentColor = MaterialTheme.colorScheme.onPrimary,
            ) {
                Icon(Icons.Filled.Casino, contentDescription = "Password generator")
            }
        },
    ) { padding ->
        VaultListContent(
            state = state,
            onSelectTypeFilter = onSelectTypeFilter,
            onOpenItem = onOpenItem,
            modifier = Modifier.padding(padding),
        )
    }
}

/**
 * Proton Pass-style unified Pill Search Top Bar with leading Vault Drawer
 * trigger (Owl / Vault badge), central pill search field, and trailing Sync.
 */
@Composable
fun VaultSearchTopBar(
    selectedVault: VaultMetadata?,
    searchQuery: String,
    isLoading: Boolean,
    onSearchChange: (String) -> Unit,
    onOpenDrawer: () -> Unit,
    onSync: () -> Unit,
) {
    val vaultLabel = selectedVault?.name ?: "All items"

    Surface(
        modifier = Modifier.fillMaxWidth(),
        color = MaterialTheme.colorScheme.surface,
    ) {
        Column(modifier = Modifier.statusBarsPadding()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 8.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                IconButton(onClick = onOpenDrawer) {
                    if (selectedVault == null) {
                        Surface(
                            modifier = Modifier.size(34.dp),
                            shape = CircleShape,
                            color = MaterialTheme.colorScheme.primaryContainer,
                            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                        ) {
                            Box(contentAlignment = Alignment.Center) {
                                PasswowldOwlIcon(
                                    modifier = Modifier.size(20.dp),
                                    contentDescription = "Open vault drawer",
                                )
                            }
                        }
                    } else {
                        VaultIconBadge(
                            vault = selectedVault,
                            size = 34.dp,
                        )
                    }
                }

                Surface(
                    modifier = Modifier
                        .weight(1f)
                        .height(44.dp),
                    shape = CircleShape,
                    color = MaterialTheme.colorScheme.surfaceVariant,
                    border = BorderStroke(
                        1.dp,
                        if (searchQuery.isNotEmpty()) {
                            MaterialTheme.colorScheme.secondary
                        } else {
                            MaterialTheme.colorScheme.outline
                        },
                    ),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(start = 14.dp, end = 6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Filled.Search,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(18.dp),
                        )
                        BasicTextField(
                            value = searchQuery,
                            onValueChange = onSearchChange,
                            singleLine = true,
                            textStyle = MaterialTheme.typography.bodyMedium.copy(
                                color = MaterialTheme.colorScheme.onSurface,
                            ),
                            cursorBrush = SolidColor(MaterialTheme.colorScheme.primary),
                            decorationBox = { innerTextField ->
                                Box(contentAlignment = Alignment.CenterStart) {
                                    if (searchQuery.isEmpty()) {
                                        Text(
                                            text = "Search in $vaultLabel…",
                                            style = MaterialTheme.typography.bodyMedium,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                    }
                                    innerTextField()
                                }
                            },
                            modifier = Modifier.weight(1f),
                        )
                        if (searchQuery.isNotEmpty()) {
                            IconButton(
                                onClick = { onSearchChange("") },
                                modifier = Modifier.size(32.dp),
                            ) {
                                Icon(
                                    imageVector = Icons.Filled.Close,
                                    contentDescription = "Clear search",
                                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.size(16.dp),
                                )
                            }
                        }
                    }
                }

                IconButton(onClick = onSync, enabled = !isLoading) {
                    if (isLoading) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(20.dp),
                            strokeWidth = 2.dp,
                            color = MaterialTheme.colorScheme.primary,
                        )
                    } else {
                        Icon(
                            imageVector = Icons.Filled.Refresh,
                            contentDescription = "Sync vault",
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
            HorizontalDivider(color = MaterialTheme.colorScheme.outline)
        }
    }
}

/**
 * Proton Pass-inspired Vault Home body:
 * - Horizontal `ItemTypeFilterList` with per-type counts (no Email Alias)
 * - Compact `PinCarousel` when starred items exist
 * - Count + Emerald sync pill row
 * - Icon-led item rows with `2FA` / `Passkey` trailing pills
 */
@Composable
fun VaultListContent(
    state: MainUiState,
    onSelectTypeFilter: (ItemTypeFilter) -> Unit,
    onOpenItem: (Item) -> Unit,
    modifier: Modifier = Modifier,
) {
    val selectedVault = remember(state.vaults, state.selectedVaultId) {
        state.vaults.firstOrNull { it.id == state.selectedVaultId }
    }
    val vaultItems = remember(state.items, state.selectedVaultId) {
        if (state.selectedVaultId == null) {
            state.items
        } else {
            state.items.filter { it.vaultId == state.selectedVaultId }
        }
    }
    val typeCounts = remember(vaultItems) {
        ItemTypeFilter.entries.associateWith { filter ->
            vaultItems.count { filter.matches(it.kind) }
        }
    }
    val pinnedItems = remember(vaultItems, state.selectedTypeFilter) {
        vaultItems.filter { it.favorite && state.selectedTypeFilter.matches(it.kind) }
    }
    val displayedItems = remember(state.visibleItems, state.selectedVaultId, state.selectedTypeFilter) {
        state.visibleItems.filter { item ->
            (state.selectedVaultId == null || item.vaultId == state.selectedVaultId) &&
                state.selectedTypeFilter.matches(item.kind)
        }
    }

    Column(modifier = modifier.fillMaxSize()) {
        if (state.isLoading) {
            LinearProgressIndicator(
                modifier = Modifier.fillMaxWidth(),
                color = MaterialTheme.colorScheme.secondary,
                trackColor = MaterialTheme.colorScheme.surfaceVariant,
            )
        }

        ItemTypeFilterList(
            selected = state.selectedTypeFilter,
            counts = typeCounts,
            onSelect = onSelectTypeFilter,
        )

        if (state.errorMessage != null) {
            Card(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 4.dp),
                shape = RoundedCornerShape(12.dp),
                colors = CardDefaults.cardColors(
                    containerColor = MaterialTheme.colorScheme.errorContainer,
                ),
                border = BorderStroke(
                    1.dp,
                    MaterialTheme.colorScheme.error.copy(alpha = 0.25f),
                ),
            ) {
                Text(
                    text = state.errorMessage,
                    color = MaterialTheme.colorScheme.onErrorContainer,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(12.dp),
                )
            }
        }

        if (displayedItems.isEmpty()) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f),
                contentAlignment = Alignment.Center,
            ) {
                Column(
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Surface(
                        modifier = Modifier.size(68.dp),
                        shape = RoundedCornerShape(20.dp),
                        color = MaterialTheme.colorScheme.surfaceVariant,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                    ) {
                        Box(contentAlignment = Alignment.Center) {
                            PasswowldOwlIcon(modifier = Modifier.size(40.dp))
                        }
                    }
                    Text(
                        text = when {
                            state.searchQuery.isNotBlank() -> "No matching items."
                            state.selectedTypeFilter != ItemTypeFilter.ALL ->
                                "No ${state.selectedTypeFilter.label.lowercase()} yet."
                            selectedVault != null -> "No items in ${selectedVault.name} yet."
                            else -> "No items synced yet."
                        },
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        } else {
            LazyColumn(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f),
                contentPadding = PaddingValues(bottom = 88.dp),
            ) {
                if (pinnedItems.isNotEmpty() && state.searchQuery.isBlank()) {
                    item(key = "pin_carousel") {
                        PinCarousel(
                            items = pinnedItems,
                            onOpenItem = onOpenItem,
                        )
                    }
                }

                item(key = "status_row") {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 8.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = "${selectedVault?.name ?: "All items"} • ${displayedItems.size} items",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            fontWeight = FontWeight.Medium,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f),
                        )
                        Spacer(modifier = Modifier.size(8.dp))
                        SyncStatusPill(
                            isLoading = state.isLoading,
                            lastSyncSeq = state.lastSyncSeq,
                        )
                    }
                }

                items(displayedItems, key = { it.id }) { item ->
                    Box(modifier = Modifier.padding(horizontal = 16.dp, vertical = 5.dp)) {
                        ItemRowCard(item = item, onClick = { onOpenItem(item) })
                    }
                }
            }
        }
    }
}

@Composable
private fun ItemTypeFilterList(
    selected: ItemTypeFilter,
    counts: Map<ItemTypeFilter, Int>,
    onSelect: (ItemTypeFilter) -> Unit,
) {
    LazyRow(
        modifier = Modifier.fillMaxWidth(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 10.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        items(ItemTypeFilter.entries, key = { it.name }) { filter ->
            val isSelected = filter == selected
            val count = counts[filter] ?: 0
            Surface(
                onClick = { onSelect(filter) },
                shape = CircleShape,
                color = if (isSelected) {
                    MaterialTheme.colorScheme.primary
                } else {
                    MaterialTheme.colorScheme.surface
                },
                border = if (isSelected) {
                    null
                } else {
                    BorderStroke(1.dp, MaterialTheme.colorScheme.outline)
                },
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 7.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(5.dp),
                ) {
                    Text(
                        text = filter.label,
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Medium,
                        color = if (isSelected) {
                            MaterialTheme.colorScheme.onPrimary
                        } else {
                            MaterialTheme.colorScheme.onSurface
                        },
                        maxLines = 1,
                    )
                    Text(
                        text = "$count",
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = if (isSelected) {
                            MaterialTheme.colorScheme.onPrimary.copy(alpha = 0.85f)
                        } else {
                            MaterialTheme.colorScheme.onSurfaceVariant
                        },
                        maxLines = 1,
                    )
                }
            }
        }
    }
}

@Composable
private fun PinCarousel(
    items: List<Item>,
    onOpenItem: (Item) -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(top = 2.dp, bottom = 6.dp),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(5.dp),
        ) {
            Icon(
                imageVector = Icons.Filled.Star,
                contentDescription = null,
                tint = PasswowldColors.WarnAmber,
                modifier = Modifier.size(13.dp),
            )
            Text(
                text = "PINNED",
                style = MaterialTheme.typography.labelSmall,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        LazyRow(
            modifier = Modifier.fillMaxWidth(),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 4.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            items(items, key = { "pin_${it.id}" }) { item ->
                Surface(
                    onClick = { onOpenItem(item) },
                    shape = CircleShape,
                    color = MaterialTheme.colorScheme.surface,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
                ) {
                    Row(
                        modifier = Modifier
                            .widthIn(max = 180.dp)
                            .padding(start = 6.dp, end = 12.dp, top = 6.dp, bottom = 6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        ItemIconBadge(
                            item = item,
                            size = 26.dp,
                            cornerRadius = 8.dp,
                        )
                        Text(
                            text = item.title,
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onSurface,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun SyncStatusPill(
    isLoading: Boolean,
    lastSyncSeq: Long,
) {
    Surface(
        shape = CircleShape,
        color = MaterialTheme.colorScheme.tertiaryContainer,
        border = BorderStroke(
            1.dp,
            MaterialTheme.colorScheme.tertiary.copy(alpha = 0.25f),
        ),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Box(
                modifier = Modifier
                    .size(6.dp)
                    .background(MaterialTheme.colorScheme.tertiary, CircleShape),
            )
            Text(
                text = if (isLoading) "Syncing" else "Synced • #$lastSyncSeq",
                style = MaterialTheme.typography.labelSmall,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onTertiaryContainer,
            )
        }
    }
}

@Composable
private fun ItemRowCard(
    item: Item,
    onClick: () -> Unit,
) {
    val hasPasskey = (item.kind as? ItemKind.Login)?.passkeys?.isNotEmpty() == true

    Card(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            ItemIconBadge(
                item = item,
                size = 40.dp,
                cornerRadius = 12.dp,
            )
            Column(modifier = Modifier.weight(1f)) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text(
                        text = item.title,
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f, fill = false),
                    )
                    if (item.favorite) {
                        Icon(
                            imageVector = Icons.Filled.Star,
                            contentDescription = "Pinned",
                            tint = PasswowldColors.WarnAmber,
                            modifier = Modifier.size(14.dp),
                        )
                    }
                }
                Text(
                    text = item.displaySubtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            if (item.hasTotp || hasPasskey) {
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    if (item.hasTotp) {
                        Surface(
                            shape = CircleShape,
                            color = MaterialTheme.colorScheme.tertiaryContainer,
                            border = BorderStroke(
                                1.dp,
                                MaterialTheme.colorScheme.tertiary.copy(alpha = 0.25f),
                            ),
                        ) {
                            Text(
                                text = "2FA",
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.tertiary,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                            )
                        }
                    }
                    if (hasPasskey) {
                        Surface(
                            shape = CircleShape,
                            color = MaterialTheme.colorScheme.primaryContainer,
                            border = BorderStroke(
                                1.dp,
                                MaterialTheme.colorScheme.outlineVariant,
                            ),
                        ) {
                            Text(
                                text = "Passkey",
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                            )
                        }
                    }
                }
            }
        }
    }
}
