package dev.passwowld.ui

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.PersistableBundle
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Logout
import androidx.compose.material.icons.filled.Casino
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Person
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.outlined.Casino
import androidx.compose.material.icons.outlined.Person
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material3.DrawerValue
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalDrawerSheet
import androidx.compose.material3.ModalNavigationDrawer
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.NavigationDrawerItem
import androidx.compose.material3.NavigationDrawerItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.rememberDrawerState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import dev.passwowld.PasswowldApp
import dev.passwowld.autofill.PasswowldAutofillService
import dev.passwowld.ui.components.PasswowldWordmark
import dev.passwowld.ui.components.VaultIconBadge
import dev.passwowld.ui.screens.GeneratorSheet
import dev.passwowld.ui.screens.GeneratorTabContent
import dev.passwowld.ui.screens.GeneratorTabTopBar
import dev.passwowld.ui.screens.ItemDetailScreen
import dev.passwowld.ui.screens.LockScreen
import dev.passwowld.ui.screens.LoginScreen
import dev.passwowld.ui.screens.ProfileTabContent
import dev.passwowld.ui.screens.ProfileTabTopBar
import dev.passwowld.ui.screens.SettingsScreen
import dev.passwowld.ui.screens.VaultListContent
import dev.passwowld.ui.screens.VaultSearchTopBar
import dev.passwowld.ui.theme.PasswowldTheme
import kotlinx.coroutines.launch

class MainActivity : FragmentActivity() {

    private lateinit var app: PasswowldApp
    private lateinit var viewModel: MainViewModel

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Block screenshots, screen recording, and app-switcher previews.
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE,
        )
        enableEdgeToEdge()

        app = application as PasswowldApp
        viewModel = ViewModelProvider(
            this,
            object : ViewModelProvider.Factory {
                @Suppress("UNCHECKED_CAST")
                override fun <T : ViewModel> create(modelClass: Class<T>): T =
                    MainViewModel(app) as T
            },
        )[MainViewModel::class.java]

        viewModel.setAutofillTargetUri(
            intent?.getStringExtra(PasswowldAutofillService.EXTRA_AUTOFILL_TARGET_URI),
        )

        val activity = this

        setContent {
            PasswowldTheme {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background,
                ) {
                    val state by viewModel.uiState.collectAsState()
                    val biometricAvailable = remember(state.route) {
                        app.biometricKeystore.isBiometricAvailable(activity)
                    }

                    when (state.route) {
                        AppRoute.LOGIN -> LoginScreen(
                            state = state,
                            onLogin = viewModel::login,
                            onSubmit2fa = viewModel::submitTwoFactorCode,
                            onCancel2fa = viewModel::cancelTwoFactor,
                            onClearError = viewModel::clearError,
                        )

                        AppRoute.LOCK -> LockScreen(
                            state = state,
                            biometricAvailable = biometricAvailable,
                            onTriggerBiometric = ::promptBiometricUnlock,
                            onUsePassword = { viewModel.navigateTo(AppRoute.LOGIN) },
                        )

                        AppRoute.VAULT_LIST -> UnlockedWorkspace(
                            state = state,
                            biometricAvailable = biometricAvailable,
                            onSearchChange = viewModel::updateSearchQuery,
                            onSelectVault = viewModel::selectVault,
                            onSelectTypeFilter = viewModel::selectTypeFilter,
                            onSelectTab = viewModel::selectTab,
                            onOpenItem = viewModel::openItem,
                            onSync = viewModel::syncNow,
                            onOpenGenerator = viewModel::openGenerator,
                            onGeneratePassword = viewModel::generatePassword,
                            onGeneratePassphrase = viewModel::generatePassphrase,
                            onCopySecret = { secret ->
                                copyToClipboard("Password", secret, sensitive = true)
                            },
                            onEnrollBiometric = ::promptBiometricEnroll,
                            onDisableBiometric = viewModel::disableBiometric,
                            onLock = viewModel::lockVault,
                            onLogout = viewModel::logout,
                        )

                        AppRoute.ITEM_DETAIL -> {
                            BackHandler {
                                viewModel.navigateTo(AppRoute.VAULT_LIST)
                            }
                            val item = state.selectedItem
                            if (item == null) {
                                LaunchedEffect(Unit) {
                                    viewModel.navigateTo(AppRoute.VAULT_LIST)
                                }
                            } else {
                                val vault = remember(state.vaults, item.vaultId) {
                                    state.vaults.firstOrNull { it.id == item.vaultId }
                                }
                                ItemDetailScreen(
                                    item = item,
                                    vault = vault,
                                    onBack = { viewModel.navigateTo(AppRoute.VAULT_LIST) },
                                    onCopy = ::copyToClipboard,
                                    onGenerateTotp = viewModel::computeTotp,
                                )
                            }
                        }

                        AppRoute.SETTINGS -> {
                            BackHandler {
                                viewModel.navigateTo(AppRoute.VAULT_LIST)
                            }
                            SettingsScreen(
                                state = state,
                                biometricAvailable = biometricAvailable,
                                onBack = { viewModel.navigateTo(AppRoute.VAULT_LIST) },
                                onEnrollBiometric = ::promptBiometricEnroll,
                                onDisableBiometric = viewModel::disableBiometric,
                                onSyncNow = viewModel::syncNow,
                                onLockNow = viewModel::lockVault,
                                onLogout = viewModel::logout,
                            )
                        }
                    }

                    if (state.showGeneratorSheet) {
                        GeneratorSheet(
                            generated = state.generatedSecret,
                            onGeneratePassword = viewModel::generatePassword,
                            onGeneratePassphrase = viewModel::generatePassphrase,
                            onCopy = { secret -> copyToClipboard("Password", secret, sensitive = true) },
                            onDismiss = viewModel::closeGenerator,
                        )
                    }
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        viewModel.setAutofillTargetUri(
            intent.getStringExtra(PasswowldAutofillService.EXTRA_AUTOFILL_TARGET_URI),
        )
    }

    private fun promptBiometricUnlock() {
        val sealed = app.biometricCoordinator.isBiometricEnrolled
        if (!sealed) {
            Toast.makeText(this, "Biometric unlock is not enabled.", Toast.LENGTH_SHORT).show()
            return
        }
        val stored = dev.passwowld.security.SharedPrefsBiometricEnvelopeStore(this).load() ?: return
        runCatching {
            val cipher = app.biometricKeystore.createDecryptCipher(stored.ivB64)
            app.biometricKeystore.showBiometricPrompt(
                activity = this,
                cipher = cipher,
                onSuccess = { authCipher -> viewModel.unlockWithBiometricCipher(authCipher) },
                onFailure = { viewModel.recordBiometricFailure() },
                onError = { msg -> Toast.makeText(this, msg, Toast.LENGTH_SHORT).show() },
            )
        }.onFailure { ex ->
            Toast.makeText(
                this,
                ex.message ?: "Biometric key unavailable; sign in with Master Password.",
                Toast.LENGTH_LONG,
            ).show()
        }
    }

    private fun promptBiometricEnroll(quickPin: String) {
        runCatching {
            val cipher = app.biometricKeystore.createEncryptCipher()
            app.biometricKeystore.showBiometricPrompt(
                activity = this,
                cipher = cipher,
                onSuccess = { authCipher -> viewModel.enrollBiometric(quickPin, authCipher) },
                onFailure = {
                    Toast.makeText(this, "Biometric verification failed.", Toast.LENGTH_SHORT).show()
                },
                onError = { msg -> Toast.makeText(this, msg, Toast.LENGTH_SHORT).show() },
            )
        }.onFailure { ex ->
            Toast.makeText(
                this,
                ex.message ?: "Unable to initialize biometric Keystore key.",
                Toast.LENGTH_LONG,
            ).show()
        }
    }

    private fun copyToClipboard(label: String, value: String, sensitive: Boolean) {
        val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = ClipData.newPlainText(label, value)
        if (sensitive && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            clip.description.extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
        }
        clipboard.setPrimaryClip(clip)
        Toast.makeText(this, "$label copied", Toast.LENGTH_SHORT).show()
    }
}

/**
 * Proton Pass Android-inspired unlocked workspace:
 * - `ModalNavigationDrawer` for vault switching, lock, and sign out
 * - `Scaffold` with crisp 3-tab `NavigationBar` (`Vault`, `Generator`, `Profile`)
 * - Circular primary FAB on the Vault tab for instant password generation
 */
@Composable
private fun UnlockedWorkspace(
    state: MainUiState,
    biometricAvailable: Boolean,
    onSearchChange: (String) -> Unit,
    onSelectVault: (String?) -> Unit,
    onSelectTypeFilter: (ItemTypeFilter) -> Unit,
    onSelectTab: (MainTab) -> Unit,
    onOpenItem: (dev.passwowld.core.Item) -> Unit,
    onSync: () -> Unit,
    onOpenGenerator: () -> Unit,
    onGeneratePassword: (dev.passwowld.core.PasswordOptions) -> Unit,
    onGeneratePassphrase: (dev.passwowld.core.PassphraseOptions) -> Unit,
    onCopySecret: (String) -> Unit,
    onEnrollBiometric: (String) -> Unit,
    onDisableBiometric: () -> Unit,
    onLock: () -> Unit,
    onLogout: () -> Unit,
) {
    val drawerState = rememberDrawerState(initialValue = DrawerValue.Closed)
    val coroutineScope = rememberCoroutineScope()
    val selectedVault = remember(state.vaults, state.selectedVaultId) {
        state.vaults.firstOrNull { it.id == state.selectedVaultId }
    }
    val itemCountsByVault = remember(state.items) {
        state.items.groupingBy { it.vaultId }.eachCount()
    }

    BackHandler(enabled = drawerState.isOpen) {
        coroutineScope.launch { drawerState.close() }
    }
    BackHandler(enabled = !drawerState.isOpen && state.activeTab != MainTab.VAULT) {
        onSelectTab(MainTab.VAULT)
    }

    val drawerItemColors = NavigationDrawerItemDefaults.colors(
        selectedContainerColor = MaterialTheme.colorScheme.primaryContainer,
        selectedIconColor = MaterialTheme.colorScheme.primary,
        selectedTextColor = MaterialTheme.colorScheme.primary,
        selectedBadgeColor = MaterialTheme.colorScheme.primary,
        unselectedContainerColor = Color.Transparent,
        unselectedIconColor = MaterialTheme.colorScheme.onSurfaceVariant,
        unselectedTextColor = MaterialTheme.colorScheme.onSurface,
        unselectedBadgeColor = MaterialTheme.colorScheme.onSurfaceVariant,
    )

    ModalNavigationDrawer(
        drawerState = drawerState,
        gesturesEnabled = state.activeTab == MainTab.VAULT,
        drawerContent = {
            ModalDrawerSheet(
                modifier = Modifier.widthIn(max = 312.dp),
                drawerContainerColor = MaterialTheme.colorScheme.surfaceVariant,
                drawerContentColor = MaterialTheme.colorScheme.onSurface,
                drawerTonalElevation = 0.dp,
            ) {
                // Drawer header: wordmark + account email + sync badge
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 20.dp, vertical = 18.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        PasswowldWordmark(fontSize = 21.sp)
                        Surface(
                            shape = CircleShape,
                            color = MaterialTheme.colorScheme.tertiaryContainer,
                            border = BorderStroke(
                                1.dp,
                                MaterialTheme.colorScheme.tertiary.copy(alpha = 0.25f),
                            ),
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(5.dp),
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(6.dp)
                                        .background(MaterialTheme.colorScheme.tertiary, CircleShape),
                                )
                                Text(
                                    text = if (state.isLoading) "Syncing" else "seq ${state.lastSyncSeq}",
                                    style = MaterialTheme.typography.labelSmall,
                                    fontWeight = FontWeight.SemiBold,
                                    color = MaterialTheme.colorScheme.onTertiaryContainer,
                                )
                            }
                        }
                    }
                    if (state.email.isNotBlank()) {
                        Text(
                            text = state.email,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }

                HorizontalDivider(color = MaterialTheme.colorScheme.outline)

                // Scrollable Vault list
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .verticalScroll(rememberScrollState())
                        .padding(vertical = 10.dp),
                ) {
                    Text(
                        text = "VAULTS",
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        letterSpacing = 0.6.sp,
                        modifier = Modifier.padding(horizontal = 24.dp, vertical = 6.dp),
                    )
                    NavigationDrawerItem(
                        label = {
                            Text(
                                text = "All items",
                                fontWeight = if (state.selectedVaultId == null) {
                                    FontWeight.Bold
                                } else {
                                    FontWeight.Medium
                                },
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        },
                        selected = state.selectedVaultId == null,
                        onClick = {
                            onSelectVault(null)
                            coroutineScope.launch { drawerState.close() }
                        },
                        icon = {
                            VaultIconBadge(
                                vault = null,
                                size = 28.dp,
                                isAllItems = true,
                            )
                        },
                        badge = {
                            Text(
                                text = "${state.items.size}",
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.SemiBold,
                            )
                        },
                        shape = CircleShape,
                        colors = drawerItemColors,
                        modifier = Modifier.padding(NavigationDrawerItemDefaults.ItemPadding),
                    )

                    Spacer(modifier = Modifier.height(4.dp))

                    state.vaults.forEach { vault ->
                        val isSelected = state.selectedVaultId == vault.id
                        val count = itemCountsByVault[vault.id] ?: 0
                        NavigationDrawerItem(
                            label = {
                                Text(
                                    text = vault.name,
                                    fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Medium,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            },
                            selected = isSelected,
                            onClick = {
                                onSelectVault(vault.id)
                                coroutineScope.launch { drawerState.close() }
                            },
                            icon = {
                                VaultIconBadge(
                                    vault = vault,
                                    size = 28.dp,
                                )
                            },
                            badge = {
                                Text(
                                    text = "$count",
                                    style = MaterialTheme.typography.labelMedium,
                                    fontWeight = FontWeight.SemiBold,
                                )
                            },
                            shape = CircleShape,
                            colors = drawerItemColors,
                            modifier = Modifier.padding(NavigationDrawerItemDefaults.ItemPadding),
                        )
                    }
                }

                // Pinned bottom actions
                HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                Column(modifier = Modifier.padding(vertical = 8.dp)) {
                    NavigationDrawerItem(
                        label = {
                            Text(
                                text = "Lock vault",
                                fontWeight = FontWeight.Medium,
                            )
                        },
                        selected = false,
                        onClick = {
                            coroutineScope.launch { drawerState.close() }
                            onLock()
                        },
                        icon = {
                            Icon(
                                imageVector = Icons.Filled.Lock,
                                contentDescription = null,
                                modifier = Modifier.size(20.dp),
                            )
                        },
                        shape = CircleShape,
                        colors = drawerItemColors,
                        modifier = Modifier.padding(NavigationDrawerItemDefaults.ItemPadding),
                    )
                    NavigationDrawerItem(
                        label = {
                            Text(
                                text = "Sign out",
                                fontWeight = FontWeight.Medium,
                            )
                        },
                        selected = false,
                        onClick = {
                            coroutineScope.launch { drawerState.close() }
                            onLogout()
                        },
                        icon = {
                            Icon(
                                imageVector = Icons.AutoMirrored.Filled.Logout,
                                contentDescription = null,
                                modifier = Modifier.size(20.dp),
                            )
                        },
                        shape = CircleShape,
                        colors = NavigationDrawerItemDefaults.colors(
                            unselectedContainerColor = Color.Transparent,
                            unselectedIconColor = MaterialTheme.colorScheme.error,
                            unselectedTextColor = MaterialTheme.colorScheme.error,
                        ),
                        modifier = Modifier.padding(NavigationDrawerItemDefaults.ItemPadding),
                    )
                }
            }
        },
    ) {
        Scaffold(
            containerColor = MaterialTheme.colorScheme.background,
            topBar = {
                when (state.activeTab) {
                    MainTab.VAULT -> VaultSearchTopBar(
                        selectedVault = selectedVault,
                        searchQuery = state.searchQuery,
                        isLoading = state.isLoading,
                        onSearchChange = onSearchChange,
                        onOpenDrawer = { coroutineScope.launch { drawerState.open() } },
                        onSync = onSync,
                    )

                    MainTab.GENERATOR -> GeneratorTabTopBar()

                    MainTab.PROFILE -> ProfileTabTopBar()
                }
            },
            bottomBar = {
                Column {
                    HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                    NavigationBar(
                        containerColor = MaterialTheme.colorScheme.surface,
                        contentColor = MaterialTheme.colorScheme.onSurface,
                        tonalElevation = 0.dp,
                    ) {
                        val navColors = NavigationBarItemDefaults.colors(
                            selectedIconColor = MaterialTheme.colorScheme.primary,
                            selectedTextColor = MaterialTheme.colorScheme.primary,
                            indicatorColor = MaterialTheme.colorScheme.primaryContainer,
                            unselectedIconColor = MaterialTheme.colorScheme.onSurfaceVariant,
                            unselectedTextColor = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        NavigationBarItem(
                            selected = state.activeTab == MainTab.VAULT,
                            onClick = { onSelectTab(MainTab.VAULT) },
                            icon = {
                                Icon(
                                    imageVector = if (state.activeTab == MainTab.VAULT) {
                                        Icons.Filled.Shield
                                    } else {
                                        Icons.Outlined.Shield
                                    },
                                    contentDescription = "Vault",
                                )
                            },
                            label = {
                                Text(
                                    text = "Vault",
                                    fontWeight = if (state.activeTab == MainTab.VAULT) {
                                        FontWeight.SemiBold
                                    } else {
                                        FontWeight.Medium
                                    },
                                )
                            },
                            colors = navColors,
                        )
                        NavigationBarItem(
                            selected = state.activeTab == MainTab.GENERATOR,
                            onClick = { onSelectTab(MainTab.GENERATOR) },
                            icon = {
                                Icon(
                                    imageVector = if (state.activeTab == MainTab.GENERATOR) {
                                        Icons.Filled.Casino
                                    } else {
                                        Icons.Outlined.Casino
                                    },
                                    contentDescription = "Generator",
                                )
                            },
                            label = {
                                Text(
                                    text = "Generator",
                                    fontWeight = if (state.activeTab == MainTab.GENERATOR) {
                                        FontWeight.SemiBold
                                    } else {
                                        FontWeight.Medium
                                    },
                                )
                            },
                            colors = navColors,
                        )
                        NavigationBarItem(
                            selected = state.activeTab == MainTab.PROFILE,
                            onClick = { onSelectTab(MainTab.PROFILE) },
                            icon = {
                                Icon(
                                    imageVector = if (state.activeTab == MainTab.PROFILE) {
                                        Icons.Filled.Person
                                    } else {
                                        Icons.Outlined.Person
                                    },
                                    contentDescription = "Profile",
                                )
                            },
                            label = {
                                Text(
                                    text = "Profile",
                                    fontWeight = if (state.activeTab == MainTab.PROFILE) {
                                        FontWeight.SemiBold
                                    } else {
                                        FontWeight.Medium
                                    },
                                )
                            },
                            colors = navColors,
                        )
                    }
                }
            },
            floatingActionButton = {
                if (state.activeTab == MainTab.VAULT) {
                    FloatingActionButton(
                        onClick = onOpenGenerator,
                        shape = CircleShape,
                        containerColor = MaterialTheme.colorScheme.primary,
                        contentColor = MaterialTheme.colorScheme.onPrimary,
                    ) {
                        Icon(
                            imageVector = Icons.Filled.Casino,
                            contentDescription = "Password generator",
                        )
                    }
                }
            },
        ) { innerPadding ->
            when (state.activeTab) {
                MainTab.VAULT -> VaultListContent(
                    state = state,
                    onSelectTypeFilter = onSelectTypeFilter,
                    onOpenItem = onOpenItem,
                    modifier = Modifier.padding(innerPadding),
                )

                MainTab.GENERATOR -> GeneratorTabContent(
                    generated = state.generatedSecret,
                    onGeneratePassword = onGeneratePassword,
                    onGeneratePassphrase = onGeneratePassphrase,
                    onCopy = onCopySecret,
                    modifier = Modifier.padding(innerPadding),
                )

                MainTab.PROFILE -> ProfileTabContent(
                    state = state,
                    biometricAvailable = biometricAvailable,
                    onEnrollBiometric = onEnrollBiometric,
                    onDisableBiometric = onDisableBiometric,
                    onSyncNow = onSync,
                    onLockNow = onLock,
                    onLogout = onLogout,
                    modifier = Modifier.padding(innerPadding),
                )
            }
        }
    }
}
