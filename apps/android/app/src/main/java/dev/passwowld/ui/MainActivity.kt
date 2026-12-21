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
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import dev.passwowld.PasswowldApp
import dev.passwowld.autofill.PasswowldAutofillService
import dev.passwowld.ui.screens.GeneratorSheet
import dev.passwowld.ui.screens.ItemDetailScreen
import dev.passwowld.ui.screens.LockScreen
import dev.passwowld.ui.screens.LoginScreen
import dev.passwowld.ui.screens.SettingsScreen
import dev.passwowld.ui.screens.VaultListScreen
import dev.passwowld.ui.theme.PasswowldTheme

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

        setContent {
            PasswowldTheme {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background,
                ) {
                    val state by viewModel.uiState.collectAsState()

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
                            biometricAvailable = app.biometricKeystore.isBiometricAvailable(this),
                            onTriggerBiometric = ::promptBiometricUnlock,
                            onUsePassword = { viewModel.navigateTo(AppRoute.LOGIN) },
                        )

                        AppRoute.VAULT_LIST -> VaultListScreen(
                            state = state,
                            onSearchChange = viewModel::updateSearchQuery,
                            onOpenItem = viewModel::openItem,
                            onSync = viewModel::syncNow,
                            onLock = viewModel::lockVault,
                            onOpenGenerator = viewModel::openGenerator,
                            onOpenSettings = { viewModel.navigateTo(AppRoute.SETTINGS) },
                        )

                        AppRoute.ITEM_DETAIL -> {
                            val item = state.selectedItem
                            if (item == null) {
                                LaunchedEffect(Unit) {
                                    viewModel.navigateTo(AppRoute.VAULT_LIST)
                                }
                            } else {
                                ItemDetailScreen(
                                    item = item,
                                    onBack = { viewModel.navigateTo(AppRoute.VAULT_LIST) },
                                    onCopy = ::copyToClipboard,
                                    onGenerateTotp = viewModel::computeTotp,
                                )
                            }
                        }

                        AppRoute.SETTINGS -> SettingsScreen(
                            state = state,
                            biometricAvailable = app.biometricKeystore.isBiometricAvailable(this),
                            onBack = { viewModel.navigateTo(AppRoute.VAULT_LIST) },
                            onEnrollBiometric = ::promptBiometricEnroll,
                            onDisableBiometric = viewModel::disableBiometric,
                            onSyncNow = viewModel::syncNow,
                            onLockNow = viewModel::lockVault,
                            onLogout = viewModel::logout,
                        )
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
