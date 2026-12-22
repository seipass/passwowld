package dev.passwowld.ui

import android.os.Build
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import dev.passwowld.PasswowldApp
import dev.passwowld.core.AuthenticatedLoginResponse
import dev.passwowld.core.EntropyReport
import dev.passwowld.core.GeneratedSecret
import dev.passwowld.core.Item
import dev.passwowld.core.ItemKind
import dev.passwowld.core.LoginFinishRequest
import dev.passwowld.core.LoginFinishResult
import dev.passwowld.core.LoginStartRequest
import dev.passwowld.core.PassphraseOptions
import dev.passwowld.core.PasswordOptions
import dev.passwowld.core.PasswowldJson
import dev.passwowld.core.SearchHit
import dev.passwowld.core.TotpCode
import dev.passwowld.core.TotpConfig
import dev.passwowld.core.VaultMetadata
import dev.passwowld.data.SyncWorker
import dev.passwowld.security.BiometricActionResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.time.Instant
import javax.crypto.Cipher

enum class AppRoute {
    LOGIN,
    LOCK,
    VAULT_LIST,
    ITEM_DETAIL,
    SETTINGS,
}

enum class MainTab {
    VAULT,
    GENERATOR,
    PROFILE,
}

/**
 * Horizontal item-type filter pills aligned with `SPEC/DATA_SCHEMA.md`.
 * Email Alias is intentionally omitted per `AGENTS.md` §1.5.
 */
enum class ItemTypeFilter(val label: String) {
    ALL("All"),
    LOGIN("Logins"),
    NOTE("Notes"),
    CARD("Cards"),
    IDENTITY("Identities"),
    SSH_KEY("SSH"),
    API_CREDENTIAL("API");

    fun matches(kind: ItemKind): Boolean = when (this) {
        ALL -> true
        LOGIN -> kind is ItemKind.Login
        NOTE -> kind is ItemKind.SecureNote
        CARD -> kind is ItemKind.Card
        IDENTITY -> kind is ItemKind.Identity
        SSH_KEY -> kind is ItemKind.SshKey
        API_CREDENTIAL -> kind is ItemKind.ApiCredential
    }
}

data class PendingTwoFactor(
    val challengeId: String,
    val methods: List<String>,
)

data class MainUiState(
    val route: AppRoute = AppRoute.LOGIN,
    val activeTab: MainTab = MainTab.VAULT,
    val serverUrl: String = PasswowldApp.DEFAULT_SERVER_URL,
    val email: String = "",
    val isLoading: Boolean = false,
    val errorMessage: String? = null,
    val statusMessage: String? = null,
    val pending2fa: PendingTwoFactor? = null,
    val requireLegacySecretKey: Boolean = false,
    val vaults: List<VaultMetadata> = emptyList(),
    val items: List<Item> = emptyList(),
    val visibleItems: List<Item> = emptyList(),
    val selectedVaultId: String? = null,
    val selectedTypeFilter: ItemTypeFilter = ItemTypeFilter.ALL,
    val searchQuery: String = "",
    val selectedItem: Item? = null,
    val lastSyncSeq: Long = 0L,
    val biometricEnrolled: Boolean = false,
    val showGeneratorSheet: Boolean = false,
    val generatedSecret: GeneratedSecret? = null,
    val passwordEntropy: EntropyReport? = null,
    val autofillTargetUri: String? = null,
)

class MainViewModel(private val app: PasswowldApp) : ViewModel() {

    private val _uiState = MutableStateFlow(
        MainUiState(
            route = initialRoute(),
            serverUrl = app.apiClient.baseUrl,
            lastSyncSeq = app.cacheStore.getLastSyncSeq(),
            biometricEnrolled = app.biometricCoordinator.isBiometricEnrolled,
        ),
    )
    val uiState: StateFlow<MainUiState> = _uiState.asStateFlow()

    private fun initialRoute(): AppRoute = when {
        app.coreBridge.isUnlocked() -> AppRoute.VAULT_LIST
        app.biometricCoordinator.isBiometricEnrolled || app.cacheStore.getLastSyncSeq() > 0L -> AppRoute.LOCK
        else -> AppRoute.LOGIN
    }

    fun setAutofillTargetUri(uri: String?) {
        _uiState.update { it.copy(autofillTargetUri = uri) }
    }

    fun clearError() {
        _uiState.update { it.copy(errorMessage = null, statusMessage = null) }
    }

    fun login(serverUrl: String, email: String, masterPassword: String, secretKey: String = "") {
        val trimmedUrl = serverUrl.trim()
        val trimmedEmail = email.trim()
        if (trimmedUrl.isBlank() || trimmedEmail.isBlank() || masterPassword.isBlank()) {
            _uiState.update { it.copy(errorMessage = "Please fill in server URL, email, and master password.") }
            return
        }

        viewModelScope.launch {
            _uiState.update { it.copy(isLoading = true, errorMessage = null, serverUrl = trimmedUrl, email = trimmedEmail) }
            try {
                app.apiClient.baseUrl = trimmedUrl
                val prepare = app.apiClient.loginPrepare(trimmedEmail)
                val trimmedSk = secretKey.trim()
                if (prepare.kdfVersion == 1) {
                    if (trimmedSk.isBlank()) {
                        _uiState.update {
                            it.copy(
                                isLoading = false,
                                requireLegacySecretKey = true,
                                errorMessage = "This is a legacy v1 account. Enter your PW1-… Secret Key to sign in.",
                            )
                        }
                        return@launch
                    }
                    if (!app.coreBridge.validateSecretKey(trimmedSk)) {
                        _uiState.update {
                            it.copy(
                                isLoading = false,
                                requireLegacySecretKey = true,
                                errorMessage = "Invalid legacy Secret Key format (expected PW1-...).",
                            )
                        }
                        return@launch
                    }
                }
                val prepareJson = PasswowldJson.encodeToString(prepare)
                val startPayload = withContext(Dispatchers.Default) {
                    app.coreBridge.loginStart(
                        email = trimmedEmail,
                        masterPassword = masterPassword,
                        secretKey = if (prepare.kdfVersion == 1) trimmedSk else "",
                        prepareJson = prepareJson,
                    )
                }
                val startReq = PasswowldJson.decodeFromString<LoginStartRequest>(startPayload)
                val startResp = app.apiClient.loginStart(startReq)
                val startJson = PasswowldJson.encodeToString(startResp)
                val deviceName = "${Build.MANUFACTURER} ${Build.MODEL}".trim().ifBlank { "Android" }
                val finishPayload = withContext(Dispatchers.Default) {
                    app.coreBridge.loginFinish(startJson, deviceName)
                }
                val finishReq = PasswowldJson.decodeFromString<LoginFinishRequest>(finishPayload)

                when (val result = app.apiClient.loginFinish(finishReq)) {
                    is LoginFinishResult.Authenticated -> {
                        completeUnlock(result.response)
                    }

                    is LoginFinishResult.Requires2fa -> {
                        _uiState.update {
                            it.copy(
                                isLoading = false,
                                pending2fa = PendingTwoFactor(result.challengeId, result.methods),
                            )
                        }
                    }
                }
            } catch (ex: Exception) {
                _uiState.update {
                    it.copy(isLoading = false, errorMessage = ex.message ?: "Login failed")
                }
            }
        }
    }

    fun submitTwoFactorCode(code: String) {
        val challenge = _uiState.value.pending2fa ?: return
        val trimmedCode = code.trim()
        if (trimmedCode.isBlank()) {
            _uiState.update { it.copy(errorMessage = "Enter a 2FA or recovery code.") }
            return
        }

        viewModelScope.launch {
            _uiState.update { it.copy(isLoading = true, errorMessage = null) }
            try {
                val auth = app.apiClient.login2fa(challenge.challengeId, trimmedCode)
                completeUnlock(auth)
            } catch (ex: Exception) {
                _uiState.update {
                    it.copy(isLoading = false, errorMessage = ex.message ?: "Invalid 2FA code")
                }
            }
        }
    }

    fun cancelTwoFactor() {
        _uiState.update { it.copy(pending2fa = null, errorMessage = null) }
    }

    private suspend fun completeUnlock(auth: AuthenticatedLoginResponse) {
        val bundleJson = PasswowldJson.encodeToString(auth)
        withContext(Dispatchers.Default) {
            app.coreBridge.unlockWithBundle(bundleJson)
        }
        app.biometricCoordinator.markUnlocked()
        SyncWorker.schedulePeriodic(app)
        syncAndRefresh()
        _uiState.update {
            it.copy(
                isLoading = false,
                pending2fa = null,
                route = AppRoute.VAULT_LIST,
                biometricEnrolled = app.biometricCoordinator.isBiometricEnrolled,
            )
        }
    }

    fun unlockWithBiometricCipher(cipher: Cipher) {
        viewModelScope.launch {
            _uiState.update { it.copy(isLoading = true, errorMessage = null) }
            val result = withContext(Dispatchers.Default) {
                app.biometricCoordinator.unlockWithAuthenticatedCipher(cipher)
            }
            when (result) {
                is BiometricActionResult.Success -> {
                    val (vaults, items) = withContext(Dispatchers.Default) {
                        app.refreshDecryptedCache()
                    }
                    _uiState.update {
                        it.copy(
                            isLoading = false,
                            route = AppRoute.VAULT_LIST,
                            vaults = vaults,
                            items = items,
                            visibleItems = items,
                            lastSyncSeq = app.cacheStore.getLastSyncSeq(),
                        )
                    }
                }

                is BiometricActionResult.Error -> {
                    _uiState.update {
                        it.copy(
                            isLoading = false,
                            errorMessage = "${result.message} (${result.remainingAttempts} attempts left)",
                        )
                    }
                }

                is BiometricActionResult.Wiped -> {
                    app.clearDecryptedMemory()
                    _uiState.update {
                        it.copy(
                            isLoading = false,
                            route = AppRoute.LOGIN,
                            biometricEnrolled = false,
                            errorMessage = "Too many failed attempts. Please sign in with your Master Password.",
                        )
                    }
                }
            }
        }
    }

    fun recordBiometricFailure() {
        val result = app.biometricCoordinator.recordBiometricFailure()
        when (result) {
            is BiometricActionResult.Error -> _uiState.update {
                it.copy(errorMessage = "Biometric not recognized (${result.remainingAttempts} attempts left)")
            }

            is BiometricActionResult.Wiped -> {
                app.clearDecryptedMemory()
                _uiState.update {
                    it.copy(
                        route = AppRoute.LOGIN,
                        biometricEnrolled = false,
                        errorMessage = "Biometric unlock wiped after too many failed attempts.",
                    )
                }
            }

            BiometricActionResult.Success -> Unit
        }
    }

    fun enrollBiometric(quickPin: String, cipher: Cipher) {
        if (quickPin.length < 4) {
            _uiState.update { it.copy(errorMessage = "PIN must be at least 4 characters.") }
            return
        }
        viewModelScope.launch {
            val result = withContext(Dispatchers.Default) {
                app.biometricCoordinator.enrollWithAuthenticatedCipher(quickPin, cipher)
            }
            when (result) {
                is BiometricActionResult.Success -> _uiState.update {
                    it.copy(
                        biometricEnrolled = true,
                        statusMessage = "Biometric Quick Unlock enabled.",
                        errorMessage = null,
                    )
                }

                is BiometricActionResult.Error -> _uiState.update {
                    it.copy(errorMessage = result.message)
                }

                BiometricActionResult.Wiped -> _uiState.update {
                    it.copy(biometricEnrolled = false, route = AppRoute.LOGIN)
                }
            }
        }
    }

    fun disableBiometric() {
        app.biometricCoordinator.disableAndWipe()
        app.clearDecryptedMemory()
        _uiState.update {
            it.copy(
                biometricEnrolled = false,
                route = AppRoute.LOGIN,
                statusMessage = "Biometric unlock disabled.",
            )
        }
    }

    fun lockVault() {
        app.biometricCoordinator.lock()
        app.clearDecryptedMemory()
        _uiState.update {
            it.copy(
                route = AppRoute.LOCK,
                activeTab = MainTab.VAULT,
                vaults = emptyList(),
                items = emptyList(),
                visibleItems = emptyList(),
                selectedVaultId = null,
                selectedTypeFilter = ItemTypeFilter.ALL,
                selectedItem = null,
                searchQuery = "",
                generatedSecret = null,
            )
        }
    }

    fun logout() {
        viewModelScope.launch {
            runCatching { app.apiClient.logout() }
            app.biometricCoordinator.disableAndWipe()
            app.cacheStore.wipeAll()
            app.clearDecryptedMemory()
            _uiState.update {
                MainUiState(
                    route = AppRoute.LOGIN,
                    serverUrl = app.apiClient.baseUrl,
                    statusMessage = "Signed out and local cache wiped.",
                )
            }
        }
    }

    fun syncNow() {
        viewModelScope.launch {
            syncAndRefresh()
        }
    }

    private suspend fun syncAndRefresh() {
        _uiState.update { it.copy(isLoading = true, errorMessage = null) }
        try {
            if (app.apiClient.hasTokens) {
                app.syncRepository.pullAllPages()
            }
            val (vaults, items) = withContext(Dispatchers.Default) {
                app.refreshDecryptedCache()
            }
            val query = _uiState.value.searchQuery
            val visible = withContext(Dispatchers.Default) {
                filterViaRustCore(items, query)
            }
            _uiState.update {
                it.copy(
                    isLoading = false,
                    vaults = vaults,
                    items = items,
                    visibleItems = visible,
                    lastSyncSeq = app.cacheStore.getLastSyncSeq(),
                )
            }
        } catch (ex: Exception) {
            // Still decrypt whatever encrypted envelopes are cached offline.
            val (vaults, items) = withContext(Dispatchers.Default) {
                app.refreshDecryptedCache()
            }
            _uiState.update {
                it.copy(
                    isLoading = false,
                    vaults = vaults,
                    items = items,
                    visibleItems = items,
                    lastSyncSeq = app.cacheStore.getLastSyncSeq(),
                    errorMessage = "Sync warning: ${ex.message ?: "offline mode"}",
                )
            }
        }
    }

    private var searchJob: Job? = null

    fun updateSearchQuery(query: String) {
        _uiState.update { it.copy(searchQuery = query) }
        searchJob?.cancel()
        val snapshot = _uiState.value.items
        if (query.isBlank() || snapshot.isEmpty()) {
            _uiState.update { it.copy(visibleItems = snapshot) }
            return
        }
        searchJob = viewModelScope.launch {
            val filtered = withContext(Dispatchers.Default) {
                filterViaRustCore(snapshot, query)
            }
            _uiState.update { state ->
                if (state.searchQuery == query) state.copy(visibleItems = filtered) else state
            }
        }
    }

    private fun filterViaRustCore(items: List<Item>, query: String): List<Item> {
        if (query.isBlank() || items.isEmpty()) return items
        return runCatching {
            val hitsJson = app.coreBridge.searchItems(
                itemsJson = PasswowldJson.encodeToString(items),
                query = query,
                includeSecrets = false,
            )
            val hits = PasswowldJson.decodeFromString<List<SearchHit>>(hitsJson)
            val byId = items.associateBy { it.id }
            hits.mapNotNull { byId[it.itemId] }
        }.getOrDefault(emptyList())
    }

    fun openItem(item: Item) {
        _uiState.update { it.copy(selectedItem = item, route = AppRoute.ITEM_DETAIL) }
    }

    fun selectTab(tab: MainTab) {
        if (tab == MainTab.GENERATOR && _uiState.value.generatedSecret == null) {
            generatePassword(PasswordOptions())
        }
        _uiState.update {
            it.copy(
                activeTab = tab,
                route = AppRoute.VAULT_LIST,
                errorMessage = if (tab != MainTab.VAULT) null else it.errorMessage,
            )
        }
    }

    fun selectVault(vaultId: String?) {
        _uiState.update {
            it.copy(
                selectedVaultId = vaultId,
                activeTab = MainTab.VAULT,
                route = AppRoute.VAULT_LIST,
            )
        }
    }

    fun selectTypeFilter(filter: ItemTypeFilter) {
        _uiState.update { it.copy(selectedTypeFilter = filter) }
    }

    fun navigateTo(route: AppRoute) {
        _uiState.update { it.copy(route = route, errorMessage = null) }
    }

    fun openGenerator() {
        generatePassword(PasswordOptions())
        _uiState.update { it.copy(showGeneratorSheet = true) }
    }

    fun closeGenerator() {
        _uiState.update { it.copy(showGeneratorSheet = false, generatedSecret = null) }
    }

    fun generatePassword(options: PasswordOptions) {
        runCatching {
            val raw = app.coreBridge.generatePassword(PasswowldJson.encodeToString(options))
            PasswowldJson.decodeFromString<GeneratedSecret>(raw)
        }.onSuccess { generated ->
            _uiState.update { it.copy(generatedSecret = generated, passwordEntropy = generated.entropy) }
        }.onFailure { ex ->
            _uiState.update { it.copy(errorMessage = ex.message ?: "Password generation failed") }
        }
    }

    fun generatePassphrase(options: PassphraseOptions) {
        runCatching {
            val raw = app.coreBridge.generatePassphrase(PasswowldJson.encodeToString(options))
            PasswowldJson.decodeFromString<GeneratedSecret>(raw)
        }.onSuccess { generated ->
            _uiState.update { it.copy(generatedSecret = generated, passwordEntropy = generated.entropy) }
        }.onFailure { ex ->
            _uiState.update { it.copy(errorMessage = ex.message ?: "Passphrase generation failed") }
        }
    }

    fun computeTotp(config: TotpConfig): TotpCode? = runCatching {
        app.generateTotp(config, Instant.now().epochSecond)
    }.getOrNull()

    fun generateSecretKeyPreview(): String? = runCatching {
        app.coreBridge.generateSecretKey()
    }.getOrNull()

    fun getCurrentAccountId(): String? = runCatching {
        app.coreBridge.accountId()
    }.getOrNull()

    fun getCurrentKeyVersion(): Int = runCatching {
        app.coreBridge.accountKeyVersion().toInt()
    }.getOrDefault(0)

    /** Utility kept for quick JSON parsing without duplicating Rust logic. */
    @Suppress("unused")
    private fun extractField(json: String, key: String): String? =
        PasswowldJson.parseToJsonElement(json).jsonObject[key]?.jsonPrimitive?.content
}
