package dev.passwowld

import android.app.Application
import dev.passwowld.core.Item
import dev.passwowld.core.PasswowldCoreBridge
import dev.passwowld.core.PasswowldJson
import dev.passwowld.core.TotpCode
import dev.passwowld.core.TotpConfig
import dev.passwowld.core.UniFfiCoreBridge
import dev.passwowld.core.VaultMetadata
import dev.passwowld.data.EncryptedCacheRepository
import dev.passwowld.data.PasswowldApiClient
import dev.passwowld.data.SqliteEncryptedCacheStore
import dev.passwowld.data.SyncRepository
import dev.passwowld.security.BiometricKeystoreManager
import dev.passwowld.security.BiometricUnlockCoordinator
import dev.passwowld.security.SharedPrefsBiometricEnvelopeStore
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString
import java.time.Instant

/**
 * Application container owning the Rust Core bridge, encrypted envelope cache,
 * REST API client (in-memory tokens only), biometric unlock coordinator, and
 * background sync repository.
 */
class PasswowldApp : Application() {

    val coreBridge: PasswowldCoreBridge by lazy {
        UniFfiCoreBridge()
    }

    val cacheStore: EncryptedCacheRepository by lazy {
        SqliteEncryptedCacheStore(this)
    }

    val apiClient: PasswowldApiClient by lazy {
        PasswowldApiClient(DEFAULT_SERVER_URL)
    }

    val syncRepository: SyncRepository by lazy {
        SyncRepository(
            api = apiClient,
            cache = cacheStore,
            coreBridge = coreBridge,
        )
    }

    val biometricKeystore: BiometricKeystoreManager by lazy {
        BiometricKeystoreManager()
    }

    val biometricCoordinator: BiometricUnlockCoordinator by lazy {
        BiometricUnlockCoordinator(
            coreBridge = coreBridge,
            store = SharedPrefsBiometricEnvelopeStore(this),
            cipherProvider = biometricKeystore,
        )
    }

    @Volatile
    private var decryptedVaultsCache: List<VaultMetadata> = emptyList()

    @Volatile
    private var decryptedItemsCache: List<Item> = emptyList()

    fun getDecryptedVaults(): List<VaultMetadata> =
        if (coreBridge.isUnlocked()) decryptedVaultsCache else emptyList()

    fun getDecryptedItems(): List<Item> =
        if (coreBridge.isUnlocked()) decryptedItemsCache else emptyList()

    /**
     * Decrypts all cached envelopes in memory via Rust Core. Must only be
     * called while [coreBridge] is unlocked.
     */
    fun refreshDecryptedCache(): Pair<List<VaultMetadata>, List<Item>> {
        if (!coreBridge.isUnlocked()) {
            clearDecryptedMemory()
            return emptyList<VaultMetadata>() to emptyList()
        }
        val state = cacheStore.loadSyncState()
        val vaultKeyMap = HashMap<String, String>()
        val vaults = mutableListOf<VaultMetadata>()

        for (env in state.vaults.values) {
            if (env.deletedAt != null) continue
            vaultKeyMap[env.id] = env.wrappedVaultKeyB64
            runCatching {
                val metaJson = coreBridge.decryptVault(PasswowldJson.encodeToString(env))
                PasswowldJson.decodeFromString<VaultMetadata>(metaJson)
            }.onSuccess { vaults.add(it) }
        }

        val items = mutableListOf<Item>()
        for (env in state.items.values) {
            if (env.deletedAt != null) continue
            val wrappedVaultKey = vaultKeyMap[env.vaultId] ?: continue
            runCatching {
                val itemJson = coreBridge.decryptItem(
                    PasswowldJson.encodeToString(env),
                    wrappedVaultKey,
                )
                PasswowldJson.decodeFromString<Item>(itemJson)
            }.onSuccess { items.add(it) }
        }

        decryptedVaultsCache = vaults.sortedBy { it.name.lowercase() }
        decryptedItemsCache = items.sortedBy { it.title.lowercase() }
        return decryptedVaultsCache to decryptedItemsCache
    }

    /** Clears all decrypted items/vaults from memory (called on lock/logout). */
    fun clearDecryptedMemory() {
        decryptedVaultsCache = emptyList()
        decryptedItemsCache = emptyList()
    }

    /** Delegates PSL + `androidapp://` URI matching strictly to Rust Core. */
    fun matchItemsForUri(targetUri: String): List<Item> {
        if (!coreBridge.isUnlocked()) return emptyList()
        val items = decryptedItemsCache
        if (items.isEmpty()) return emptyList()
        val itemsJson = PasswowldJson.encodeToString(items)
        val matchedJson = coreBridge.matchItemsForUri(itemsJson, targetUri)
        return PasswowldJson.decodeFromString(matchedJson)
    }

    /** Delegates RFC 6238 TOTP generation strictly to Rust Core. */
    fun generateTotp(config: TotpConfig, unixSeconds: Long = Instant.now().epochSecond): TotpCode {
        val configJson = PasswowldJson.encodeToString(config)
        val raw = coreBridge.generateTotp(configJson, unixSeconds.coerceAtLeast(0L).toULong())
        return PasswowldJson.decodeFromString(raw)
    }

    companion object {
        const val DEFAULT_SERVER_URL = "https://vault.example.com"
    }
}
