package dev.passwowld.core

/**
 * Single Source of Truth boundary between Android (Kotlin) and Rust Core
 * (`crates/bindings-uniffi`).
 *
 * Per `AGENTS.md` §1, Kotlin MUST NOT duplicate cryptography (2SKD, OPAQUE,
 * XChaCha20-Poly1305), TOTP calculation, password generation, PSL URL matching,
 * fuzzy search, import/export parsing, or sync state machine transitions.
 * Production builds bind this interface to [UniFfiCoreBridge]; pure JVM unit
 * tests supply a deterministic fake implementation.
 */
interface PasswowldCoreBridge {
    // --- Auth & Key Lifecycle ---
    fun registerStart(
        email: String,
        masterPassword: String,
        secretKey: String,
        prepareJson: String,
    ): String

    fun registerFinish(
        startResponseJson: String,
        initialVaultName: String,
    ): String

    fun loginStart(
        email: String,
        masterPassword: String,
        secretKey: String,
        prepareJson: String,
    ): String

    fun loginFinish(
        startResponseJson: String,
        deviceName: String,
    ): String

    fun unlockWithBundle(loginBundleJson: String)
    fun lock()
    fun isUnlocked(): Boolean
    fun accountId(): String?
    fun accountKeyVersion(): UInt

    fun createQuickPinEnvelope(pin: String): String
    fun unlockWithQuickPin(pin: String, envelopeJson: String)

    // --- Password Change ---
    fun passwordChangeStart(
        email: String,
        currentPassword: String,
        newPassword: String,
        secretKey: String,
        prepareJson: String,
    ): String

    fun passwordChangeFinish(
        startResponseJson: String,
        newAccountKeyVersion: UInt,
    ): String

    fun confirmPasswordChange(newAccountKeyVersion: UInt)

    // --- Vault & Item Crypto ---
    fun createVault(name: String, nowRfc3339: String): String
    fun decryptVault(envelopeJson: String): String
    fun createItem(itemJson: String, wrappedVaultKeyB64: String, nowRfc3339: String): String
    fun encryptItemUpdate(
        itemJson: String,
        wrappedVaultKeyB64: String,
        expectedRevision: ULong,
        nowRfc3339: String,
    ): String

    fun decryptItem(envelopeJson: String, wrappedVaultKeyB64: String): String
    fun decryptItemRevision(
        vaultId: String,
        revisionEnvelopeJson: String,
        wrappedVaultKeyB64: String?,
    ): String

    // --- Sync State Machine (core-sync::SyncState) ---
    fun applySyncPage(stateJson: String, pullResponseJson: String): String

    // --- Stateless Rust Core Utilities ---
    fun generateSecretKey(): String
    fun validateSecretKey(input: String): Boolean
    fun buildEmergencyKit(serverUrl: String, email: String, secretKey: String): String
    fun generateTotp(configJson: String, unixSeconds: ULong): String
    fun parseTotpInput(input: String): String
    fun generatePassword(optionsJson: String): String
    fun generatePassphrase(optionsJson: String): String
    fun estimateEntropy(password: String): String
    fun matchItemsForUri(itemsJson: String, targetUri: String): String
    fun searchItems(itemsJson: String, query: String, includeSecrets: Boolean): String
    fun importVaultData(format: String, data: ByteArray, password: String?): String
    fun exportVaultData(
        format: String,
        vaultsJson: String,
        itemsJson: String,
        password: String?,
    ): ByteArray
}
