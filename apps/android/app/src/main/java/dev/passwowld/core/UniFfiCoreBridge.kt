package dev.passwowld.core

import uniffi.passwowld_bindings_uniffi.PasswowldNativeClient
import uniffi.passwowld_bindings_uniffi.analyzeVaultHealth as uniffiAnalyzeVaultHealth
import uniffi.passwowld_bindings_uniffi.buildEmergencyKit as uniffiBuildEmergencyKit
import uniffi.passwowld_bindings_uniffi.createPasskey as uniffiCreatePasskey
import uniffi.passwowld_bindings_uniffi.estimateEntropy as uniffiEstimateEntropy
import uniffi.passwowld_bindings_uniffi.exportVaultData as uniffiExportVaultData
import uniffi.passwowld_bindings_uniffi.generatePassphrase as uniffiGeneratePassphrase
import uniffi.passwowld_bindings_uniffi.generatePassword as uniffiGeneratePassword
import uniffi.passwowld_bindings_uniffi.generateSecretKey as uniffiGenerateSecretKey
import uniffi.passwowld_bindings_uniffi.generateTotp as uniffiGenerateTotp
import uniffi.passwowld_bindings_uniffi.hibpSha1PrefixSuffix as uniffiHibpSha1PrefixSuffix
import uniffi.passwowld_bindings_uniffi.importVaultData as uniffiImportVaultData
import uniffi.passwowld_bindings_uniffi.matchItemsForUri as uniffiMatchItemsForUri
import uniffi.passwowld_bindings_uniffi.parseHibpRangeResponse as uniffiParseHibpRangeResponse
import uniffi.passwowld_bindings_uniffi.parseTotpInput as uniffiParseTotpInput
import uniffi.passwowld_bindings_uniffi.searchItems as uniffiSearchItems
import uniffi.passwowld_bindings_uniffi.signPasskeyAssertion as uniffiSignPasskeyAssertion
import uniffi.passwowld_bindings_uniffi.validateSecretKey as uniffiValidateSecretKey
import uniffi.passwowld_bindings_uniffi.verifyPasskeyAssertion as uniffiVerifyPasskeyAssertion

/**
 * Thin adapter delegating 100% of crypto, TOTP, generator, URL matching,
 * fuzzy search, import/export, and sync state transitions to the UniFFI
 * bindings generated from `crates/bindings-uniffi`.
 *
 * The generated Kotlin sources live under `app/src/main/java/uniffi/`
 * (gitignored) and are produced by:
 * ```
 * cargo build -p passwowld-bindings-uniffi
 * cargo run -p passwowld-bindings-uniffi --bin uniffi-bindgen -- \
 *   generate --library target/debug/libpasswowld_bindings_uniffi.so \
 *   --language kotlin --out-dir apps/android/app/src/main/java
 * ```
 */
class UniFfiCoreBridge(
    private val client: PasswowldNativeClient = PasswowldNativeClient(),
) : PasswowldCoreBridge {

    override fun registerStart(
        email: String,
        masterPassword: String,
        secretKey: String,
        prepareJson: String,
    ): String = client.registerStart(email, masterPassword, secretKey, prepareJson)

    override fun registerFinish(
        startResponseJson: String,
        initialVaultName: String,
    ): String = client.registerFinish(startResponseJson, initialVaultName)

    override fun loginStart(
        email: String,
        masterPassword: String,
        secretKey: String,
        prepareJson: String,
    ): String = client.loginStart(email, masterPassword, secretKey, prepareJson)

    override fun loginFinish(
        startResponseJson: String,
        deviceName: String,
    ): String = client.loginFinish(startResponseJson, deviceName)

    override fun unlockWithBundle(loginBundleJson: String) {
        client.unlockWithBundle(loginBundleJson)
    }

    override fun lock() {
        client.lock()
    }

    override fun isUnlocked(): Boolean = client.isUnlocked()

    override fun accountId(): String? = client.accountId()

    override fun accountKeyVersion(): UInt = client.accountKeyVersion()

    override fun createQuickPinEnvelope(pin: String): String =
        client.createQuickPinEnvelope(pin)

    override fun unlockWithQuickPin(pin: String, envelopeJson: String) {
        client.unlockWithQuickPin(pin, envelopeJson)
    }

    override fun exportSessionEnvelope(sessionKeyB64: String): String =
        client.exportSessionEnvelope(sessionKeyB64)

    override fun restoreSessionEnvelope(sessionKeyB64: String, envelopeJson: String) {
        client.restoreSessionEnvelope(sessionKeyB64, envelopeJson)
    }

    override fun createRecoveryKeyBundle(
        recoveryKey: String,
        accountSaltB64: String,
    ): String = client.createRecoveryKeyBundle(recoveryKey, accountSaltB64)

    override fun beginRecoveryReset(
        email: String,
        newMasterPassword: String,
        recoveryKey: String,
        accountId: String,
        accountSaltB64: String,
        argon2Json: String,
    ): String = client.beginRecoveryReset(
        email,
        newMasterPassword,
        recoveryKey,
        accountId,
        accountSaltB64,
        argon2Json,
    )

    override fun finishRecoveryReset(
        registrationResponseB64: String,
        wrappedAccountKeyRecoveryB64: String,
        wrappedIdentityPrivB64: String,
        currentAccountKeyVersion: UInt,
    ): String = client.finishRecoveryReset(
        registrationResponseB64,
        wrappedAccountKeyRecoveryB64,
        wrappedIdentityPrivB64,
        currentAccountKeyVersion,
    )

    override fun passwordChangeStart(
        email: String,
        currentPassword: String,
        newPassword: String,
        secretKey: String,
        prepareJson: String,
    ): String = client.passwordChangeStart(
        email,
        currentPassword,
        newPassword,
        secretKey,
        prepareJson,
    )

    override fun passwordChangeFinish(
        startResponseJson: String,
        newAccountKeyVersion: UInt,
    ): String = client.passwordChangeFinish(startResponseJson, newAccountKeyVersion)

    override fun confirmPasswordChange(newAccountKeyVersion: UInt) {
        client.confirmPasswordChange(newAccountKeyVersion)
    }

    override fun createVault(name: String): String =
        client.createVault(name)

    override fun decryptVault(envelopeJson: String): String =
        client.decryptVault(envelopeJson)

    override fun createItem(
        itemJson: String,
        wrappedVaultKeyB64: String,
    ): String = client.createItem(itemJson, wrappedVaultKeyB64)

    override fun encryptItemUpdate(
        itemJson: String,
        wrappedVaultKeyB64: String,
        expectedRevision: ULong,
    ): String = client.encryptItemUpdate(itemJson, wrappedVaultKeyB64, expectedRevision)

    override fun decryptItem(envelopeJson: String, wrappedVaultKeyB64: String): String =
        client.decryptItem(envelopeJson, wrappedVaultKeyB64)

    override fun decryptItemRevision(
        vaultId: String,
        revisionEnvelopeJson: String,
        wrappedVaultKeyB64: String?,
    ): String = client.decryptItemRevision(vaultId, revisionEnvelopeJson, wrappedVaultKeyB64)

    override fun sealVaultKeyForRecipient(
        vaultId: String,
        recipientX25519PubB64: String,
        keyVersion: UInt,
    ): String = client.sealVaultKeyForRecipient(vaultId, recipientX25519PubB64, keyVersion)

    override fun encryptAttachment(
        vaultId: String,
        itemId: String,
        wrappedItemKeyB64: String,
        attachmentId: String,
        keyVersion: UInt,
        plaintext: ByteArray,
    ): String = client.encryptAttachment(
        vaultId,
        itemId,
        wrappedItemKeyB64,
        attachmentId,
        keyVersion,
        plaintext,
    )

    override fun decryptAttachment(
        vaultId: String,
        itemId: String,
        wrappedItemKeyB64: String,
        attachmentId: String,
        keyVersion: UInt,
        ciphertextB64: String,
        expectedSha256B64: String,
    ): ByteArray = client.decryptAttachment(
        vaultId,
        itemId,
        wrappedItemKeyB64,
        attachmentId,
        keyVersion,
        ciphertextB64,
        expectedSha256B64,
    )

    override fun applySyncPage(stateJson: String, pullResponseJson: String): String =
        client.applySyncPage(stateJson, pullResponseJson)

    override fun generateSecretKey(): String = uniffiGenerateSecretKey()

    override fun validateSecretKey(input: String): Boolean = uniffiValidateSecretKey(input)

    override fun buildEmergencyKit(serverUrl: String, email: String, secretKey: String): String =
        uniffiBuildEmergencyKit(serverUrl, email, secretKey)

    override fun generateTotp(configJson: String, unixSeconds: ULong): String =
        uniffiGenerateTotp(configJson, unixSeconds)

    override fun parseTotpInput(input: String): String = uniffiParseTotpInput(input)

    override fun generatePassword(optionsJson: String): String = uniffiGeneratePassword(optionsJson)

    override fun generatePassphrase(optionsJson: String): String =
        uniffiGeneratePassphrase(optionsJson)

    override fun estimateEntropy(password: String): String = uniffiEstimateEntropy(password)

    override fun matchItemsForUri(itemsJson: String, targetUri: String): String =
        uniffiMatchItemsForUri(itemsJson, targetUri)

    override fun searchItems(itemsJson: String, query: String, includeSecrets: Boolean): String =
        uniffiSearchItems(itemsJson, query, includeSecrets)

    override fun importVaultData(format: String, data: ByteArray, password: String?): String =
        uniffiImportVaultData(format, data, password)

    override fun exportVaultData(
        format: String,
        vaultsJson: String,
        itemsJson: String,
        password: String?,
    ): ByteArray = uniffiExportVaultData(format, vaultsJson, itemsJson, password)

    override fun createPasskey(requestJson: String): String = uniffiCreatePasskey(requestJson)

    override fun signPasskeyAssertion(passkeyJson: String, requestJson: String): String =
        uniffiSignPasskeyAssertion(passkeyJson, requestJson)

    override fun verifyPasskeyAssertion(
        publicKeyOrAttestationB64url: String,
        rpId: String,
        challengeB64url: String,
        origin: String,
        assertionJson: String,
    ) {
        uniffiVerifyPasskeyAssertion(
            publicKeyOrAttestationB64url,
            rpId,
            challengeB64url,
            origin,
            assertionJson,
        )
    }

    override fun hibpSha1PrefixSuffix(password: String): String =
        uniffiHibpSha1PrefixSuffix(password)

    override fun parseHibpRangeResponse(suffix: String, responseBody: String): ULong =
        uniffiParseHibpRangeResponse(suffix, responseBody)

    override fun analyzeVaultHealth(
        itemsJson: String,
        nowRfc3339: String,
        breachedCountsJson: String,
    ): String = uniffiAnalyzeVaultHealth(itemsJson, nowRfc3339, breachedCountsJson)
}
