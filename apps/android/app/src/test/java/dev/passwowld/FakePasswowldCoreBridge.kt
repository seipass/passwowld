package dev.passwowld

import dev.passwowld.core.ApplyReport
import dev.passwowld.core.ApplySyncPageResult
import dev.passwowld.core.EncryptedItemEnvelope
import dev.passwowld.core.EncryptedVaultEnvelope
import dev.passwowld.core.PasswowldCoreBridge
import dev.passwowld.core.PasswowldJson
import dev.passwowld.core.SyncPullResponse
import dev.passwowld.core.SyncStateDto
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString

/**
 * Deterministic in-memory [PasswowldCoreBridge] for pure JVM unit tests.
 * Never used in production builds (production uses [dev.passwowld.core.UniFfiCoreBridge]).
 */
class FakePasswowldCoreBridge : PasswowldCoreBridge {
    private var unlocked = false
    private var storedPin: String? = null
    var lockCallCount = 0
    var applySyncPageCallCount = 0
    val appliedSinceCursors = mutableListOf<Long>()
    var createPasskeyCallCount = 0
    var lastCreatePasskeyRequestJson: String? = null
    var signPasskeyAssertionCallCount = 0
    var lastSignPasskeyJson: String? = null
    var lastSignAssertionRequestJson: String? = null
    var createPasskeyHandler: ((String) -> String)? = null
    var signPasskeyAssertionHandler: ((String, String) -> String)? = null

    fun forceUnlocked(value: Boolean) {
        unlocked = value
    }

    override fun registerStart(email: String, masterPassword: String, secretKey: String, prepareJson: String): String =
        error("Not implemented in fake")

    override fun registerFinish(startResponseJson: String, initialVaultName: String): String =
        error("Not implemented in fake")

    override fun loginStart(email: String, masterPassword: String, secretKey: String, prepareJson: String): String =
        error("Not implemented in fake")

    override fun loginFinish(startResponseJson: String, deviceName: String): String =
        error("Not implemented in fake")

    override fun unlockWithBundle(loginBundleJson: String) {
        unlocked = true
    }

    override fun lock() {
        unlocked = false
        lockCallCount += 1
    }

    override fun isUnlocked(): Boolean = unlocked

    override fun accountId(): String? = if (unlocked) "00000000-0000-7000-8000-000000000001" else null

    override fun accountKeyVersion(): UInt = if (unlocked) 1u else 0u

    override fun createQuickPinEnvelope(pin: String): String {
        check(unlocked) { "locked" }
        storedPin = pin
        return """{"version":1,"wrapped_key":"fake-wrapped-for-$pin"}"""
    }

    override fun unlockWithQuickPin(pin: String, envelopeJson: String) {
        require(pin == storedPin && envelopeJson.contains("fake-wrapped-for-$pin")) {
            "Invalid PIN or envelope"
        }
        unlocked = true
    }

    override fun exportSessionEnvelope(sessionKeyB64: String): String =
        "{\"account_id\":\"${accountIdValue ?: "acct-1"}\",\"account_key_version\":1,\"wrapped_account_key_b64\":\"ZmFrZQ==\",\"wrapped_identity_priv_b64\":\"ZmFrZQ==\"}"

    override fun restoreSessionEnvelope(sessionKeyB64: String, envelopeJson: String) {
        unlocked = true
    }

    override fun createRecoveryKeyBundle(recoveryKey: String, accountSaltB64: String): String =
        "{\"wrapped_account_key_recovery_b64\":\"ZmFrZQ==\",\"recovery_key_verifier_b64\":\"ZmFrZQ==\",\"account_key_version\":1}"

    override fun beginRecoveryReset(
        email: String,
        newMasterPassword: String,
        recoveryKey: String,
        accountId: String,
        accountSaltB64: String,
        argon2Json: String,
    ): String = "{\"recovery_key_verifier_b64\":\"ZmFrZQ==\",\"registration_request_b64\":\"ZmFrZQ==\"}"

    override fun finishRecoveryReset(
        registrationResponseB64: String,
        wrappedAccountKeyRecoveryB64: String,
        wrappedIdentityPrivB64: String,
        currentAccountKeyVersion: UInt,
    ): String = "{\"registration_upload_b64\":\"ZmFrZQ==\",\"wrapped_account_key_b64\":\"ZmFrZQ==\",\"wrapped_identity_priv_b64\":\"ZmFrZQ==\",\"wrapped_account_key_recovery_b64\":\"ZmFrZQ==\",\"recovery_key_verifier_b64\":\"ZmFrZQ==\",\"account_key_version\":2}"


    override fun passwordChangeStart(
        email: String,
        currentPassword: String,
        newPassword: String,
        secretKey: String,
        prepareJson: String,
    ): String = error("Not implemented in fake")

    override fun passwordChangeFinish(startResponseJson: String, newAccountKeyVersion: UInt): String =
        error("Not implemented in fake")

    override fun confirmPasswordChange(newAccountKeyVersion: UInt) = Unit

    override fun createVault(name: String): String =
        error("Not implemented in fake")

    override fun decryptVault(envelopeJson: String): String =
        error("Not implemented in fake")

    override fun createItem(itemJson: String, wrappedVaultKeyB64: String): String =
        error("Not implemented in fake")

    override fun encryptItemUpdate(
        itemJson: String,
        wrappedVaultKeyB64: String,
        expectedRevision: ULong,
    ): String = error("Not implemented in fake")

    override fun decryptItem(envelopeJson: String, wrappedVaultKeyB64: String): String =
        error("Not implemented in fake")

    override fun decryptItemRevision(
        vaultId: String,
        revisionEnvelopeJson: String,
        wrappedVaultKeyB64: String?,
    ): String = error("Not implemented in fake")

    override fun sealVaultKeyForRecipient(
        vaultId: String,
        recipientX25519PubB64: String,
        keyVersion: UInt,
    ): String = error("Not implemented in fake")

    override fun encryptAttachment(
        vaultId: String,
        itemId: String,
        wrappedItemKeyB64: String,
        attachmentId: String,
        keyVersion: UInt,
        plaintext: ByteArray,
    ): String = error("Not implemented in fake")

    override fun decryptAttachment(
        vaultId: String,
        itemId: String,
        wrappedItemKeyB64: String,
        attachmentId: String,
        keyVersion: UInt,
        ciphertextB64: String,
        expectedSha256B64: String,
    ): ByteArray = error("Not implemented in fake")

    override fun applySyncPage(stateJson: String, pullResponseJson: String): String {
        applySyncPageCallCount += 1
        val state = PasswowldJson.decodeFromString<SyncStateDto>(stateJson)
        val pull = PasswowldJson.decodeFromString<SyncPullResponse>(pullResponseJson)
        appliedSinceCursors.add(state.lastSyncSeq)

        val nextVaults = LinkedHashMap<String, EncryptedVaultEnvelope>(state.vaults)
        var vaultsUpserted = 0
        var vaultsDeleted = 0
        for (env in pull.vaults) {
            val existing = nextVaults[env.id]
            if (existing != null && env.syncSeq <= existing.syncSeq) continue
            if (env.deletedAt != null) {
                if (nextVaults.remove(env.id) != null) vaultsDeleted += 1
            } else {
                nextVaults[env.id] = env
                vaultsUpserted += 1
            }
        }

        val nextItems = LinkedHashMap<String, EncryptedItemEnvelope>(state.items)
        var itemsUpserted = 0
        var itemsDeleted = 0
        for (env in pull.items) {
            val existing = nextItems[env.id]
            if (existing != null && env.syncSeq <= existing.syncSeq) continue
            if (env.deletedAt != null) {
                if (nextItems.remove(env.id) != null) itemsDeleted += 1
            } else {
                nextItems[env.id] = env
                itemsUpserted += 1
            }
        }

        val nextSeq = maxOf(state.lastSyncSeq, pull.serverSyncSeq)
        val result = ApplySyncPageResult(
            state = state.copy(
                lastSyncSeq = nextSeq,
                vaults = nextVaults,
                items = nextItems,
            ),
            report = ApplyReport(
                vaultsUpserted = vaultsUpserted,
                vaultsDeleted = vaultsDeleted,
                itemsUpserted = itemsUpserted,
                itemsDeleted = itemsDeleted,
                lastSyncSeq = nextSeq,
            ),
        )
        return PasswowldJson.encodeToString(result)
    }

    override fun generateSecretKey(): String = "PW1-AAAAAA-BBBBBB-CCCCCC-DDDDDD-EEEEEE-FFFFFF"
    override fun validateSecretKey(input: String): Boolean = input.startsWith("PW1-")
    override fun buildEmergencyKit(serverUrl: String, email: String, secretKey: String): String = "{}"
    override fun generateTotp(configJson: String, unixSeconds: ULong): String =
        """{"code":"123456","remaining_seconds":30,"period":30}"""
    override fun parseTotpInput(input: String): String = "{}"
    override fun generatePassword(optionsJson: String): String = "{}"
    override fun generatePassphrase(optionsJson: String): String = "{}"
    override fun estimateEntropy(password: String): String = "{}"
    override fun matchItemsForUri(itemsJson: String, targetUri: String): String = "[]"
    override fun searchItems(itemsJson: String, query: String, includeSecrets: Boolean): String = "[]"
    override fun importVaultData(format: String, data: ByteArray, password: String?): String = "{}"
    override fun exportVaultData(format: String, vaultsJson: String, itemsJson: String, password: String?): ByteArray =
        ByteArray(0)

    override fun createPasskey(requestJson: String): String {
        createPasskeyCallCount += 1
        lastCreatePasskeyRequestJson = requestJson
        return createPasskeyHandler?.invoke(requestJson) ?: error("No createPasskeyHandler configured")
    }

    override fun signPasskeyAssertion(passkeyJson: String, requestJson: String): String {
        signPasskeyAssertionCallCount += 1
        lastSignPasskeyJson = passkeyJson
        lastSignAssertionRequestJson = requestJson
        return signPasskeyAssertionHandler?.invoke(passkeyJson, requestJson)
            ?: error("No signPasskeyAssertionHandler configured")
    }

    override fun verifyPasskeyAssertion(
        publicKeyOrAttestationB64url: String,
        rpId: String,
        challengeB64url: String,
        origin: String,
        assertionJson: String,
    ) = Unit

    override fun hibpSha1PrefixSuffix(password: String): String =
        """{"prefix":"5BAA6","suffix":"1E4C9B93F3F0682250B6CF8331B7EE68FD8"}"""

    override fun parseHibpRangeResponse(suffix: String, responseBody: String): ULong = 0uL

    override fun analyzeVaultHealth(
        itemsJson: String,
        nowRfc3339: String,
        breachedCountsJson: String,
    ): String = "{}"
}
