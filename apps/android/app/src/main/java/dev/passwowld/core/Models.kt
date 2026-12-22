@file:OptIn(ExperimentalSerializationApi::class)

package dev.passwowld.core

import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonClassDiscriminator

/** Shared JSON codec aligned with Rust `serde_json` wire format. */
val PasswowldJson: Json = Json {
    ignoreUnknownKeys = true
    encodeDefaults = true
}

// ---------------------------------------------------------------------------
// Vault & Item payloads (SPEC/DATA_SCHEMA.md v1)
// ---------------------------------------------------------------------------

@Serializable
data class VaultMetadata(
    @SerialName("schema_version") val schemaVersion: Int = 1,
    val id: String,
    val name: String,
    val icon: String? = null,
    val color: String? = null,
    @SerialName("created_at") val createdAt: String,
    @SerialName("updated_at") val updatedAt: String,
)

@Serializable
data class Item(
    @SerialName("schema_version") val schemaVersion: Int = 1,
    val id: String,
    @SerialName("vault_id") val vaultId: String,
    val title: String,
    val favorite: Boolean = false,
    val tags: List<String> = emptyList(),
    val notes: String? = null,
    @SerialName("custom_fields") val customFields: List<CustomField> = emptyList(),
    val kind: ItemKind,
    @SerialName("password_history") val passwordHistory: List<PasswordHistoryEntry> = emptyList(),
    val attachments: List<AttachmentRef> = emptyList(),
    @SerialName("created_at") val createdAt: String,
    @SerialName("updated_at") val updatedAt: String,
) {
    val displaySubtitle: String
        get() = when (val k = kind) {
            is ItemKind.Login -> k.username?.takeIf { it.isNotBlank() }
                ?: k.email?.takeIf { it.isNotBlank() }
                ?: k.urls.firstOrNull()?.uri
                ?: "Login"
            is ItemKind.SecureNote -> "Secure Note"
            is ItemKind.Card -> k.cardholderName?.takeIf { it.isNotBlank() }
                ?: k.brand?.takeIf { it.isNotBlank() }
                ?: "Card"
            is ItemKind.Identity -> k.fullName?.takeIf { it.isNotBlank() }
                ?: k.email?.takeIf { it.isNotBlank() }
                ?: "Identity"
            is ItemKind.SshKey -> k.fingerprint?.takeIf { it.isNotBlank() } ?: "SSH Key"
            is ItemKind.ApiCredential -> k.service?.takeIf { it.isNotBlank() } ?: "API Credential"
        }

    val primaryUsername: String?
        get() = when (val k = kind) {
            is ItemKind.Login -> k.username?.takeIf { it.isNotBlank() } ?: k.email?.takeIf { it.isNotBlank() }
            else -> null
        }

    val hasTotp: Boolean
        get() = kind is ItemKind.Login && kind.totp != null
}

@Serializable
data class AttachmentRef(
    val id: String,
    val filename: String,
    @SerialName("content_type") val contentType: String,
    @SerialName("size_bytes") val sizeBytes: Long,
    @SerialName("sha256_b64") val sha256B64: String,
)

@Serializable
@JsonClassDiscriminator("type")
sealed class ItemKind {
    @Serializable
    @SerialName("login")
    data class Login(
        val username: String? = null,
        val email: String? = null,
        val password: String? = null,
        val urls: List<UrlEntry> = emptyList(),
        val totp: TotpConfig? = null,
        val passkeys: List<PasskeyCredential> = emptyList(),
    ) : ItemKind() {
        override fun toString(): String =
            "Login(username=$username, email=$email, password=[REDACTED], urls=$urls, totp=${totp?.let { "[CONFIGURED]" }}, passkeys=${passkeys.size})"
    }

    @Serializable
    @SerialName("secure_note")
    data class SecureNote(
        @SerialName("body_markdown") val bodyMarkdown: String = "",
    ) : ItemKind() {
        override fun toString(): String = "SecureNote(bodyMarkdown=[REDACTED])"
    }

    @Serializable
    @SerialName("card")
    data class Card(
        @SerialName("cardholder_name") val cardholderName: String? = null,
        val number: String? = null,
        @SerialName("exp_month") val expMonth: Int? = null,
        @SerialName("exp_year") val expYear: Int? = null,
        val cvv: String? = null,
        val brand: String? = null,
        val pin: String? = null,
    ) : ItemKind() {
        override fun toString(): String =
            "Card(cardholderName=$cardholderName, number=[REDACTED], expMonth=$expMonth, expYear=$expYear, cvv=[REDACTED], brand=$brand, pin=[REDACTED])"
    }

    @Serializable
    @SerialName("identity")
    data class Identity(
        @SerialName("full_name") val fullName: String? = null,
        val email: String? = null,
        val phone: String? = null,
        val company: String? = null,
        @SerialName("birth_date") val birthDate: String? = null,
        @SerialName("address_line1") val addressLine1: String? = null,
        @SerialName("address_line2") val addressLine2: String? = null,
        val city: String? = null,
        val state: String? = null,
        @SerialName("postal_code") val postalCode: String? = null,
        val country: String? = null,
        @SerialName("passport_number") val passportNumber: String? = null,
        @SerialName("license_number") val licenseNumber: String? = null,
    ) : ItemKind() {
        override fun toString(): String =
            "Identity(fullName=$fullName, email=$email, passportNumber=[REDACTED], licenseNumber=[REDACTED])"
    }

    @Serializable
    @SerialName("ssh_key")
    data class SshKey(
        @SerialName("private_key_pem") val privateKeyPem: String = "",
        @SerialName("public_key") val publicKey: String = "",
        val fingerprint: String? = null,
        val passphrase: String? = null,
    ) : ItemKind() {
        override fun toString(): String =
            "SshKey(privateKeyPem=[REDACTED], publicKey=$publicKey, fingerprint=$fingerprint, passphrase=[REDACTED])"
    }

    @Serializable
    @SerialName("api_credential")
    data class ApiCredential(
        val service: String? = null,
        val key: String = "",
        val secret: String? = null,
        val endpoint: String? = null,
    ) : ItemKind() {
        override fun toString(): String =
            "ApiCredential(service=$service, key=[REDACTED], secret=[REDACTED], endpoint=$endpoint)"
    }
}

@Serializable
data class UrlEntry(
    val uri: String,
    @SerialName("match_mode") val matchMode: UrlMatchMode = UrlMatchMode.BASE_DOMAIN,
)

@Serializable
enum class UrlMatchMode {
    @SerialName("base_domain") BASE_DOMAIN,
    @SerialName("host") HOST,
    @SerialName("starts_with") STARTS_WITH,
    @SerialName("exact") EXACT,
    @SerialName("regex") REGEX,
    @SerialName("never") NEVER,
}

@Serializable
data class TotpConfig(
    val secret: String,
    val algorithm: TotpAlgorithm = TotpAlgorithm.SHA1,
    val digits: Int = 6,
    val period: Int = 30,
) {
    override fun toString(): String =
        "TotpConfig(secret=[REDACTED], algorithm=$algorithm, digits=$digits, period=$period)"
}

@Serializable
enum class TotpAlgorithm {
    @SerialName("SHA1") SHA1,
    @SerialName("SHA256") SHA256,
    @SerialName("SHA512") SHA512,
}

@Serializable
enum class PasskeyAlgorithm {
    @SerialName("ES256") ES256,
    @SerialName("EdDSA") ED_DSA,
}

@Serializable
data class PasskeyCredential(
    @SerialName("credential_id") val credentialId: String,
    @SerialName("rp_id") val rpId: String,
    @SerialName("rp_name") val rpName: String? = null,
    @SerialName("user_handle") val userHandle: String,
    @SerialName("user_name") val userName: String? = null,
    val algorithm: PasskeyAlgorithm,
    @SerialName("private_key_pkcs8") val privateKeyPkcs8: String,
    @SerialName("sign_count") val signCount: Long = 0,
    @SerialName("created_at") val createdAt: String,
) {
    override fun toString(): String =
        "PasskeyCredential(rpId=$rpId, userName=$userName, algorithm=$algorithm, privateKeyPkcs8=[REDACTED])"
}

@Serializable
data class CustomField(
    val id: String,
    val label: String,
    val value: String,
    val kind: CustomFieldKind = CustomFieldKind.TEXT,
) {
    override fun toString(): String =
        "CustomField(id=$id, label=$label, value=${if (kind == CustomFieldKind.HIDDEN || kind == CustomFieldKind.TOTP) "[REDACTED]" else value}, kind=$kind)"
}

@Serializable
enum class CustomFieldKind {
    @SerialName("text") TEXT,
    @SerialName("hidden") HIDDEN,
    @SerialName("url") URL,
    @SerialName("totp") TOTP,
}

@Serializable
data class PasswordHistoryEntry(
    val password: String,
    @SerialName("changed_at") val changedAt: String,
) {
    override fun toString(): String =
        "PasswordHistoryEntry(password=[REDACTED], changedAt=$changedAt)"
}

// ---------------------------------------------------------------------------
// Core Vault engine DTOs (TOTP, Generator, Search, Emergency Kit, Import)
// ---------------------------------------------------------------------------

@Serializable
data class TotpCode(
    val code: String,
    @SerialName("remaining_seconds") val remainingSeconds: Int,
    val period: Int,
) {
    override fun toString(): String =
        "TotpCode(code=[REDACTED], remainingSeconds=$remainingSeconds, period=$period)"
}

@Serializable
enum class StrengthTier {
    @SerialName("weak") WEAK,
    @SerialName("fair") FAIR,
    @SerialName("strong") STRONG,
    @SerialName("very_strong") VERY_STRONG,
}

@Serializable
data class EntropyReport(
    val bits: Double,
    val tier: StrengthTier,
    @SerialName("has_lowercase") val hasLowercase: Boolean,
    @SerialName("has_uppercase") val hasUppercase: Boolean,
    @SerialName("has_digits") val hasDigits: Boolean,
    @SerialName("has_symbols") val hasSymbols: Boolean,
    val length: Int,
)

@Serializable
data class GeneratedSecret(
    val secret: String,
    val entropy: EntropyReport,
) {
    override fun toString(): String = "GeneratedSecret(secret=[REDACTED], entropy=$entropy)"
}

@Serializable
data class PasswordOptions(
    val length: Int = 20,
    val uppercase: Boolean = true,
    val lowercase: Boolean = true,
    val digits: Boolean = true,
    val symbols: Boolean = true,
    @SerialName("exclude_ambiguous") val excludeAmbiguous: Boolean = false,
    @SerialName("custom_symbols") val customSymbols: String? = null,
)

@Serializable
data class PassphraseOptions(
    @SerialName("word_count") val wordCount: Int = 5,
    val separator: String = "-",
    val capitalize: Boolean = true,
    @SerialName("include_number") val includeNumber: Boolean = false,
)

@Serializable
data class SearchHit(
    @SerialName("item_id") val itemId: String,
    val score: Int,
)

@Serializable
data class EmergencyKit(
    @SerialName("server_url") val serverUrl: String,
    val email: String,
    @SerialName("secret_key") val secretKey: String,
    @SerialName("setup_uri") val setupUri: String,
) {
    override fun toString(): String =
        "EmergencyKit(serverUrl=$serverUrl, email=$email, secretKey=[REDACTED], setupUri=[REDACTED])"
}

@Serializable
data class ImportResult(
    val vaults: List<VaultMetadata> = emptyList(),
    val items: List<Item> = emptyList(),
    val skipped: Int = 0,
    val warnings: List<String> = emptyList(),
)

// ---------------------------------------------------------------------------
// Sync & Auth wire DTOs (SPEC/SYNC_PROTOCOL.md v1)
// ---------------------------------------------------------------------------

@Serializable
data class ApiErrorResponse(
    val code: String,
    val message: String,
)

@Serializable
data class Argon2ParamsDto(
    @SerialName("memory_kib") val memoryKib: Int,
    val iterations: Int,
    val parallelism: Int,
)

@Serializable
data class RegisterPrepareRequest(val email: String)

@Serializable
data class RegisterPrepareResponse(
    @SerialName("registration_id") val registrationId: String,
    @SerialName("account_id") val accountId: String,
    @SerialName("account_salt_b64") val accountSaltB64: String,
    val argon2: Argon2ParamsDto,
    @SerialName("kdf_version") val kdfVersion: Int = 1,
)

@Serializable
data class RegisterStartRequest(
    @SerialName("registration_id") val registrationId: String,
    @SerialName("registration_request_b64") val registrationRequestB64: String,
)

@Serializable
data class RegisterStartResponse(
    @SerialName("registration_response_b64") val registrationResponseB64: String,
)

@Serializable
data class InitialVaultRequest(
    val id: String,
    @SerialName("key_version") val keyVersion: Int,
    @SerialName("wrapped_vault_key_b64") val wrappedVaultKeyB64: String,
    @SerialName("ciphertext_b64") val ciphertextB64: String,
)

@Serializable
data class RegisterFinishRequest(
    @SerialName("registration_id") val registrationId: String,
    @SerialName("registration_upload_b64") val registrationUploadB64: String,
    @SerialName("wrapped_account_key_b64") val wrappedAccountKeyB64: String,
    @SerialName("account_key_version") val accountKeyVersion: Int,
    @SerialName("identity_x25519_pub_b64") val identityX25519PubB64: String,
    @SerialName("identity_ed25519_pub_b64") val identityEd25519PubB64: String,
    @SerialName("wrapped_identity_priv_b64") val wrappedIdentityPrivB64: String,
    @SerialName("initial_vault") val initialVault: InitialVaultRequest,
)

@Serializable
data class RegisterFinishResponse(
    @SerialName("account_id") val accountId: String,
    @SerialName("vault_id") val vaultId: String,
)

@Serializable
data class LoginPrepareRequest(val email: String)

@Serializable
data class LoginPrepareResponse(
    @SerialName("account_salt_b64") val accountSaltB64: String,
    val argon2: Argon2ParamsDto,
    @SerialName("kdf_version") val kdfVersion: Int = 1,
)

@Serializable
data class LoginStartRequest(
    val email: String,
    @SerialName("credential_request_b64") val credentialRequestB64: String,
)

@Serializable
data class LoginStartResponse(
    @SerialName("login_id") val loginId: String,
    @SerialName("credential_response_b64") val credentialResponseB64: String,
)

@Serializable
data class LoginFinishRequest(
    @SerialName("login_id") val loginId: String,
    @SerialName("credential_finalization_b64") val credentialFinalizationB64: String,
    @SerialName("device_name") val deviceName: String,
)

@Serializable
data class AuthenticatedLoginResponse(
    @SerialName("account_id") val accountId: String,
    @SerialName("access_token") val accessToken: String,
    @SerialName("refresh_token") val refreshToken: String,
    @SerialName("access_token_expires_at") val accessTokenExpiresAt: String,
    @SerialName("refresh_token_expires_at") val refreshTokenExpiresAt: String,
    @SerialName("wrapped_account_key_b64") val wrappedAccountKeyB64: String,
    @SerialName("account_key_version") val accountKeyVersion: Int,
    @SerialName("wrapped_identity_priv_b64") val wrappedIdentityPrivB64: String,
    @SerialName("identity_x25519_pub_b64") val identityX25519PubB64: String,
    @SerialName("identity_ed25519_pub_b64") val identityEd25519PubB64: String,
) {
    override fun toString(): String =
        "AuthenticatedLoginResponse(accountId=$accountId, accessToken=[REDACTED], refreshToken=[REDACTED], accountKeyVersion=$accountKeyVersion)"
}

sealed class LoginFinishResult {
    data class Authenticated(val response: AuthenticatedLoginResponse) : LoginFinishResult()
    data class Requires2fa(val challengeId: String, val methods: List<String>) : LoginFinishResult()
}

@Serializable
data class Login2faRequest(
    @SerialName("challenge_id") val challengeId: String,
    val code: String,
) {
    override fun toString(): String = "Login2faRequest(challengeId=$challengeId, code=[REDACTED])"
}

@Serializable
data class RefreshRequest(@SerialName("refresh_token") val refreshToken: String) {
    override fun toString(): String = "RefreshRequest(refreshToken=[REDACTED])"
}

@Serializable
data class RefreshResponse(
    @SerialName("access_token") val accessToken: String,
    @SerialName("refresh_token") val refreshToken: String,
    @SerialName("access_token_expires_at") val accessTokenExpiresAt: String,
    @SerialName("refresh_token_expires_at") val refreshTokenExpiresAt: String,
) {
    override fun toString(): String = "RefreshResponse(accessToken=[REDACTED], refreshToken=[REDACTED])"
}

@Serializable
data class LogoutRequest(@SerialName("refresh_token") val refreshToken: String? = null)

@Serializable
data class TwoFactorStatusResponse(
    @SerialName("totp_enabled") val totpEnabled: Boolean,
    @SerialName("recovery_codes_remaining") val recoveryCodesRemaining: Int,
)

@Serializable
data class TotpSetupResponse(
    @SerialName("setup_id") val setupId: String,
    @SerialName("secret_base32") val secretBase32: String,
    @SerialName("otpauth_uri") val otpauthUri: String,
) {
    override fun toString(): String =
        "TotpSetupResponse(setupId=$setupId, secretBase32=[REDACTED], otpauthUri=[REDACTED])"
}

@Serializable
data class TotpConfirmRequest(
    @SerialName("setup_id") val setupId: String,
    @SerialName("totp_code") val totpCode: String,
) {
    override fun toString(): String = "TotpConfirmRequest(setupId=$setupId, totpCode=[REDACTED])"
}

@Serializable
data class TotpConfirmResponse(
    @SerialName("recovery_codes") val recoveryCodes: List<String>,
) {
    override fun toString(): String = "TotpConfirmResponse(recoveryCodes=[REDACTED])"
}

@Serializable
data class TotpDisableRequest(val code: String) {
    override fun toString(): String = "TotpDisableRequest(code=[REDACTED])"
}

@Serializable
data class SessionInfo(
    val id: String,
    @SerialName("device_name") val deviceName: String,
    @SerialName("created_at") val createdAt: String,
    @SerialName("last_used_at") val lastUsedAt: String,
    @SerialName("expires_at") val expiresAt: String,
    @SerialName("is_current") val isCurrent: Boolean,
)

@Serializable
data class SessionsListResponse(val sessions: List<SessionInfo>)

@Serializable
data class RevokeSessionsResponse(@SerialName("revoked_sessions") val revokedSessions: Int)

@Serializable
data class EncryptedVaultEnvelope(
    val id: String,
    @SerialName("key_version") val keyVersion: Int,
    @SerialName("wrapped_vault_key_b64") val wrappedVaultKeyB64: String,
    @SerialName("ciphertext_b64") val ciphertextB64: String,
    val revision: Long,
    @SerialName("sync_seq") val syncSeq: Long,
    @SerialName("updated_at") val updatedAt: String,
    @SerialName("deleted_at") val deletedAt: String? = null,
    @SerialName("wrap_kind") val wrapKind: String = "account_key",
    @SerialName("granted_by_ed25519_pub_b64") val grantedByEd25519PubB64: String? = null,
)

@Serializable
data class EncryptedItemEnvelope(
    val id: String,
    @SerialName("vault_id") val vaultId: String,
    @SerialName("key_version") val keyVersion: Int,
    @SerialName("wrapped_item_key_b64") val wrappedItemKeyB64: String,
    @SerialName("ciphertext_b64") val ciphertextB64: String,
    val revision: Long,
    @SerialName("sync_seq") val syncSeq: Long,
    @SerialName("updated_at") val updatedAt: String,
    @SerialName("deleted_at") val deletedAt: String? = null,
)

@Serializable
data class VaultCreateRequest(
    val id: String,
    @SerialName("key_version") val keyVersion: Int,
    @SerialName("wrapped_vault_key_b64") val wrappedVaultKeyB64: String,
    @SerialName("ciphertext_b64") val ciphertextB64: String,
    @SerialName("expected_revision") val expectedRevision: Long = 0,
)

@Serializable
data class VaultUpdateRequest(
    @SerialName("key_version") val keyVersion: Int,
    @SerialName("wrapped_vault_key_b64") val wrappedVaultKeyB64: String,
    @SerialName("ciphertext_b64") val ciphertextB64: String,
    @SerialName("expected_revision") val expectedRevision: Long,
)

@Serializable
data class ItemUpsertRequest(
    val id: String,
    @SerialName("key_version") val keyVersion: Int,
    @SerialName("wrapped_item_key_b64") val wrappedItemKeyB64: String,
    @SerialName("ciphertext_b64") val ciphertextB64: String,
    @SerialName("expected_revision") val expectedRevision: Long,
)

@Serializable
data class SyncPullResponse(
    @SerialName("server_sync_seq") val serverSyncSeq: Long,
    @SerialName("has_more") val hasMore: Boolean,
    val vaults: List<EncryptedVaultEnvelope> = emptyList(),
    val items: List<EncryptedItemEnvelope> = emptyList(),
)

@Serializable
data class ConflictStashEntry(
    @SerialName("local_item") val localItem: EncryptedItemEnvelope,
    @SerialName("current_item") val currentItem: EncryptedItemEnvelope,
    @SerialName("stashed_at") val stashedAt: String,
)

@Serializable
data class SyncStateDto(
    @SerialName("last_sync_seq") val lastSyncSeq: Long = 0,
    val vaults: Map<String, EncryptedVaultEnvelope> = emptyMap(),
    val items: Map<String, EncryptedItemEnvelope> = emptyMap(),
    @SerialName("conflict_stash") val conflictStash: List<ConflictStashEntry> = emptyList(),
)

@Serializable
data class ApplyReport(
    @SerialName("vaults_upserted") val vaultsUpserted: Int = 0,
    @SerialName("vaults_deleted") val vaultsDeleted: Int = 0,
    @SerialName("items_upserted") val itemsUpserted: Int = 0,
    @SerialName("items_deleted") val itemsDeleted: Int = 0,
    @SerialName("last_sync_seq") val lastSyncSeq: Long = 0,
)

@Serializable
data class ApplySyncPageResult(
    val state: SyncStateDto,
    val report: ApplyReport,
)

@Serializable
data class TrashListResponse(val items: List<EncryptedItemEnvelope> = emptyList())

@Serializable
data class ItemRevisionEnvelope(
    val id: String,
    @SerialName("item_id") val itemId: String,
    @SerialName("vault_id") val vaultId: String,
    val revision: Long,
    @SerialName("key_version") val keyVersion: Int,
    @SerialName("wrapped_item_key_b64") val wrappedItemKeyB64: String,
    @SerialName("ciphertext_b64") val ciphertextB64: String,
    @SerialName("archived_at") val archivedAt: String,
)

@Serializable
data class ItemRevisionsResponse(val revisions: List<ItemRevisionEnvelope> = emptyList())

// ---------------------------------------------------------------------------
// Phase 3 DTOs: Passkey (WebAuthn), Watchtower, Encrypted Attachments
// ---------------------------------------------------------------------------

@Serializable
data class PasskeyCreateRequest(
    @SerialName("rp_id") val rpId: String,
    @SerialName("rp_name") val rpName: String? = null,
    @SerialName("user_handle_b64url") val userHandleB64url: String,
    @SerialName("user_name") val userName: String? = null,
    @SerialName("challenge_b64url") val challengeB64url: String,
    val origin: String,
    val algorithm: PasskeyAlgorithm = PasskeyAlgorithm.ES256,
    @SerialName("user_verified") val userVerified: Boolean = true,
)

@Serializable
data class PasskeyCreateResult(
    val passkey: PasskeyCredential,
    @SerialName("credential_id_b64url") val credentialIdB64url: String,
    @SerialName("client_data_json_b64url") val clientDataJsonB64url: String,
    @SerialName("attestation_object_b64url") val attestationObjectB64url: String,
    @SerialName("authenticator_data_b64url") val authenticatorDataB64url: String,
    @SerialName("public_key_spki_b64url") val publicKeySpkiB64url: String,
    @SerialName("cose_algorithm") val coseAlgorithm: Int,
) {
    override fun toString(): String =
        "PasskeyCreateResult(credentialIdB64url=$credentialIdB64url, coseAlgorithm=$coseAlgorithm, passkey=[REDACTED])"
}

@Serializable
data class PasskeyAssertionRequest(
    @SerialName("rp_id") val rpId: String,
    @SerialName("challenge_b64url") val challengeB64url: String,
    val origin: String,
    @SerialName("user_verified") val userVerified: Boolean = true,
)

@Serializable
data class PasskeyAssertionResult(
    @SerialName("credential_id_b64url") val credentialIdB64url: String,
    @SerialName("client_data_json_b64url") val clientDataJsonB64url: String,
    @SerialName("authenticator_data_b64url") val authenticatorDataB64url: String,
    @SerialName("signature_b64url") val signatureB64url: String,
    @SerialName("user_handle_b64url") val userHandleB64url: String,
    @SerialName("new_sign_count") val newSignCount: Long,
)

@Serializable
data class EncryptedAttachmentPayload(
    @SerialName("ciphertext_b64") val ciphertextB64: String,
    @SerialName("sha256_b64") val sha256B64: String,
    @SerialName("size_bytes") val sizeBytes: Long,
)

@Serializable
data class HibpPrefixSuffix(
    val prefix: String,
    val suffix: String,
) {
    override fun toString(): String = "HibpPrefixSuffix(prefix=$prefix, suffix=[REDACTED])"
}

@Serializable
data class WatchtowerItemRef(
    @SerialName("item_id") val itemId: String,
    @SerialName("vault_id") val vaultId: String,
    val title: String,
)

@Serializable
data class BreachedItemFinding(
    @SerialName("item_id") val itemId: String,
    @SerialName("vault_id") val vaultId: String,
    val title: String,
    @SerialName("breach_count") val breachCount: Long,
)

@Serializable
data class ReusedPasswordGroup(
    @SerialName("item_ids") val itemIds: List<String> = emptyList(),
    val items: List<WatchtowerItemRef> = emptyList(),
    val count: Int = 0,
)

@Serializable
data class WeakPasswordFinding(
    @SerialName("item_id") val itemId: String,
    @SerialName("vault_id") val vaultId: String,
    val title: String,
    @SerialName("entropy_bits") val entropyBits: Int,
    val length: Int,
    val reason: String,
)

@Serializable
data class CardExpiryFinding(
    @SerialName("item_id") val itemId: String,
    @SerialName("vault_id") val vaultId: String,
    val title: String,
    @SerialName("exp_month") val expMonth: Int,
    @SerialName("exp_year") val expYear: Int,
    @SerialName("days_until_expiry") val daysUntilExpiry: Long,
)

@Serializable
data class WatchtowerSummary(
    @SerialName("total_items") val totalItems: Int = 0,
    @SerialName("login_items") val loginItems: Int = 0,
    @SerialName("logins_with_password") val loginsWithPassword: Int = 0,
    @SerialName("card_items") val cardItems: Int = 0,
    @SerialName("breached_count") val breachedCount: Int = 0,
    @SerialName("reused_count") val reusedCount: Int = 0,
    @SerialName("reused_group_count") val reusedGroupCount: Int = 0,
    @SerialName("weak_count") val weakCount: Int = 0,
    @SerialName("missing_2fa_count") val missing2faCount: Int = 0,
    @SerialName("expired_card_count") val expiredCardCount: Int = 0,
    @SerialName("expiring_soon_card_count") val expiringSoonCardCount: Int = 0,
)

@Serializable
data class WatchtowerReport(
    @SerialName("overall_score") val overallScore: Int,
    val summary: WatchtowerSummary,
    @SerialName("breached_items") val breachedItems: List<BreachedItemFinding> = emptyList(),
    @SerialName("reused_password_groups") val reusedPasswordGroups: List<ReusedPasswordGroup> = emptyList(),
    @SerialName("weak_passwords") val weakPasswords: List<WeakPasswordFinding> = emptyList(),
    @SerialName("missing_2fa_items") val missing2faItems: List<WatchtowerItemRef> = emptyList(),
    @SerialName("expired_cards") val expiredCards: List<CardExpiryFinding> = emptyList(),
    @SerialName("expiring_soon_cards") val expiringSoonCards: List<CardExpiryFinding> = emptyList(),
)
