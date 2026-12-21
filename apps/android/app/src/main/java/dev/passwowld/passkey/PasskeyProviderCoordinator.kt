package dev.passwowld.passkey

import dev.passwowld.core.Item
import dev.passwowld.core.ItemKind
import dev.passwowld.core.PasskeyAlgorithm
import dev.passwowld.core.PasskeyAssertionRequest
import dev.passwowld.core.PasskeyAssertionResult
import dev.passwowld.core.PasskeyCreateRequest
import dev.passwowld.core.PasskeyCreateResult
import dev.passwowld.core.PasskeyCredential
import dev.passwowld.core.PasswowldCoreBridge
import dev.passwowld.core.PasswowldJson
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import java.net.URI

/** A stored passkey paired with its owning [Item]. */
data class PasskeyMatch(
    val item: Item,
    val passkey: PasskeyCredential,
)

/** Parsed WebAuthn `PublicKeyCredentialCreationOptions` fields. */
data class ParsedCreationOptions(
    val rpId: String,
    val rpName: String?,
    val userHandleB64url: String,
    val userName: String?,
    val challengeB64url: String,
    val algorithm: PasskeyAlgorithm,
    val userVerified: Boolean,
)

/** Parsed WebAuthn `PublicKeyCredentialRequestOptions` fields. */
data class ParsedRequestOptions(
    val rpId: String,
    val challengeB64url: String,
    val allowCredentialIds: Set<String>,
    val userVerified: Boolean,
)

/** Standard WebAuthn registration response JSON ready for Credential Manager. */
data class PasskeyRegistrationOutput(
    val registrationResponseJson: String,
    val created: PasskeyCreateResult,
)

/** Standard WebAuthn authentication response JSON ready for Credential Manager. */
data class PasskeyAuthenticationOutput(
    val authenticationResponseJson: String,
    val assertion: PasskeyAssertionResult,
    val matchedItemId: String,
)

/** Outcome returned by [PasskeyProviderCoordinator] operations. */
sealed class PasskeyProviderResult<out T> {
    data class Success<T>(val value: T) : PasskeyProviderResult<T>()
    data object Locked : PasskeyProviderResult<Nothing>()
    data class RpIdMismatch(val expected: String, val actual: String) : PasskeyProviderResult<Nothing>()
    data object NoMatchingPasskey : PasskeyProviderResult<Nothing>()
    data class InvalidRequest(val detail: String) : PasskeyProviderResult<Nothing>()
    data class Error(val detail: String) : PasskeyProviderResult<Nothing>()
}

/**
 * Pure-Kotlin, JVM-testable coordinator for Android 14+ Credential Manager passkeys.
 *
 * ZERO cryptography, CBOR/COSE encoding, or signing happens in Kotlin: every
 * credential creation and assertion signature delegates strictly to
 * [PasswowldCoreBridge.createPasskey] and [PasswowldCoreBridge.signPasskeyAssertion].
 */
class PasskeyProviderCoordinator(
    private val coreBridge: PasswowldCoreBridge,
) {

    /**
     * Parses WebAuthn `PublicKeyCredentialCreationOptions` JSON.
     * Supports COSE algorithms `-7` (`ES256`) and `-8` (`EdDSA`).
     */
    fun parseCreationOptions(requestJson: String): PasskeyProviderResult<ParsedCreationOptions> {
        val root = parseJsonObject(requestJson)
            ?: return PasskeyProviderResult.InvalidRequest("Invalid creation request JSON")

        val rp = root["rp"] as? JsonObject
            ?: return PasskeyProviderResult.InvalidRequest("Missing 'rp' object")
        val rpId = rp.stringField("id")?.trim()?.lowercase()
            ?.takeIf { it.isNotEmpty() }
            ?: return PasskeyProviderResult.InvalidRequest("Missing 'rp.id'")
        val rpName = rp.stringField("name")?.takeIf { it.isNotBlank() }

        val user = root["user"] as? JsonObject
            ?: return PasskeyProviderResult.InvalidRequest("Missing 'user' object")
        val userHandle = user.stringField("id")?.let(::normalizeB64Url)
            ?.takeIf { it.isNotEmpty() }
            ?: return PasskeyProviderResult.InvalidRequest("Missing 'user.id'")
        val userName = user.stringField("name")?.takeIf { it.isNotBlank() }
            ?: user.stringField("displayName")?.takeIf { it.isNotBlank() }

        val challenge = root.stringField("challenge")?.let(::normalizeB64Url)
            ?.takeIf { it.isNotEmpty() }
            ?: return PasskeyProviderResult.InvalidRequest("Missing 'challenge'")

        val algorithm = selectAlgorithm(root["pubKeyCredParams"] as? JsonArray)
            ?: return PasskeyProviderResult.InvalidRequest(
                "No supported COSE algorithm in pubKeyCredParams (supported: ES256 [-7], EdDSA [-8])",
            )

        val authSelection = root["authenticatorSelection"] as? JsonObject
        val userVerified = authSelection?.stringField("userVerification") != "discouraged"

        return PasskeyProviderResult.Success(
            ParsedCreationOptions(
                rpId = rpId,
                rpName = rpName,
                userHandleB64url = userHandle,
                userName = userName,
                challengeB64url = challenge,
                algorithm = algorithm,
                userVerified = userVerified,
            ),
        )
    }

    /**
     * Parses WebAuthn `PublicKeyCredentialRequestOptions` JSON.
     */
    fun parseRequestOptions(
        requestJson: String,
        fallbackOrigin: String? = null,
    ): PasskeyProviderResult<ParsedRequestOptions> {
        val root = parseJsonObject(requestJson)
            ?: return PasskeyProviderResult.InvalidRequest("Invalid assertion request JSON")

        val rpId = root.stringField("rpId")?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
            ?: fallbackOrigin?.let(::extractOriginHost)
            ?: return PasskeyProviderResult.InvalidRequest("Missing 'rpId'")

        val challenge = root.stringField("challenge")?.let(::normalizeB64Url)
            ?.takeIf { it.isNotEmpty() }
            ?: return PasskeyProviderResult.InvalidRequest("Missing 'challenge'")

        val allowIds = buildSet {
            val allowArray = root["allowCredentials"] as? JsonArray
            if (allowArray != null) {
                for (element in allowArray) {
                    val obj = element as? JsonObject ?: continue
                    val id = obj.stringField("id")?.let(::normalizeB64Url)
                    if (!id.isNullOrEmpty()) add(id)
                }
            }
        }

        val userVerified = root.stringField("userVerification") != "discouraged"

        return PasskeyProviderResult.Success(
            ParsedRequestOptions(
                rpId = rpId,
                challengeB64url = challenge,
                allowCredentialIds = allowIds,
                userVerified = userVerified,
            ),
        )
    }

    /**
     * Lists stored passkeys matching [rpId] (and optional [allowCredentialIds] filter).
     * Always returns an empty list when the vault is locked.
     */
    fun findMatchingPasskeys(
        items: List<Item>,
        rpId: String,
        allowCredentialIds: Set<String> = emptySet(),
    ): List<PasskeyMatch> {
        if (!coreBridge.isUnlocked()) return emptyList()
        val normalizedRpId = rpId.trim().trimEnd('.').lowercase()
        if (normalizedRpId.isEmpty()) return emptyList()

        val normalizedAllow = allowCredentialIds
            .map(::normalizeB64Url)
            .filter { it.isNotEmpty() }
            .toSet()

        val matches = mutableListOf<PasskeyMatch>()
        for (item in items) {
            val login = item.kind as? ItemKind.Login ?: continue
            for (passkey in login.passkeys) {
                val passkeyRpId = passkey.rpId.trim().trimEnd('.').lowercase()
                if (passkeyRpId != normalizedRpId) continue
                if (normalizedAllow.isNotEmpty() && normalizeB64Url(passkey.credentialId) !in normalizedAllow) {
                    continue
                }
                matches.add(PasskeyMatch(item = item, passkey = passkey))
            }
        }
        return matches
    }

    /**
     * Delegates passkey creation to [PasswowldCoreBridge.createPasskey] and returns
     * a standard WebAuthn `RegistrationResponseJSON`.
     */
    fun createPasskey(
        requestJson: String,
        origin: String,
    ): PasskeyProviderResult<PasskeyRegistrationOutput> {
        if (!coreBridge.isUnlocked()) return PasskeyProviderResult.Locked

        val parsed = when (val res = parseCreationOptions(requestJson)) {
            is PasskeyProviderResult.Success -> res.value
            is PasskeyProviderResult.Locked -> return PasskeyProviderResult.Locked
            is PasskeyProviderResult.RpIdMismatch -> return res
            is PasskeyProviderResult.NoMatchingPasskey -> return res
            is PasskeyProviderResult.InvalidRequest -> return res
            is PasskeyProviderResult.Error -> return res
        }

        if (!isOriginValidForRpId(origin, parsed.rpId)) {
            return PasskeyProviderResult.RpIdMismatch(expected = parsed.rpId, actual = origin)
        }

        val bridgeRequest = PasskeyCreateRequest(
            rpId = parsed.rpId,
            rpName = parsed.rpName,
            userHandleB64url = parsed.userHandleB64url,
            userName = parsed.userName,
            challengeB64url = parsed.challengeB64url,
            origin = origin,
            algorithm = parsed.algorithm,
            userVerified = parsed.userVerified,
        )

        val created = try {
            val rawResult = coreBridge.createPasskey(PasswowldJson.encodeToString(bridgeRequest))
            PasswowldJson.decodeFromString<PasskeyCreateResult>(rawResult)
        } catch (ex: Exception) {
            return PasskeyProviderResult.Error(ex.message ?: "Passkey creation failed")
        }

        val responseJson = buildRegistrationResponseJson(created)
        return PasskeyProviderResult.Success(
            PasskeyRegistrationOutput(
                registrationResponseJson = responseJson,
                created = created,
            ),
        )
    }

    /**
     * Finds a matching passkey, validates RP ID / origin, delegates assertion signing
     * strictly to [PasswowldCoreBridge.signPasskeyAssertion], and returns a standard
     * WebAuthn `AuthenticationResponseJSON`.
     */
    fun signAssertion(
        items: List<Item>,
        requestJson: String,
        origin: String,
        selectedCredentialId: String? = null,
    ): PasskeyProviderResult<PasskeyAuthenticationOutput> {
        if (!coreBridge.isUnlocked()) return PasskeyProviderResult.Locked

        val parsed = when (val res = parseRequestOptions(requestJson, fallbackOrigin = origin)) {
            is PasskeyProviderResult.Success -> res.value
            is PasskeyProviderResult.Locked -> return PasskeyProviderResult.Locked
            is PasskeyProviderResult.RpIdMismatch -> return res
            is PasskeyProviderResult.NoMatchingPasskey -> return res
            is PasskeyProviderResult.InvalidRequest -> return res
            is PasskeyProviderResult.Error -> return res
        }

        if (!isOriginValidForRpId(origin, parsed.rpId)) {
            return PasskeyProviderResult.RpIdMismatch(expected = parsed.rpId, actual = origin)
        }

        val matches = findMatchingPasskeys(
            items = items,
            rpId = parsed.rpId,
            allowCredentialIds = parsed.allowCredentialIds,
        )

        val chosen = if (selectedCredentialId != null) {
            val normalizedSelected = normalizeB64Url(selectedCredentialId)
            val fromMatches = matches.firstOrNull { normalizeB64Url(it.passkey.credentialId) == normalizedSelected }
            if (fromMatches == null) {
                val otherRpMatch = findPasskeyById(items, normalizedSelected)
                return if (otherRpMatch != null && !otherRpMatch.passkey.rpId.equals(parsed.rpId, ignoreCase = true)) {
                    PasskeyProviderResult.RpIdMismatch(
                        expected = otherRpMatch.passkey.rpId,
                        actual = parsed.rpId,
                    )
                } else {
                    PasskeyProviderResult.NoMatchingPasskey
                }
            }
            fromMatches
        } else {
            matches.firstOrNull() ?: return PasskeyProviderResult.NoMatchingPasskey
        }

        val bridgeRequest = PasskeyAssertionRequest(
            rpId = parsed.rpId,
            challengeB64url = parsed.challengeB64url,
            origin = origin,
            userVerified = parsed.userVerified,
        )

        val assertion = try {
            val rawResult = coreBridge.signPasskeyAssertion(
                PasswowldJson.encodeToString(chosen.passkey),
                PasswowldJson.encodeToString(bridgeRequest),
            )
            PasswowldJson.decodeFromString<PasskeyAssertionResult>(rawResult)
        } catch (ex: Exception) {
            return PasskeyProviderResult.Error(ex.message ?: "Passkey assertion failed")
        }

        val responseJson = buildAuthenticationResponseJson(assertion)
        return PasskeyProviderResult.Success(
            PasskeyAuthenticationOutput(
                authenticationResponseJson = responseJson,
                assertion = assertion,
                matchedItemId = chosen.item.id,
            ),
        )
    }

    companion object {
        const val COSE_ALG_ES256 = -7
        const val COSE_ALG_EDDSA = -8

        /**
         * Pre-flight origin/RP ID check matching Rust Core's WebAuthn rules.
         * Rust Core re-verifies this authoritatively during creation and signing.
         */
        fun isOriginValidForRpId(origin: String, rpId: String): Boolean {
            val normalizedRpId = rpId.trim().trimEnd('.').lowercase()
            if (normalizedRpId.isEmpty() || normalizedRpId.contains('/') || normalizedRpId.contains(':')) {
                return false
            }
            val uri = runCatching { URI(origin.trim()) }.getOrNull() ?: return false
            val host = uri.host?.trimEnd('.')?.lowercase() ?: return false
            val schemeOk = when (uri.scheme?.lowercase()) {
                "https" -> true
                "http" -> host == "localhost" || host == "127.0.0.1"
                else -> false
            }
            if (!schemeOk) return false
            if (host == normalizedRpId) return true
            return host.length > normalizedRpId.length &&
                host.endsWith(normalizedRpId) &&
                host[host.length - normalizedRpId.length - 1] == '.'
        }

        fun normalizeB64Url(value: String): String = value.trim().trimEnd('=')

        private fun parseJsonObject(raw: String): JsonObject? =
            runCatching { PasswowldJson.parseToJsonElement(raw).jsonObject }.getOrNull()

        private fun JsonObject.stringField(key: String): String? =
            (this[key] as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull

        private fun extractOriginHost(origin: String): String? =
            runCatching { URI(origin.trim()).host?.trimEnd('.')?.lowercase() }.getOrNull()

        private fun selectAlgorithm(params: JsonArray?): PasskeyAlgorithm? {
            if (params == null || params.isEmpty()) return PasskeyAlgorithm.ES256
            var hasEs256 = false
            var hasEdDsa = false
            for (entry in params) {
                val obj = entry as? JsonObject ?: continue
                val alg = (obj["alg"] as? JsonPrimitive)?.intOrNull ?: continue
                when (alg) {
                    COSE_ALG_ES256 -> hasEs256 = true
                    COSE_ALG_EDDSA -> hasEdDsa = true
                }
            }
            return when {
                hasEs256 -> PasskeyAlgorithm.ES256
                hasEdDsa -> PasskeyAlgorithm.ED_DSA
                else -> null
            }
        }

        private fun findPasskeyById(items: List<Item>, normalizedId: String): PasskeyMatch? {
            for (item in items) {
                val login = item.kind as? ItemKind.Login ?: continue
                for (pk in login.passkeys) {
                    if (normalizeB64Url(pk.credentialId) == normalizedId) {
                        return PasskeyMatch(item = item, passkey = pk)
                    }
                }
            }
            return null
        }

        private fun buildRegistrationResponseJson(created: PasskeyCreateResult): String =
            buildJsonObject {
                put("id", created.credentialIdB64url)
                put("rawId", created.credentialIdB64url)
                put("type", "public-key")
                put("authenticatorAttachment", "platform")
                put("clientExtensionResults", buildJsonObject {})
                put(
                    "response",
                    buildJsonObject {
                        put("clientDataJSON", created.clientDataJsonB64url)
                        put("attestationObject", created.attestationObjectB64url)
                        put("authenticatorData", created.authenticatorDataB64url)
                        put("publicKey", created.publicKeySpkiB64url)
                        put("publicKeyAlgorithm", created.coseAlgorithm)
                        put(
                            "transports",
                            buildJsonArray {
                                add(JsonPrimitive("internal"))
                                add(JsonPrimitive("hybrid"))
                            },
                        )
                    },
                )
            }.toString()

        private fun buildAuthenticationResponseJson(assertion: PasskeyAssertionResult): String =
            buildJsonObject {
                put("id", assertion.credentialIdB64url)
                put("rawId", assertion.credentialIdB64url)
                put("type", "public-key")
                put("authenticatorAttachment", "platform")
                put("clientExtensionResults", buildJsonObject {})
                put(
                    "response",
                    buildJsonObject {
                        put("clientDataJSON", assertion.clientDataJsonB64url)
                        put("authenticatorData", assertion.authenticatorDataB64url)
                        put("signature", assertion.signatureB64url)
                        put("userHandle", assertion.userHandleB64url)
                    },
                )
            }.toString()
    }
}
