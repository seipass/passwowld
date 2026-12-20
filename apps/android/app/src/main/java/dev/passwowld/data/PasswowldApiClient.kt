package dev.passwowld.data

import dev.passwowld.core.ApiErrorResponse
import dev.passwowld.core.AuthenticatedLoginResponse
import dev.passwowld.core.EncryptedItemEnvelope
import dev.passwowld.core.EncryptedVaultEnvelope
import dev.passwowld.core.ItemRevisionsResponse
import dev.passwowld.core.ItemUpsertRequest
import dev.passwowld.core.Login2faRequest
import dev.passwowld.core.LoginFinishRequest
import dev.passwowld.core.LoginFinishResult
import dev.passwowld.core.LoginPrepareRequest
import dev.passwowld.core.LoginPrepareResponse
import dev.passwowld.core.LoginStartRequest
import dev.passwowld.core.LoginStartResponse
import dev.passwowld.core.LogoutRequest
import dev.passwowld.core.PasswowldJson
import dev.passwowld.core.RefreshRequest
import dev.passwowld.core.RefreshResponse
import dev.passwowld.core.RegisterFinishRequest
import dev.passwowld.core.RegisterFinishResponse
import dev.passwowld.core.RegisterPrepareRequest
import dev.passwowld.core.RegisterPrepareResponse
import dev.passwowld.core.RegisterStartRequest
import dev.passwowld.core.RegisterStartResponse
import dev.passwowld.core.RevokeSessionsResponse
import dev.passwowld.core.SessionsListResponse
import dev.passwowld.core.SyncPullResponse
import dev.passwowld.core.TotpConfirmRequest
import dev.passwowld.core.TotpConfirmResponse
import dev.passwowld.core.TotpDisableRequest
import dev.passwowld.core.TotpSetupResponse
import dev.passwowld.core.TrashListResponse
import dev.passwowld.core.TwoFactorStatusResponse
import dev.passwowld.core.VaultCreateRequest
import dev.passwowld.core.VaultUpdateRequest
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/** Structured API error matching `SPEC/SYNC_PROTOCOL.md`. */
class ApiException(
    val status: Int,
    val code: String,
    override val message: String,
) : IOException("API error $status ($code): $message") {
    val isConflict: Boolean get() = status == 409
    val isUnauthorized: Boolean get() = status == 401
}

/** Transport contract for delta sync so [SyncRepository] is cleanly JVM-testable. */
interface SyncApiTransport {
    suspend fun syncPull(since: Long, limit: Int = 500): SyncPullResponse
}

/**
 * OkHttp client for the Passwowld REST API (`/v1/...`).
 *
 * Security invariants:
 * - Access and refresh tokens live strictly in memory (`AtomicReference`),
 *   never in `SharedPreferences` or SQLite.
 * - On HTTP 401, a single-flight refresh rotation (`POST /v1/auth/refresh`)
 *   runs under a [Mutex] and retries the original request exactly once.
 */
class PasswowldApiClient(
    baseUrl: String,
    private val httpClient: OkHttpClient = defaultHttpClient(),
) : SyncApiTransport {

    private val baseUrlRef = AtomicReference(normalizeBaseUrl(baseUrl))
    private val accessTokenRef = AtomicReference<String?>(null)
    private val refreshTokenRef = AtomicReference<String?>(null)
    private val refreshMutex = Mutex()

    var baseUrl: String
        get() = baseUrlRef.get()
        set(value) {
            baseUrlRef.set(normalizeBaseUrl(value))
        }

    val hasTokens: Boolean
        get() = accessTokenRef.get() != null

    fun setTokens(accessToken: String, refreshToken: String) {
        accessTokenRef.set(accessToken)
        refreshTokenRef.set(refreshToken)
    }

    fun clearTokens() {
        accessTokenRef.set(null)
        refreshTokenRef.set(null)
    }

    // -----------------------------------------------------------------------
    // Auth endpoints (OPAQUE 3-step + 2FA + token rotation)
    // -----------------------------------------------------------------------

    suspend fun registerPrepare(email: String): RegisterPrepareResponse =
        decodeJson(
            publicRequest(
                method = "POST",
                path = "/v1/auth/register/prepare",
                jsonBody = PasswowldJson.encodeToString(RegisterPrepareRequest(email)),
            ),
        )

    suspend fun registerStart(req: RegisterStartRequest): RegisterStartResponse =
        decodeJson(
            publicRequest(
                method = "POST",
                path = "/v1/auth/register/start",
                jsonBody = PasswowldJson.encodeToString(req),
            ),
        )

    suspend fun registerFinish(req: RegisterFinishRequest): RegisterFinishResponse =
        decodeJson(
            publicRequest(
                method = "POST",
                path = "/v1/auth/register/finish",
                jsonBody = PasswowldJson.encodeToString(req),
            ),
        )

    suspend fun loginPrepare(email: String): LoginPrepareResponse =
        decodeJson(
            publicRequest(
                method = "POST",
                path = "/v1/auth/login/prepare",
                jsonBody = PasswowldJson.encodeToString(LoginPrepareRequest(email)),
            ),
        )

    suspend fun loginStart(req: LoginStartRequest): LoginStartResponse =
        decodeJson(
            publicRequest(
                method = "POST",
                path = "/v1/auth/login/start",
                jsonBody = PasswowldJson.encodeToString(req),
            ),
        )

    suspend fun loginFinish(req: LoginFinishRequest): LoginFinishResult {
        val raw = publicRequest(
            method = "POST",
            path = "/v1/auth/login/finish",
            jsonBody = PasswowldJson.encodeToString(req),
        )
        val obj = PasswowldJson.parseToJsonElement(raw).jsonObject
        return when (val status = obj["status"]?.jsonPrimitive?.content) {
            "authenticated" -> {
                val auth = PasswowldJson.decodeFromString<AuthenticatedLoginResponse>(raw)
                setTokens(auth.accessToken, auth.refreshToken)
                LoginFinishResult.Authenticated(auth)
            }

            "requires_2fa" -> {
                val challengeId = obj["challenge_id"]?.jsonPrimitive?.content
                    ?: throw ApiException(500, "invalid_response", "Missing challenge_id")
                val methods = (obj["methods"] as? JsonArray)
                    ?.jsonArray
                    ?.map { it.jsonPrimitive.content }
                    ?: listOf("totp")
                LoginFinishResult.Requires2fa(challengeId, methods)
            }

            else -> throw ApiException(
                500,
                "invalid_response",
                "Unexpected login finish status: $status",
            )
        }
    }

    suspend fun login2fa(challengeId: String, code: String): AuthenticatedLoginResponse {
        val auth: AuthenticatedLoginResponse = decodeJson(
            publicRequest(
                method = "POST",
                path = "/v1/auth/login/2fa",
                jsonBody = PasswowldJson.encodeToString(Login2faRequest(challengeId, code)),
            ),
        )
        setTokens(auth.accessToken, auth.refreshToken)
        return auth
    }

    suspend fun refreshTokens(): Boolean = refreshMutex.withLock {
        val currentRefresh = refreshTokenRef.get() ?: return@withLock false
        return@withLock try {
            val raw = publicRequest(
                method = "POST",
                path = "/v1/auth/refresh",
                jsonBody = PasswowldJson.encodeToString(RefreshRequest(currentRefresh)),
            )
            val refreshed = PasswowldJson.decodeFromString<RefreshResponse>(raw)
            setTokens(refreshed.accessToken, refreshed.refreshToken)
            true
        } catch (ex: ApiException) {
            if (ex.isUnauthorized) clearTokens()
            false
        } catch (_: IOException) {
            false
        }
    }

    suspend fun logout() {
        val rt = refreshTokenRef.get()
        try {
            if (accessTokenRef.get() != null) {
                authenticatedRequest(
                    method = "POST",
                    path = "/v1/auth/logout",
                    jsonBody = PasswowldJson.encodeToString(LogoutRequest(rt)),
                )
            }
        } finally {
            clearTokens()
        }
    }

    // -----------------------------------------------------------------------
    // 2FA & Sessions
    // -----------------------------------------------------------------------

    suspend fun getTwoFactorStatus(): TwoFactorStatusResponse =
        decodeJson(authenticatedRequest("GET", "/v1/auth/2fa/status"))

    suspend fun setupTotp(): TotpSetupResponse =
        decodeJson(authenticatedRequest("POST", "/v1/auth/2fa/totp/setup", "{}"))

    suspend fun confirmTotp(setupId: String, totpCode: String): TotpConfirmResponse =
        decodeJson(
            authenticatedRequest(
                method = "POST",
                path = "/v1/auth/2fa/totp/confirm",
                jsonBody = PasswowldJson.encodeToString(TotpConfirmRequest(setupId, totpCode)),
            ),
        )

    suspend fun disableTotp(code: String) {
        authenticatedRequest(
            method = "POST",
            path = "/v1/auth/2fa/totp/disable",
            jsonBody = PasswowldJson.encodeToString(TotpDisableRequest(code)),
        )
    }

    suspend fun listSessions(): SessionsListResponse =
        decodeJson(authenticatedRequest("GET", "/v1/sessions"))

    suspend fun revokeSession(sessionId: String) {
        authenticatedRequest("DELETE", "/v1/sessions/$sessionId")
    }

    suspend fun revokeOtherSessions(): RevokeSessionsResponse =
        decodeJson(authenticatedRequest("DELETE", "/v1/sessions"))

    // -----------------------------------------------------------------------
    // Sync, Vaults, Items, Trash & Revisions
    // -----------------------------------------------------------------------

    override suspend fun syncPull(since: Long, limit: Int): SyncPullResponse {
        val clampedLimit = limit.coerceIn(1, 1000)
        return decodeJson(
            authenticatedRequest("GET", "/v1/sync?since=$since&limit=$clampedLimit"),
        )
    }

    suspend fun createVault(req: VaultCreateRequest): EncryptedVaultEnvelope =
        decodeJson(
            authenticatedRequest(
                method = "POST",
                path = "/v1/vaults",
                jsonBody = PasswowldJson.encodeToString(req),
            ),
        )

    suspend fun updateVault(vaultId: String, req: VaultUpdateRequest): EncryptedVaultEnvelope =
        decodeJson(
            authenticatedRequest(
                method = "PUT",
                path = "/v1/vaults/$vaultId",
                jsonBody = PasswowldJson.encodeToString(req),
            ),
        )

    suspend fun deleteVault(vaultId: String): EncryptedVaultEnvelope =
        decodeJson(authenticatedRequest("DELETE", "/v1/vaults/$vaultId"))

    suspend fun createItem(vaultId: String, req: ItemUpsertRequest): EncryptedItemEnvelope =
        decodeJson(
            authenticatedRequest(
                method = "POST",
                path = "/v1/vaults/$vaultId/items",
                jsonBody = PasswowldJson.encodeToString(req),
            ),
        )

    suspend fun updateItem(
        vaultId: String,
        itemId: String,
        req: ItemUpsertRequest,
    ): EncryptedItemEnvelope = decodeJson(
        authenticatedRequest(
            method = "PUT",
            path = "/v1/vaults/$vaultId/items/$itemId",
            jsonBody = PasswowldJson.encodeToString(req),
        ),
    )

    suspend fun deleteItem(vaultId: String, itemId: String, permanent: Boolean = false) {
        val suffix = if (permanent) "?permanent=true" else ""
        authenticatedRequest("DELETE", "/v1/vaults/$vaultId/items/$itemId$suffix")
    }

    suspend fun restoreItem(vaultId: String, itemId: String): EncryptedItemEnvelope =
        decodeJson(
            authenticatedRequest("POST", "/v1/vaults/$vaultId/items/$itemId/restore", "{}"),
        )

    suspend fun listTrash(): TrashListResponse =
        decodeJson(authenticatedRequest("GET", "/v1/trash"))

    suspend fun listItemRevisions(vaultId: String, itemId: String): ItemRevisionsResponse =
        decodeJson(authenticatedRequest("GET", "/v1/vaults/$vaultId/items/$itemId/revisions"))

    // -----------------------------------------------------------------------
    // HTTP plumbing
    // -----------------------------------------------------------------------

    private suspend fun publicRequest(
        method: String,
        path: String,
        jsonBody: String? = null,
    ): String = executeRaw(method, path, jsonBody, bearerToken = null)

    private suspend fun authenticatedRequest(
        method: String,
        path: String,
        jsonBody: String? = null,
    ): String {
        val token = accessTokenRef.get()
            ?: throw ApiException(401, "unauthorized", "Not authenticated")
        return try {
            executeRaw(method, path, jsonBody, bearerToken = token)
        } catch (ex: ApiException) {
            if (ex.status == 401 && refreshTokenRef.get() != null) {
                val refreshed = refreshTokens()
                val newToken = accessTokenRef.get()
                if (refreshed && newToken != null) {
                    return executeRaw(method, path, jsonBody, bearerToken = newToken)
                }
            }
            throw ex
        }
    }

    private suspend fun executeRaw(
        method: String,
        path: String,
        jsonBody: String?,
        bearerToken: String?,
    ): String = withContext(Dispatchers.IO) {
        val url = "${baseUrlRef.get()}$path"
        val body = jsonBody?.toRequestBody(JSON_MEDIA_TYPE)
            ?: if (method == "POST" || method == "PUT") "".toRequestBody(JSON_MEDIA_TYPE) else null

        val builder = Request.Builder()
            .url(url)
            .header("Accept", "application/json")
            .method(method, body)

        if (bearerToken != null) {
            builder.header("Authorization", "Bearer $bearerToken")
        }

        httpClient.newCall(builder.build()).execute().use { response ->
            val text = response.body?.string().orEmpty()
            if (!response.isSuccessful) {
                val err = runCatching {
                    PasswowldJson.decodeFromString<ApiErrorResponse>(text)
                }.getOrNull()
                throw ApiException(
                    status = response.code,
                    code = err?.code ?: "unknown_error",
                    message = err?.message ?: "Request failed with status ${response.code}",
                )
            }
            text
        }
    }

    private inline fun <reified T> decodeJson(raw: String): T =
        PasswowldJson.decodeFromString(raw)

    companion object {
        private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()

        private fun normalizeBaseUrl(raw: String): String =
            raw.trim().trimEnd('/')

        fun defaultHttpClient(): OkHttpClient = OkHttpClient.Builder()
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(30, TimeUnit.SECONDS)
            .writeTimeout(30, TimeUnit.SECONDS)
            .retryOnConnectionFailure(true)
            .build()
    }
}
