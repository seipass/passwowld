package dev.passwowld.passkey

import android.app.PendingIntent
import android.content.Intent
import android.graphics.drawable.Icon
import android.os.Build
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.annotation.RequiresApi
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.CreateCredentialUnsupportedException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.provider.AuthenticationAction
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import androidx.credentials.provider.PublicKeyCredentialEntry
import dev.passwowld.PasswowldApp
import dev.passwowld.R
import dev.passwowld.ui.MainActivity

/**
 * Android 14+ (API 34) Credential Manager provider service exposing Passwowld
 * passkeys for WebAuthn creation and sign-in.
 *
 * Uses `androidx.credentials.provider.CredentialProviderService` (which subclasses
 * `android.service.credentials.CredentialProviderService`). All WebAuthn parsing
 * and matching delegate to [PasskeyProviderCoordinator], and all cryptography
 * delegates strictly to Rust Core via [PasswowldApp.coreBridge].
 */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
class PasswowldCredentialProviderService : CredentialProviderService() {

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
    ) {
        if (cancellationSignal.isCanceled) {
            callback.onResult(BeginGetCredentialResponse.Builder().build())
            return
        }

        val app = applicationContext as? PasswowldApp
        if (app == null) {
            callback.onError(GetCredentialUnknownException("Passwowld application unavailable"))
            return
        }

        val responseBuilder = BeginGetCredentialResponse.Builder()

        if (!app.coreBridge.isUnlocked()) {
            val unlockIntent = buildActivityPendingIntent(
                requestCode = UNLOCK_GET_REQUEST_CODE,
                action = ACTION_PASSKEY_UNLOCK,
            )
            responseBuilder.addAuthenticationAction(
                AuthenticationAction(
                    getString(R.string.passkey_unlock_title),
                    unlockIntent,
                ),
            )
            callback.onResult(responseBuilder.build())
            return
        }

        val coordinator = PasskeyProviderCoordinator(app.coreBridge)
        val items = app.getDecryptedItems()
        val icon = Icon.createWithResource(this, R.drawable.ic_passwowld)
        var entryIndex = 0

        for (option in request.beginGetCredentialOptions) {
            if (option !is BeginGetPublicKeyCredentialOption) continue
            val parsedResult = coordinator.parseRequestOptions(option.requestJson)
            val parsed = (parsedResult as? PasskeyProviderResult.Success)?.value ?: continue

            val matches = coordinator.findMatchingPasskeys(
                items = items,
                rpId = parsed.rpId,
                allowCredentialIds = parsed.allowCredentialIds,
            )

            for (match in matches) {
                val username = match.passkey.userName?.takeIf { it.isNotBlank() }
                    ?: match.item.primaryUsername
                    ?: match.passkey.rpId
                val displayName = match.item.title.ifBlank { match.passkey.rpId }
                val pendingIntent = buildActivityPendingIntent(
                    requestCode = GET_ENTRY_REQUEST_BASE + entryIndex,
                    action = ACTION_PASSKEY_GET,
                    rpId = parsed.rpId,
                    credentialId = match.passkey.credentialId,
                    itemId = match.item.id,
                    requestJson = option.requestJson,
                )
                entryIndex += 1

                val entry = PublicKeyCredentialEntry.Builder(
                    this,
                    username,
                    pendingIntent,
                    option,
                )
                    .setDisplayName(displayName)
                    .setIcon(icon)
                    .build()
                responseBuilder.addCredentialEntry(entry)
            }
        }

        callback.onResult(responseBuilder.build())
    }

    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
    ) {
        if (cancellationSignal.isCanceled) {
            callback.onResult(BeginCreateCredentialResponse.Builder().build())
            return
        }

        if (request !is BeginCreatePublicKeyCredentialRequest) {
            callback.onError(CreateCredentialUnsupportedException("Only passkeys are supported"))
            return
        }

        val app = applicationContext as? PasswowldApp
        if (app == null) {
            callback.onError(CreateCredentialUnknownException("Passwowld application unavailable"))
            return
        }

        val coordinator = PasskeyProviderCoordinator(app.coreBridge)
        val parsed = when (val res = coordinator.parseCreationOptions(request.requestJson)) {
            is PasskeyProviderResult.Success -> res.value
            is PasskeyProviderResult.InvalidRequest -> {
                callback.onError(CreateCredentialUnknownException(res.detail))
                return
            }
            else -> {
                callback.onError(CreateCredentialUnknownException("Unable to parse passkey request"))
                return
            }
        }

        val accountName = parsed.userName?.takeIf { it.isNotBlank() } ?: parsed.rpId
        val description = getString(R.string.passkey_create_description)
        val icon = Icon.createWithResource(this, R.drawable.ic_passwowld)
        val pendingIntent = buildActivityPendingIntent(
            requestCode = CREATE_ENTRY_REQUEST_CODE,
            action = ACTION_PASSKEY_CREATE,
            rpId = parsed.rpId,
            requestJson = request.requestJson,
        )

        val createEntry = CreateEntry.Builder(accountName, pendingIntent)
            .setDescription(description)
            .setIcon(icon)
            .build()

        val response = BeginCreateCredentialResponse.Builder()
            .addCreateEntry(createEntry)
            .build()
        callback.onResult(response)
    }

    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>,
    ) {
        // Passwowld holds no persistent ambient Credential Manager session state.
        callback.onResult(null)
    }

    private fun buildActivityPendingIntent(
        requestCode: Int,
        action: String,
        rpId: String? = null,
        credentialId: String? = null,
        itemId: String? = null,
        requestJson: String? = null,
    ): PendingIntent {
        val intent = Intent(this, MainActivity::class.java).apply {
            this.action = action
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
            rpId?.let { putExtra(EXTRA_PASSKEY_RP_ID, it) }
            credentialId?.let { putExtra(EXTRA_PASSKEY_CREDENTIAL_ID, it) }
            itemId?.let { putExtra(EXTRA_PASSKEY_ITEM_ID, it) }
            requestJson?.let { putExtra(EXTRA_PASSKEY_REQUEST_JSON, it) }
        }
        // Android 14 Credential Manager requires FLAG_MUTABLE with an explicit component
        // Intent so the framework can attach ProviderGet/CreateCredentialRequest extras.
        val piFlags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
        return PendingIntent.getActivity(this, requestCode, intent, piFlags)
    }

    companion object {
        const val ACTION_PASSKEY_UNLOCK = "dev.passwowld.action.PASSKEY_UNLOCK"
        const val ACTION_PASSKEY_GET = "dev.passwowld.action.PASSKEY_GET"
        const val ACTION_PASSKEY_CREATE = "dev.passwowld.action.PASSKEY_CREATE"

        const val EXTRA_PASSKEY_RP_ID = "dev.passwowld.extra.PASSKEY_RP_ID"
        const val EXTRA_PASSKEY_CREDENTIAL_ID = "dev.passwowld.extra.PASSKEY_CREDENTIAL_ID"
        const val EXTRA_PASSKEY_ITEM_ID = "dev.passwowld.extra.PASSKEY_ITEM_ID"
        const val EXTRA_PASSKEY_REQUEST_JSON = "dev.passwowld.extra.PASSKEY_REQUEST_JSON"

        private const val UNLOCK_GET_REQUEST_CODE = 5100
        private const val CREATE_ENTRY_REQUEST_CODE = 5200
        private const val GET_ENTRY_REQUEST_BASE = 5300
    }
}
