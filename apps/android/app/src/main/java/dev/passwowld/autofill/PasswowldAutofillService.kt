package dev.passwowld.autofill

import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.Intent
import android.graphics.drawable.Icon
import android.os.Build
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.InlinePresentation
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.view.inputmethod.InlineSuggestionsRequest
import android.widget.RemoteViews
import android.widget.inline.InlinePresentationSpec
import androidx.annotation.RequiresApi
import androidx.autofill.inline.UiVersions
import androidx.autofill.inline.v1.InlineSuggestionUi
import dev.passwowld.PasswowldApp
import dev.passwowld.R
import dev.passwowld.core.Item
import dev.passwowld.core.ItemKind
import dev.passwowld.ui.MainActivity

/**
 * Android [AutofillService] supporting:
 * - Native apps (`androidapp://<package>`)
 * - Browsers / WebViews (`https://<webDomain>`, never falling back to browser package)
 * - Android 11+ keyboard `InlinePresentation` suggestions + dropdown `Dataset`s
 * - Locked-vault authentication prompt delegating unlock to [MainActivity]
 *
 * All URL/PSL matching runs inside Rust Core via [PasswowldApp.matchItemsForUri].
 */
class PasswowldAutofillService : AutofillService() {

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback,
    ) {
        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null || cancellationSignal.isCanceled) {
            callback.onSuccess(null)
            return
        }

        val appPackageName = structure.activityComponent?.packageName
        val rootNodes = (0 until structure.windowNodeCount).map { index ->
            mapNode(structure.getWindowNodeAt(index).rootViewNode)
        }

        val target = AutofillStructureParser.parse(rootNodes, appPackageName)
        if (target == null || target.allFieldIds.isEmpty()) {
            callback.onSuccess(null)
            return
        }

        val app = applicationContext as? PasswowldApp
        if (app == null) {
            callback.onSuccess(null)
            return
        }

        val inlineRequest = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            request.inlineSuggestionsRequest
        } else {
            null
        }

        if (!app.coreBridge.isUnlocked()) {
            callback.onSuccess(buildUnlockResponse(target, inlineRequest))
            return
        }

        val matchedItems = runCatching {
            app.matchItemsForUri(target.targetUri)
        }.getOrDefault(emptyList())

        if (matchedItems.isEmpty()) {
            callback.onSuccess(null)
            return
        }

        val responseBuilder = FillResponse.Builder()
        var addedDatasets = 0

        matchedItems.forEachIndexed { index, item ->
            val dataset = buildCredentialDataset(app, item, target, inlineRequest, index)
            if (dataset != null) {
                responseBuilder.addDataset(dataset)
                addedDatasets += 1
            }
        }

        if (addedDatasets == 0) {
            callback.onSuccess(null)
        } else {
            callback.onSuccess(responseBuilder.build())
        }
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        // Phase 2 focuses on secure fill; save flow will route through encrypted
        // MainActivity creation prompt to keep zero-knowledge keys out of background services.
        callback.onSuccess()
    }

    private fun buildUnlockResponse(
        target: ParsedAutofillTarget<AutofillId>,
        inlineRequest: InlineSuggestionsRequest?,
    ): FillResponse {
        val intent = Intent(this, MainActivity::class.java).apply {
            putExtra(EXTRA_AUTOFILL_TARGET_URI, target.targetUri)
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val piFlags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        val pendingIntent = PendingIntent.getActivity(this, UNLOCK_REQUEST_CODE, intent, piFlags)

        val title = getString(R.string.autofill_unlock_title)
        val subtitle = getString(R.string.autofill_unlock_subtitle)
        val presentation = buildDropdownPresentation(title, subtitle)

        val builder = FillResponse.Builder()
        val ids = target.allFieldIds.toTypedArray()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && inlineRequest != null) {
            val inlinePresentation = buildInlinePresentation(
                spec = inlineRequest.inlinePresentationSpecs.firstOrNull(),
                title = title,
                subtitle = subtitle,
                attribution = pendingIntent,
            )
            if (inlinePresentation != null) {
                builder.setAuthentication(ids, pendingIntent.intentSender, presentation, inlinePresentation)
                return builder.build()
            }
        }

        builder.setAuthentication(ids, pendingIntent.intentSender, presentation)
        return builder.build()
    }

    private fun buildCredentialDataset(
        app: PasswowldApp,
        item: Item,
        target: ParsedAutofillTarget<AutofillId>,
        inlineRequest: InlineSuggestionsRequest?,
        index: Int,
    ): Dataset? {
        val login = item.kind as? ItemKind.Login ?: return null
        val username = login.username?.takeIf { it.isNotBlank() } ?: login.email.orEmpty()
        val password = login.password.orEmpty()
        val title = item.title
        val subtitle = username.ifBlank { target.targetUri }

        val presentation = buildDropdownPresentation(title, subtitle)
        val inlinePresentation = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && inlineRequest != null) {
            val spec = inlineRequest.inlinePresentationSpecs.getOrNull(index)
                ?: inlineRequest.inlinePresentationSpecs.lastOrNull()
            val attribution = buildAttributionPendingIntent(index)
            buildInlinePresentation(spec, title, subtitle, attribution)
        } else {
            null
        }

        val datasetBuilder = Dataset.Builder()
        var hasValue = false

        target.usernameId?.let { id ->
            if (username.isNotBlank()) {
                setDatasetValue(datasetBuilder, id, AutofillValue.forText(username), presentation, inlinePresentation)
                hasValue = true
            }
        }

        target.passwordId?.let { id ->
            if (password.isNotBlank()) {
                setDatasetValue(datasetBuilder, id, AutofillValue.forText(password), presentation, inlinePresentation)
                hasValue = true
            }
        }

        target.otpId?.let { id ->
            val totpConfig = login.totp
            if (totpConfig != null) {
                val totp = runCatching { app.generateTotp(totpConfig) }.getOrNull()
                if (totp != null) {
                    val otpPresentation = buildDropdownPresentation("$title (OTP)", totp.code)
                    setDatasetValue(datasetBuilder, id, AutofillValue.forText(totp.code), otpPresentation, inlinePresentation)
                    hasValue = true
                }
            }
        }

        return if (hasValue) datasetBuilder.build() else null
    }

    private fun setDatasetValue(
        builder: Dataset.Builder,
        id: AutofillId,
        value: AutofillValue,
        presentation: RemoteViews,
        inlinePresentation: InlinePresentation?,
    ) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && inlinePresentation != null) {
            builder.setValue(id, value, presentation, inlinePresentation)
        } else {
            builder.setValue(id, value, presentation)
        }
    }

    private fun buildDropdownPresentation(title: String, subtitle: String): RemoteViews =
        RemoteViews(packageName, android.R.layout.simple_list_item_2).apply {
            setTextViewText(android.R.id.text1, title)
            setTextViewText(android.R.id.text2, subtitle)
        }

    private fun buildAttributionPendingIntent(requestCode: Int): PendingIntent {
        val intent = Intent(this, MainActivity::class.java)
        return PendingIntent.getActivity(
            this,
            ATTRIBUTION_REQUEST_BASE + requestCode,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
    }

    @RequiresApi(Build.VERSION_CODES.R)
    private fun buildInlinePresentation(
        spec: InlinePresentationSpec?,
        title: String,
        subtitle: String,
        attribution: PendingIntent,
    ): InlinePresentation? {
        if (spec == null) return null
        val versions = UiVersions.getVersions(spec.style)
        if (!versions.contains(UiVersions.INLINE_UI_VERSION_1)) return null

        val slice = InlineSuggestionUi.newContentBuilder(attribution)
            .setTitle(title)
            .setSubtitle(subtitle)
            .setStartIcon(Icon.createWithResource(this, R.drawable.ic_passwowld))
            .setContentDescription("$title $subtitle")
            .build()
            .slice

        return InlinePresentation(slice, spec, false)
    }

    private fun mapNode(node: AssistStructure.ViewNode): AutofillFieldNode<AutofillId> {
        val inputType = node.inputType
        val inputClass = inputType and InputType.TYPE_MASK_CLASS
        val variation = inputType and InputType.TYPE_MASK_VARIATION
        val isPassword = inputClass == InputType.TYPE_CLASS_TEXT && (
            variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD ||
                variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
            )
        val isEmail = inputClass == InputType.TYPE_CLASS_TEXT && (
            variation == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS ||
                variation == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS
            )
        val children = (0 until node.childCount).map { idx -> mapNode(node.getChildAt(idx)) }

        val scheme = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) node.webScheme else null

        return AutofillFieldNode(
            id = node.autofillId,
            className = node.className,
            webDomain = node.webDomain,
            webScheme = scheme,
            autofillHints = node.autofillHints?.toList().orEmpty(),
            hint = node.hint,
            idEntry = node.idEntry,
            contentDescription = node.contentDescription?.toString(),
            inputType = inputType,
            isPasswordInputType = isPassword,
            isEmailInputType = isEmail,
            isEditable = node.autofillType == View.AUTOFILL_TYPE_TEXT,
            isEnabled = node.isEnabled,
            isFocused = node.isFocused,
            children = children,
        )
    }

    companion object {
        const val EXTRA_AUTOFILL_TARGET_URI = "dev.passwowld.extra.AUTOFILL_TARGET_URI"
        private const val UNLOCK_REQUEST_CODE = 4100
        private const val ATTRIBUTION_REQUEST_BASE = 4200
    }
}
