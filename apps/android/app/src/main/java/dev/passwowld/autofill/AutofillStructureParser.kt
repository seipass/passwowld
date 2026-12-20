package dev.passwowld.autofill

/**
 * Pure, Android-framework-independent representation of a view tree node so
 * [AutofillStructureParser] can be exhaustively verified in pure JVM unit tests.
 */
data class AutofillFieldNode<Id>(
    val id: Id? = null,
    val className: String? = null,
    val webDomain: String? = null,
    val webScheme: String? = null,
    val autofillHints: List<String> = emptyList(),
    val hint: String? = null,
    val idEntry: String? = null,
    val contentDescription: String? = null,
    val inputType: Int = 0,
    val isPasswordInputType: Boolean = false,
    val isEmailInputType: Boolean = false,
    val isEditable: Boolean = false,
    val isEnabled: Boolean = true,
    val isFocused: Boolean = false,
    val children: List<AutofillFieldNode<Id>> = emptyList(),
)

/** Parsed login / OTP autofill target extracted from an app or browser view tree. */
data class ParsedAutofillTarget<Id>(
    val targetUri: String,
    val webDomain: String?,
    val appPackageName: String?,
    val usernameId: Id?,
    val passwordId: Id?,
    val otpId: Id?,
    val isBrowser: Boolean,
) {
    val allFieldIds: List<Id>
        get() = listOfNotNull(usernameId, passwordId, otpId)
}

/**
 * Extracts target URI (`androidapp://<pkg>` for native apps, `https://<webDomain>`
 * for browsers/WebViews) and credential field IDs from an Android AssistStructure
 * hierarchy while strictly rejecting non-login forms (search, newsletter, checkout).
 */
object AutofillStructureParser {

    val KNOWN_BROWSER_PACKAGES: Set<String> = setOf(
        "com.android.chrome",
        "com.chrome.beta",
        "com.chrome.dev",
        "com.chrome.canary",
        "org.chromium.chrome",
        "org.mozilla.firefox",
        "org.mozilla.firefox_beta",
        "org.mozilla.fenix",
        "org.mozilla.focus",
        "com.microsoft.emmx",
        "com.brave.browser",
        "com.brave.browser_beta",
        "com.brave.browser_nightly",
        "com.sec.android.app.sbrowser",
        "com.sec.android.app.sbrowser.beta",
        "com.opera.browser",
        "com.opera.mini.native",
        "com.duckduckgo.mobile.android",
        "com.vivaldi.browser",
        "com.kiwibrowser.browser",
        "com.ecosia.android",
    )

    private val EXCLUDED_KEYWORDS = listOf(
        "search",
        "query",
        "find",
        "filter",
        "coupon",
        "promo",
        "discount",
        "voucher",
        "newsletter",
        "subscribe",
        "cardnumber",
        "card_number",
        "cc-number",
        "creditcard",
        "cvv",
        "cvc",
        "csc",
        "expiry",
        "exp_month",
        "exp_year",
        "postal",
        "zipcode",
        "zip_code",
        "street",
        "shipping",
        "billing",
        "address_line",
        "address-line",
        "street_address",
        "street-address",
        "captcha",
        "comment",
        "message",
        "title",
        "subject",
    )

    private val PASSWORD_HINTS = setOf(
        "password",
        "newpassword",
        "currentpassword",
        "current-password",
        "new-password",
    )

    private val USERNAME_HINTS = setOf(
        "username",
        "emailaddress",
        "email",
        "phone",
        "phonenumber",
    )

    private val OTP_HINTS = setOf(
        "smsotpcode",
        "emailotpcode",
        "2facode",
        "onetimecode",
        "one-time-code",
        "otp",
        "totp",
    )

    private val USERNAME_KEYWORDS = listOf(
        "username",
        "user_name",
        "user-name",
        "userid",
        "user_id",
        "login",
        "email",
        "e-mail",
        "account",
    )

    private val PASSWORD_KEYWORDS = listOf(
        "password",
        "passwd",
        "passcode",
        "pwd",
    )

    private val OTP_KEYWORDS = listOf(
        "otp",
        "totp",
        "2fa",
        "mfa",
        "one-time",
        "onetime",
        "verification",
        "auth_code",
        "authcode",
        "passcode_code",
    )

    fun isBrowserPackage(packageName: String?): Boolean {
        if (packageName.isNullOrBlank()) return false
        return packageName.lowercase() in KNOWN_BROWSER_PACKAGES
    }

    fun <Id> parse(
        rootNodes: List<AutofillFieldNode<Id>>,
        appPackageName: String?,
    ): ParsedAutofillTarget<Id>? {
        val pkg = appPackageName?.trim()?.takeIf { it.isNotEmpty() }
        val isBrowser = isBrowserPackage(pkg)

        var webDomain: String? = null
        var webScheme: String? = null
        var usernameId: Id? = null
        var passwordId: Id? = null
        var otpId: Id? = null
        var hasExplicitUsernameHint = false
        var hasExplicitPasswordHint = false
        var hasExplicitOtpHint = false

        fun visit(node: AutofillFieldNode<Id>) {
            if (webDomain == null && !node.webDomain.isNullOrBlank()) {
                webDomain = normalizeDomain(node.webDomain)
                webScheme = normalizeScheme(node.webScheme)
            }

            if (node.id != null && node.isEnabled) {
                val hints = node.autofillHints.map { it.lowercase().trim() }
                val meta = buildMetadata(node)

                // Always skip clearly non-login inputs unless explicitly password-typed.
                val excluded = !node.isPasswordInputType &&
                    hints.none { it in PASSWORD_HINTS || it in OTP_HINTS } &&
                    isExcludedField(meta)

                if (!excluded) {
                    val isOtp = hints.any { it in OTP_HINTS } || matchesAny(meta, OTP_KEYWORDS)
                    val isPassword = node.isPasswordInputType ||
                        hints.any { it in PASSWORD_HINTS } ||
                        (node.isEditable && matchesAny(meta, PASSWORD_KEYWORDS))
                    val isUsernameHint = hints.any { it in USERNAME_HINTS }
                    val isUsernameHeuristic = node.isEmailInputType ||
                        (node.isEditable && matchesAny(meta, USERNAME_KEYWORDS))

                    when {
                        isOtp && otpId == null -> {
                            otpId = node.id
                            if (hints.any { it in OTP_HINTS }) hasExplicitOtpHint = true
                        }

                        isPassword && passwordId == null -> {
                            passwordId = node.id
                            if (hints.any { it in PASSWORD_HINTS } || node.isPasswordInputType) {
                                hasExplicitPasswordHint = true
                            }
                        }

                        (isUsernameHint || isUsernameHeuristic) && usernameId == null -> {
                            usernameId = node.id
                            if (isUsernameHint) hasExplicitUsernameHint = true
                        }
                    }
                }
            }

            for (child in node.children) {
                visit(child)
            }
        }

        for (root in rootNodes) {
            visit(root)
        }

        // Strict non-login form rejection:
        // Require a password field, OR an OTP field, OR an explicit username/email
        // autofill hint (for 2-step sign-in flows where password arrives on step 2).
        val isRecognizedForm = passwordId != null ||
            otpId != null ||
            (usernameId != null && hasExplicitUsernameHint) ||
            hasExplicitPasswordHint ||
            hasExplicitOtpHint

        if (!isRecognizedForm) return null

        val targetUri = resolveTargetUri(
            webDomain = webDomain,
            webScheme = webScheme,
            appPackageName = pkg,
            isBrowser = isBrowser,
        ) ?: return null

        return ParsedAutofillTarget(
            targetUri = targetUri,
            webDomain = webDomain,
            appPackageName = pkg,
            usernameId = usernameId,
            passwordId = passwordId,
            otpId = otpId,
            isBrowser = isBrowser,
        )
    }

    private fun resolveTargetUri(
        webDomain: String?,
        webScheme: String?,
        appPackageName: String?,
        isBrowser: Boolean,
    ): String? {
        if (!webDomain.isNullOrBlank()) {
            val scheme = webScheme ?: "https"
            return "$scheme://$webDomain"
        }
        // Never fall back to androidapp://com.android.chrome when a browser did
        // not expose its web domain — doing so would risk leaking wrong credentials.
        if (isBrowser) return null
        if (!appPackageName.isNullOrBlank()) {
            return "androidapp://$appPackageName"
        }
        return null
    }

    private fun normalizeDomain(raw: String): String? {
        val cleaned = raw.trim().lowercase()
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore('/')
            .substringBefore('?')
            .substringBefore('#')
        return cleaned.takeIf { it.isNotEmpty() && !it.contains(' ') }
    }

    private fun normalizeScheme(raw: String?): String {
        val lower = raw?.trim()?.lowercase()
        return if (lower == "http" || lower == "https") lower else "https"
    }

    private fun buildMetadata(node: AutofillFieldNode<*>): String = buildString {
        if (!node.hint.isNullOrBlank()) append(' ').append(node.hint.lowercase())
        if (!node.idEntry.isNullOrBlank()) append(' ').append(node.idEntry.lowercase())
        if (!node.contentDescription.isNullOrBlank()) {
            append(' ').append(node.contentDescription.lowercase())
        }
    }

    private fun isExcludedField(meta: String): Boolean =
        meta.isNotBlank() && EXCLUDED_KEYWORDS.any { meta.contains(it) }

    private fun matchesAny(meta: String, keywords: List<String>): Boolean =
        meta.isNotBlank() && keywords.any { meta.contains(it) }
}
