package dev.passwowld

import dev.passwowld.autofill.AutofillFieldNode
import dev.passwowld.autofill.AutofillStructureParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AutofillStructureParserTest {

    @Test
    fun extractsNativeAppAndroidAppUriAndCredentials() {
        val root = AutofillFieldNode(
            id = "root",
            children = listOf(
                AutofillFieldNode(
                    id = "user",
                    autofillHints = listOf("username"),
                    isEditable = true,
                ),
                AutofillFieldNode(
                    id = "pass",
                    autofillHints = listOf("password"),
                    isPasswordInputType = true,
                    isEditable = true,
                ),
            ),
        )

        val target = AutofillStructureParser.parse(listOf(root), "com.example.bank")
        assertNotNull(target)
        assertEquals("androidapp://com.example.bank", target!!.targetUri)
        assertEquals("com.example.bank", target.appPackageName)
        assertNull(target.webDomain)
        assertEquals("user", target.usernameId)
        assertEquals("pass", target.passwordId)
        assertNull(target.otpId)
        assertFalse(target.isBrowser)
    }

    @Test
    fun extractsBrowserWebDomainInsteadOfChromePackage() {
        val root = AutofillFieldNode(
            id = "webview",
            webDomain = "github.com",
            webScheme = "https",
            children = listOf(
                AutofillFieldNode(
                    id = "email_field",
                    hint = "Username or email address",
                    isEmailInputType = true,
                    isEditable = true,
                ),
                AutofillFieldNode(
                    id = "pw_field",
                    hint = "Password",
                    isPasswordInputType = true,
                    isEditable = true,
                ),
            ),
        )

        val target = AutofillStructureParser.parse(listOf(root), "com.android.chrome")
        assertNotNull(target)
        assertEquals("https://github.com", target!!.targetUri)
        assertFalse(target.targetUri.contains("com.android.chrome"))
        assertEquals("github.com", target.webDomain)
        assertEquals("email_field", target.usernameId)
        assertEquals("pw_field", target.passwordId)
        assertTrue(target.isBrowser)
    }

    @Test
    fun recognizesMajorAndroidBrowsersAndNeverFallsBackToBrowserPackage() {
        val browsers = listOf(
            "com.android.chrome",
            "org.mozilla.fenix",
            "com.brave.browser",
            "com.microsoft.emmx",
            "com.sec.android.app.sbrowser",
        )

        val noDomainLogin = AutofillFieldNode(
            id = "pw",
            autofillHints = listOf("password"),
            isPasswordInputType = true,
            isEditable = true,
        )

        for (pkg in browsers) {
            assertTrue("Expected $pkg to be detected as browser", AutofillStructureParser.isBrowserPackage(pkg))
            val result = AutofillStructureParser.parse(listOf(noDomainLogin), pkg)
            assertNull("Browser $pkg without webDomain must NOT match androidapp://$pkg", result)
        }
    }

    @Test
    fun extractsOtpFieldByHintAndKeyword() {
        val root = AutofillFieldNode(
            id = "otp_screen",
            webDomain = "accounts.example.org",
            children = listOf(
                AutofillFieldNode(
                    id = "totp_input",
                    autofillHints = listOf("oneTimeCode"),
                    hint = "6-digit code",
                    isEditable = true,
                ),
            ),
        )

        val target = AutofillStructureParser.parse(listOf(root), "org.mozilla.firefox")
        assertNotNull(target)
        assertEquals("https://accounts.example.org", target!!.targetUri)
        assertEquals("totp_input", target.otpId)
        assertNull(target.passwordId)
    }

    @Test
    fun acceptsTwoStepLoginWithExplicitUsernameHint() {
        val root = AutofillFieldNode(
            id = "step1",
            webDomain = "login.example.com",
            children = listOf(
                AutofillFieldNode(
                    id = "email",
                    autofillHints = listOf("emailAddress"),
                    isEmailInputType = true,
                    isEditable = true,
                ),
            ),
        )

        val target = AutofillStructureParser.parse(listOf(root), "com.brave.browser")
        assertNotNull(target)
        assertEquals("https://login.example.com", target!!.targetUri)
        assertEquals("email", target.usernameId)
        assertNull(target.passwordId)
    }

    @Test
    fun rejectsSearchNewsletterAndCheckoutNonLoginForms() {
        val searchForm = AutofillFieldNode(
            id = "search_form",
            webDomain = "shop.example.com",
            children = listOf(
                AutofillFieldNode(
                    id = "q",
                    hint = "Search products",
                    idEntry = "search_box",
                    isEditable = true,
                ),
            ),
        )
        assertNull(AutofillStructureParser.parse(listOf(searchForm), "com.android.chrome"))

        val newsletterForm = AutofillFieldNode(
            id = "newsletter",
            webDomain = "blog.example.com",
            children = listOf(
                AutofillFieldNode(
                    id = "email_sub",
                    hint = "Subscribe to newsletter email",
                    isEmailInputType = true,
                    isEditable = true,
                ),
            ),
        )
        assertNull(AutofillStructureParser.parse(listOf(newsletterForm), "com.android.chrome"))

        val checkoutForm = AutofillFieldNode(
            id = "checkout",
            webDomain = "store.example.com",
            children = listOf(
                AutofillFieldNode(id = "cc", hint = "Card number", idEntry = "card_number", isEditable = true),
                AutofillFieldNode(id = "cvv", hint = "CVV", isEditable = true),
                AutofillFieldNode(id = "zip", hint = "Postal code", isEditable = true),
            ),
        )
        assertNull(AutofillStructureParser.parse(listOf(checkoutForm), "com.android.chrome"))
    }

    @Test
    fun skipsDisabledPasswordField() {
        val root = AutofillFieldNode(
            id = "disabled_form",
            children = listOf(
                AutofillFieldNode(
                    id = "pw",
                    autofillHints = listOf("password"),
                    isPasswordInputType = true,
                    isEditable = true,
                    isEnabled = false,
                ),
            ),
        )
        assertNull(AutofillStructureParser.parse(listOf(root), "com.example.app"))
    }
}
