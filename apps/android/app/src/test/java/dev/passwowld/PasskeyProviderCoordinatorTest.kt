package dev.passwowld

import dev.passwowld.core.Item
import dev.passwowld.core.ItemKind
import dev.passwowld.core.PasskeyAlgorithm
import dev.passwowld.core.PasskeyAssertionRequest
import dev.passwowld.core.PasskeyAssertionResult
import dev.passwowld.core.PasskeyCreateRequest
import dev.passwowld.core.PasskeyCreateResult
import dev.passwowld.core.PasskeyCredential
import dev.passwowld.core.PasswowldJson
import dev.passwowld.passkey.PasskeyProviderCoordinator
import dev.passwowld.passkey.PasskeyProviderResult
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class PasskeyProviderCoordinatorTest {

    private fun makeLoginItem(
        id: String,
        title: String,
        passkeys: List<PasskeyCredential>,
    ): Item = Item(
        id = id,
        vaultId = "00000000-0000-7000-8000-000000000099",
        title = title,
        kind = ItemKind.Login(
            username = "alice@example.com",
            password = "dummy-password",
            passkeys = passkeys,
        ),
        createdAt = "2026-12-20T00:00:00Z",
        updatedAt = "2026-12-20T00:00:00Z",
    )

    private fun makePasskey(
        credentialId: String,
        rpId: String,
        userName: String = "alice@example.com",
        algorithm: PasskeyAlgorithm = PasskeyAlgorithm.ES256,
    ): PasskeyCredential = PasskeyCredential(
        credentialId = credentialId,
        rpId = rpId,
        rpName = rpId,
        userHandle = "dXNlci0xMjM",
        userName = userName,
        algorithm = algorithm,
        privateKeyPkcs8 = "RkFLRV9QS0NTOA==",
        signCount = 0,
        createdAt = "2026-12-20T00:00:00Z",
    )

    @Test
    fun matchesPasskeysByRpIdAndAllowCredentialsFilter() {
        val bridge = FakePasswowldCoreBridge()
        bridge.forceUnlocked(true)
        val coordinator = PasskeyProviderCoordinator(bridge)

        val pkExample1 = makePasskey("cred-ex-1", "example.com", "alice@example.com")
        val pkExample2 = makePasskey("cred-ex-2", "EXAMPLE.COM", "bob@example.com")
        val pkOther = makePasskey("cred-other", "other.org", "alice@other.org")
        val items = listOf(
            makeLoginItem("item-1", "Example", listOf(pkExample1, pkExample2)),
            makeLoginItem("item-2", "Other", listOf(pkOther)),
        )

        val allMatches = coordinator.findMatchingPasskeys(items, "example.com")
        assertEquals(listOf("cred-ex-1", "cred-ex-2"), allMatches.map { it.passkey.credentialId })

        val filtered = coordinator.findMatchingPasskeys(
            items = items,
            rpId = "example.com",
            allowCredentialIds = setOf("cred-ex-2="),
        )
        assertEquals(listOf("cred-ex-2"), filtered.map { it.passkey.credentialId })

        // Locked vault never surfaces stored passkeys
        bridge.forceUnlocked(false)
        assertTrue(coordinator.findMatchingPasskeys(items, "example.com").isEmpty())
    }

    @Test
    fun createPasskeyDelegatesToCoreBridgeAndFormatsRegistrationJson() {
        val bridge = FakePasswowldCoreBridge()
        bridge.forceUnlocked(true)
        bridge.createPasskeyHandler = { rawReq ->
            val req = PasswowldJson.decodeFromString<PasskeyCreateRequest>(rawReq)
            assertEquals("example.com", req.rpId)
            assertEquals("https://login.example.com", req.origin)
            assertEquals("Y2hhbGxlbmdlLTEyMw", req.challengeB64url)
            assertEquals(PasskeyAlgorithm.ED_DSA, req.algorithm)

            val createdPasskey = makePasskey(
                credentialId = "bmV3LWNyZWQtaWQ",
                rpId = req.rpId,
                userName = req.userName ?: "alice",
                algorithm = req.algorithm,
            )
            PasswowldJson.encodeToString(
                PasskeyCreateResult(
                    passkey = createdPasskey,
                    credentialIdB64url = "bmV3LWNyZWQtaWQ",
                    clientDataJsonB64url = "Y2xpZW50LWRhdGE",
                    attestationObjectB64url = "YXR0ZXN0YXRpb24",
                    authenticatorDataB64url = "YXV0aC1kYXRh",
                    publicKeySpkiB64url = "c3BraS1rZXk",
                    coseAlgorithm = PasskeyProviderCoordinator.COSE_ALG_EDDSA,
                ),
            )
        }

        val coordinator = PasskeyProviderCoordinator(bridge)
        val webAuthnCreateJson = """
            {
              "rp": { "id": "example.com", "name": "Example" },
              "user": { "id": "dXNlci0xMjM=", "name": "alice@example.com", "displayName": "Alice" },
              "challenge": "Y2hhbGxlbmdlLTEyMw==",
              "pubKeyCredParams": [{ "type": "public-key", "alg": -8 }],
              "authenticatorSelection": { "userVerification": "preferred" }
            }
        """.trimIndent()

        val result = coordinator.createPasskey(webAuthnCreateJson, "https://login.example.com")
        assertTrue(result is PasskeyProviderResult.Success)
        assertEquals(1, bridge.createPasskeyCallCount)

        val output = (result as PasskeyProviderResult.Success).value
        val parsed = PasswowldJson.parseToJsonElement(output.registrationResponseJson).jsonObject
        assertEquals("bmV3LWNyZWQtaWQ", parsed["id"]?.jsonPrimitive?.contentOrNull)
        assertEquals("public-key", parsed["type"]?.jsonPrimitive?.contentOrNull)
        val response = parsed["response"]!!.jsonObject
        assertEquals("Y2xpZW50LWRhdGE", response["clientDataJSON"]?.jsonPrimitive?.contentOrNull)
        assertEquals("YXR0ZXN0YXRpb24", response["attestationObject"]?.jsonPrimitive?.contentOrNull)
        assertEquals("YXV0aC1kYXRh", response["authenticatorData"]?.jsonPrimitive?.contentOrNull)
        assertEquals("c3BraS1rZXk", response["publicKey"]?.jsonPrimitive?.contentOrNull)
        assertEquals(-8, response["publicKeyAlgorithm"]?.jsonPrimitive?.int)
    }

    @Test
    fun signAssertionDelegatesToCoreBridgeAndRejectsRpIdMismatchOrLockedVault() {
        val bridge = FakePasswowldCoreBridge()
        bridge.forceUnlocked(true)
        bridge.signPasskeyAssertionHandler = { passkeyJson, reqJson ->
            val pk = PasswowldJson.decodeFromString<PasskeyCredential>(passkeyJson)
            val req = PasswowldJson.decodeFromString<PasskeyAssertionRequest>(reqJson)
            assertEquals("cred-1", pk.credentialId)
            assertEquals("example.com", req.rpId)
            assertEquals("https://app.example.com", req.origin)

            PasswowldJson.encodeToString(
                PasskeyAssertionResult(
                    credentialIdB64url = pk.credentialId,
                    clientDataJsonB64url = "YXNzZXJ0LWNsaWVudC1kYXRh",
                    authenticatorDataB64url = "YXNzZXJ0LWF1dGgtZGF0YQ",
                    signatureB64url = "c2lnbmF0dXJlLWJ5dGVz",
                    userHandleB64url = pk.userHandle,
                    newSignCount = pk.signCount + 1,
                ),
            )
        }

        val items = listOf(
            makeLoginItem("item-1", "Example", listOf(makePasskey("cred-1", "example.com"))),
        )
        val requestJson = """
            {
              "rpId": "example.com",
              "challenge": "YXNzZXJ0LWNoYWxsZW5nZQ==",
              "allowCredentials": [{ "type": "public-key", "id": "cred-1" }]
            }
        """.trimIndent()

        val coordinator = PasskeyProviderCoordinator(bridge)
        val success = coordinator.signAssertion(items, requestJson, "https://app.example.com")
        assertTrue(success is PasskeyProviderResult.Success)
        assertEquals(1, bridge.signPasskeyAssertionCallCount)

        val authOut = (success as PasskeyProviderResult.Success).value
        assertEquals("item-1", authOut.matchedItemId)
        assertEquals(1L, authOut.assertion.newSignCount)
        val parsed = PasswowldJson.parseToJsonElement(authOut.authenticationResponseJson).jsonObject
        assertEquals("cred-1", parsed["id"]?.jsonPrimitive?.contentOrNull)
        assertEquals(
            "c2lnbmF0dXJlLWJ5dGVz",
            parsed["response"]?.jsonObject?.get("signature")?.jsonPrimitive?.contentOrNull,
        )

        // RP ID mismatch rejected before calling bridge
        val mismatch = coordinator.signAssertion(items, requestJson, "https://evil.example.net")
        assertTrue(mismatch is PasskeyProviderResult.RpIdMismatch)
        assertEquals(1, bridge.signPasskeyAssertionCallCount)

        // Locked vault rejected before calling bridge
        bridge.forceUnlocked(false)
        val locked = coordinator.signAssertion(items, requestJson, "https://app.example.com")
        assertTrue(locked is PasskeyProviderResult.Locked)
        assertEquals(1, bridge.signPasskeyAssertionCallCount)
    }
}
