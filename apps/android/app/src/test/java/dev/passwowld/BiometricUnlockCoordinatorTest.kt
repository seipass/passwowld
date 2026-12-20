package dev.passwowld

import dev.passwowld.security.BiometricActionResult
import dev.passwowld.security.BiometricCiphertext
import dev.passwowld.security.BiometricUnlockCoordinator
import dev.passwowld.security.BiometricUnlockState
import dev.passwowld.security.InMemoryBiometricEnvelopeStore
import dev.passwowld.security.KeystoreCipherProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import javax.crypto.Cipher

class BiometricUnlockCoordinatorTest {

    private class FakeKeystoreCipherProvider(var failDecrypt: Boolean = false) : KeystoreCipherProvider {
        var deleteKeyCalls = 0

        override fun encrypt(plaintext: ByteArray, cipher: Cipher): BiometricCiphertext {
            // Simple reversible XOR purely for JVM test plumbing.
            val xored = ByteArray(plaintext.size) { i -> (plaintext[i].toInt() xor 0x5A).toByte() }
            return BiometricCiphertext(
                ivB64 = BiometricUnlockCoordinator.toBase64(byteArrayOf(1, 2, 3, 4)),
                ciphertextB64 = BiometricUnlockCoordinator.toBase64(xored),
            )
        }

        override fun decrypt(ciphertext: BiometricCiphertext, cipher: Cipher): ByteArray {
            if (failDecrypt) throw SecurityException("Key invalidated")
            val raw = BiometricUnlockCoordinator.fromBase64(ciphertext.ciphertextB64)
            return ByteArray(raw.size) { i -> (raw[i].toInt() xor 0x5A).toByte() }
        }

        override fun deleteKey() {
            deleteKeyCalls += 1
        }
    }

    private fun dummyCipher(): Cipher = Cipher.getInstance("AES/GCM/NoPadding")

    @Test
    fun enrollLockAndUnlockFlowWorksWithoutStoringPlaintext() {
        val bridge = FakePasswowldCoreBridge()
        val store = InMemoryBiometricEnvelopeStore()
        val cipherProvider = FakeKeystoreCipherProvider()
        val coordinator = BiometricUnlockCoordinator(bridge, store, cipherProvider)

        bridge.forceUnlocked(true)
        val enroll = coordinator.enrollWithAuthenticatedCipher("246810", dummyCipher())
        assertTrue(enroll is BiometricActionResult.Success)
        assertTrue(coordinator.isBiometricEnrolled)

        val sealed = store.load()!!
        assertFalse(sealed.ciphertextB64.contains("246810"))

        coordinator.lock()
        assertFalse(bridge.isUnlocked())
        assertEquals(BiometricUnlockState.Locked, coordinator.state.value)

        val unlock = coordinator.unlockWithAuthenticatedCipher(dummyCipher())
        assertTrue(unlock is BiometricActionResult.Success)
        assertTrue(bridge.isUnlocked())
        assertEquals(BiometricUnlockState.Unlocked, coordinator.state.value)
    }

    @Test
    fun fiveFailedAttemptsWipeEnvelopeAndDeleteKeystoreKey() {
        val bridge = FakePasswowldCoreBridge()
        val store = InMemoryBiometricEnvelopeStore()
        val cipherProvider = FakeKeystoreCipherProvider(failDecrypt = true)
        val coordinator = BiometricUnlockCoordinator(bridge, store, cipherProvider, maxFailedAttempts = 5)

        bridge.forceUnlocked(true)
        coordinator.enrollWithAuthenticatedCipher("135790", dummyCipher())
        coordinator.lock()

        for (attempt in 1..4) {
            val result = coordinator.unlockWithAuthenticatedCipher(dummyCipher())
            assertTrue(result is BiometricActionResult.Error)
            assertEquals(5 - attempt, (result as BiometricActionResult.Error).remainingAttempts)
            assertEquals(BiometricUnlockState.FailedAttempt(5 - attempt), coordinator.state.value)
            assertTrue(coordinator.isBiometricEnrolled)
        }

        val fifth = coordinator.unlockWithAuthenticatedCipher(dummyCipher())
        assertEquals(BiometricActionResult.Wiped, fifth)
        assertEquals(BiometricUnlockState.WipedRequiresPassword, coordinator.state.value)
        assertNull(store.load())
        assertEquals(1, cipherProvider.deleteKeyCalls)
        assertFalse(bridge.isUnlocked())
    }

    @Test
    fun recordBiometricFailureRespectsAttemptLimitAndWipes() {
        val bridge = FakePasswowldCoreBridge()
        val store = InMemoryBiometricEnvelopeStore()
        val cipherProvider = FakeKeystoreCipherProvider()
        val coordinator = BiometricUnlockCoordinator(bridge, store, cipherProvider, maxFailedAttempts = 5)

        bridge.forceUnlocked(true)
        coordinator.enrollWithAuthenticatedCipher("9999", dummyCipher())
        coordinator.lock()

        repeat(4) { coordinator.recordBiometricFailure() }
        val finalResult = coordinator.recordBiometricFailure()
        assertEquals(BiometricActionResult.Wiped, finalResult)
        assertFalse(coordinator.isBiometricEnrolled)
    }
}
