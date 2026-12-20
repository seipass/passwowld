package dev.passwowld.security

import dev.passwowld.core.PasswowldCoreBridge
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.Base64
import javax.crypto.Cipher

/** Persisted ciphertext produced by the hardware-backed biometric cipher. */
data class BiometricCiphertext(
    val ivB64: String,
    val ciphertextB64: String,
) {
    override fun toString(): String =
        "BiometricCiphertext(ivB64=[REDACTED], ciphertextB64=[REDACTED])"
}

/** Storage abstraction for the biometric-sealed Quick Unlock envelope. */
interface BiometricEnvelopeStore {
    fun save(ciphertext: BiometricCiphertext)
    fun load(): BiometricCiphertext?
    fun clear()
}

/** In-memory store for pure JVM unit tests. */
class InMemoryBiometricEnvelopeStore : BiometricEnvelopeStore {
    private var stored: BiometricCiphertext? = null
    override fun save(ciphertext: BiometricCiphertext) {
        stored = ciphertext
    }

    override fun load(): BiometricCiphertext? = stored
    override fun clear() {
        stored = null
    }
}

/** Minimal cipher hook so [BiometricUnlockCoordinator] is 100% JVM-testable. */
interface KeystoreCipherProvider {
    fun encrypt(plaintext: ByteArray, cipher: Cipher): BiometricCiphertext
    fun decrypt(ciphertext: BiometricCiphertext, cipher: Cipher): ByteArray
    fun deleteKey()
}

sealed class BiometricUnlockState {
    data object Locked : BiometricUnlockState()
    data object Unlocked : BiometricUnlockState()
    data class FailedAttempt(val remainingAttempts: Int) : BiometricUnlockState()
    data object WipedRequiresPassword : BiometricUnlockState()
}

sealed class BiometricActionResult {
    data object Success : BiometricActionResult()
    data class Error(val message: String, val remainingAttempts: Int) : BiometricActionResult()
    data object Wiped : BiometricActionResult()
}

/**
 * Pure-Kotlin state machine coordinating biometric Quick Unlock.
 *
 * Security invariants:
 * - Never persists Master Password or raw Account Key.
 * - Stores only a Keystore-encrypted copy of the Rust Core Quick Unlock secret
 *   (`pin\u0000<quick_pin_envelope_json>`), zeroizing transient byte arrays.
 * - Enforces a strict [maxFailedAttempts] (default 5) lockout that wipes the
 *   sealed envelope, deletes the Keystore key, and forces full Master Password login.
 */
class BiometricUnlockCoordinator(
    private val coreBridge: PasswowldCoreBridge,
    private val store: BiometricEnvelopeStore,
    private val cipherProvider: KeystoreCipherProvider,
    private val maxFailedAttempts: Int = DEFAULT_MAX_FAILED_ATTEMPTS,
) {
    private val _state = MutableStateFlow<BiometricUnlockState>(BiometricUnlockState.Locked)
    val state: StateFlow<BiometricUnlockState> = _state.asStateFlow()

    @Volatile
    private var failedAttempts: Int = 0

    val isBiometricEnrolled: Boolean
        get() = store.load() != null

    val currentFailedAttempts: Int
        get() = failedAttempts

    /**
     * Seals a Rust-Core Quick PIN envelope under an authenticated Keystore cipher.
     * Caller must ensure [coreBridge] is currently unlocked.
     */
    fun enrollWithAuthenticatedCipher(quickPin: String, cipher: Cipher): BiometricActionResult {
        if (!coreBridge.isUnlocked()) {
            return BiometricActionResult.Error("Vault must be unlocked to enroll biometrics", maxFailedAttempts)
        }
        val envelopeJson = coreBridge.createQuickPinEnvelope(quickPin)
        val payload = encodePayload(quickPin, envelopeJson)
        return try {
            val sealed = cipherProvider.encrypt(payload, cipher)
            store.save(sealed)
            failedAttempts = 0
            BiometricActionResult.Success
        } finally {
            payload.fill(0)
        }
    }

    /**
     * Unseals the Quick PIN envelope using the biometric-authenticated [cipher]
     * and delegates unlocking to [PasswowldCoreBridge.unlockWithQuickPin].
     */
    fun unlockWithAuthenticatedCipher(cipher: Cipher): BiometricActionResult {
        val sealed = store.load()
            ?: return recordFailure("Biometric unlock is not enrolled")
        val plaintext = try {
            cipherProvider.decrypt(sealed, cipher)
        } catch (ex: Exception) {
            return recordFailure("Biometric decryption failed")
        }
        return try {
            val (pin, envelopeJson) = decodePayload(plaintext)
                ?: return recordFailure("Stored biometric envelope is corrupted")
            coreBridge.unlockWithQuickPin(pin, envelopeJson)
            if (!coreBridge.isUnlocked()) {
                return recordFailure("Vault failed to unlock")
            }
            failedAttempts = 0
            _state.value = BiometricUnlockState.Unlocked
            BiometricActionResult.Success
        } catch (ex: Exception) {
            recordFailure("Unable to unlock vault with biometric credential")
        } finally {
            plaintext.fill(0)
        }
    }

    /** Records an external biometric verification failure (e.g. wrong fingerprint). */
    fun recordBiometricFailure(): BiometricActionResult =
        recordFailure("Biometric authentication failed")

    /** Locks the vault immediately and clears in-memory unlocked state. */
    fun lock() {
        coreBridge.lock()
        _state.value = BiometricUnlockState.Locked
    }

    /** Marks the vault unlocked after a successful Master Password or Quick PIN flow. */
    fun markUnlocked() {
        if (coreBridge.isUnlocked()) {
            failedAttempts = 0
            _state.value = BiometricUnlockState.Unlocked
        }
    }

    /** Deletes the sealed biometric envelope and hardware Keystore key. */
    fun disableAndWipe() {
        store.clear()
        runCatching { cipherProvider.deleteKey() }
        failedAttempts = 0
        coreBridge.lock()
        _state.value = BiometricUnlockState.WipedRequiresPassword
    }

    private fun recordFailure(message: String): BiometricActionResult {
        failedAttempts += 1
        val remaining = (maxFailedAttempts - failedAttempts).coerceAtLeast(0)
        if (remaining == 0) {
            disableAndWipe()
            return BiometricActionResult.Wiped
        }
        _state.value = BiometricUnlockState.FailedAttempt(remaining)
        return BiometricActionResult.Error(message, remaining)
    }

    companion object {
        const val DEFAULT_MAX_FAILED_ATTEMPTS = 5
        private const val DELIMITER: Byte = 0x00

        fun encodePayload(pin: String, envelopeJson: String): ByteArray {
            val pinBytes = pin.toByteArray(Charsets.UTF_8)
            val envBytes = envelopeJson.toByteArray(Charsets.UTF_8)
            val out = ByteArray(pinBytes.size + 1 + envBytes.size)
            System.arraycopy(pinBytes, 0, out, 0, pinBytes.size)
            out[pinBytes.size] = DELIMITER
            System.arraycopy(envBytes, 0, out, pinBytes.size + 1, envBytes.size)
            pinBytes.fill(0)
            envBytes.fill(0)
            return out
        }

        fun decodePayload(payload: ByteArray): Pair<String, String>? {
            val sep = payload.indexOf(DELIMITER)
            if (sep <= 0 || sep >= payload.lastIndex) return null
            val pin = String(payload, 0, sep, Charsets.UTF_8)
            val envelopeJson = String(payload, sep + 1, payload.size - sep - 1, Charsets.UTF_8)
            return pin to envelopeJson
        }

        fun toBase64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)
        fun fromBase64(encoded: String): ByteArray = Base64.getDecoder().decode(encoded)
    }
}
