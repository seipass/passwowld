package dev.passwowld.security

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import dev.passwowld.R
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Hardware-backed Android Keystore AES-256-GCM manager wired to
 * `androidx.biometric.BiometricPrompt` with `CryptoObject`.
 *
 * The key requires `BIOMETRIC_STRONG` authentication on every use and is
 * invalidated automatically if the user enrolls a new biometric template.
 */
class BiometricKeystoreManager(
    private val keyAlias: String = DEFAULT_KEY_ALIAS,
) : KeystoreCipherProvider {

    private fun keyStore(): KeyStore =
        KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    fun isBiometricAvailable(context: Context): Boolean {
        val manager = BiometricManager.from(context)
        return manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
            BiometricManager.BIOMETRIC_SUCCESS
    }

    private fun getOrCreateKey(): SecretKey {
        val ks = keyStore()
        val existing = ks.getKey(keyAlias, null)
        if (existing is SecretKey) return existing

        val specBuilder = KeyGenParameterSpec.Builder(
            keyAlias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            specBuilder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        } else {
            @Suppress("DEPRECATION")
            specBuilder.setUserAuthenticationValidityDurationSeconds(-1)
        }

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        generator.init(specBuilder.build())
        return generator.generateKey()
    }

    fun createEncryptCipher(): Cipher {
        val key = getOrCreateKey()
        return Cipher.getInstance(TRANSFORMATION).apply {
            init(Cipher.ENCRYPT_MODE, key)
        }
    }

    fun createDecryptCipher(ivB64: String): Cipher {
        val key = getOrCreateKey()
        val iv = BiometricUnlockCoordinator.fromBase64(ivB64)
        return Cipher.getInstance(TRANSFORMATION).apply {
            init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
        }
    }

    override fun encrypt(plaintext: ByteArray, cipher: Cipher): BiometricCiphertext {
        val iv = cipher.iv
        val ct = cipher.doFinal(plaintext)
        return BiometricCiphertext(
            ivB64 = BiometricUnlockCoordinator.toBase64(iv),
            ciphertextB64 = BiometricUnlockCoordinator.toBase64(ct),
        )
    }

    override fun decrypt(ciphertext: BiometricCiphertext, cipher: Cipher): ByteArray {
        val raw = BiometricUnlockCoordinator.fromBase64(ciphertext.ciphertextB64)
        return cipher.doFinal(raw)
    }

    override fun deleteKey() {
        val ks = keyStore()
        if (ks.containsAlias(keyAlias)) {
            ks.deleteEntry(keyAlias)
        }
    }

    fun showBiometricPrompt(
        activity: FragmentActivity,
        cipher: Cipher,
        onSuccess: (Cipher) -> Unit,
        onFailure: () -> Unit,
        onError: (String) -> Unit,
    ) {
        val executor = ContextCompat.getMainExecutor(activity)
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                val authenticatedCipher = result.cryptoObject?.cipher
                if (authenticatedCipher != null) {
                    onSuccess(authenticatedCipher)
                } else {
                    onError("Missing authenticated cipher from BiometricPrompt")
                }
            }

            override fun onAuthenticationFailed() {
                onFailure()
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                onError(errString.toString())
            }
        }

        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle(activity.getString(R.string.biometric_prompt_title))
            .setSubtitle(activity.getString(R.string.biometric_prompt_subtitle))
            .setNegativeButtonText(activity.getString(R.string.biometric_prompt_negative))
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()

        BiometricPrompt(activity, executor, callback)
            .authenticate(promptInfo, BiometricPrompt.CryptoObject(cipher))
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val DEFAULT_KEY_ALIAS = "passwowld_biometric_quick_unlock_v1"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_TAG_BITS = 128
    }
}

/**
 * Persists only Keystore-encrypted ciphertext (`iv` + `ciphertext`) in private
 * app preferences — zero plaintext secrets ever touch disk.
 */
class SharedPrefsBiometricEnvelopeStore(context: Context) : BiometricEnvelopeStore {
    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    override fun save(ciphertext: BiometricCiphertext) {
        prefs.edit()
            .putString(KEY_IV, ciphertext.ivB64)
            .putString(KEY_CT, ciphertext.ciphertextB64)
            .apply()
    }

    override fun load(): BiometricCiphertext? {
        val iv = prefs.getString(KEY_IV, null) ?: return null
        val ct = prefs.getString(KEY_CT, null) ?: return null
        return BiometricCiphertext(ivB64 = iv, ciphertextB64 = ct)
    }

    override fun clear() {
        prefs.edit().clear().apply()
    }

    companion object {
        private const val PREFS_NAME = "passwowld_biometric_envelope"
        private const val KEY_IV = "iv_b64"
        private const val KEY_CT = "ct_b64"
    }
}
