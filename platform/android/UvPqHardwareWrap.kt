// UV-PQ SPEC §8 method 3, Android side: a non-exportable AES-256-GCM key in StrongBox (or, only when the
// caller explicitly allows it, the TEE) wraps the 32-byte DEK; the UV-PQ hybrid secret key never enters the
// Keystore. Status: SOURCE_READY, DEVICE_VERIFY_REQUIRED (not compiled in CI: needs the Android SDK).
// Research round 2026-12-09. Apache-2.0.
package com.unitedvaluta.pq.hw

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

class HardwareRefused(msg: String, cause: Throwable? = null) : Exception(msg, cause)

/** Platform bytes, identical to `uvpq::keys::hw_platform`. */
object HwPlatform { const val STRONGBOX: Int = 1; const val TEE: Int = 2 }

class UvPqHardwareWrap private constructor(val alias: String, val platform: Int) {
    companion object {
        private const val KS = "AndroidKeyStore"

        /**
         * Opens or creates the wrapping key. StrongBox is required unless [allowTee] is true; a TEE key is then
         * labelled platform 2, never silently as StrongBox. The real security level is read back from KeyInfo,
         * so a key that the device placed in software is refused (fail closed).
         */
        fun openOrCreate(alias: String, allowTee: Boolean = false, requireUserAuth: Boolean = false): UvPqHardwareWrap {
            val ks = KeyStore.getInstance(KS).apply { load(null) }
            val key = (ks.getKey(alias, null) as SecretKey?) ?: create(alias, allowTee, requireUserAuth)
            return UvPqHardwareWrap(alias, level(key))
        }

        private fun create(alias: String, allowTee: Boolean, requireUserAuth: Boolean): SecretKey {
            fun spec(strongBox: Boolean) = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .setUnlockedDeviceRequired(true)
                .setIsStrongBoxBacked(strongBox)
                .apply { if (requireUserAuth) setUserAuthenticationRequired(true).setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL) }
                .build()
            val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KS)
            return try {
                gen.init(spec(true)); gen.generateKey()
            } catch (e: StrongBoxUnavailableException) {
                if (!allowTee) throw HardwareRefused("StrongBox unavailable and TEE not allowed", e)
                gen.init(spec(false)); gen.generateKey()
            }
        }

        private fun level(key: SecretKey): Int {
            val info = SecretKeyFactory.getInstance(key.algorithm, KS).getKeySpec(key, KeyInfo::class.java) as KeyInfo
            if (Build.VERSION.SDK_INT >= 31) {
                return when (info.securityLevel) {
                    KeyProperties.SECURITY_LEVEL_STRONGBOX -> HwPlatform.STRONGBOX
                    KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> HwPlatform.TEE
                    else -> throw HardwareRefused("wrapping key is not hardware-backed")
                }
            }
            @Suppress("DEPRECATION")
            if (!info.isInsideSecureHardware) throw HardwareRefused("wrapping key is not hardware-backed")
            return HwPlatform.TEE // pre-31 cannot tell StrongBox from TEE; claim the weaker one
        }
    }

    private fun key(): SecretKey = KeyStore.getInstance(KS).apply { load(null) }.getKey(alias, null) as SecretKey?
        ?: throw HardwareRefused("wrapping key missing (device reset or key invalidated)")

    /** Output: iv (12) || AES-GCM(dek) with the core's aad. */
    fun wrap(dek: ByteArray, aad: ByteArray): ByteArray = try {
        require(dek.size == 32)
        val c = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key()); updateAAD(aad) }
        c.iv + c.doFinal(dek)
    } catch (e: HardwareRefused) { throw e } catch (e: Exception) { throw HardwareRefused("wrap failed", e) }

    fun unwrap(wrapped: ByteArray, aad: ByteArray): ByteArray = try {
        if (wrapped.size != 12 + 32 + 16) throw HardwareRefused("wrapped DEK size")
        val c = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, wrapped, 0, 12)); updateAAD(aad)
        }
        c.doFinal(wrapped, 12, wrapped.size - 12)
    } catch (e: HardwareRefused) { throw e } catch (e: Exception) { throw HardwareRefused("unwrap failed", e) }
}
