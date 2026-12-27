package com.muse.vault.core

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import androidx.annotation.RequiresApi
import androidx.biometric.BiometricManager
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.SecureRandom
import java.security.UnrecoverableKeyException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/**
 * 需要 Keystore CryptoObject 授权的认证用途。
 * 每种用途使用独立密钥别名与独立 AAD 标签，应用锁的挑战不能用于网页登录审批，反之亦然。
 */
enum class AuthPurpose(internal val keyAlias: String, internal val aadLabel: String) {
    APP_UNLOCK("av_auth_app_unlock_v1", "app-unlock"),
    WEB_APPROVAL("av_auth_web_approval_v1", "web-approval"),
}

/**
 * 一次待完成的 Keystore 挑战。
 *
 * [cipher] 已用认证绑定密钥初始化为 AES-256-GCM 加密模式，必须原样交给
 * [androidx.biometric.BiometricPrompt.CryptoObject]；[nonce] 是本次尝试的随机挑战明文；
 * [aad] 把这次加密绑定到用途与业务上下文（应用锁或具体的网页登录二维码令牌）。
 *
 * 只有 [verifyAndFinish] 返回 true，才代表 Keystore 在用户认证之后真实完成了这次加密：
 * - 结果中的 Cipher 必须与 [cipher] 是同一个实例，缺失或被替换一律拒绝；
 * - doFinal 由 Keystore 在认证授权下执行，未认证时会抛 UserNotAuthenticatedException；
 * - GCM 标签校验与输出长度、IV 一致性再确认一次操作完整性。
 * 每个挑战只能完成一次；[destroy] 之后的迟到成功回调也不会再通过。
 */
class KeystoreAuthChallenge internal constructor(
    val purpose: AuthPurpose,
    val cipher: Cipher,
    private val nonce: ByteArray,
    private val aad: ByteArray,
    private val expectedIv: ByteArray,
) {
    private var finished = false
    private var destroyed = false

    @Synchronized
    fun verifyAndFinish(resultCipher: Cipher?): Boolean {
        if (finished || destroyed) return false
        finished = true
        return try {
            if (resultCipher !== cipher) {
                false
            } else {
                val iv = cipher.iv
                cipher.updateAAD(aad)
                val ciphertext = cipher.doFinal(nonce)
                ciphertext.size == nonce.size + AuthCrypto.GCM_TAG_BYTES &&
                    iv != null && iv.contentEquals(expectedIv)
            }
        } catch (e: GeneralSecurityException) {
            false
        } catch (e: IllegalStateException) {
            false
        } finally {
            wipe()
        }
    }

    /** 取消、超时、退到后台或改用其他验证方式时调用；使该挑战永久失效。 */
    @Synchronized
    fun destroy() {
        if (finished) return
        destroyed = true
        wipe()
    }

    private fun wipe() {
        nonce.fill(0)
        aad.fill(0)
    }
}

/**
 * Android Keystore 认证加密辅助。
 *
 * 密钥约束：
 * - 应用私有 AES-256-GCM 密钥，只存在于 AndroidKeyStore，不可导出；
 * - setUserAuthenticationRequired(true)，每次使用都必须先通过系统认证（auth-per-use）；
 * - API 30+ 使用 setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG | AUTH_DEVICE_CREDENTIAL)，
 *   允许强生物识别或设备锁屏凭据（PIN/图案/密码）授权 CryptoObject；
 * - API 26-29 使用 setUserAuthenticationValidityDurationSeconds(-1)（仅强生物识别可授权），
 *   这些版本的设备凭据不能绑定 CryptoObject，因此不提供设备凭据的加密授权路径。
 *
 * 任何初始化失败（例如生物识别信息变更导致密钥永久失效）都会删除旧别名并重试一次；
 * 仍然失败则把异常交给调用方，由调用方回退到管理员密码，而不是跳过验证。
 */
@Suppress("DEPRECATION")
object AuthCrypto {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val GCM_TAG_BITS = 128
    internal const val GCM_TAG_BYTES = GCM_TAG_BITS / 8
    private const val CHALLENGE_BYTES = 32
    private const val KEY_SIZE_BITS = 256

    private val secureRandom = SecureRandom()

    /**
     * 当前设备是否能展示绑定 CryptoObject 的系统认证提示。
     * API 30+：与密钥约束一致，允许强生物识别或设备凭据；API 26-29：仅强生物识别。
     */
    fun isCryptoPromptAvailable(context: Context): Boolean {
        val allowed = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            BiometricManager.Authenticators.BIOMETRIC_STRONG or
                BiometricManager.Authenticators.DEVICE_CREDENTIAL
        } else {
            BiometricManager.Authenticators.BIOMETRIC_STRONG
        }
        return BiometricManager.from(context).canAuthenticate(allowed) == BiometricManager.BIOMETRIC_SUCCESS
    }

    /**
     * 为 [purpose] 生成一次新挑战。绑定信息 [binding] 会进入 AAD，必须非空。
     * 调用方在主线程调用后立刻把 [KeystoreAuthChallenge.cipher] 放进 BiometricPrompt.CryptoObject；
     * 失败（抛出异常）时调用方必须走管理员密码回退。
     */
    fun beginChallenge(purpose: AuthPurpose, binding: String): KeystoreAuthChallenge {
        require(binding.isNotBlank()) { "认证绑定信息不能为空" }
        return try {
            createChallenge(purpose, binding)
        } catch (e: KeyPermanentlyInvalidatedException) {
            deleteKey(purpose)
            createChallenge(purpose, binding)
        } catch (e: UnrecoverableKeyException) {
            deleteKey(purpose)
            createChallenge(purpose, binding)
        }
    }

    private fun createChallenge(purpose: AuthPurpose, binding: String): KeystoreAuthChallenge {
        val key = loadOrCreateKey(purpose)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val expectedIv = cipher.iv ?: throw GeneralSecurityException("Keystore 未返回 GCM IV")
        val aad = "AccountVault|auth-crypto|v1|${purpose.aadLabel}|$binding".toByteArray(Charsets.UTF_8)
        val nonce = ByteArray(CHALLENGE_BYTES).also { secureRandom.nextBytes(it) }
        return KeystoreAuthChallenge(purpose, cipher, nonce, aad, expectedIv)
    }

    private fun loadOrCreateKey(purpose: AuthPurpose): SecretKey {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = keyStore.getKey(purpose.keyAlias, null)
        if (existing is SecretKey) return existing
        if (keyStore.containsAlias(purpose.keyAlias)) keyStore.deleteEntry(purpose.keyAlias)

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(
            purpose.keyAlias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setKeySize(KEY_SIZE_BITS)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setUserAuthenticationRequired(true)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            requireDeviceCredentialOrBiometric(builder)
        } else {
            builder.setUserAuthenticationValidityDurationSeconds(-1)
        }
        generator.init(builder.build())
        return generator.generateKey()
    }

    @RequiresApi(Build.VERSION_CODES.R)
    private fun requireDeviceCredentialOrBiometric(builder: KeyGenParameterSpec.Builder) {
        // timeout = 0 表示每次使用都要单独认证；允许强生物识别或设备凭据授权该次密码学操作。
        builder.setUserAuthenticationParameters(
            0,
            KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL,
        )
    }

    private fun deleteKey(purpose: AuthPurpose) {
        runCatching {
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (keyStore.containsAlias(purpose.keyAlias)) keyStore.deleteEntry(purpose.keyAlias)
        }
    }
}
