package com.muse.vault.core.offline

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.UserNotAuthenticatedException
import androidx.annotation.RequiresApi
import com.muse.vault.core.AuthCrypto
import com.muse.vault.core.AuthFailureKind
import com.muse.vault.core.KeystoreAuthPolicy
import com.muse.vault.core.zk.ZkBase64Url
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.UnrecoverableKeyException
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** 离线硬件封装的失败分类（独立于应用锁 AuthCrypto 的挑战分类）。 */
enum class OfflineWrapFailureKind {
    /** 需要解封但 AndroidKeyStore 中不存在该别名（被清除/从未启用）；绝不隐式新建密钥重试。 */
    KEY_MISSING,
    KEY_INVALIDATED,
    KEY_UNRECOVERABLE,
    USER_NOT_AUTHENTICATED,
    /** 已存在密钥但 GCM 标签校验失败（封装来自别的密钥/已损坏/被篡改）。 */
    AUTH_TAG_MISMATCH,
    /** 持久化的封装本身无法解码/长度非法：重试无法修复，只能清理后回退用户密钥。 */
    WRAP_MALFORMED,
    CIPHER_MISMATCH,
    CRYPTO_ERROR,
}

sealed interface OfflineKeyResult {
    data class Wrapped(val ivB64: String, val ciphertextB64: String) : OfflineKeyResult
    data class Unwrapped(val vaultKey: ByteArray) : OfflineKeyResult
    data class Failure(val kind: OfflineWrapFailureKind, val retryable: Boolean, val message: String) : OfflineKeyResult
}

/** beginUnwrap 的结果：只有 Ready 才可以把 cipher 交给 BiometricPrompt(CryptoObject)。 */
sealed interface OfflineUnwrapStart {
    data class Ready(val cipher: Cipher) : OfflineUnwrapStart
    data class Failure(val kind: OfflineWrapFailureKind, val message: String) : OfflineUnwrapStart
}

/**
 * 离线硬件封装失败处置策略（纯 JVM 可测）：
 * - 仅不可重试的永久失败（KEY_MISSING / KEY_INVALIDATED / KEY_UNRECOVERABLE / AUTH_TAG_MISMATCH /
 *   WRAP_MALFORMED）清除 SecureStore 中的封装、删除 Keystore 别名并回退用户密钥；
 * - USER_NOT_AUTHENTICATED（认证未完成/锁库）、CIPHER_MISMATCH（结果 Cipher 过旧或实例不同）、
 *   CRYPTO_ERROR（临时加密错误/回调时已锁定）保留原封装与别名，可重试且绝不标记新封装成功。
 */
object OfflineWrapPolicy {
    fun shouldClearStoredWrap(kind: OfflineWrapFailureKind): Boolean = !isRetryable(kind)

    fun shouldDeleteAlias(kind: OfflineWrapFailureKind): Boolean = shouldClearStoredWrap(kind)

    fun isRetryable(kind: OfflineWrapFailureKind): Boolean = when (kind) {
        OfflineWrapFailureKind.USER_NOT_AUTHENTICATED,
        OfflineWrapFailureKind.CIPHER_MISMATCH,
        OfflineWrapFailureKind.CRYPTO_ERROR -> true

        OfflineWrapFailureKind.KEY_MISSING,
        OfflineWrapFailureKind.KEY_INVALIDATED,
        OfflineWrapFailureKind.KEY_UNRECOVERABLE,
        OfflineWrapFailureKind.AUTH_TAG_MISMATCH,
        OfflineWrapFailureKind.WRAP_MALFORMED -> false
    }

    fun messageFor(kind: OfflineWrapFailureKind): String = when (kind) {
        OfflineWrapFailureKind.KEY_MISSING -> "本机硬件封装密钥已不存在，已清除失效的离线封装；请输入用户密钥解锁"
        OfflineWrapFailureKind.KEY_INVALIDATED -> "本机安全密钥已永久失效（可能因锁屏/生物识别信息变更），已清除硬件封装；请输入用户密钥解锁"
        OfflineWrapFailureKind.KEY_UNRECOVERABLE -> "本机安全密钥无法恢复，已清除硬件封装；请输入用户密钥解锁"
        OfflineWrapFailureKind.USER_NOT_AUTHENTICATED -> "本次系统认证未完成，请重新验证或改用用户密钥解锁"
        OfflineWrapFailureKind.AUTH_TAG_MISMATCH -> "离线硬件封装校验失败（密钥不匹配或数据损坏），已清除失效封装；请输入用户密钥解锁"
        OfflineWrapFailureKind.WRAP_MALFORMED -> "本机保存的硬件封装格式已损坏，已清除失效封装；请输入用户密钥解锁"
        OfflineWrapFailureKind.CIPHER_MISMATCH -> "身份验证结果校验失败，请重新验证或改用用户密钥解锁"
        OfflineWrapFailureKind.CRYPTO_ERROR -> "本机硬件封装暂时失败，已保留原有封装；请重试或改用用户密钥解锁"
    }

    fun failure(kind: OfflineWrapFailureKind): OfflineKeyResult.Failure =
        OfflineKeyResult.Failure(kind, isRetryable(kind), messageFor(kind))

    fun fromAuthFailure(kind: AuthFailureKind): OfflineWrapFailureKind = when (kind) {
        AuthFailureKind.KEY_INVALIDATED -> OfflineWrapFailureKind.KEY_INVALIDATED
        AuthFailureKind.KEY_UNRECOVERABLE -> OfflineWrapFailureKind.KEY_UNRECOVERABLE
        AuthFailureKind.USER_NOT_AUTHENTICATED -> OfflineWrapFailureKind.USER_NOT_AUTHENTICATED
        AuthFailureKind.CIPHER_MISMATCH -> OfflineWrapFailureKind.CIPHER_MISMATCH
        AuthFailureKind.CRYPTO_ERROR, AuthFailureKind.ALREADY_USED -> OfflineWrapFailureKind.CRYPTO_ERROR
    }
}

/**
 * 离线只读模式第二把钥匙：独立 AndroidKeyStore 密钥包装 VaultKey。
 *
 * - base alias = [BASE_ALIAS]，实际别名经 [KeystoreAuthPolicy.aliasFor] 派生（API 30+ `_v2`，API 26-29 base）；
 * - AES-256-GCM、不可导出、setUserAuthenticationRequired(true)、auth-per-use（timeout=0）；
 * - 包装（启用离线包时）可显式创建密钥；解封（离线/重锁解锁）只加载**已存在**的密钥，缺失时返回 KEY_MISSING，
 *   绝不隐式重建一个必然 AEADBadTag 的新密钥；缺失/失效/GCM 失败统一由调用方清封装、SecureStore 与别名；
 * - 封装结果（iv + ciphertext）只存 SecureStore；明文 VaultKey 不落盘；临时副本在 finally 中清零。
 * - 真机 AndroidKeyStore/BiometricPrompt 路径 JVM 单测无法覆盖，纯策略由 OfflineWrapPolicyTest 覆盖。
 */
object OfflineKeyWrap {
    const val BASE_ALIAS = "av_offline_vaultkey_wrap_v1"
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val GCM_TAG_BITS = 128
    private const val GCM_TAG_BYTES = 16
    private const val IV_BYTES = 12
    private const val VAULT_KEY_BYTES = 32

    /** 是否具备可展示绑定 CryptoObject 的系统认证（与 AuthCrypto 的允许认证器集合一致）。 */
    fun isAvailable(context: Context): Boolean = AuthCrypto.isCryptoPromptAvailable(context)

    private fun aad(baseUrl: String): ByteArray =
        "AccountVault|offline-vault-key-wrap|v1|$baseUrl".toByteArray(Charsets.UTF_8)

    private fun effectiveAlias(): String = KeystoreAuthPolicy.aliasFor(BASE_ALIAS, Build.VERSION.SDK_INT)

    /** 删除本用途的实际别名；API 30+ 同时清理旧 base 别名。返回校验后的“别名均已不存在”。 */
    fun deleteAlias(): Boolean {
        val sdk = Build.VERSION.SDK_INT
        runCatching { deleteSingle(KeystoreAuthPolicy.aliasFor(BASE_ALIAS, sdk)) }
        if (KeystoreAuthPolicy.shouldRemoveLegacyAlias(sdk)) runCatching { deleteSingle(BASE_ALIAS) }
        return aliasAbsent(KeystoreAuthPolicy.aliasFor(BASE_ALIAS, sdk)) &&
            (!KeystoreAuthPolicy.shouldRemoveLegacyAlias(sdk) || aliasAbsent(BASE_ALIAS))
    }

    /** 启用/更新离线包时使用：可创建认证绑定密钥（auth-per-use）。 */
    fun beginWrap(baseUrl: String): Cipher {
        val key = loadOrCreateKey()
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        return cipher
    }

    /** 系统认证成功回调中调用：校验同一个 Cipher 实例并加密 VaultKey；输入数组在 finally 中清零。 */
    fun finishWrap(resultCipher: Cipher?, expectedCipher: Cipher, baseUrl: String, vaultKey: ByteArray): OfflineKeyResult {
        return try {
            if (resultCipher !== expectedCipher) {
                OfflineWrapPolicy.failure(OfflineWrapFailureKind.CIPHER_MISMATCH)
            } else {
                expectedCipher.updateAAD(aad(baseUrl))
                val ciphertext = expectedCipher.doFinal(vaultKey)
                val iv = expectedCipher.iv
                if (ciphertext.size == VAULT_KEY_BYTES + GCM_TAG_BYTES && iv != null && iv.size == IV_BYTES) {
                    OfflineKeyResult.Wrapped(ZkBase64Url.encode(iv), ZkBase64Url.encode(ciphertext))
                } else {
                    OfflineWrapPolicy.failure(OfflineWrapFailureKind.CRYPTO_ERROR)
                }
            }
        } catch (e: Exception) {
            val kind = classify(e)
            if (OfflineWrapPolicy.shouldDeleteAlias(kind)) runCatching { deleteAlias() }
            OfflineWrapPolicy.failure(kind)
        } finally {
            vaultKey.fill(0)
        }
    }

    /**
     * 离线/重锁解锁时使用：只加载**已存在**的认证绑定密钥并初始化为 DECRYPT_MODE + AAD。
     * 别名缺失返回 KEY_MISSING（不新建）；密钥不可恢复/已失效返回对应失败并删除别名；格式错误返回 CRYPTO_ERROR。
     */
    fun beginUnwrap(baseUrl: String, ivB64: String, ciphertextB64: String): OfflineUnwrapStart {
        val iv: ByteArray
        val ciphertext: ByteArray
        try {
            iv = ZkBase64Url.decode(ivB64)
            ciphertext = ZkBase64Url.decode(ciphertextB64)
        } catch (_: Exception) {
            return OfflineUnwrapStart.Failure(OfflineWrapFailureKind.WRAP_MALFORMED, OfflineWrapPolicy.messageFor(OfflineWrapFailureKind.WRAP_MALFORMED))
        }
        if (iv.size != IV_BYTES || ciphertext.size != VAULT_KEY_BYTES + GCM_TAG_BYTES) {
            return OfflineUnwrapStart.Failure(OfflineWrapFailureKind.WRAP_MALFORMED, OfflineWrapPolicy.messageFor(OfflineWrapFailureKind.WRAP_MALFORMED))
        }
        val key: SecretKey? = try {
            loadExistingKey()
        } catch (e: KeyPermanentlyInvalidatedException) {
            runCatching { deleteAlias() }
            return OfflineUnwrapStart.Failure(OfflineWrapFailureKind.KEY_INVALIDATED, OfflineWrapPolicy.messageFor(OfflineWrapFailureKind.KEY_INVALIDATED))
        } catch (e: UnrecoverableKeyException) {
            runCatching { deleteAlias() }
            return OfflineUnwrapStart.Failure(OfflineWrapFailureKind.KEY_UNRECOVERABLE, OfflineWrapPolicy.messageFor(OfflineWrapFailureKind.KEY_UNRECOVERABLE))
        } catch (_: Exception) {
            return OfflineUnwrapStart.Failure(OfflineWrapFailureKind.CRYPTO_ERROR, OfflineWrapPolicy.messageFor(OfflineWrapFailureKind.CRYPTO_ERROR))
        }
        if (key == null) {
            // 关键：不新建密钥。缺失别名时直接报告 KEY_MISSING，由调用方清 SecureStore 封装并回退用户密钥。
            return OfflineUnwrapStart.Failure(OfflineWrapFailureKind.KEY_MISSING, OfflineWrapPolicy.messageFor(OfflineWrapFailureKind.KEY_MISSING))
        }
        return try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
            cipher.updateAAD(aad(baseUrl))
            OfflineUnwrapStart.Ready(cipher)
        } catch (e: Exception) {
            val kind = classify(e)
            if (OfflineWrapPolicy.shouldDeleteAlias(kind)) runCatching { deleteAlias() }
            OfflineUnwrapStart.Failure(kind, OfflineWrapPolicy.messageFor(kind))
        }
    }

    /** 系统认证成功回调中调用：校验同一个 Cipher 实例并解出 VaultKey（32 字节）。失败分类决定是否清封装。 */
    fun finishUnwrap(resultCipher: Cipher?, expectedCipher: Cipher, ciphertextB64: String): OfflineKeyResult {
        return try {
            if (resultCipher !== expectedCipher) {
                OfflineWrapPolicy.failure(OfflineWrapFailureKind.CIPHER_MISMATCH)
            } else {
                val ciphertext = ZkBase64Url.decode(ciphertextB64)
                val plain = expectedCipher.doFinal(ciphertext)
                if (plain.size == VAULT_KEY_BYTES) {
                    OfflineKeyResult.Unwrapped(plain)
                } else {
                    plain.fill(0)
                    // 保留原封装/别名（可能是临时异常）；不把本次结果标为成功，由调用方保留旧封装并回退。
                    OfflineWrapPolicy.failure(OfflineWrapFailureKind.CRYPTO_ERROR)
                }
            }
        } catch (e: Exception) {
            val kind = classify(e)
            if (OfflineWrapPolicy.shouldDeleteAlias(kind)) runCatching { deleteAlias() }
            OfflineWrapPolicy.failure(kind)
        }
    }

    private fun classify(e: Exception): OfflineWrapFailureKind = when (e) {
        is KeyPermanentlyInvalidatedException -> OfflineWrapFailureKind.KEY_INVALIDATED
        is UnrecoverableKeyException -> OfflineWrapFailureKind.KEY_UNRECOVERABLE
        is UserNotAuthenticatedException -> OfflineWrapFailureKind.USER_NOT_AUTHENTICATED
        is AEADBadTagException -> OfflineWrapFailureKind.AUTH_TAG_MISMATCH
        is GeneralSecurityException, is IllegalStateException, is IllegalArgumentException -> OfflineWrapFailureKind.CRYPTO_ERROR
        else -> OfflineWrapFailureKind.CRYPTO_ERROR
    }

    /** 只读取已存在密钥；别名缺失返回 null，不创建、不删除。 */
    private fun loadExistingKey(): SecretKey? {
        val alias = effectiveAlias()
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (!keyStore.containsAlias(alias)) return null
        val existing = keyStore.getKey(alias, null)
        return existing as? SecretKey
    }

    /** 仅 beginWrap 显式使用：可创建认证绑定密钥；API30+ 清理旧 base 别名。 */
    private fun loadOrCreateKey(): SecretKey {
        val sdk = Build.VERSION.SDK_INT
        val alias = KeystoreAuthPolicy.aliasFor(BASE_ALIAS, sdk)
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (KeystoreAuthPolicy.shouldRemoveLegacyAlias(sdk)) {
            runCatching { if (keyStore.containsAlias(BASE_ALIAS)) keyStore.deleteEntry(BASE_ALIAS) }
        }
        val existing = keyStore.getKey(alias, null)
        if (existing is SecretKey) return existing
        if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setUserAuthenticationRequired(true)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            requireAuthPerUse(builder)
        } else {
            builder.setUserAuthenticationValidityDurationSeconds(-1)
        }
        generator.init(builder.build())
        return generator.generateKey()
    }

    @RequiresApi(Build.VERSION_CODES.R)
    private fun requireAuthPerUse(builder: KeyGenParameterSpec.Builder) {
        builder.setUserAuthenticationParameters(
            0,
            KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL,
        )
    }

    private fun deleteSingle(alias: String) {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
    }

    private fun aliasAbsent(alias: String): Boolean = try {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        !keyStore.containsAlias(alias)
    } catch (_: Exception) {
        false
    }
}
