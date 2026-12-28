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
import java.security.InvalidKeyException
import java.security.KeyStore
import java.security.MessageDigest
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

    /** 首次建立或更新硬件封装（wrap）失败时的友好文案，区分“无既有封装”与“已有旧封装”。 */
    fun wrapMessageFor(kind: OfflineWrapFailureKind, hasExistingWrap: Boolean): String {
        if (hasExistingWrap) return messageFor(kind)
        return when (kind) {
            OfflineWrapFailureKind.KEY_MISSING -> "本机硬件封装密钥尚未就绪，请重试开启快捷生物识别"
            OfflineWrapFailureKind.KEY_INVALIDATED -> "本机安全密钥已失效（可能因锁屏或生物识别信息变更），已重置密钥，请重试开启快捷生物识别"
            OfflineWrapFailureKind.KEY_UNRECOVERABLE -> "本机安全密钥不可用，已重置密钥，请重试开启快捷生物识别"
            OfflineWrapFailureKind.USER_NOT_AUTHENTICATED -> "本次系统生物识别授权未完成，请重试开启快捷生物识别"
            OfflineWrapFailureKind.AUTH_TAG_MISMATCH -> "硬件封装校验失败，请重试开启快捷生物识别"
            OfflineWrapFailureKind.WRAP_MALFORMED -> "硬件封装数据格式异常，请重试开启快捷生物识别"
            OfflineWrapFailureKind.CIPHER_MISMATCH -> "身份验证结果校验失败，请重试开启快捷生物识别"
            OfflineWrapFailureKind.CRYPTO_ERROR -> "本机安全硬件封装暂时失败，请重试或在「安全设置」中再次开启"
        }
    }

    /**
     * 沿完整异常 cause 链归类硬件封装失败（纯 JVM 可测）：
     * AndroidKeyStore 的 Cipher.doFinal/updateAAD 常把底层 KeyStoreException（如 -26 Key user not authenticated、
     * -30 Verification failed、永久失效）包在 IllegalBlockSizeException / ProviderException 里。
     */
    fun classifyThrowable(
        throwable: Throwable,
        extraInspect: (Throwable) -> OfflineWrapFailureKind? = { null },
    ): OfflineWrapFailureKind {
        var current: Throwable? = throwable
        var depth = 0
        while (current != null && depth < 8) {
            extraInspect(current)?.let { return it }
            when (current) {
                is AEADBadTagException -> return OfflineWrapFailureKind.AUTH_TAG_MISMATCH
                is UnrecoverableKeyException -> return OfflineWrapFailureKind.KEY_UNRECOVERABLE
            }
            when (current.javaClass.name) {
                "android.security.keystore.KeyPermanentlyInvalidatedException" ->
                    return OfflineWrapFailureKind.KEY_INVALIDATED
                "android.security.keystore.UserNotAuthenticatedException" ->
                    return OfflineWrapFailureKind.USER_NOT_AUTHENTICATED
            }
            val msg = current.message?.lowercase().orEmpty()
            if (msg.isNotEmpty()) {
                when {
                    msg.contains("permanently invalidated") -> return OfflineWrapFailureKind.KEY_INVALIDATED
                    msg.contains("key user not authenticated") ||
                        msg.contains("user not authenticated") -> return OfflineWrapFailureKind.USER_NOT_AUTHENTICATED
                    msg.contains("signature/mac verification failed") ||
                        msg.contains("verification failed") -> return OfflineWrapFailureKind.AUTH_TAG_MISMATCH
                    msg.contains("key does not exist") ||
                        msg.contains("key not found") -> return OfflineWrapFailureKind.KEY_MISSING
                }
            }
            val next = current.cause
            if (next === current) break
            current = next
            depth++
        }
        return OfflineWrapFailureKind.CRYPTO_ERROR
    }

    fun fromAuthFailure(kind: AuthFailureKind): OfflineWrapFailureKind = when (kind) {
        AuthFailureKind.KEY_INVALIDATED -> OfflineWrapFailureKind.KEY_INVALIDATED
        AuthFailureKind.KEY_UNRECOVERABLE -> OfflineWrapFailureKind.KEY_UNRECOVERABLE
        AuthFailureKind.USER_NOT_AUTHENTICATED -> OfflineWrapFailureKind.USER_NOT_AUTHENTICATED
        AuthFailureKind.CIPHER_MISMATCH -> OfflineWrapFailureKind.CIPHER_MISMATCH
        AuthFailureKind.CRYPTO_ERROR, AuthFailureKind.ALREADY_USED -> OfflineWrapFailureKind.CRYPTO_ERROR
    }
}

/**
 * 硬件封装 v2 载荷编解码（纯 JVM 可测，零 Android 依赖）：
 * 把 `version(1) || SHA-256("AccountVault|offline-vault-key-wrap|v2|" + baseUrl)(32) || rawVaultKey(32)`
 * 作为 AES-256-GCM 认证明文做单次 `doFinal()` 加密，避免 auth-per-use Keystore 密钥在 `updateAAD` + `doFinal`
 * 两次跨进程 IPC 或 `beginUnwrap` 预喂 AAD 时触发 `KEY_USER_NOT_AUTHENTICATED` / `ProviderException`。
 * 仍保持 128-bit GCM 完整性认证与 `baseUrl` 常量时间域绑定；解封同时兼容既有 48 字节 v1 封装。
 */
object OfflineWrapPayloadCodec {
    const val FORMAT_V2: Byte = 0x02
    const val DOMAIN_HASH_BYTES = 32
    const val VAULT_KEY_BYTES = 32
    const val V2_PLAIN_BYTES = 1 + DOMAIN_HASH_BYTES + VAULT_KEY_BYTES
    const val GCM_TAG_BYTES = 16
    const val IV_BYTES = 12
    const val V1_CIPHERTEXT_BYTES = VAULT_KEY_BYTES + GCM_TAG_BYTES
    const val V2_CIPHERTEXT_BYTES = V2_PLAIN_BYTES + GCM_TAG_BYTES

    fun isValidWrapSizes(ivSize: Int, ciphertextSize: Int): Boolean =
        ivSize == IV_BYTES && (ciphertextSize == V2_CIPHERTEXT_BYTES || ciphertextSize == V1_CIPHERTEXT_BYTES)

    fun domainHashV2(baseUrl: String): ByteArray {
        val digest = MessageDigest.getInstance("SHA-256")
        digest.update("AccountVault|offline-vault-key-wrap|v2|$baseUrl".toByteArray(Charsets.UTF_8))
        return digest.digest()
    }

    fun encodeV2(baseUrl: String, vaultKey: ByteArray): ByteArray {
        require(vaultKey.size == VAULT_KEY_BYTES) { "VaultKey 长度必须为 32 字节" }
        val hash = domainHashV2(baseUrl)
        val out = ByteArray(V2_PLAIN_BYTES)
        try {
            out[0] = FORMAT_V2
            System.arraycopy(hash, 0, out, 1, DOMAIN_HASH_BYTES)
            System.arraycopy(vaultKey, 0, out, 1 + DOMAIN_HASH_BYTES, VAULT_KEY_BYTES)
            return out
        } finally {
            hash.fill(0)
        }
    }

    /** 校验版本号与 `baseUrl` 域哈希（常量时间比较）；不匹配返回 null。调用方须在 finally 中清零 [plain]。 */
    fun decodeV2(baseUrl: String, plain: ByteArray): ByteArray? {
        if (plain.size != V2_PLAIN_BYTES || plain[0] != FORMAT_V2) return null
        val actualHash = plain.copyOfRange(1, 1 + DOMAIN_HASH_BYTES)
        val expectedHash = domainHashV2(baseUrl)
        return try {
            if (!MessageDigest.isEqual(actualHash, expectedHash)) {
                null
            } else {
                plain.copyOfRange(1 + DOMAIN_HASH_BYTES, V2_PLAIN_BYTES)
            }
        } finally {
            actualHash.fill(0)
            expectedHash.fill(0)
        }
    }
}

/**
 * 硬件封装第二把钥匙：独立 AndroidKeyStore 密钥包装 VaultKey（供在线快捷生物解锁与离线生物解锁共用）。
 *
 * - base alias = [BASE_ALIAS]，实际别名经 [KeystoreAuthPolicy.aliasFor] 派生（API 30+ `_v2`，API 26-29 base）；
 * - AES-256-GCM、不可导出、setUserAuthenticationRequired(true)、auth-per-use（timeout=0）；
 * - 包装（开启快捷生物解锁/重新封装时）可显式创建密钥，无既有封装时先清残留旧别名再建新钥，
 *   并在加密前先读取 `cipher.iv`（防止部分提供方 `doFinal` 重置状态后 `iv` 为空），
 *   使用 v2 单次 `doFinal()` 载荷绑定 `baseUrl`（不调用 `updateAAD`，避开 auth-per-use 密钥跨 IPC 异常）；
 * - 解封（应用锁/门禁/离线生物解锁）只加载**已存在**的密钥，缺失时返回 KEY_MISSING，
 *   绝不隐式重建一个必然 AEADBadTag 的新密钥；绝不在认证前调用 `updateAAD`；
 *   同时兼容新 v2（81 字节密文）与旧 v1（48 字节密文，认证后补 `updateAAD`）；
 * - 封装结果（iv + ciphertext）只存 SecureStore；明文 VaultKey 不落盘；临时副本在 finally 中清零。
 */
object OfflineKeyWrap {
    const val BASE_ALIAS = "av_offline_vaultkey_wrap_v1"
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val GCM_TAG_BITS = 128
    private const val GCM_TAG_BYTES = OfflineWrapPayloadCodec.GCM_TAG_BYTES
    private const val IV_BYTES = OfflineWrapPayloadCodec.IV_BYTES
    private const val VAULT_KEY_BYTES = OfflineWrapPayloadCodec.VAULT_KEY_BYTES

    /** 是否具备可展示绑定 CryptoObject 的系统认证（与 AuthCrypto 的允许认证器集合一致）。 */
    fun isAvailable(context: Context): Boolean = AuthCrypto.isCryptoPromptAvailable(context)

    private fun legacyV1Aad(baseUrl: String): ByteArray =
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

    /**
     * 开启快捷生物解锁/重新封装时使用：可创建认证绑定密钥（auth-per-use）。
     * [recreateKey]=true 时先清理可能残留的失效旧别名再生成全新密钥（用于当前本机尚无有效封装时，
     * 避免残留的已失效/不兼容密钥在 `doFinal` 阶段报 `KEY_USER_NOT_AUTHENTICATED` / `CRYPTO_ERROR`）。
     * 已有密钥初始化遇失效/不可恢复/未认证异常时也会自动删除重建一次。
     */
    fun beginWrap(baseUrl: String, recreateKey: Boolean = false): Cipher {
        // baseUrl 在 finishWrap 阶段进入 v2 认证载荷；此处保留参数做非空校验。
        require(baseUrl.isNotBlank()) { "服务器地址不能为空" }
        if (recreateKey) {
            runCatching { deleteAlias() }
            return initEncryptCipher(loadOrCreateKey(forceCreate = true))
        }
        return try {
            initEncryptCipher(loadOrCreateKey(forceCreate = false))
        } catch (e: KeyPermanentlyInvalidatedException) {
            runCatching { deleteAlias() }
            initEncryptCipher(loadOrCreateKey(forceCreate = true))
        } catch (e: UnrecoverableKeyException) {
            runCatching { deleteAlias() }
            initEncryptCipher(loadOrCreateKey(forceCreate = true))
        } catch (e: UserNotAuthenticatedException) {
            runCatching { deleteAlias() }
            initEncryptCipher(loadOrCreateKey(forceCreate = true))
        } catch (e: InvalidKeyException) {
            runCatching { deleteAlias() }
            initEncryptCipher(loadOrCreateKey(forceCreate = true))
        }
    }

    private fun initEncryptCipher(key: SecretKey): Cipher {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        return cipher
    }

    /**
     * 系统认证成功回调中调用：校验同一个 Cipher 实例并以 v2 单次 `doFinal()` 加密 VaultKey；
     * 先在 `doFinal()` 前读取 IV（必要时再读后置 IV 兜底），避免部分厂商 Keystore 在 `doFinal()` 重置状态后返回空 IV；
     * 输入数组与临时载荷缓冲均在 finally 中清零。
     */
    fun finishWrap(resultCipher: Cipher?, expectedCipher: Cipher, baseUrl: String, vaultKey: ByteArray): OfflineKeyResult {
        var payload: ByteArray? = null
        return try {
            if (resultCipher !== expectedCipher) {
                OfflineWrapPolicy.failure(OfflineWrapFailureKind.CIPHER_MISMATCH)
            } else if (vaultKey.size != VAULT_KEY_BYTES || baseUrl.isBlank()) {
                OfflineWrapPolicy.failure(OfflineWrapFailureKind.CRYPTO_ERROR)
            } else {
                // 关键修复：AndroidKeyStore 在 Cipher.init(ENCRYPT_MODE, key) 时即已生成随机 12 字节 IV，
                // 必须在 doFinal() 之前先读取，防止部分实现在 doFinal() 重置内部状态后返回 null。
                val ivBefore = runCatching { expectedCipher.iv?.copyOf() }.getOrNull()
                payload = OfflineWrapPayloadCodec.encodeV2(baseUrl, vaultKey)
                val ciphertext = expectedCipher.doFinal(payload)
                val iv = ivBefore?.takeIf { it.size == IV_BYTES }
                    ?: runCatching { expectedCipher.iv?.copyOf() }.getOrNull()
                if (ciphertext.size == OfflineWrapPayloadCodec.V2_CIPHERTEXT_BYTES && iv != null && iv.size == IV_BYTES) {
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
            payload?.fill(0)
            vaultKey.fill(0)
        }
    }

    /**
     * 重锁/离线解锁时使用：只加载**已存在**的认证绑定密钥并初始化为 DECRYPT_MODE。
     * 注意：绝不在系统生物识别完成之前调用 `cipher.updateAAD()`（auth-per-use 密钥尚未拿到硬件授权令牌，
     * 预调用 `updateAAD` 会在 AndroidKeyStore2 中缓存 `KEY_USER_NOT_AUTHENTICATED` 并导致认证后 `doFinal()` 必败）。
     * 别名缺失返回 KEY_MISSING（不新建）；密钥不可恢复/已失效返回对应失败并删除别名；格式错误返回 WRAP_MALFORMED。
     */
    fun beginUnwrap(baseUrl: String, ivB64: String, ciphertextB64: String): OfflineUnwrapStart {
        if (baseUrl.isBlank()) {
            return OfflineUnwrapStart.Failure(
                OfflineWrapFailureKind.WRAP_MALFORMED,
                OfflineWrapPolicy.messageFor(OfflineWrapFailureKind.WRAP_MALFORMED),
            )
        }
        val iv: ByteArray
        val ciphertext: ByteArray
        try {
            iv = ZkBase64Url.decode(ivB64)
            ciphertext = ZkBase64Url.decode(ciphertextB64)
        } catch (_: Exception) {
            return OfflineUnwrapStart.Failure(OfflineWrapFailureKind.WRAP_MALFORMED, OfflineWrapPolicy.messageFor(OfflineWrapFailureKind.WRAP_MALFORMED))
        }
        if (!OfflineWrapPayloadCodec.isValidWrapSizes(iv.size, ciphertext.size)) {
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
        } catch (e: Exception) {
            val kind = classify(e)
            if (OfflineWrapPolicy.shouldDeleteAlias(kind)) runCatching { deleteAlias() }
            return OfflineUnwrapStart.Failure(kind, OfflineWrapPolicy.messageFor(kind))
        }
        if (key == null) {
            // 关键：不新建密钥。缺失别名时直接报告 KEY_MISSING，由调用方清 SecureStore 封装并回退用户密钥。
            return OfflineUnwrapStart.Failure(OfflineWrapFailureKind.KEY_MISSING, OfflineWrapPolicy.messageFor(OfflineWrapFailureKind.KEY_MISSING))
        }
        return try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
            OfflineUnwrapStart.Ready(cipher)
        } catch (e: Exception) {
            val kind = classify(e)
            if (OfflineWrapPolicy.shouldDeleteAlias(kind)) runCatching { deleteAlias() }
            OfflineUnwrapStart.Failure(kind, OfflineWrapPolicy.messageFor(kind))
        }
    }

    /**
     * 系统认证成功回调中调用：校验同一个 Cipher 实例并解出 VaultKey（32 字节）。
     * - v2 密文（81 字节）：单次 `doFinal()` 解密，再常量时间校验版本与 `baseUrl` 域哈希；
     * - v1 兼容密文（48 字节）：在认证成功后调用 `updateAAD(legacyV1Aad(baseUrl))` 再 `doFinal()`。
     * 失败分类决定是否清封装。
     */
    fun finishUnwrap(
        resultCipher: Cipher?,
        expectedCipher: Cipher,
        baseUrl: String,
        ciphertextB64: String,
    ): OfflineKeyResult {
        return try {
            if (resultCipher !== expectedCipher) {
                OfflineWrapPolicy.failure(OfflineWrapFailureKind.CIPHER_MISMATCH)
            } else {
                val ciphertext = try {
                    ZkBase64Url.decode(ciphertextB64)
                } catch (_: Exception) {
                    return OfflineWrapPolicy.failure(OfflineWrapFailureKind.WRAP_MALFORMED)
                }
                when (ciphertext.size) {
                    OfflineWrapPayloadCodec.V2_CIPHERTEXT_BYTES -> {
                        val plain = expectedCipher.doFinal(ciphertext)
                        val unwrapped = try {
                            OfflineWrapPayloadCodec.decodeV2(baseUrl, plain)
                        } finally {
                            plain.fill(0)
                        }
                        if (unwrapped != null && unwrapped.size == VAULT_KEY_BYTES) {
                            OfflineKeyResult.Unwrapped(unwrapped)
                        } else {
                            unwrapped?.fill(0)
                            runCatching { deleteAlias() }
                            OfflineWrapPolicy.failure(OfflineWrapFailureKind.AUTH_TAG_MISMATCH)
                        }
                    }
                    OfflineWrapPayloadCodec.V1_CIPHERTEXT_BYTES -> {
                        expectedCipher.updateAAD(legacyV1Aad(baseUrl))
                        val plain = expectedCipher.doFinal(ciphertext)
                        if (plain.size == VAULT_KEY_BYTES) {
                            OfflineKeyResult.Unwrapped(plain)
                        } else {
                            plain.fill(0)
                            OfflineWrapPolicy.failure(OfflineWrapFailureKind.CRYPTO_ERROR)
                        }
                    }
                    else -> OfflineWrapPolicy.failure(OfflineWrapFailureKind.WRAP_MALFORMED)
                }
            }
        } catch (e: Exception) {
            val kind = classify(e)
            if (OfflineWrapPolicy.shouldDeleteAlias(kind)) runCatching { deleteAlias() }
            OfflineWrapPolicy.failure(kind)
        }
    }

    private fun classify(e: Exception): OfflineWrapFailureKind =
        OfflineWrapPolicy.classifyThrowable(e) { current ->
            when {
                current is KeyPermanentlyInvalidatedException -> OfflineWrapFailureKind.KEY_INVALIDATED
                current is UserNotAuthenticatedException -> OfflineWrapFailureKind.USER_NOT_AUTHENTICATED
                Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU -> inspectAndroidKeyStoreException(current)
                else -> null
            }
        }

    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    private fun inspectAndroidKeyStoreException(t: Throwable): OfflineWrapFailureKind? {
        if (t !is android.security.KeyStoreException) return null
        if (t.requiresUserAuthentication()) return OfflineWrapFailureKind.USER_NOT_AUTHENTICATED
        return when (t.numericErrorCode) {
            android.security.KeyStoreException.ERROR_USER_AUTHENTICATION_REQUIRED ->
                OfflineWrapFailureKind.USER_NOT_AUTHENTICATED
            android.security.KeyStoreException.ERROR_KEY_DOES_NOT_EXIST ->
                OfflineWrapFailureKind.KEY_MISSING
            android.security.KeyStoreException.ERROR_KEY_CORRUPTED ->
                OfflineWrapFailureKind.KEY_UNRECOVERABLE
            else -> null
        }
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
    private fun loadOrCreateKey(forceCreate: Boolean = false): SecretKey {
        val sdk = Build.VERSION.SDK_INT
        val alias = KeystoreAuthPolicy.aliasFor(BASE_ALIAS, sdk)
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (KeystoreAuthPolicy.shouldRemoveLegacyAlias(sdk)) {
            runCatching { if (keyStore.containsAlias(BASE_ALIAS)) keyStore.deleteEntry(BASE_ALIAS) }
        }
        if (!forceCreate) {
            val existing = runCatching { keyStore.getKey(alias, null) }.getOrNull()
            if (existing is SecretKey) return existing
        }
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
