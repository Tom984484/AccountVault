package com.muse.vault.core

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.UserNotAuthenticatedException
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
 *
 * [keyAlias] 是稳定的 base alias；实际 Keystore 别名由
 * [KeystoreAuthPolicy.aliasFor] 按系统版本派生（API 30+ 为 `base + "_v2"`，API 26-29 为 base）。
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
 * 只有 [verifyAndFinish] 返回 [AuthFinishResult.Success]，才代表 Keystore 在用户认证之后真实完成了这次加密：
 * - 结果中的 Cipher 必须与 [cipher] 是同一个实例，缺失或被替换一律拒绝（[AuthFailureKind.CIPHER_MISMATCH]）；
 * - doFinal 由 Keystore 在认证授权下执行，未认证时会抛 UserNotAuthenticatedException（[AuthFailureKind.USER_NOT_AUTHENTICATED]）；
 * - GCM 输出长度、IV 一致性再确认一次操作完整性，不符时判为 [AuthFailureKind.CRYPTO_ERROR]；
 * - 其它密码学失败或运行时异常同样判为失败，绝不误报成功；
 * - 密钥被永久失效 / 无法恢复时，通过 [onKeyInvalid] 清除本用途的 Keystore 别名（下一轮 beginChallenge 会重建），
 *   并返回可重试的 [AuthFailureKind.KEY_INVALIDATED] / [AuthFailureKind.KEY_UNRECOVERABLE]；
 *   USER_NOT_AUTHENTICATED 等其它失败不删除密钥，用户可以直接重试；
 * - 每个挑战只能完成一次，[destroy] 之后或已完成后的迟到回调只会得到 retryable=false 的
 *   [AuthFailureKind.ALREADY_USED]。
 *
 * 真机边界：Cipher / Keystore 的认证绑定行为以及上述各类异常只能由 Android 运行时在真机上产生，
 * 纯 JVM 单测无法覆盖；JVM 侧可验证的是 [KeystoreAuthPolicy] 的失败分类、是否删钥、重试策略与提示文案。
 */
class KeystoreAuthChallenge internal constructor(
    val purpose: AuthPurpose,
    val cipher: Cipher,
    private val nonce: ByteArray,
    private val aad: ByteArray,
    private val expectedIv: ByteArray,
    private val onKeyInvalid: (AuthFailureKind) -> Unit,
) {
    private var finished = false
    private var destroyed = false

    /**
     * 校验并完成本次挑战，返回结构化结果。
     *
     * 每个挑战只会真正执行一次；已使用或已销毁后再次调用（包括系统迟到的成功回调）返回
     * [AuthFailureKind.ALREADY_USED]（retryable=false），不会再次触碰 Keystore。
     * 无论成功、失败还是抛出未预期异常，敏感缓冲都会在 finally 中清零。
     */
    @Synchronized
    fun verifyAndFinish(resultCipher: Cipher?): AuthFinishResult {
        if (finished || destroyed) {
            // 迟到/重复回调：该挑战已失效，只能重新发起新挑战，不能复用本次结果。
            return KeystoreAuthPolicy.failure(AuthFailureKind.ALREADY_USED)
        }
        finished = true
        val outcome: AuthFinishResult = try {
            if (resultCipher !== cipher) {
                // 缺失 CryptoObject、Cipher 被替换或不是本次挑战的实例：一律拒绝。
                KeystoreAuthPolicy.failure(AuthFailureKind.CIPHER_MISMATCH)
            } else {
                val iv = cipher.iv
                cipher.updateAAD(aad)
                val ciphertext = cipher.doFinal(nonce)
                val wellFormed = ciphertext.size == nonce.size + AuthCrypto.GCM_TAG_BYTES &&
                    iv != null &&
                    iv.contentEquals(expectedIv)
                if (wellFormed) {
                    AuthFinishResult.Success
                } else {
                    KeystoreAuthPolicy.failure(AuthFailureKind.CRYPTO_ERROR)
                }
            }
        } catch (e: KeyPermanentlyInvalidatedException) {
            KeystoreAuthPolicy.failure(AuthFailureKind.KEY_INVALIDATED)
        } catch (e: UnrecoverableKeyException) {
            KeystoreAuthPolicy.failure(AuthFailureKind.KEY_UNRECOVERABLE)
        } catch (e: UserNotAuthenticatedException) {
            KeystoreAuthPolicy.failure(AuthFailureKind.USER_NOT_AUTHENTICATED)
        } catch (e: GeneralSecurityException) {
            // 含 AEADBadTagException、KeyStoreException、InvalidKeyException 等其余密码学失败。
            KeystoreAuthPolicy.failure(AuthFailureKind.CRYPTO_ERROR)
        } catch (e: IllegalStateException) {
            // Cipher 状态异常（未初始化、已复用等）同样不能放行。
            KeystoreAuthPolicy.failure(AuthFailureKind.CRYPTO_ERROR)
        } catch (e: Exception) {
            // Keystore / provider 还可能抛出未列出的运行时异常：一律判失败，绝不误报成功。
            KeystoreAuthPolicy.failure(AuthFailureKind.CRYPTO_ERROR)
        } finally {
            wipe()
        }
        if (outcome is AuthFinishResult.Failure && KeystoreAuthPolicy.isKeyDeletionRequired(outcome.kind)) {
            // 只有密钥永久失效 / 无法恢复才清除别名，让下一次 beginChallenge 重建密钥；
            // USER_NOT_AUTHENTICATED、CIPHER_MISMATCH、CRYPTO_ERROR 保留密钥以便直接重试。
            // onKeyInvalid 内部已逐步 runCatching，这里再兜底一次，保证删除失败不影响返回结果。
            runCatching { onKeyInvalid(outcome.kind) }
        }
        return outcome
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
 * - 只授予 PURPOSE_ENCRYPT：密钥仅用于为认证挑战执行一次加密（Cipher.ENCRYPT_MODE），
 *   不需要也不授予任何解密用途；
 * - setUserAuthenticationRequired(true)，每次使用都必须先通过系统认证（auth-per-use）；
 * - API 30+ 使用 setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG | AUTH_DEVICE_CREDENTIAL)，
 *   允许强生物识别或设备锁屏凭据（PIN/图案/密码）授权 CryptoObject；
 * - API 26-29 使用 setUserAuthenticationValidityDurationSeconds(-1)（仅强生物识别可授权），
 *   这些版本的设备凭据不能绑定 CryptoObject，因此不提供设备凭据的加密授权路径。
 *
 * 密钥别名（NEW-M2 跨系统升级修复）：
 * - [AuthPurpose.keyAlias] 是稳定的 base alias，实际别名由 [KeystoreAuthPolicy.aliasFor] 派生：
 *   API 30+ 使用 `base + "_v2"`，API 26-29 继续使用 base。
 * - API 26-29 创建的旧密钥约束只允许强生物识别；设备升级到 API 30+ 后界面开放了设备凭据，
 *   但旧密钥本身无法被 PIN/图案/密码授权。因此 API 30+ 改用独立的 `_v2` 别名创建符合新约束的密钥，
 *   并在创建前清理旧 base 别名；旧密钥不会再被使用，跨系统升级后生物识别与设备凭据两条路径都可用。
 * - API 26-29 只使用 base 别名，不删除旧 base 别名，也不改变已有密钥的约束。
 *
 * 任何初始化失败（例如生物识别信息变更导致密钥永久失效、密钥无法恢复）都会删除本用途的别名并重试一次；
 * 仍然失败则把异常交给调用方，由调用方回退到管理员密码，而不是跳过验证。
 * [KeystoreAuthChallenge.verifyAndFinish] 发现密钥永久失效 / 无法恢复时会通过 [onKeyFailure] 清除别名
 * 并返回可重试失败，下一次 [beginChallenge] 按当前系统版本的约束重新创建可用密钥。
 *
 * 真机边界：AndroidKeyStore、KeyGenParameterSpec 的真实约束、BiometricPrompt 的 CryptoObject 授权，
 * 以及 KeyPermanentlyInvalidatedException / UnrecoverableKeyException / UserNotAuthenticatedException
 * 等运行时异常只能在 Android 真机上产生，JVM 单测无法覆盖；可单测的部分只有 [KeystoreAuthPolicy]
 * 与 [AuthFinishResult] / [AuthFailureKind] 的纯逻辑。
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
     *
     * 密钥永久失效 / 无法恢复 / 尚未认证的脏状态：删除本用途别名（API 30+ 连同旧 base 别名）后
     * 按当前系统版本的约束重建一次；若再次失败，异常交给调用方回退管理员密码。
     */
    fun beginChallenge(purpose: AuthPurpose, binding: String): KeystoreAuthChallenge {
        require(binding.isNotBlank()) { "认证绑定信息不能为空" }
        return try {
            createChallenge(purpose, binding)
        } catch (e: KeyPermanentlyInvalidatedException) {
            rebuildAfterKeyFailure(purpose, binding)
        } catch (e: UnrecoverableKeyException) {
            rebuildAfterKeyFailure(purpose, binding)
        } catch (e: UserNotAuthenticatedException) {
            rebuildAfterKeyFailure(purpose, binding)
        }
    }

    private fun rebuildAfterKeyFailure(purpose: AuthPurpose, binding: String): KeystoreAuthChallenge {
        deleteKey(purpose)
        return createChallenge(purpose, binding)
    }

    private fun createChallenge(purpose: AuthPurpose, binding: String): KeystoreAuthChallenge {
        val key = loadOrCreateKey(purpose)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val expectedIv = cipher.iv ?: throw GeneralSecurityException("Keystore 未返回 GCM IV")
        val aad = "AccountVault|auth-crypto|v1|${purpose.aadLabel}|$binding".toByteArray(Charsets.UTF_8)
        val nonce = ByteArray(CHALLENGE_BYTES).also { secureRandom.nextBytes(it) }
        return KeystoreAuthChallenge(
            purpose = purpose,
            cipher = cipher,
            nonce = nonce,
            aad = aad,
            expectedIv = expectedIv,
            onKeyInvalid = { kind -> onKeyFailure(purpose, kind) },
        )
    }

    /**
     * 按当前系统版本加载或创建 [purpose] 对应的认证密钥。
     *
     * - effective alias = [KeystoreAuthPolicy.aliasFor]（API 30+ 为 `_v2`，API 26-29 为 base）；
     * - API 30+：先尽力清理旧 base 别名（API 26-29 或旧版应用创建的、只允许强生物识别的旧密钥），
     *   再查 / 建 `_v2` 密钥；API 26-29：只使用 base 别名，不删除、不改变已有密钥的约束；
     * - effective alias 已存在且是 SecretKey 时直接复用；不是 SecretKey 的脏条目删除后重建；
     * - 新密钥只授予 PURPOSE_ENCRYPT，并要求每次使用都先通过系统认证。
     */
    private fun loadOrCreateKey(purpose: AuthPurpose): SecretKey {
        val sdkInt = Build.VERSION.SDK_INT
        val effectiveAlias = KeystoreAuthPolicy.aliasFor(purpose.keyAlias, sdkInt)
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

        if (KeystoreAuthPolicy.shouldRemoveLegacyAlias(sdkInt)) {
            // 旧 base 密钥（含 API 26-29 升级上来的旧密钥）无法通过设备凭据授权，不再使用，尽力删除。
            // 单个旧别名清理失败不阻断 `_v2` 的创建与使用。
            runCatching {
                if (keyStore.containsAlias(purpose.keyAlias)) keyStore.deleteEntry(purpose.keyAlias)
            }
        }

        val existing = keyStore.getKey(effectiveAlias, null)
        if (existing is SecretKey) return existing
        if (keyStore.containsAlias(effectiveAlias)) keyStore.deleteEntry(effectiveAlias)

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(
            effectiveAlias,
            // 该密钥只用于认证挑战的一次加密；不需要解密能力，只授予加密用途（Info 项）。
            KeyProperties.PURPOSE_ENCRYPT,
        )
            .setKeySize(KEY_SIZE_BITS)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setUserAuthenticationRequired(true)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            requireDeviceCredentialOrBiometric(builder)
        } else {
            // API 26-29 保持原约束：auth-per-use（-1）仅强生物识别可授权；别名仍是 base，兼容旧密钥。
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

    /**
     * 认证挑战完成阶段发现密钥已永久失效 / 无法恢复时的统一处理：
     * 仅对 [KeystoreAuthPolicy.isKeyDeletionRequired] 为 true 的失败类型清除本用途的 Keystore 别名，
     * 使下一次 [beginChallenge] 重新创建密钥；其它失败（如 USER_NOT_AUTHENTICATED）不删密钥。
     * 由 [KeystoreAuthChallenge.verifyAndFinish] 通过回调调用，绝不抛出。
     */
    internal fun onKeyFailure(purpose: AuthPurpose, kind: AuthFailureKind) {
        if (!KeystoreAuthPolicy.isKeyDeletionRequired(kind)) return
        runCatching { deleteKey(purpose) }
    }

    /**
     * 删除 [purpose] 当前生效的别名；API 30+ 同时尽力删除旧 base 别名。
     * 每一步独立 runCatching：任一步失败都不影响其它清理，也绝不向调用方抛出。
     */
    private fun deleteKey(purpose: AuthPurpose) {
        val sdkInt = Build.VERSION.SDK_INT
        deleteAliasQuietly(KeystoreAuthPolicy.aliasFor(purpose.keyAlias, sdkInt))
        if (KeystoreAuthPolicy.shouldRemoveLegacyAlias(sdkInt)) {
            deleteAliasQuietly(purpose.keyAlias)
        }
    }

    private fun deleteAliasQuietly(alias: String) {
        runCatching {
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
        }
    }
}
