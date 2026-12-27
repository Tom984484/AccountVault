package com.muse.vault.core

import android.content.Context
import android.content.ContextWrapper
import android.os.Build
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity

/**
 * 一次性批准凭据：仅当 [BiometricGate] 中的 Keystore CryptoObject 挑战真实完成后签发。
 * 它是内存对象，不持久化；[VaultViewModel] 只接受与当前二维码令牌、有效期一致且未使用过的凭据。
 */
class BiometricApprovalProof internal constructor(
    val qrToken: String,
    val expiresAt: Long,
) {
    private var consumed = false

    @Synchronized
    internal fun consume(): Boolean {
        if (consumed) return false
        consumed = true
        return true
    }
}

/**
 * 业务动作前的二次身份确认（批准网页登录）。
 *
 * 认证与 Android Keystore 绑定：先用认证绑定密钥初始化一个 AES-256-GCM Cipher，把它的
 * CryptoObject 交给 BiometricPrompt；只有系统在用户通过强生物识别/设备凭据后返回同一个
 * Cipher，并且在成功回调里由 Keystore 完成一次真实加密，才会签发 [BiometricApprovalProof]。
 * 回调缺失 CryptoObject、Cipher 实例不一致、Keystore 操作失败或 Activity 已销毁，
 * 一律不签发，由界面转入管理员密码验证。Activity 仅被系统设备凭据确认页短暂覆盖时认证仍然有效。
 */
object BiometricGate {
    /** 设备是否具备可绑定 CryptoObject 的强生物识别/设备凭据。 */
    fun isAvailable(context: Context): Boolean = AuthCrypto.isCryptoPromptAvailable(context)

    /**
     * 发起一次与 [qrToken] 绑定的系统认证。
     *
     * @param onSuccess 仅在 CryptoObject 挑战验证通过后调用，凭据只能被 ViewModel 消费一次。
     * @param onFallback 认证取消、出错、应用退到后台或 CryptoObject 初始化失败时调用；
     *   参数为可展示的错误原因（用户主动取消时为 null）。调用方应切换到管理员密码验证。
     */
    fun authenticate(
        activity: FragmentActivity,
        qrToken: String,
        expiresAt: Long,
        title: String,
        subtitle: String,
        onSuccess: (BiometricApprovalProof) -> Unit,
        onFallback: (String?) -> Unit,
    ) {
        if (System.currentTimeMillis() >= expiresAt) {
            onFallback("二维码已过期，请重新扫码")
            return
        }
        val challenge = try {
            AuthCrypto.beginChallenge(AuthPurpose.WEB_APPROVAL, qrToken)
        } catch (e: Exception) {
            onFallback("本机暂时无法完成生物识别校验，请改用管理员密码")
            return
        }

        val prompt = BiometricPrompt(
            activity,
            ContextCompat.getMainExecutor(activity),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    super.onAuthenticationSucceeded(result)
                    if (activity.isFinishing || activity.isDestroyed) {
                        challenge.destroy()
                        return
                    }
                    when (val outcome = challenge.verifyAndFinish(result.cryptoObject?.cipher)) {
                        is AuthFinishResult.Success -> onSuccess(BiometricApprovalProof(qrToken, expiresAt))
                        // 不再吞掉失败原因：密钥失效/未认证/密文校验失败返回可重试提示，由界面回退到管理员密码或重新验证。
                        is AuthFinishResult.Failure -> onFallback(outcome.message)
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    super.onAuthenticationError(errorCode, errString)
                    challenge.destroy()
                    when (errorCode) {
                        BiometricPrompt.ERROR_USER_CANCELED,
                        BiometricPrompt.ERROR_NEGATIVE_BUTTON,
                        BiometricPrompt.ERROR_CANCELED -> onFallback(null)
                        else -> onFallback(errString.toString().ifBlank { "身份验证失败，请重试" })
                    }
                }

                override fun onAuthenticationFailed() {
                    super.onAuthenticationFailed()
                    // 单次不匹配：系统提示保留在同一挑战上，用户可继续重试；挑战不能被重新创建。
                }
            },
        )
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .apply {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    // API 30+ 的 Keystore 密钥同时允许强生物识别与设备凭据授权本次 CryptoObject 操作。
                    setAllowedAuthenticators(
                        BiometricManager.Authenticators.BIOMETRIC_STRONG or
                            BiometricManager.Authenticators.DEVICE_CREDENTIAL
                    )
                } else {
                    // API 26-29 只有强生物识别能授权 CryptoObject；负按钮直接转到管理员密码验证。
                    setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                    setNegativeButtonText("使用管理员密码")
                }
            }
            .build()
        try {
            prompt.authenticate(info, BiometricPrompt.CryptoObject(challenge.cipher))
        } catch (e: Exception) {
            challenge.destroy()
            onFallback("本机暂时无法完成生物识别校验，请改用管理员密码")
        }
    }
}

fun Context.findFragmentActivity(): FragmentActivity? {
    var current: Context? = this
    while (current is ContextWrapper) {
        if (current is FragmentActivity) return current
        current = current.baseContext
    }
    return current as? FragmentActivity
}
