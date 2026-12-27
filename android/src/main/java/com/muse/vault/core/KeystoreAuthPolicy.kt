package com.muse.vault.core

/**
 * 系统认证挑战（Android Keystore CryptoObject）失败原因的分类。
 *
 * 该枚举与 [KeystoreAuthPolicy] 只描述决策语义，不依赖 Android API，可在纯 JVM 上单测。
 */
enum class AuthFailureKind {
    /** 密钥被永久失效（例如系统生物识别信息变更、锁屏凭据被重置）。 */
    KEY_INVALIDATED,

    /** 密钥无法恢复（KeyStore 条目损坏或不可用）。 */
    KEY_UNRECOVERABLE,

    /** 本次系统认证未完成，Keystore 拒绝执行受认证保护的加密操作。 */
    USER_NOT_AUTHENTICATED,

    /** 系统回传的 Cipher 缺失或不是本次挑战初始化的那个实例。 */
    CIPHER_MISMATCH,

    /** 密码学操作失败，或输出长度 / IV 校验不通过。 */
    CRYPTO_ERROR,

    /** 挑战已经完成或被销毁，迟到的回调不再被接受。 */
    ALREADY_USED,
}

/**
 * [KeystoreAuthChallenge.verifyAndFinish] 的结构化结果。
 *
 * 调用方只能把 [Success] 视为认证通过；任何 [Failure] 都必须走重试或管理员密码回退，
 * 其中 [Failure.retryable] 与 [Failure.message] 直接由 [KeystoreAuthPolicy] 给出。
 */
sealed interface AuthFinishResult {
    /** Keystore 在用户认证之后真实完成了本次挑战的加密，且输出完整。 */
    data object Success : AuthFinishResult

    /**
     * 认证未通过。[kind] 为失败分类；[retryable] 表示是否可以重新发起认证（或稍后由重建的密钥重试）；
     * [message] 是可直接展示给用户的提示。
     */
    data class Failure(
        val kind: AuthFailureKind,
        val retryable: Boolean,
        val message: String,
    ) : AuthFinishResult
}

/**
 * Keystore 认证授权策略（NEW-M2 修复的核心决策逻辑）。
 *
 * 背景：API 26-29 创建的 auth-per-use 密钥使用 `setUserAuthenticationValidityDurationSeconds(-1)`，
 * 只能由强生物识别授权，无法用设备凭据（PIN / 图案 / 密码）授权 CryptoObject。设备升级到 API 30+
 * 后界面允许使用设备凭据，但旧密钥的约束不会改变，导致每次用锁屏凭据授权都被 Keystore 拒绝。
 *
 * 策略：
 * - API 30+ 使用独立的新别名 `baseAlias + "_v2"` 创建符合新约束（生物识别或设备凭据）的密钥，
 *   并尽力清理旧版本遗留的 base 别名；
 * - API 26-29 继续使用 base 别名，不清理、不改变已有密钥的约束，保持旧版本兼容；
 * - 密钥永久失效 / 无法恢复时必须清除别名，下一次发起挑战时重建；其它失败保留密钥，允许直接重试；
 * - 除 [AuthFailureKind.ALREADY_USED] 外都给出可重试提示，但可重试不等于自动通过：
 *   是否放行仍以 [AuthFinishResult.Success] 为唯一依据。
 *
 * 测试边界：本文件不 import 任何 `android.*` 类型，只包含可在纯 Kotlin/JVM 上单测的决策逻辑。
 * [KeystoreAuthPolicyTest] 覆盖别名派生、旧别名清理判定、失败分类对应的是否删钥 / 是否可重试 / 提示文案。
 * 真实的 AndroidKeyStore 密钥生成（KeyGenParameterSpec 约束是否生效）、API 26-29 -> API 30+ 跨系统
 * 升级后旧别名的实际清理与 `_v2` 重建、BiometricPrompt 的 CryptoObject 授权（尤其 DEVICE_CREDENTIAL
 * 路径），以及 KeyPermanentlyInvalidatedException / UnrecoverableKeyException /
 * UserNotAuthenticatedException 等运行时异常，JVM 单测无法覆盖，需要在 API 26-29 与 API 30+
 * 真机（含系统升级场景）上做 instrumentation / 手工回归。
 */
object KeystoreAuthPolicy {
    /** API 30+ 新密钥别名在 base alias 之后追加的后缀。 */
    const val API30_ALIAS_SUFFIX = "_v2"

    /** Android 11（API 30）起允许一次性的生物识别或设备凭据授权 CryptoObject。 */
    const val API30 = 30

    /**
     * 返回当前系统版本实际使用的 Keystore 别名。
     * sdkInt >= 30 使用 `baseAlias + "_v2"`；sdkInt < 30 沿用 baseAlias（低版本别名独立，保持兼容）。
     */
    fun aliasFor(baseAlias: String, sdkInt: Int): String =
        if (sdkInt >= API30) baseAlias + API30_ALIAS_SUFFIX else baseAlias

    /**
     * API 30+ 改用 `_v2` 别名后，旧版本遗留的 base 别名不再被使用，应尽力清理；
     * API 26-29 仍在使用 base 别名，绝不能清理。
     */
    fun shouldRemoveLegacyAlias(sdkInt: Int): Boolean = sdkInt >= API30

    /**
     * 该失败是否意味着密钥本身已不可用、必须删除别名并在下次发起挑战时重建。
     * 只有 [AuthFailureKind.KEY_INVALIDATED] 与 [AuthFailureKind.KEY_UNRECOVERABLE] 需要删钥；
     * USER_NOT_AUTHENTICATED、CIPHER_MISMATCH、CRYPTO_ERROR、ALREADY_USED 都应保留现有密钥。
     */
    fun isKeyDeletionRequired(kind: AuthFailureKind): Boolean = when (kind) {
        AuthFailureKind.KEY_INVALIDATED,
        AuthFailureKind.KEY_UNRECOVERABLE -> true

        AuthFailureKind.USER_NOT_AUTHENTICATED,
        AuthFailureKind.CIPHER_MISMATCH,
        AuthFailureKind.CRYPTO_ERROR,
        AuthFailureKind.ALREADY_USED -> false
    }

    /**
     * 该失败后是否可以重新发起认证（或等待下一次 beginChallenge 用重建的密钥重试）。
     * 除 [AuthFailureKind.ALREADY_USED] 外都可重试；已使用/已销毁的挑战只能重新发起一次新挑战。
     */
    fun isRetryable(kind: AuthFailureKind): Boolean = kind != AuthFailureKind.ALREADY_USED

    /** 面向用户的中文提示，不能为空。 */
    fun messageFor(kind: AuthFailureKind): String = when (kind) {
        AuthFailureKind.KEY_INVALIDATED,
        AuthFailureKind.KEY_UNRECOVERABLE -> "安全密钥已失效，已清除并将在下次验证时重建，请重试"

        AuthFailureKind.USER_NOT_AUTHENTICATED -> "本次系统认证未完成，请重试验证"
        AuthFailureKind.CIPHER_MISMATCH -> "身份验证结果校验失败，请重新验证"
        AuthFailureKind.CRYPTO_ERROR -> "身份验证结果校验失败，请重新验证或改用管理员密码"
        AuthFailureKind.ALREADY_USED -> "本次验证已失效，请重新发起验证"
    }

    /** 由失败分类构造统一的结构化失败结果。 */
    fun failure(kind: AuthFailureKind): AuthFinishResult.Failure =
        AuthFinishResult.Failure(kind, isRetryable(kind), messageFor(kind))
}
