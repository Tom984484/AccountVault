package com.muse.vault.core.offline

import com.muse.vault.core.ZkModeUi

/** 应用锁（MainActivity）生物识别应使用的 CryptoObject 路径（纯 JVM 可测）。 */
enum class AppLockBiometricPlan {
    /** Legacy / 状态未确认 / Active 尚无硬件封装：沿用应用锁自己的 AuthCrypto 挑战。 */
    AUTH_CRYPTO,

    /** Active + 已存在 OfflineKeyWrap（且保险箱仍锁定）：用独立硬件封装一次解出 VaultKey，同时解除应用锁与 v3 锁定。 */
    OFFLINE_WRAP,
}

/** 硬件封装相关失败后的处置（纯 JVM 可测）：是否必须清理持久化封装与 Keystore 别名。 */
enum class WrapFailureAction {
    CLEAR_STORED_WRAP,
    KEEP_STORED_WRAP,
}

/**
 * v3 硬件封装的跨界面决策策略（纯 Kotlin，无 Android 依赖）：
 *
 * 1. [appLockPlan]：只有「Active + 有 wrap + 保险箱当前仍锁定」才用 [OfflineKeyWrap.beginUnwrap] 的
 *    CryptoObject 走应用锁；legacy、状态未确认/迁移中、Active 尚未建立封装都沿用 AuthCrypto。
 * 2. [wrapFailureAction]：直接复用 [OfflineWrapPolicy] 的分类——KEY_MISSING / KEY_INVALIDATED /
 *    KEY_UNRECOVERABLE / AUTH_TAG_MISMATCH / WRAP_MALFORMED 才清理封装与别名并回退手动用户密钥；
 *    USER_NOT_AUTHENTICATED / CIPHER_MISMATCH / CRYPTO_ERROR 保留封装、可重试。
 * 3. [shouldOfferAutoWrap]：仅在 Active 模式下用「用户密钥」在线解锁成功、已开启生物识别锁、
 *    尚无有效 wrap、仍已登录时，才安排一次自动硬件封装引导（不用于硬件解封路径，也不会重复封装）。
 * 4. [canStartAutoWrap] / [canCommitAutoWrap]：自动封装令牌绑定解锁代际（UnlockEpochGuard 的 token），
 *    开始与提交都必须仍为当前代际、前台、未应用锁、已登录、Active/已解锁/非离线、开启生物识别锁、
 *    尚无 wrap；提交还须与 in-flight 令牌、服务器 origin 匹配。切后台/锁库/新会话/旧回调一律不得成功。
 */
object HardwareUnlockPolicy {
    fun appLockPlan(
        zkMode: ZkModeUi,
        hasStoredWrap: Boolean,
        vaultUnlocked: Boolean = false,
    ): AppLockBiometricPlan =
        if (zkMode == ZkModeUi.Active && hasStoredWrap && !vaultUnlocked) {
            AppLockBiometricPlan.OFFLINE_WRAP
        } else {
            AppLockBiometricPlan.AUTH_CRYPTO
        }

    /**
     * 登录后 /api/zk/status 尚在查询（Unknown 且没有失败提示）时，应用锁先不发起生物识别：
     * 等模式确认后才能知道该用 OfflineKeyWrap 一次解锁，还是沿用 AuthCrypto。
     * 查询失败（Unknown 且有错误）时按旧行为走 AuthCrypto，随后由 ZkGateDialog 展示重试。
     */
    fun isAppLockPlanReady(zkMode: ZkModeUi, zkStatusError: String?): Boolean =
        zkMode != ZkModeUi.Unknown || !zkStatusError.isNullOrBlank()

    fun wrapFailureAction(kind: OfflineWrapFailureKind): WrapFailureAction =
        if (OfflineWrapPolicy.shouldClearStoredWrap(kind)) {
            WrapFailureAction.CLEAR_STORED_WRAP
        } else {
            WrapFailureAction.KEEP_STORED_WRAP
        }

    fun shouldOfferAutoWrap(
        zkMode: ZkModeUi,
        unlockedWithUserKey: Boolean,
        offlineMode: Boolean,
        biometricLockEnabled: Boolean,
        hasStoredWrap: Boolean,
        loggedIn: Boolean,
    ): Boolean =
        zkMode == ZkModeUi.Active &&
            unlockedWithUserKey &&
            !offlineMode &&
            biometricLockEnabled &&
            !hasStoredWrap &&
            loggedIn

    fun canStartAutoWrap(
        token: Long?,
        offerToken: Long?,
        currentGeneration: Long,
        foreground: Boolean,
        appLocked: Boolean,
        loggedIn: Boolean,
        zkMode: ZkModeUi,
        zkUnlocked: Boolean,
        offlineMode: Boolean,
        biometricLockEnabled: Boolean,
        hasStoredWrap: Boolean,
    ): Boolean =
        token != null &&
            token > 0L &&
            token == offerToken &&
            token == currentGeneration &&
            foreground &&
            !appLocked &&
            loggedIn &&
            zkMode == ZkModeUi.Active &&
            zkUnlocked &&
            !offlineMode &&
            biometricLockEnabled &&
            !hasStoredWrap

    fun canCommitAutoWrap(
        token: Long?,
        inFlightToken: Long?,
        currentGeneration: Long,
        foreground: Boolean,
        appLocked: Boolean,
        loggedIn: Boolean,
        zkMode: ZkModeUi,
        zkUnlocked: Boolean,
        offlineMode: Boolean,
        biometricLockEnabled: Boolean,
        hasStoredWrap: Boolean,
        baseUrlMatches: Boolean,
    ): Boolean =
        token != null &&
            token > 0L &&
            token == inFlightToken &&
            token == currentGeneration &&
            foreground &&
            !appLocked &&
            loggedIn &&
            zkMode == ZkModeUi.Active &&
            zkUnlocked &&
            !offlineMode &&
            biometricLockEnabled &&
            !hasStoredWrap &&
            baseUrlMatches
}
