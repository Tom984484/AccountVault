package com.muse.vault

import com.muse.vault.core.ZkModeUi
import com.muse.vault.core.offline.AppLockBiometricPlan
import com.muse.vault.core.offline.HardwareUnlockPolicy
import com.muse.vault.core.offline.OfflineWrapFailureKind
import com.muse.vault.core.offline.OfflineWrapPolicy
import com.muse.vault.core.offline.WrapFailureAction
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v3 硬件封装跨界面策略的纯 JVM 测试：
 * 应用锁选 AuthCrypto 还是 OfflineKeyWrap、永久/可重试失败清不清封装、手动解锁后是否自动封装，
 * 以及自动封装令牌的代际/前台/锁库/新会话边界。真正的 Keystore/BiometricPrompt 交互仍需真机验证。
 */
class HardwareUnlockPolicyTest {

    /* ---------- 应用锁路径选择 ---------- */

    @Test
    fun appLockUsesOfflineWrapOnlyForActiveLockedVaultWithStoredWrap() {
        assertEquals(AppLockBiometricPlan.OFFLINE_WRAP, HardwareUnlockPolicy.appLockPlan(ZkModeUi.Active, hasStoredWrap = true))
        assertEquals(AppLockBiometricPlan.AUTH_CRYPTO, HardwareUnlockPolicy.appLockPlan(ZkModeUi.Active, hasStoredWrap = false))
        assertEquals(AppLockBiometricPlan.AUTH_CRYPTO, HardwareUnlockPolicy.appLockPlan(ZkModeUi.Legacy, hasStoredWrap = true))
        assertEquals(AppLockBiometricPlan.AUTH_CRYPTO, HardwareUnlockPolicy.appLockPlan(ZkModeUi.Unknown, hasStoredWrap = true))
        assertEquals(AppLockBiometricPlan.AUTH_CRYPTO, HardwareUnlockPolicy.appLockPlan(ZkModeUi.Migrating, hasStoredWrap = true))
        // 若保险箱已解锁（正常自锁会先 lockZk），不得再用解封得到的 VaultKey 去调用“只允许从锁定态提交”的解锁。
        assertEquals(
            AppLockBiometricPlan.AUTH_CRYPTO,
            HardwareUnlockPolicy.appLockPlan(ZkModeUi.Active, hasStoredWrap = true, vaultUnlocked = true),
        )
    }

    @Test
    fun appLockWaitsForPendingZkStatusButFallsBackAfterStatusError() {
        // 冷启动刚 LoggedIn、/api/zk/status 尚在途：Unknown 且无错误 → 先等，不能贸然用 AuthCrypto 错过单次硬件解封。
        assertFalse(HardwareUnlockPolicy.isAppLockPlanReady(ZkModeUi.Unknown, null))
        assertFalse(HardwareUnlockPolicy.isAppLockPlanReady(ZkModeUi.Unknown, ""))
        assertFalse(HardwareUnlockPolicy.isAppLockPlanReady(ZkModeUi.Unknown, "   "))
        // 状态查询明确失败 → 按旧行为允许 AuthCrypto 解锁应用锁，随后 ZkGateDialog 展示重试。
        assertTrue(HardwareUnlockPolicy.isAppLockPlanReady(ZkModeUi.Unknown, "查询零知识加密状态失败，请重试"))
        assertTrue(HardwareUnlockPolicy.isAppLockPlanReady(ZkModeUi.Active, null))
        assertTrue(HardwareUnlockPolicy.isAppLockPlanReady(ZkModeUi.Legacy, null))
        assertTrue(HardwareUnlockPolicy.isAppLockPlanReady(ZkModeUi.Migrating, null))
    }

    /* ---------- 永久失败清理 vs 可重试保留 ---------- */

    @Test
    fun wrapFailureActionUsesExistingOfflineWrapPolicyBoundaries() {
        val mustClear = setOf(
            OfflineWrapFailureKind.KEY_MISSING,
            OfflineWrapFailureKind.KEY_INVALIDATED,
            OfflineWrapFailureKind.KEY_UNRECOVERABLE,
            OfflineWrapFailureKind.AUTH_TAG_MISMATCH,
            OfflineWrapFailureKind.WRAP_MALFORMED,
        )
        val mustKeep = setOf(
            OfflineWrapFailureKind.USER_NOT_AUTHENTICATED,
            OfflineWrapFailureKind.CIPHER_MISMATCH,
            OfflineWrapFailureKind.CRYPTO_ERROR,
        )
        assertEquals(OfflineWrapFailureKind.entries.toSet(), mustClear + mustKeep)
        for (kind in OfflineWrapFailureKind.entries) {
            val expected = if (kind in mustClear) WrapFailureAction.CLEAR_STORED_WRAP else WrapFailureAction.KEEP_STORED_WRAP
            assertEquals("failureAction $kind", expected, HardwareUnlockPolicy.wrapFailureAction(kind))
            // 与现有 OfflineWrapPolicy 同源，不另立一套永久/可重试分类。
            assertEquals(OfflineWrapPolicy.shouldClearStoredWrap(kind), kind in mustClear)
            assertEquals(!OfflineWrapPolicy.isRetryable(kind), kind in mustClear)
        }
        // 临时未认证/密文实例不符/临时加密错误绝不误清有效封装。
        assertTrue(HardwareUnlockPolicy.wrapFailureAction(OfflineWrapFailureKind.USER_NOT_AUTHENTICATED) == WrapFailureAction.KEEP_STORED_WRAP)
        assertTrue(HardwareUnlockPolicy.wrapFailureAction(OfflineWrapFailureKind.CIPHER_MISMATCH) == WrapFailureAction.KEEP_STORED_WRAP)
        assertTrue(HardwareUnlockPolicy.wrapFailureAction(OfflineWrapFailureKind.CRYPTO_ERROR) == WrapFailureAction.KEEP_STORED_WRAP)
        assertTrue(HardwareUnlockPolicy.wrapFailureAction(OfflineWrapFailureKind.KEY_INVALIDATED) == WrapFailureAction.CLEAR_STORED_WRAP)
        assertTrue(HardwareUnlockPolicy.wrapFailureAction(OfflineWrapFailureKind.AUTH_TAG_MISMATCH) == WrapFailureAction.CLEAR_STORED_WRAP)
    }

    /* ---------- 自动硬件封装：什么时候提议 ---------- */

    private fun offer(
        zkMode: ZkModeUi = ZkModeUi.Active,
        userKey: Boolean = true,
        offlineMode: Boolean = false,
        biometricLock: Boolean = true,
        hasWrap: Boolean = false,
        loggedIn: Boolean = true,
    ): Boolean = HardwareUnlockPolicy.shouldOfferAutoWrap(
        zkMode = zkMode,
        unlockedWithUserKey = userKey,
        offlineMode = offlineMode,
        biometricLockEnabled = biometricLock,
        hasStoredWrap = hasWrap,
        loggedIn = loggedIn,
    )

    @Test
    fun autoWrapOfferOnlyForManualOnlineUnlockWithBiometricLockAndNoWrap() {
        // 首次手动用户密钥在线解锁 + 已开启生物识别锁 + 尚无 wrap → 自动引导一次硬件封装。
        assertTrue(offer())
        // 已存在有效 wrap：绝不重复封装。
        assertFalse(offer(hasWrap = true))
        // 硬件解封路径（unlockZkWithVaultKey）成功后不得再次触发自动封装。
        assertFalse(offer(userKey = false))
        // 离线/离线回退：无法安全拉取全量密文写离线包，留给用户在线时或离线包入口。
        assertFalse(offer(offlineMode = true))
        // 未开启生物识别锁。
        assertFalse(offer(biometricLock = false))
        // 非 Active 状态。
        assertFalse(offer(zkMode = ZkModeUi.Legacy))
        assertFalse(offer(zkMode = ZkModeUi.Migrating))
        assertFalse(offer(zkMode = ZkModeUi.Unknown))
        // 已退出/吊销。
        assertFalse(offer(loggedIn = false))
    }

    /* ---------- 自动硬件封装：开始/提交的代际与生命周期守卫 ---------- */

    @Test
    fun autoWrapStartRequiresCurrentOfferForegroundAndUnlockedConditions() {
        fun start(
            token: Long? = 7L,
            offerToken: Long? = 7L,
            generation: Long = 7L,
            foreground: Boolean = true,
            appLocked: Boolean = false,
            loggedIn: Boolean = true,
            zkMode: ZkModeUi = ZkModeUi.Active,
            zkUnlocked: Boolean = true,
            offlineMode: Boolean = false,
            biometricLock: Boolean = true,
            hasWrap: Boolean = false,
        ): Boolean = HardwareUnlockPolicy.canStartAutoWrap(
            token = token,
            offerToken = offerToken,
            currentGeneration = generation,
            foreground = foreground,
            appLocked = appLocked,
            loggedIn = loggedIn,
            zkMode = zkMode,
            zkUnlocked = zkUnlocked,
            offlineMode = offlineMode,
            biometricLockEnabled = biometricLock,
            hasStoredWrap = hasWrap,
        )

        assertTrue(start())
        assertFalse(start(token = null))
        assertFalse(start(token = 0L))
        assertFalse(start(token = 0L, offerToken = 0L, generation = 0L)) // 非正 token 永不成立
        assertFalse(start(token = -1L, offerToken = -1L, generation = -1L))
        assertFalse(start(offerToken = null)) // 待办已被消费/清理
        assertFalse(start(offerToken = 8L)) // 旧 offer 不得启动
        assertFalse(start(generation = 8L)) // 新解锁/切后台已换代
        assertFalse(start(token = 8L, offerToken = 8L, generation = 8L, foreground = false))
        assertFalse(start(appLocked = true))
        assertFalse(start(loggedIn = false))
        assertFalse(start(zkMode = ZkModeUi.Unknown))
        assertFalse(start(zkMode = ZkModeUi.Legacy))
        assertFalse(start(zkUnlocked = false))
        assertFalse(start(offlineMode = true))
        assertFalse(start(biometricLock = false))
        assertFalse(start(hasWrap = true)) // 竞态下已有有效封装 → 不再封装
    }

    @Test
    fun autoWrapCommitRejectsStaleBackgroundLockedOrReplacedState() {
        fun commit(
            token: Long? = 7L,
            inFlight: Long? = 7L,
            generation: Long = 7L,
            foreground: Boolean = true,
            appLocked: Boolean = false,
            loggedIn: Boolean = true,
            zkMode: ZkModeUi = ZkModeUi.Active,
            zkUnlocked: Boolean = true,
            offlineMode: Boolean = false,
            biometricLock: Boolean = true,
            hasWrap: Boolean = false,
            baseUrlMatches: Boolean = true,
        ): Boolean = HardwareUnlockPolicy.canCommitAutoWrap(
            token = token,
            inFlightToken = inFlight,
            currentGeneration = generation,
            foreground = foreground,
            appLocked = appLocked,
            loggedIn = loggedIn,
            zkMode = zkMode,
            zkUnlocked = zkUnlocked,
            offlineMode = offlineMode,
            biometricLockEnabled = biometricLock,
            hasStoredWrap = hasWrap,
            baseUrlMatches = baseUrlMatches,
        )

        assertTrue(commit())
        // 切后台/自锁：解锁代际失效，旧 key 不得提交。
        assertFalse(commit(generation = 8L))
        assertFalse(commit(foreground = false))
        assertFalse(commit(appLocked = true))
        assertFalse(commit(loggedIn = false))
        // 新会话/退出后：即使令牌数值碰巧相同，也不得缺少 in-flight/offer 所有权而提交。
        assertFalse(commit(inFlight = null))
        assertFalse(commit(inFlight = 8L))
        assertFalse(commit(token = null))
        assertFalse(commit(token = 0L))
        // 旧上下文不得覆盖新解锁状态。
        assertFalse(commit(zkMode = ZkModeUi.Migrating))
        assertFalse(commit(zkUnlocked = false))
        assertFalse(commit(offlineMode = true))
        assertFalse(commit(biometricLock = false)) // 用户在途关闭应用锁，不再自动封装
        assertFalse(commit(hasWrap = true)) // 已有有效 wrap，不重复覆盖
        assertFalse(commit(baseUrlMatches = false)) // 服务器 origin 已切换

        // 新解锁尝试（新 token=8）开始后，旧 token=7 的回调既不是当前代际也不是 in-flight。
        assertFalse(commit(token = 7L, inFlight = 8L, generation = 8L))
        assertTrue(commit(token = 8L, inFlight = 8L, generation = 8L))
    }
}
