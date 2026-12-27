package com.muse.vault.zk

import com.muse.vault.core.zk.UnlockEpochGuard
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** H-2：v3 在途解锁的 epoch / 前台 / 应用锁 / 最新尝试所有权纯 JVM 测试。 */
class UnlockEpochGuardTest {
    @Test
    fun onlyLatestAttemptIsCurrentAndTokensAreMonotonic() {
        val guard = UnlockEpochGuard()
        assertFalse(guard.isCurrent(0L))
        val first = guard.begin()
        val second = guard.begin()
        assertTrue(second > first)
        assertFalse(guard.isCurrent(first))
        assertTrue(guard.isCurrent(second))
        assertTrue(guard.isValid(second, foreground = true, appLocked = false, loggedIn = true))

        val third = guard.begin()
        assertTrue(third > second)
        assertFalse(guard.isValid(second, foreground = true, appLocked = false, loggedIn = true))
        assertTrue(guard.isValid(third, foreground = true, appLocked = false, loggedIn = true))
    }

    @Test
    fun commitRequiresEverySecurityConditionNotJustGeneration() {
        val guard = UnlockEpochGuard()
        val token = guard.begin()
        assertTrue(guard.isValid(token, true, false, true))
        // PBKDF2/下载/硬件解封在途时切后台：foreground=false 必须拒绝提交。
        assertFalse(guard.isValid(token, false, false, true))
        // 应用锁生效：拒绝提交。
        assertFalse(guard.isValid(token, true, true, true))
        // 已退出/会话吊销：拒绝提交。
        assertFalse(guard.isValid(token, true, false, false))
        assertFalse(guard.isValid(token + 1, true, false, true))
        assertFalse(guard.isValid(0L, true, false, true))
    }

    @Test
    fun backgroundInvalidationMakesInflightTokenStaleButKeepsItsCleanupOwnership() {
        val guard = UnlockEpochGuard()
        val inFlight = guard.begin()
        val invalidatedAt = guard.invalidate()
        assertTrue(invalidatedAt > inFlight)
        assertFalse(guard.isCurrent(inFlight))
        assertFalse(guard.isValid(inFlight, true, false, true))
        // 没有更新的 begin：旧尝试仍须负责清零可能已装载的 VaultKey/状态。
        assertTrue(guard.ownsCleanup(inFlight))
        assertFalse(guard.ownsCleanup(invalidatedAt))
        assertFalse(guard.ownsCleanup(0L))
    }

    @Test
    fun newerAttemptSupersedesCancelledAttemptSoOldMustNotClearNewKeyOrUi() {
        val guard = UnlockEpochGuard()
        val old = guard.begin()
        guard.invalidate() // onStop 取消旧尝试
        val fresh = guard.begin() // 回前台重新验证，新尝试已装载自己的 VaultKey
        guard.invalidate() // 即使新尝试随后又被切后台失效

        assertFalse(guard.isValid(old, true, false, true))
        assertFalse(guard.ownsCleanup(old))
        assertTrue(guard.ownsCleanup(fresh))
        assertFalse(guard.isValid(fresh, true, false, true))

        val newest = guard.begin()
        assertTrue(guard.ownsCleanup(newest))
        assertTrue(guard.isValid(newest, true, false, true))
        assertFalse(guard.ownsCleanup(fresh))
        assertFalse(guard.ownsCleanup(old))
    }
}
