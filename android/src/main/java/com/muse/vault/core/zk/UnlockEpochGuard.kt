package com.muse.vault.core.zk

import java.util.concurrent.atomic.AtomicLong

/**
 * v3 解锁在途代际守卫（H-2，纯 JVM 可测；VaultViewModel 的真实判定逻辑）。
 *
 * - 每次开始新的解锁尝试调用 [begin] 取得 token，并使此前所有尝试作废；
 * - onStop/锁屏/退出/吊销/切换会话调用 [invalidate]，取消在途 Job 并递增代际；
 * - 异步 IO（PBKDF2、下载解密、生物解封结果、离线快照解密）完成后，只有
 *   [isValid] 为 true（token 仍为当前代际 && 应用在前台 && 未被应用锁锁定 && 仍处于登录态）才允许更新
 *   `zkUnlocked=true` 与同步数据；否则必须清零 VaultKey/缓存并保持锁定。
 */
class UnlockEpochGuard {
    private val generation = AtomicLong(0L)
    private val lastIssued = AtomicLong(0L)

    @Synchronized
    fun begin(): Long {
        val token = generation.incrementAndGet()
        lastIssued.set(token)
        return token
    }

    fun invalidate(): Long = generation.incrementAndGet()

    fun current(): Long = generation.get()

    fun isCurrent(token: Long): Boolean = token > 0L && token == generation.get()

    fun isValid(token: Long, foreground: Boolean, appLocked: Boolean, loggedIn: Boolean): Boolean =
        token > 0L && token == generation.get() && foreground && !appLocked && loggedIn

    /**
     * 被取消/失效的旧尝试是否仍拥有内存 VaultKey 的清理权。
     * - invalidate（切后台/锁屏/登出）后没有更新的 begin：旧尝试仍是最后发起者，必须清零可能已装载的 Key 与状态；
     * - 若之后已经开始更新的解锁尝试：[begin] 会令 lastIssued 前进，旧尝试必须完全静默，
     *   不能 lock 或改写 UI，否则会清掉新尝试刚装载的 VaultKey 或把 zkBusy 置 false。
     */
    fun ownsCleanup(token: Long): Boolean = token > 0L && lastIssued.get() == token
}
