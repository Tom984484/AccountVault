package com.muse.vault.core

/**
 * 旧版（legacy）服务端 TOTP 批量预取策略（L-8，纯 JVM 可测）。
 * - 每次请求最多 40 个 ID（范围 40–50 内，避免 URL 过长/请求超时），结果合并后再一次性写回；
 * - 每个分片请求前后、最终写回前都必须校验：分页/分组代际未变、仍登录、仍在前台、模式未变、v3 已解锁。
 * 切后台、切组/搜索/排序、锁定、退出重登后的迟到响应一律丢弃，不覆盖当前状态。
 */
object TotpFetchPolicy {
    const val LEGACY_BATCH_SIZE = 40
    const val MAX_BATCH_SIZE = 50

    /** 去空、去重（保持顺序）后按 [batchSize] 切分；batchSize 限制在 1..50。 */
    fun batches(ids: List<String>, batchSize: Int = LEGACY_BATCH_SIZE): List<List<String>> {
        val size = batchSize.coerceIn(1, MAX_BATCH_SIZE)
        return ids.map { it.trim() }.filter { it.isNotEmpty() }.distinct().chunked(size)
    }

    fun isStillCurrent(
        capturedGeneration: Int,
        currentGeneration: Int,
        loggedIn: Boolean,
        foreground: Boolean,
        expectedMode: ZkModeUi,
        currentMode: ZkModeUi,
        unlocked: Boolean,
    ): Boolean {
        if (!loggedIn || !foreground) return false
        if (capturedGeneration != currentGeneration || expectedMode != currentMode) return false
        return when (currentMode) {
            ZkModeUi.Legacy -> true
            ZkModeUi.Active -> unlocked
            ZkModeUi.Unknown, ZkModeUi.Migrating -> false
        }
    }
}
