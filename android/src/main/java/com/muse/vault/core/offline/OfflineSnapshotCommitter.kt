package com.muse.vault.core.offline

import java.util.concurrent.atomic.AtomicLong

/**
 * 离线密文快照写入/清除的单一互斥协调器（AV-A04，纯 JVM 可测）。
 *
 * 解决的问题：persist（读引擎密文事实 → 加密 → 写 → 元数据）与 wipe/delete/purge 并发时，
 * 迟到的 persist 可能在 wipe 之后重新创建包密钥并把旧快照写回。这里用同一把锁 + 单调 offlineEpoch：
 * - 调用方在构造快照明文前捕获 expectedEpoch；[commit] 在入锁前、入锁后、writeAtomic 之后、写元数据之前
 *   都校验 epoch、会话/启用有效性（valid）与已存在要求；
 * - [wipe] 在同一把锁内递增 epoch 并执行清理；若 commit 正在写，wipe 等其写完再清除；若 wipe 先拿到锁，
 *   commit 看到 epoch 变化立即放弃（不会调用 cipher/ensureKey，也不会写文件）；
 * - cipher 的 encrypt/decrypt 只使用已存在密钥；隐式创建仅通过 prepareCipher（ensureKey）在锁内、校验后执行。
 *
 * 测试边界：OfflineSnapshotCommitterTest 用临时目录 + 软件 AES-GCM SnapshotCipher 覆盖并发/迟到写回；
 * AndroidKeyStore 真机路径仍需 instrumented 测试。
 */
class OfflineSnapshotCommitter(
    private val store: OfflineSnapshotStore,
    private val cipher: SnapshotCipher,
) {
    private val lock = Any()
    private val epoch = AtomicLong(0L)

    fun currentEpoch(): Long = epoch.get()

    /**
     * 在单一互斥内原子提交一份快照明文。plaintext 归本方法所有并在返回前清零。
     * 返回 false 表示因代际/有效性/写入/加密失败而未提交（调用方不得更新同步元数据或声称成功）。
     */
    fun commit(
        plaintext: ByteArray,
        expectedEpoch: Long,
        requireExisting: Boolean,
        valid: () -> Boolean,
        prepareCipher: (() -> Unit)? = null,
        writeMetadata: () -> Unit,
        rollbackOnMetadataFailure: Boolean = false,
    ): Boolean {
        if (epoch.get() != expectedEpoch || !valid() || (requireExisting && !store.exists())) {
            plaintext.fill(0)
            return false
        }
        val committed: Boolean = synchronized(lock) {
            if (epoch.get() != expectedEpoch || !valid() || (requireExisting && !store.exists())) {
                return@synchronized false
            }
            if (prepareCipher != null) {
                try {
                    prepareCipher()
                } catch (_: Exception) {
                    return@synchronized false
                }
            }
            // 再次校验：prepareCipher 可能耗时，期间若有效性改变（如同步被取消/登出）则不得写盘。
            if (epoch.get() != expectedEpoch || !valid()) return@synchronized false
            val written = try {
                store.writeAtomic(cipher, plaintext)
            } catch (_: Exception) {
                false
            }
            if (!written) return@synchronized false
            // 写入后、元数据写入前再次校验：不满足则删除本次写入（若锁外有误递增 epoch，也绝不保留/宣称成功）。
            if (epoch.get() != expectedEpoch || !valid() || (requireExisting && !store.exists())) {
                runCatching { store.delete() }
                return@synchronized false
            }
            try {
                writeMetadata()
            } catch (_: Exception) {
                if (rollbackOnMetadataFailure) {
                    runCatching { store.delete() }
                    return@synchronized false
                }
                // 快照已成功原子替换；仅时间戳更新失败不回滚已写入的新密文，由下一次同步刷新时间戳。
            }
            true
        }
        plaintext.fill(0)
        return committed
    }

    /**
     * 单一互斥内递增离线代际并执行清理/撤销/删除动作；与 [commit] 严格串行。
     * clear 必须尽力执行全部步骤（即使部分失败也要继续），并在返回结果中如实报告。
     */
    fun <T> wipe(clear: () -> T): T {
        synchronized(lock) {
            epoch.incrementAndGet()
            return clear()
        }
    }
}
