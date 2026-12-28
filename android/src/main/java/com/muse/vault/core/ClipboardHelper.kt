package com.muse.vault.core

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.os.SystemClock
import java.security.MessageDigest

/**
 * 剪贴板写入与尽力而为的清除：
 * - 写入的剪贴内容在 Android 13+ 标记为敏感（ClipDescription.EXTRA_IS_SENSITIVE），系统预览不展示明文
 * - Android 10+ 对后台/非前台应用的剪贴板读写有限制，只能尽力尝试，不能保证 100% 清空
 * - 自动到期只清除能确认仍是本次写入文本的剪贴内容；读到不同文本视为用户已复制其他内容，放弃清除
 * - 除主线程定时器外还记录到期时刻；应用回到前台时 [onAppForeground] 补查已过期且仍归属本次复制的内容
 * - 退出登录或应用进入锁定态时调用 [clearIfOwned]
 *
 * 所有可变状态只在持有 [lock] 时读写；[copy] 的清除回调在锁外调用，避免持锁进入外部逻辑。
 */
class ClipboardHelper(context: Context) {
    private val appContext = context.applicationContext
    private val clipboard = appContext.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    private val handler = Handler(Looper.getMainLooper())
    private val lock = Any()

    // 以下字段均受 lock 保护。generation 标识一次归属：每次 copy/clear/cancel 都会推进，
    // 旧定时器或迟到的回调据此失效，不会清除后来复制的新内容。
    private var generation: Long = 0L
    private var pendingClear: Runnable? = null
    // 只保留最近一次写入内容的 SHA-256 摘要用于到期归属比对，不在堆内存长期留存明文。
    private var lastCopiedDigest: ByteArray? = null
    private var expiresAtElapsedMs: Long = 0L
    private var pendingOnClearAttempted: (() -> Unit)? = null

    /**
     * 把 [text] 写入剪贴板。若 [clearAfterSeconds] > 0，到期时先核对剪贴板是否仍为本次文本，
     * 确认后清空并调用 [onClearAttempted]；把清除设为关闭时不安排自动清除。
     */
    fun copy(
        label: String,
        text: String,
        clearAfterSeconds: Int,
        onClearAttempted: (() -> Unit)? = null,
    ) {
        synchronized(lock) {
            cancelPendingLocked()
            resetOwnershipLocked()
            val clip = ClipData.newPlainText(label, text)
            markSensitive(clip)
            clipboard.setPrimaryClip(clip)
            lastCopiedDigest = sha256(text)
            if (clearAfterSeconds > 0) {
                val delayMs = clearAfterSeconds * 1000L
                expiresAtElapsedMs = SystemClock.elapsedRealtime() + delayMs
                pendingOnClearAttempted = onClearAttempted
                scheduleExpiryLocked(generation, delayMs)
            }
        }
    }

    /**
     * 应用每次进入前台时调用（如 Activity.onStart）：
     * - 到期时刻已过：立即核对剪贴板归属并尝试清除；仍无法读取时保留到期记录，下次进入前台再试
     * - 尚未到期但主线程定时器缺失：按剩余时间补排定时清除
     * 可重复调用，不持有锁执行剪贴板回调。
     */
    fun onAppForeground() {
        var dueGeneration: Long? = null
        synchronized(lock) {
            lastCopiedDigest ?: return
            val expiry = expiresAtElapsedMs
            if (expiry <= 0L) return
            val remaining = expiry - SystemClock.elapsedRealtime()
            if (remaining > 0L) {
                if (pendingClear == null) scheduleExpiryLocked(generation, remaining)
            } else {
                dueGeneration = generation
            }
        }
        dueGeneration?.let { attemptExpiryClear(it) }
    }

    /**
     * 退出登录或进入锁定态时调用：仅当剪贴板内容仍可确认属于本次复制时清空。
     * Android 10+ 后台读取被拒时无法核对归属，仍尽力尝试清空一次，随即放弃本机归属记录。
     */
    fun clearIfOwned() {
        synchronized(lock) {
            cancelPendingLocked()
            val expected = lastCopiedDigest?.copyOf()
            resetOwnershipLocked()
            if (expected == null) return
            try {
                when (classifyClip(expected)) {
                    ClipOwnership.Owned, ClipOwnership.Unreadable -> runCatching { clearClipboard() }
                    ClipOwnership.Different -> Unit
                }
            } finally {
                expected.fill(0)
            }
        }
    }

    /** 用户把「剪贴板清除」设为关闭时，停止尚未触发的计时、归属记录与后续清除提示。 */
    fun cancelPendingClear() {
        synchronized(lock) {
            cancelPendingLocked()
            resetOwnershipLocked()
        }
    }

    private fun cancelPendingLocked() {
        pendingClear?.let { handler.removeCallbacks(it) }
        pendingClear = null
    }

    private fun resetOwnershipLocked() {
        generation += 1L
        lastCopiedDigest?.fill(0)
        lastCopiedDigest = null
        expiresAtElapsedMs = 0L
        pendingOnClearAttempted = null
    }

    private fun scheduleExpiryLocked(token: Long, delayMs: Long) {
        val task = Runnable { onExpiryTimer(token) }
        pendingClear = task
        handler.postDelayed(task, delayMs.coerceAtLeast(0L))
    }

    /** 主线程定时器到点：仍属同一代且已到截止时刻才尝试清除，否则交由归属核对决定。 */
    private fun onExpiryTimer(token: Long) {
        var callback: (() -> Unit)? = null
        synchronized(lock) {
            if (token != generation) return
            val expiry = expiresAtElapsedMs
            if (lastCopiedDigest == null || expiry <= 0L) {
                pendingClear = null
                return
            }
            val remaining = expiry - SystemClock.elapsedRealtime()
            if (remaining > 0L) {
                // 定时器提前唤醒（系统时钟差异）时按剩余时间重排，不提前清除。
                scheduleExpiryLocked(token, remaining)
                return
            }
            pendingClear = null
            callback = clearExpiredLocked()
        }
        callback?.invoke()
    }

    /** 回到前台后补查：仅处理仍为同一代且已到期的归属。 */
    private fun attemptExpiryClear(token: Long) {
        var callback: (() -> Unit)? = null
        synchronized(lock) {
            if (token != generation) return
            val expiry = expiresAtElapsedMs
            if (lastCopiedDigest == null || expiry <= 0L) return
            if (expiry - SystemClock.elapsedRealtime() > 0L) return
            cancelPendingLocked()
            callback = clearExpiredLocked()
        }
        callback?.invoke()
    }

    /**
     * 在持有 lock 时核对并尝试清除到期内容，返回需要在锁外调用的回调。
     * 内容不同：用户已复制其他内容，直接放弃；无法读取（后台限制等）：保留记录等待回到前台补查。
     */
    private fun clearExpiredLocked(): (() -> Unit)? {
        val expected = lastCopiedDigest ?: return null
        val callback = pendingOnClearAttempted
        pendingClear = null
        return when (classifyClip(expected)) {
            ClipOwnership.Owned -> {
                runCatching { clearClipboard() }
                resetOwnershipLocked()
                callback
            }
            ClipOwnership.Different -> {
                resetOwnershipLocked()
                null
            }
            ClipOwnership.Unreadable -> null
        }
    }

    private fun classifyClip(expectedDigest: ByteArray): ClipOwnership {
        return try {
            val clip = clipboard.primaryClip ?: return ClipOwnership.Unreadable
            if (clip.itemCount <= 0) return ClipOwnership.Unreadable
            val current = clip.getItemAt(0).coerceToText(appContext)?.toString()
                ?: return ClipOwnership.Unreadable
            if (MessageDigest.isEqual(sha256(current), expectedDigest)) ClipOwnership.Owned else ClipOwnership.Different
        } catch (_: Exception) {
            ClipOwnership.Unreadable
        }
    }

    private fun markSensitive(clip: ClipData) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val description = clip.description
            val extras: PersistableBundle = description.extras ?: PersistableBundle()
            extras.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            description.extras = extras
        }
    }

    private fun sha256(text: String): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8))

    private fun clearClipboard() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            clipboard.clearPrimaryClip()
        } else {
            clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
        }
    }

    private enum class ClipOwnership { Owned, Different, Unreadable }
}
