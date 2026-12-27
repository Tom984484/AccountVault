package com.muse.vault.core

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper

/**
 * 剪贴板写入与尽力而为的清除：
 * - Android 10+ 对后台/非前台应用的剪贴板读写有限制，因此只能尽力尝试，不能保证 100% 清空
 * - 到期后先核对剪贴板仍是本次写入的文本；无法读取时也尝试 clearPrimaryClip()
 * - 退出登录或应用进入锁定态时调用 clearIfOwned()
 */
class ClipboardHelper(context: Context) {
    private val appContext = context.applicationContext
    private val clipboard = appContext.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    private val handler = Handler(Looper.getMainLooper())
    private var pendingClear: Runnable? = null
    private var lastCopiedValue: String? = null

    fun copy(
        label: String,
        text: String,
        clearAfterSeconds: Int,
        onClearAttempted: (() -> Unit)? = null,
    ) {
        cancelPending()
        clipboard.setPrimaryClip(ClipData.newPlainText(label, text))
        lastCopiedValue = text
        if (clearAfterSeconds <= 0) return
        val task = Runnable {
            val current = readFirstClipText()
            val stillOwned = lastCopiedValue == text && (current == null || current == text)
            if (stillOwned) {
                runCatching { clearClipboard() }
            }
            pendingClear = null
            if (lastCopiedValue == text) lastCopiedValue = null
            if (stillOwned) onClearAttempted?.invoke()
        }
        pendingClear = task
        handler.postDelayed(task, clearAfterSeconds * 1000L)
    }

    fun clearIfOwned() {
        cancelPending()
        val expected = lastCopiedValue
        lastCopiedValue = null
        if (expected == null) return
        val current = readFirstClipText()
        if (current == null || current == expected) {
            runCatching { clearClipboard() }
        }
    }

    /** 用户把「剪贴板清除」设为关闭时，停止尚未触发的计时与后续清除提示。 */
    fun cancelPendingClear() {
        cancelPending()
        lastCopiedValue = null
    }

    private fun cancelPending() {
        pendingClear?.let { handler.removeCallbacks(it) }
        pendingClear = null
    }

    private fun readFirstClipText(): String? {
        return runCatching {
            val clip = clipboard.primaryClip ?: return null
            if (clip.itemCount <= 0) return null
            clip.getItemAt(0).coerceToText(appContext)?.toString()
        }.getOrNull()
    }

    private fun clearClipboard() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            clipboard.clearPrimaryClip()
        } else {
            clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
        }
    }
}
