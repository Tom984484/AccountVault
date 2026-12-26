package com.muse.vault.core

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper

/**
 * 安全的剪贴板写入：
 * - 到期后先核对剪贴板第一条仍是本次写入的文本，只有未被覆盖时才清空
 * - 退出登录或应用进入锁定态时可立即调用 clearIfOwned() 清理自己写入的敏感内容
 */
class ClipboardHelper(context: Context) {
    private val appContext = context.applicationContext
    private val clipboard = appContext.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    private val handler = Handler(Looper.getMainLooper())
    private var pendingClear: Runnable? = null
    private var lastCopiedValue: String? = null

    fun copy(label: String, text: String, clearAfterSeconds: Int) {
        cancelPending()
        clipboard.setPrimaryClip(ClipData.newPlainText(label, text))
        lastCopiedValue = text
        if (clearAfterSeconds <= 0) return
        val task = Runnable {
            val current = readFirstClipText()
            if (lastCopiedValue == text && current == text) {
                clearClipboard()
            }
            pendingClear = null
            if (lastCopiedValue == text) lastCopiedValue = null
        }
        pendingClear = task
        handler.postDelayed(task, clearAfterSeconds * 1000L)
    }

    fun clearIfOwned() {
        cancelPending()
        val expected = lastCopiedValue
        lastCopiedValue = null
        if (expected == null) return
        if (readFirstClipText() == expected) {
            clearClipboard()
        }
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
