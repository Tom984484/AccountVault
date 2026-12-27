package com.muse.vault.core

import java.util.UUID

object SafExportKind {
    const val BACKUP = "backup"
    const val TEXT = "text"
}

/** 从 ViewModel 发给 VaultScreen 根部的 SAF 导出请求（payload 不在此对象里，存在 ExportWriteAuthorizer 内）。 */
data class SafExportRequest(val token: String, val kind: String, val suggestedName: String)

/**
 * 单次、绑定请求/URI、短 TTL 的 SAF 导出写盘授权状态机（M-6，纯 JVM 可测）。
 *
 * 背景：v3 下打开系统 CreateDocument 选择器必定触发 Activity onStop，而普通 onStop 会立即清零 VaultKey。
 * 为让用户明确发起的「保存加密备份 / 保存导出文本」仍可落盘，同时不削弱普通切后台清密钥：
 * - 用户点击保存时 [begin] 在内存中暂存待写载荷（不在 Compose remember/StateFlow/Bundle 中），TTL 默认 2 分钟；
 * - 根部 launcher 紧接调用 [markPickerLaunched] 声明“本次 onStop 将来自系统文件选择器”；
 * - [onHostStop]：仅当 picker 已声明启动且这是该次授权遭遇的**第一次** onStop 时保留授权（VaultKey 仍由
 *   ViewModel 照常清零）；普通切后台、准备导出后未启动选择器、或授权期间第二次 onStop 一律丢弃载荷；
 * - [onPickerResult]：只接受与我们发起请求的同一 kind + 非空 URI 的系统返回，一次性返回载荷并立即清除授权；
 *   取消选择、过期、重复回调或任何其它 URI 均得不到载荷；任何 kind 不匹配的返回同样立即作废本次授权（失败关闭）。
 * - 回调完成写盘后状态机已回到空闲，第二次返回/第二个 URI 不可能再写；[cancel] 用于登出/吊销立即丢弃。
 *
 * 真机 SAF 的 ActivityResult 时序（例如设备凭据/分屏）仍建议 instrumented/手工验证。
 */
class ExportWriteAuthorizer(
    private val clock: () -> Long = { System.nanoTime() / 1_000_000L },
    private val ttlMs: Long = DEFAULT_TTL_MS,
) {
    private data class Pending(
        val token: String,
        val kind: String,
        val payload: String,
        val createdAt: Long,
        val pickerLaunched: Boolean = false,
        val pickerStops: Int = 0,
    )

    private var pending: Pending? = null

    private fun expired(p: Pending): Boolean = clock() - p.createdAt > ttlMs

    /** 用户明确发起一次导出：替换并作废此前任何未完成授权，返回不可猜测的一次性 token。 */
    @Synchronized
    fun begin(kind: String, payload: String): String {
        val token = UUID.randomUUID().toString()
        pending = Pending(token = token, kind = kind, payload = payload, createdAt = clock())
        return token
    }

    /** 根部 launcher 在调用 launch 前声明；只能声明一次且必须在有效期内。 */
    @Synchronized
    fun markPickerLaunched(token: String): Boolean {
        val current = pending ?: return false
        if (current.token != token || current.pickerLaunched) return false
        if (expired(current)) {
            pending = null
            return false
        }
        pending = current.copy(pickerLaunched = true)
        return true
    }

    /**
     * Activity onStop 时调用（包括普通切后台与系统文件选择器导致的 onStop）。
     * 只有已声明 picker 启动且尚未容忍过任何 onStop 的那一次例外会被保留；其它情况立即清除载荷。
     */
    @Synchronized
    fun onHostStop() {
        val current = pending ?: return
        if (current.pickerLaunched && current.pickerStops == 0 && !expired(current)) {
            pending = current.copy(pickerStops = 1)
        } else {
            pending = null
        }
    }

    /**
     * 系统 CreateDocument 返回时调用。返回非 null 仅限：同一 kind、非空 URI、picker 已声明启动、
     * 未过期、未经历超过一次 onStop。任何返回都一次性消费授权：即使返回的 kind 不匹配或 URI 为空，
     * 也只返回 null 并清除状态，绝不把载荷交给另一个 launcher，且之后不能再用旧 token 重试。
     */
    @Synchronized
    fun onPickerResult(kind: String, uri: String?): String? {
        val current = pending ?: return null
        pending = null
        if (uri.isNullOrBlank() || kind != current.kind || !current.pickerLaunched || expired(current) || current.pickerStops > 1) {
            return null
        }
        return current.payload
    }

    @Synchronized
    fun cancel() {
        pending = null
    }

    @Synchronized
    fun hasPending(): Boolean = pending != null

    @Synchronized
    fun pendingKind(): String? = pending?.kind

    companion object {
        /** 导出授权的最长存活时间：2 分钟（短于旧的 5 分钟 SAF 暂存）。 */
        const val DEFAULT_TTL_MS: Long = 2 * 60 * 1000L
    }
}
