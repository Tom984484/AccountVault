package com.muse.vault.core

import java.util.UUID

/** M-6：由根部 OpenDocument launcher 承接的两种导入文件选择（仅 v3 使用；legacy 保持本地选择器）。 */
object SafImportKind {
    const val BACKUP = "import_backup"
    const val TEXT = "import_text"

    fun isValid(kind: String): Boolean = kind == BACKUP || kind == TEXT

    fun mimeTypes(kind: String): Array<String> = when (kind) {
        BACKUP -> arrayOf("application/json", "text/plain", "application/octet-stream")
        TEXT -> arrayOf("text/plain", "text/*")
        else -> emptyArray()
    }
}

/** ViewModel 发给 VaultScreen 根部 launcher 的一次性请求；文件明文永远不进入此请求或 StateFlow。 */
data class SafImportRequest(val token: String, val kind: String)

/** 可供 Compose 观察的就绪通知（仅 token/kind/预期服务器/目标分组，不含文件名或文件内容）。 */
data class SafImportReadyMeta(
    val token: String,
    val kind: String,
    val expectedUrl: String,
    val targetTag: String?,
)

/** 根部 OpenDocument 回调通过授权校验后得到的受限读取凭据。 */
data class SafImportGrant(
    val token: String,
    val kind: String,
    val expectedUrl: String,
    val targetTag: String?,
    val uri: String,
)

/** 解锁后一次性交给对应 Sheet 的内容；只在内存授权槽位中停留，不在 remember/StateFlow/Bundle。 */
data class SafImportPayload(
    val kind: String,
    val expectedUrl: String,
    val targetTag: String?,
    val fileName: String,
    val text: String,
)

/**
 * M-6（R-M6）导入选择授权状态机（纯 JVM，可注入时钟/TTL）：
 *
 * 1. `begin`：用户明确点击「选择文件」时创建一次性 token，并绑定导入类型、预期服务器 origin、文本导入目标分组。
 * 2. `markPickerLaunched`：根部 launcher 在实际 launch 前声明；之后第一次 onHostStop 被视为系统选择器导致并容忍
 *    （v3 仍照常锁定、Sheet 仍关闭，token 不丢）。未声明启动的普通后台、已声明后再次 onStop、过期均整槽作废。
 * 3. `onPickerResult`：仅同一 kind、非空 URI、已经声明启动且未过期时一次性进入 READING；取消/错 kind/重复返回都清槽。
 * 4. `completeRead`：受限读取成功后进入 READY。READY 在 v3 自锁期间保留（没有新的 onStop 就不清）；若期间普通后台
 *    再次触发 `onHostStop`，整个槽位和已读文本立即丢弃。文件内容只存在此对象的内存字段，不进入 StateFlow。
 * 5. `takeReady`：解锁后由对应 Sheet 按同一 token/kind、当前服务器 origin 恰好等于预期 URL 时原子取走并清槽；
 *    `cancel`（登出/吊销/会话重建/启动失败）和 TTL 过期都会丢弃文本且不可重试。
 */
class SafImportAuthorizer(
    private val clock: () -> Long = { System.nanoTime() / 1_000_000L },
    private val ttlMs: Long = DEFAULT_TTL_MS,
) {
    private enum class Phase { PICKING, READING, READY }

    private data class Pending(
        val token: String,
        val kind: String,
        val expectedUrl: String,
        val targetTag: String?,
        val createdAt: Long,
        val phase: Phase = Phase.PICKING,
        val pickerLaunched: Boolean = false,
        val pickerStops: Int = 0,
        val fileName: String = "",
        val text: String? = null,
    )

    private var pending: Pending? = null

    private fun expired(p: Pending): Boolean = clock() - p.createdAt > ttlMs

    /** 开始一次导入文件选择；替换并清空任何旧的待处理内容。参数无效时返回 null。 */
    @Synchronized
    fun begin(kind: String, expectedUrl: String, targetTag: String? = null): String? {
        if (!SafImportKind.isValid(kind) || expectedUrl.isBlank()) return null
        if (kind == SafImportKind.TEXT && targetTag.isNullOrBlank()) return null
        val token = UUID.randomUUID().toString()
        pending = Pending(token, kind, expectedUrl, targetTag, clock())
        return token
    }

    /** 根部 launcher 在调用 launch 前声明；只可声明一次且仅限有效 PICKING 槽位。 */
    @Synchronized
    fun markPickerLaunched(token: String): Boolean {
        val current = pending ?: return false
        if (current.token != token || current.phase != Phase.PICKING || current.pickerLaunched) return false
        if (expired(current)) {
            pending = null
            return false
        }
        pending = current.copy(pickerLaunched = true)
        return true
    }

    /**
     * Activity onStop：仅“已声明启动的 picker + PICKING + 第一次 onStop”容忍，其余（普通后台、READING/READY 的
     * 再次 onStop、过期）均立即清除整个授权与已暂存文本，fail-closed。
     */
    @Synchronized
    fun onHostStop() {
        val current = pending ?: return
        if (current.phase == Phase.PICKING && current.pickerLaunched && current.pickerStops == 0 && !expired(current)) {
            pending = current.copy(pickerStops = 1)
        } else {
            pending = null
        }
    }

    /** 根部 launcher 的 URI 返回。任何返回（含取消/错类型/重复）都只消费一次，不匹配即清槽。 */
    @Synchronized
    fun onPickerResult(kind: String, uri: String?): SafImportGrant? {
        val current = pending ?: return null
        if (uri.isNullOrBlank() || kind != current.kind || current.phase != Phase.PICKING ||
            !current.pickerLaunched || expired(current) || current.pickerStops > 1
        ) {
            pending = null
            return null
        }
        pending = current.copy(phase = Phase.READING)
        return SafImportGrant(current.token, current.kind, current.expectedUrl, current.targetTag, uri)
    }

    /** 受限读取成功：把文本放入同一 token 的内存槽位。错 token、非 READING、过期均拒绝且不泄漏文本。 */
    @Synchronized
    fun completeRead(token: String, fileName: String, text: String): Boolean {
        val current = pending ?: return false
        if (current.token != token) return false
        if (current.phase != Phase.READING || expired(current)) {
            pending = null
            return false
        }
        pending = current.copy(phase = Phase.READY, fileName = fileName.take(255), text = text)
        return true
    }

    /** 读取失败（过大/不可读/非 UTF-8）：清槽，不允许沿用读取了一半的内容。 */
    @Synchronized
    fun failRead(token: String): Boolean {
        if (pending?.token != token) return false
        pending = null
        return true
    }

    /** 非敏感就绪描述，供 ViewModel 在解锁后重开对应 Sheet；过期时顺带清槽。 */
    @Synchronized
    fun readyMeta(): SafImportReadyMeta? {
        val current = pending ?: return null
        if (expired(current)) {
            pending = null
            return null
        }
        if (current.phase != Phase.READY) return null
        return SafImportReadyMeta(current.token, current.kind, current.expectedUrl, current.targetTag)
    }

    /**
     * 解锁后一次性取走内容。同一 token/kind 但当前服务器 origin 不等于预期 URL 时整槽作废并返回 null；
     * 错 token/kind 不会读到任何字段，也不会得到再次尝试的机会。
     */
    @Synchronized
    fun takeReady(token: String, kind: String, currentUrl: String): SafImportPayload? {
        val current = pending ?: return null
        if (expired(current)) {
            pending = null
            return null
        }
        if (current.phase != Phase.READY || current.token != token || current.kind != kind) return null
        pending = null
        if (currentUrl != current.expectedUrl) return null
        val text = current.text ?: return null
        return SafImportPayload(current.kind, current.expectedUrl, current.targetTag, current.fileName, text)
    }

    @Synchronized
    fun cancel() {
        pending = null
    }

    @Synchronized
    fun hasPending(): Boolean {
        val current = pending ?: return false
        if (!expired(current)) return true
        pending = null
        return false
    }

    @Synchronized
    fun pendingKind(): String? = pending?.kind

    companion object {
        /** 覆盖选择文件、v3 自锁与用户重新解锁的最长等待：3 分钟；超时即丢弃，需重新发起。 */
        const val DEFAULT_TTL_MS: Long = 3 * 60 * 1000L
    }
}
