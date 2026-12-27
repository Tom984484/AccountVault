package com.muse.vault.core

import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull

/**
 * 给每个经 AuthInterceptor 发出的请求打上的会话绑定标记（仅存在于进程内存的 OkHttp Request tag）。
 * origin 为规范化 `scheme://host:port`，epoch 为 SessionManager 的凭据代际，requestId 唯一标识一次请求尝试
 * （用于把“刷新临时失败”只改写回同一个请求，绝不污染后来管理员验密等真正 401 的语义）。
 */
data class SessionTag(val origin: String, val epoch: Long, val requestId: String = "")

/** 刷新令牌提交到 SecureStore 的结果（AV-A02/A03）：只有 Saved 才能重试原请求。 */
enum class RefreshCommitResult { SAVED, STALE_SESSION, WRITE_FAILED }

/** 规范化 origin 的纯函数：默认端口由 HttpUrl.port 显式给出，避免字符串前缀/后缀误判。 */
object SessionOrigin {
    fun requestOrigin(url: HttpUrl): String = "${url.scheme}://${url.host}:${url.port}"

    fun baseOrigin(baseUrl: String): String = baseUrl.toHttpUrlOrNull()?.let { requestOrigin(it) } ?: ""
}

/**
 * 凭据注入/重试的纯判定（AV-A02）：
 * - AuthInterceptor 只在请求 origin 与当前已保存服务器 origin 完全相等时注入当前 Access Token；
 * - TokenAuthenticator 只在请求 origin == 当前服务器、tag.origin == 当前服务器、tag.epoch == 当前代际时才能
 *   复用当前 token 或调用 refresh；旧服务器 A 的迟到 401 在切换到 B 后绝不拿到 B 的 token，也不触发 refresh。
 */
object SessionCredentialPolicy {
    fun isCurrentTag(tag: SessionTag?, requestOrigin: String, currentOrigin: String, currentEpoch: Long): Boolean =
        tag != null && currentOrigin.isNotEmpty() && tag.origin == currentOrigin &&
            requestOrigin == currentOrigin && tag.epoch == currentEpoch

    fun shouldAttach(requestOrigin: String, currentOrigin: String): Boolean =
        currentOrigin.isNotEmpty() && requestOrigin == currentOrigin

    /** 同一会话代际内另一请求已完成刷新：当前 token 已不同于失败请求的 Authorization 时可以直接复用。 */
    fun canReuseCurrentToken(failedAuthorization: String?, currentToken: String): Boolean =
        failedAuthorization != null && currentToken.isNotBlank() && "Bearer $currentToken" != failedAuthorization

    /** 只有同一请求尝试（origin+epoch+requestId）的临时刷新失败才允许改写其原始 401。 */
    fun isTransientFor(tag: SessionTag?, markerOrigin: String, markerEpoch: Long, markerRequestId: String): Boolean =
        tag != null && tag.origin == markerOrigin && tag.epoch == markerEpoch && tag.requestId == markerRequestId

    /**
     * 刷新结果提交前（已在凭据锁内）再次确认：捕获的 origin/epoch 仍等于当前值。
     * 否则须丢弃旧 refresh 结果（STALE_SESSION），不得调用 saveTokens 写回或重试旧请求。
     */
    fun canCommitRefreshedTokens(capturedOrigin: String, capturedEpoch: Long, currentOrigin: String, currentEpoch: Long): Boolean =
        capturedOrigin.isNotEmpty() && capturedOrigin == currentOrigin && capturedEpoch == currentEpoch
}

/** 一次 401 在凭据锁内校验当前 tag 并消费专属临时失败标记后的互斥结论。 */
sealed interface TransientFailureDecision {
    /** 当前请求尝试自己持有刷新临时失败标记；只能消费这一次。 */
    data class Transient(val error: ApiException) : TransientFailureDecision

    /** tag 仍属于当前会话，但没有本请求的临时失败标记：这是需要按原语义处理的 401。 */
    data object NotTransient : TransientFailureDecision

    /** tag 已不属于当前 origin/epoch；且不得读取任何标记，也不得据此吊销新会话。 */
    data object SessionChanged : TransientFailureDecision
}

/**
 * AV-B01：刷新临时失败标记按完整 [SessionTag]（origin + epoch + 唯一 requestId）隔离。
 *
 * - `note` 仅接受属于当前 origin/epoch 且 requestId 非空的 tag；旧请求迟到的失败不能写入新会话。
 * - `consume` 在同一内部锁内校验当前 tag 并只移除自己的标记；别的请求的标记绝不会被读取或清除。
 * - `clear` 仅由 SessionManager 在递增凭据代际时调用，整体丢弃上一代所有标记。
 *
 * SessionManager 还要求调用方在 credentialLock 内调用本类，使当前快照与标记操作相对于登录/logout/expire 原子。
 * 内部锁让本结构也能脱离 Android SecureStore 做真实多线程 JVM 回归。
 */
class TransientFailureRegistry {
    private val lock = Any()
    private val byRequest = HashMap<SessionTag, ApiException>()

    fun note(tag: SessionTag, error: ApiException, currentOrigin: String, currentEpoch: Long): Boolean =
        synchronized(lock) {
            val belongsToCurrentSession = tag.requestId.isNotBlank() &&
                SessionCredentialPolicy.isCurrentTag(tag, tag.origin, currentOrigin, currentEpoch)
            if (!belongsToCurrentSession) return false
            byRequest[tag] = error
            true
        }

    fun consume(
        tag: SessionTag?,
        requestOrigin: String,
        currentOrigin: String,
        currentEpoch: Long,
    ): TransientFailureDecision = synchronized(lock) {
        if (!SessionCredentialPolicy.isCurrentTag(tag, requestOrigin, currentOrigin, currentEpoch) || tag == null) {
            return TransientFailureDecision.SessionChanged
        }
        val error = byRequest.remove(tag)
        return if (error == null) TransientFailureDecision.NotTransient else TransientFailureDecision.Transient(error)
    }

    fun clear() {
        synchronized(lock) { byRequest.clear() }
    }
}

/** 刷新令牌的结果分类（AV-A03）：只有刷新端点明确拒绝（HTTP 401）才算吊销。 */
sealed interface RefreshOutcome {
    data class Success(val accessToken: String) : RefreshOutcome
    data object Revoked : RefreshOutcome
    data class Transient(val error: ApiException) : RefreshOutcome
}

object RefreshFailurePolicy {
    /** 仅 /api/mobile/refresh 返回的 HTTP 401 代表 refresh token 被撤销/轮换重放。403/429/5xx/断网均不是吊销。 */
    fun isRevokedStatus(status: Int): Boolean = status == 401

    /** refresh 端点的 401（不含 invalid_password 语义）→ Revoked；其它一律 Transient，保留离线副本。 */
    fun classifyStatus(status: Int, message: String?, code: String?, retryAfterSeconds: Int? = null): RefreshOutcome =
        if (isRevokedStatus(status)) RefreshOutcome.Revoked
        else RefreshOutcome.Transient(ApiException(message ?: "刷新登录状态暂时失败，请稍后重试", status, code, retryAfterSeconds))
}
