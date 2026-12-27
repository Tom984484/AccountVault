package com.muse.vault.core

/**
 * 远端吊销判定（纯逻辑，JVM 可测）：
 * - 只有 HTTP 401 且不是 `code=invalid_password` 的二次验密拒绝，才代表会话/刷新令牌被吊销；
 * - 网络错误（status=0）、超时、426 客户端升级提示、403 权限错误、429 限流都绝不能擦除离线包；
 * - 管理员密码校验失败（/api/mobile/reauth 的 401 invalid_password）与离线数据无关，不得误擦。
 *
 * 注：OkHttp 的 TokenAuthenticator 仅在 refresh 返回 401 时调用 SessionManager.expireIfCurrent(tag)
 * （旧 origin/旧代际的迟到响应不擦新会话）；ViewModel 收到 SessionEvent.Expired 后统一执行离线包/硬件封装清除；本策略用于请求路径上
 * （如同步、启动刷新）对 ApiException 的显式判定，两条路径共用同一清除动作。
 */
object SessionRevocationPolicy {
    const val INVALID_PASSWORD_CODE = "invalid_password"

    fun isRevocation(status: Int, code: String?): Boolean =
        status == 401 && code != INVALID_PASSWORD_CODE

    fun isRevocation(error: ApiException): Boolean = isRevocation(error.status, error.code)

    fun isRevocation(throwable: Throwable?): Boolean = throwable is ApiException && isRevocation(throwable)

    /** 网络层错误（无 HTTP 响应）绝不擦除离线副本。 */
    fun isNetworkFailure(status: Int): Boolean = status == 0
}
