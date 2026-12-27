package com.muse.vault.core

import kotlinx.serialization.json.JsonObject

/**
 * 网络仓库：所有 Retrofit 调用统一走 apiCall，把 HTTP / 网络 / 序列化错误转换成可读的 ApiException。
 * 这里不保存任何密码、种子或 Token 明文；Token 只由 SecureStore 管理。
 */
class VaultRepository(
    private val hub: NetworkHub,
    private val store: SecureStore,
) {
    private fun api(): VaultApi = hub.vaultApi(store.baseUrl)

    suspend fun login(baseUrl: String, request: LoginRequest): TokenResponse =
        apiCall { hub.authApi(baseUrl).login(request) }

    suspend fun exchangePair(baseUrl: String, request: PairExchangeRequest): TokenResponse =
        apiCall { hub.authApi(baseUrl).pairExchange(request) }

    suspend fun refreshForStartup(): TokenResponse = hub.forceRefreshForStartup()

    /**
     * 管理员密码二次确认。密码只作为本次请求体发送给当前已登录的服务器，不落盘、不记日志。
     * 失败抛 ApiException：401 密码错误、429 限流（retryAfterSeconds 可用于退避倒计时）。
     */
    suspend fun reauthenticateAdmin(password: String) {
        val response = apiCall { api().reauthAdmin(AdminReauthRequest(password)) }
        if (!response.ok) throw ApiException("管理员密码验证失败，请重试", 401)
    }

    suspend fun getAccounts(
        limit: Int = PAGE_SIZE,
        offset: Int = 0,
        group: String? = null,
        query: String? = null,
        sort: String = "updated",
    ): AccountsResponse = apiCall {
        api().getAccounts(
            limit = limit,
            offset = offset,
            group = group,
            q = query,
            sort = sort,
        )
    }

    suspend fun createAccount(request: AccountWriteRequest): AccountMeta =
        apiCall { api().createAccount(request).account }

    suspend fun updateAccount(id: String, request: AccountWriteRequest): AccountMeta =
        apiCall { api().updateAccount(id, request).account }

    suspend fun deleteAccount(id: String): SimpleResponse = apiCall { api().deleteAccount(id) }

    suspend fun reveal(id: String): RevealResponse =
        apiCall { api().reveal(id, RevealRequest(listOf("password", "totp_secret"))) }

    suspend fun getTotp(ids: String, windows: Int = 4): TotpResponse =
        apiCall { api().getTotp(ids, windows) }

    suspend fun createTag(name: String): TagMutationResponse =
        apiCall { api().createTag(TagNameRequest(name)) }

    suspend fun renameTag(oldName: String, newName: String): TagMutationResponse =
        apiCall { api().renameTag(TagRenameRequest(oldName, newName)) }

    suspend fun deleteTag(name: String): TagMutationResponse =
        apiCall { api().deleteTag(TagNameRequest(name)) }

    suspend fun batchImport(tag: String, text: String): BatchImportResponse =
        apiCall { api().batchImport(BatchImportRequest(tag, text)) }

    suspend fun textExport(password: String, tag: String): TextExportResponse =
        apiCall { api().textExport(TextExportRequest(password, tag)) }

    suspend fun exportBackup(password: String): JsonObject =
        apiCall { api().exportBackup(BackupExportRequest(password)).backup }

    suspend fun importBackup(password: String, conflictMode: String, backup: JsonObject): BackupImportResponse =
        apiCall { api().importBackup(BackupImportRequest(password, conflictMode, backup)) }

    suspend fun getDevices(): DevicesResponse = apiCall { api().getDevices() }

    suspend fun deleteDevice(deviceId: String): SimpleResponse = apiCall { api().deleteDevice(deviceId) }

    suspend fun getSessions(): SessionsResponse = apiCall { api().getSessions() }

    suspend fun deleteSession(id: String): SimpleResponse = apiCall { api().deleteSession(id) }

    suspend fun inspectQrLogin(qrToken: String): QrLoginInspectResponse =
        apiCall { api().inspectQrLogin(QrLoginTokenRequest(qrToken)) }

    suspend fun approveQrLogin(qrToken: String): QrLoginApproveResponse =
        apiCall { api().approveQrLogin(QrLoginApproveRequest(qrToken, confirm = true)) }

    suspend fun logout(): SimpleResponse = apiCall { api().logout() }

    companion object {
        const val PAGE_SIZE = 40
        const val OVERVIEW_RECENT_LIMIT = 6
    }
}
