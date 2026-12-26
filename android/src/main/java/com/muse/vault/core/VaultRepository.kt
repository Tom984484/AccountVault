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

    suspend fun getAccounts(): AccountsResponse = apiCall { api().getAccounts() }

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

    suspend fun logout(): SimpleResponse = apiCall { api().logout() }
}
