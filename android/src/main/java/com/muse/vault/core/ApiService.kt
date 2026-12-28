package com.muse.vault.core

import retrofit2.http.Body
import retrofit2.http.DELETE
import retrofit2.http.GET
import retrofit2.http.Header
import retrofit2.http.HTTP
import retrofit2.http.POST
import retrofit2.http.PUT
import retrofit2.http.Path
import retrofit2.http.Query
import retrofit2.http.Tag

/** 原生认证接口：不附加 Authorization、不携带 Cookie，由独立 OkHttpClient 调用。 */
interface MobileAuthApi {
    @POST("api/mobile/login")
    suspend fun login(@Body body: LoginRequest): TokenResponse

    @POST("api/mobile/refresh")
    suspend fun refresh(@Body body: RefreshRequest, @Tag sessionTag: SessionTag?): TokenResponse

    @POST("api/mobile/pair/exchange")
    suspend fun pairExchange(@Body body: PairExchangeRequest): TokenResponse
}

/** 业务接口：由 AuthInterceptor 注入 Bearer，并由 TokenAuthenticator 自动刷新。 */
interface VaultApi {
    /** 管理员密码二次验密：仅返回 {ok:true}，不返回或轮换令牌；401 invalid_password 不触发令牌刷新。 */
    @POST("api/mobile/reauth")
    suspend fun reauthAdmin(@Body body: AdminReauthRequest): SimpleResponse

    @GET("api/accounts")
    suspend fun getAccounts(
        @Query("limit") limit: Int = 40,
        @Query("offset") offset: Int = 0,
        @Query("group") group: String? = null,
        @Query("q") q: String? = null,
        @Query("sort") sort: String = "updated",
    ): AccountsResponse

    @POST("api/accounts")
    suspend fun createAccount(@Body body: AccountWriteRequest): AccountResponse

    @PUT("api/accounts/{id}")
    suspend fun updateAccount(@Path("id") id: String, @Body body: AccountWriteRequest): AccountResponse

    @DELETE("api/accounts/{id}")
    suspend fun deleteAccount(@Path("id") id: String): SimpleResponse

    @POST("api/accounts/{id}/reveal")
    suspend fun reveal(@Path("id") id: String, @Body body: RevealRequest = RevealRequest()): RevealResponse

    @GET("api/totp")
    suspend fun getTotp(
        @Query("ids") ids: String,
        @Query("windows") windows: Int = 4,
    ): TotpResponse

    @GET("api/tags")
    suspend fun getTags(): TagsResponse

    @POST("api/tags")
    suspend fun createTag(@Body body: TagNameRequest): TagMutationResponse

    @PUT("api/tags")
    suspend fun renameTag(@Body body: TagRenameRequest): TagMutationResponse

    // OkHttp 支持带 JSON 请求体的 DELETE；Retrofit 需用 @HTTP 声明 hasBody = true
    @HTTP(method = "DELETE", path = "api/tags", hasBody = true)
    suspend fun deleteTag(@Body body: TagNameRequest): TagMutationResponse

    @POST("api/accounts/batch-import")
    suspend fun batchImport(@Body body: BatchImportRequest): BatchImportResponse

    @POST("api/accounts/text-export")
    suspend fun textExport(@Body body: TextExportRequest): TextExportResponse

    @POST("api/backup/export")
    suspend fun exportBackup(@Body body: BackupExportRequest): BackupExportResponse

    @POST("api/backup/import")
    suspend fun importBackup(@Body body: BackupImportRequest): BackupImportResponse

    @GET("api/mobile/devices")
    suspend fun getDevices(): DevicesResponse

    @DELETE("api/mobile/devices/{deviceId}")
    suspend fun deleteDevice(@Path("deviceId") deviceId: String): SimpleResponse

    @GET("api/sessions")
    suspend fun getSessions(): SessionsResponse

    @DELETE("api/sessions/{id}")
    suspend fun deleteSession(@Path("id") id: String): SimpleResponse

    @POST("api/qr-login/inspect")
    suspend fun inspectQrLogin(@Body body: QrLoginTokenRequest): QrLoginInspectResponse

    @POST("api/qr-login/approve")
    suspend fun approveQrLogin(@Body body: QrLoginApproveRequest): QrLoginApproveResponse

    @POST("api/mobile/logout")
    suspend fun logout(): SimpleResponse

    /* ---------- v3 零知识盲存储（active 时唯一允许的业务数据接口） ---------- */

    @GET("api/zk/status")
    suspend fun zkStatus(): ZkStatusResponse

    @GET("api/zk/records")
    suspend fun getZkRecords(@Query("since") since: Long? = null): ZkRecordsResponse

    @POST("api/zk/records")
    suspend fun createZkRecord(@Body body: ZkRecordWriteRequest): ZkRecordWriteResponse

    @PUT("api/zk/records/{id}")
    suspend fun updateZkRecord(@Path("id") id: String, @Body body: ZkRecordUpdateRequest): ZkRecordWriteResponse

    @DELETE("api/zk/records/{id}")
    suspend fun deleteZkRecord(@Path("id") id: String, @Query("version") version: Int): SimpleResponse

    @PUT("api/zk/tags")
    suspend fun putZkTags(@Body body: ZkTagsRequest): ZkTagsWriteResponse

    /** 退出登录（本地已先清凭证）：用调用前捕获的 Access Token 做一次 best-effort 服务端撤销，不触发刷新。 */
    @POST("api/mobile/logout")
    suspend fun logoutWithAuthorization(@Header("Authorization") authorization: String): SimpleResponse
}
