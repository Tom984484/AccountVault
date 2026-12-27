package com.muse.vault.core

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonObject

/**
 * 网络 DTO 与界面状态模型。
 * 字段名与 backend/worker.js 的 JSON 键一致；服务端可能省略的字段都带默认值。
 * 界面状态类（AuthState、GroupFilter、AppSettings 等）仅用于 Compose 状态，不参与序列化。
 */

/* ==================== 原生移动端认证 DTO ==================== */

@Serializable
data class LoginRequest(
    val password: String,
    val deviceId: String,
    val deviceName: String,
)

@Serializable
data class RefreshRequest(
    val deviceId: String,
    val refreshToken: String,
)

/** 二次验密请求：仅用于确认当前持令牌用户知道管理员密码，不换取任何新令牌，也不会写入持久层。 */
@Serializable
data class AdminReauthRequest(val password: String)

@Serializable
data class PairExchangeRequest(
    val pairCode: String,
    val deviceId: String,
    val deviceName: String,
)

@Serializable
data class PairQrPayload(
    @SerialName("server_url") val serverUrl: String = "",
    @SerialName("pair_code") val pairCode: String = "",
)

@Serializable
data class TokenResponse(
    val ok: Boolean = true,
    val tokenType: String = "Bearer",
    val accessToken: String = "",
    val accessExpiresAt: Long = 0,
    val expiresIn: Int = 900,
    val refreshToken: String = "",
    val refreshExpiresAt: Long = 0,
    val serverNow: Long = 0,
    val deviceId: String = "",
    val deviceName: String = "",
    val refreshGeneration: Int = 1,
    val paired: Boolean = false,
)

@Serializable
data class ErrorDto(
    val error: String = "请求失败",
    val code: String? = null,
    val retryAfterSeconds: Int? = null,
)

@Serializable
data class SimpleResponse(
    val ok: Boolean = false,
    val message: String? = null,
    val deviceId: String? = null,
    val currentDevice: Boolean? = null,
    val current: Boolean? = null,
)

@Serializable
data class DeviceDto(
    val deviceId: String = "",
    val deviceName: String = "",
    val createdAt: Long = 0,
    val lastActiveAt: Long = 0,
    val expiresAt: Long = 0,
    val current: Boolean = false,
)

@Serializable
data class DevicesResponse(
    val devices: List<DeviceDto> = emptyList(),
    val serverNow: Long = 0,
)

/* ==================== 账号、标签与 TOTP DTO ==================== */

@Serializable
data class AccountMeta(
    val id: String,
    val account: String = "",
    val email: String = "",
    val tags: List<String> = emptyList(),
    @SerialName("has_password") val hasPassword: Boolean = false,
    @SerialName("password_length") val passwordLength: Int = 0,
    @SerialName("has_totp") val hasTotp: Boolean = false,
    @SerialName("totp_secret_length") val totpSecretLength: Int = 0,
    @SerialName("totp_algorithm") val totpAlgorithm: String = "SHA1",
    @SerialName("totp_digits") val totpDigits: Int = 6,
    @SerialName("totp_period") val totpPeriod: Int = 30,
    val version: Int = 1,
    @SerialName("created_at") val createdAt: Long = 0,
    @SerialName("updated_at") val updatedAt: Long = 0,
    val broken: Boolean = false,
)

@Serializable
data class AccountsResponse(
    val accounts: List<AccountMeta> = emptyList(),
    val tags: List<String> = emptyList(),
    val decryptFailedCount: Int = 0,
    val legacyV1Count: Int = 0,
    val serverNow: Long = 0,
    val total: Int? = null,
    val hasMore: Boolean = false,
    val nextOffset: Int = 0,
    val summary: AccountsSummary = AccountsSummary(),
)

@Serializable
data class AccountsSummary(
    val total: Int = 0,
    val withTotp: Int = 0,
    val untagged: Int = 0,
    val tagCounts: List<TagCountDto> = emptyList(),
)

@Serializable
data class TagCountDto(
    val name: String = "",
    val count: Int = 0,
)

@Serializable
data class AccountResponse(val account: AccountMeta)

@Serializable
data class AccountWriteRequest(
    val account: String,
    val email: String,
    val password: String,
    @SerialName("totp_secret") val totpSecret: String = "",
    @SerialName("totp_algorithm") val totpAlgorithm: String = "SHA1",
    @SerialName("totp_digits") val totpDigits: Int = 6,
    @SerialName("totp_period") val totpPeriod: Int = 30,
    val tags: List<String> = emptyList(),
    @SerialName("clear_totp") val clearTotp: Boolean = false,
    val version: Int? = null,
)

@Serializable
data class RevealRequest(val fields: List<String> = listOf("password", "totp_secret"))

@Serializable
data class RevealResponse(
    val id: String,
    val password: String? = null,
    @SerialName("totp_secret") val totpSecret: String? = null,
)

@Serializable
data class TotpWindowDto(
    val window: Long = 0,
    val period: Int = 30,
    val digits: Int = 6,
    val algorithm: String = "SHA1",
    val codes: List<String> = emptyList(),
    val code: String? = null,
    val nextCode: String? = null,
    val error: Boolean? = null,
)

@Serializable
data class TotpResponse(
    val serverNow: Long = 0,
    val codes: Map<String, TotpWindowDto> = emptyMap(),
)

@Serializable
data class TagsResponse(val tags: List<String> = emptyList())

@Serializable
data class TagNameRequest(val name: String)

@Serializable
data class TagRenameRequest(val oldName: String, val newName: String)

@Serializable
data class TagMutationResponse(
    val ok: Boolean = false,
    val tags: List<String> = emptyList(),
    val updatedAccounts: Int = 0,
)

@Serializable
data class BatchImportRequest(val tag: String, val text: String)

@Serializable
data class BatchImportResponse(
    val ok: Boolean = false,
    val tag: String = "",
    val total: Int = 0,
    val imported: Int = 0,
    val updated: Int = 0,
    val dedupedInBatch: Int = 0,
    val failedCount: Int = 0,
    val errors: List<String> = emptyList(),
)

@Serializable
data class TextExportRequest(val password: String, val tag: String)

@Serializable
data class TextExportResponse(
    val ok: Boolean = false,
    val tag: String = "",
    val count: Int = 0,
    val dedupedCount: Int = 0,
    val brokenCount: Int = 0,
    val text: String = "",
)

@Serializable
data class BackupExportRequest(val password: String)

@Serializable
data class BackupExportResponse(val backup: JsonObject)

@Serializable
data class BackupImportRequest(
    val password: String,
    val conflictMode: String,
    val backup: JsonObject,
)

@Serializable
data class BackupImportResponse(
    val ok: Boolean = false,
    val totalInBackup: Int = 0,
    val imported: Int = 0,
    val skipped: Int = 0,
    val overwritten: Int = 0,
)

/* ==================== 双端设备 / 扫码登录网页 DTO ==================== */

@Serializable
data class SessionDto(
    val id: String = "",
    val type: String = "",
    val deviceName: String = "",
    val browser: String = "",
    val os: String = "",
    val ipMasked: String = "",
    val createdAt: Long = 0,
    val lastActiveAt: Long = 0,
    val expiresAt: Long = 0,
    val current: Boolean = false,
)

@Serializable
data class SessionsResponse(
    val ok: Boolean = false,
    val sessions: List<SessionDto> = emptyList(),
    val serverNow: Long = 0,
)

@Serializable
data class QrLoginTokenRequest(
    @SerialName("qr_token") val qrToken: String,
)

@Serializable
data class QrLoginApproveRequest(
    @SerialName("qr_token") val qrToken: String,
    val confirm: Boolean = true,
)

@Serializable
data class QrLoginInspectResponse(
    val ok: Boolean = false,
    val state: String = "",
    val browser: String = "",
    val os: String = "",
    @SerialName("ip_masked") val ipMasked: String = "",
    @SerialName("created_at") val createdAt: Long = 0L,
    @SerialName("scanned_at") val scannedAt: Long = 0L,
    @SerialName("expires_at") val expiresAt: Long = 0L,
    @SerialName("device_name") val deviceName: String = "",
)

@Serializable
data class QrLoginApproveResponse(
    val ok: Boolean = false,
    val status: String = "",
    @SerialName("expires_at") val expiresAt: Long = 0L,
)

data class WebLoginApproval(
    val qrToken: String,
    val browser: String,
    val os: String,
    val ipMasked: String,
    val createdAt: Long,
    val scannedAt: Long,
    val expiresAt: Long,
)

/* ==================== 界面状态模型 ==================== */

sealed interface AuthState {
    data object Checking : AuthState
    data object LoggedOut : AuthState
    data object LoggedIn : AuthState
}

sealed interface GroupFilter {
    data object Overview : GroupFilter
    data object All : GroupFilter
    data object Untagged : GroupFilter
    data class Tag(val name: String) : GroupFilter

    fun title(): String = when (this) {
        Overview -> "账号总览"
        All -> "全部账号"
        Untagged -> "未分组"
        is Tag -> name
    }

    fun apiTag(): String? = when (this) {
        Overview -> null
        All -> null
        Untagged -> "__UNTAGGED__"
        is Tag -> name
    }
}

enum class ViewMode { List, Cards }

enum class SortMode(val label: String) {
    UpdatedDesc("按更新时间"),
    AccountAsc("按账号名 A → Z"),
    AccountDesc("按账号名 Z → A"),
}

enum class AppTheme(val storageValue: String, val label: String) {
    System("system", "跟随系统"),
    Light("light", "浅色"),
    Dark("dark", "深色");

    companion object {
        fun from(value: String): AppTheme = entries.firstOrNull { it.storageValue == value } ?: System
    }
}

data class AppSettings(
    val theme: AppTheme = AppTheme.System,
    val biometricLock: Boolean = false,
    val blockScreenshots: Boolean = true,
    val clipboardClearSeconds: Int = 30,
)

data class RevealedSecret(
    val password: String = "",
    val totpSecret: String = "",
)

data class LiveTotp(
    val window: Long,
    val period: Int,
    val digits: Int,
    val codes: List<String>,
    val serverNowMs: Long,
    val baseElapsedMs: Long,
)

data class TotpDisplay(
    val code: String,
    val remainingSeconds: Int,
    val period: Int,
    val digits: Int,
)

data class LoginUiState(
    val checking: Boolean = true,
    val serverInput: String = "",
    val busy: Boolean = false,
    val error: String? = null,
    val hasStoredSession: Boolean = false,
    val pairConfirmation: PairQrConfirmation? = null,
)

/**
 * 扫码配对的目标确认信息：只含规范化后的服务器源站与主机名，供界面明确展示并由用户手动确认。
 * 二维码里的配对码只保存在 ViewModel 的私有字段中，不进入该模型、界面状态或日志。
 */
data class PairQrConfirmation(
    val origin: String,
    val host: String,
)

data class VaultUiState(
    val accounts: List<AccountMeta> = emptyList(),
    val tags: List<String> = emptyList(),
    val group: GroupFilter = GroupFilter.Overview,
    val searchQuery: String = "",
    val searchExpanded: Boolean = false,
    val viewMode: ViewMode = ViewMode.List,
    val sortMode: SortMode = SortMode.UpdatedDesc,
    val loading: Boolean = false,
    val refreshing: Boolean = false,
    val loadingMore: Boolean = false,
    val hasMore: Boolean = false,
    val nextOffset: Int = 0,
    val totalFiltered: Int = 0,
    val summaryTotal: Int = 0,
    val summaryWithTotp: Int = 0,
    val summaryUntagged: Int = 0,
    val tagCounts: List<TagCountDto> = emptyList(),
    val totp: Map<String, LiveTotp> = emptyMap(),
    val tickElapsedMs: Long = 0L,
    val revealed: Map<String, RevealedSecret> = emptyMap(),
    val devices: List<SessionDto> = emptyList(),
    val devicesLoading: Boolean = false,
    val currentDeviceId: String = "",
    val currentDeviceName: String = "",
)

sealed interface UiEvent {
    data class Toast(val text: String) : UiEvent
}
