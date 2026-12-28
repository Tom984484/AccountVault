package com.muse.vault.core

import com.muse.vault.core.offline.OfflineModePolicy
import com.muse.vault.core.offline.OfflineUiCapabilities
import com.muse.vault.core.offline.VaultDataMode
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonObject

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
    val currentVersion: Int? = null,
    val tagsCiphertext: String? = null,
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
    val attached: Int = 0,
    val dedupedInBatch: Int = 0,
    val failedCount: Int = 0,
    /** R-M1：提交结果待确认的记录数（不计入 imported/updated/attached，也不等于确定失败；可能稍后落库，请刷新核对）。 */
    val pending: Int = 0,
    val errors: List<String> = emptyList(),
    val error: String? = null,
    val partial: Boolean = false,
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
    val unsafeCount: Int = 0,
    val warning: String = "",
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
    /** R-M1：创建提交结果待确认的记录数（未计入 imported，不自动重发；刷新后核验）。 */
    val pending: Int = 0,
    /** M-5/R-M1：不影响已确认记录、但用户必须知晓的未同步/待确认告警（标签目录容量冲突等）。 */
    val warnings: List<String> = emptyList(),
    /** M-5：备份恢复后标签目录未能完整同步时的专门告警（含缺失数量与名称）；null 表示目录已完整同步或本次无需同步。 */
    val tagWarning: String? = null,
    val error: String? = null,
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
    /** v3 零知识模式：用 Web 临时公钥封装的 VaultKey；legacy 模式下为 null 且不序列化。 */
    @SerialName("zk_sealed_key") val zkSealedKey: String? = null,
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
    @SerialName("zk_required") val zkRequired: Boolean = false,
    @SerialName("zk_public_key") val zkPublicKey: String = "",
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
    val zkRequired: Boolean = false,
    val zkPublicKey: String = "",
)

/* ==================== v3 零知识盲存储 DTO ==================== */

@Serializable
data class ZkStatusResponse(
    val ok: Boolean = false,
    @SerialName("zk_enabled") val zkEnabled: Boolean = false,
    @SerialName("zk_state") val zkState: String = "legacy",
    val keyBundle: JsonObject? = null,
    val serverNow: Long = 0,
)

@Serializable
data class ZkRecordDto(
    val id: String = "",
    val version: Int = 1,
    val ciphertext: String = "",
    val createdAt: Long = 0,
    val updatedAt: Long = 0,
)

@Serializable
data class ZkRecordsResponse(
    val ok: Boolean = true,
    val records: List<ZkRecordDto> = emptyList(),
    val deletedIds: List<String> = emptyList(),
    val tagsCiphertext: String? = null,
    val tagsVersion: Int = 0,
    val cursor: Long = 0,
    val full: Boolean = false,
    val hasMore: Boolean = false,
)

@Serializable
data class ZkRecordWriteRequest(
    val id: String? = null,
    val ciphertext: String,
)

@Serializable
data class ZkRecordUpdateRequest(
    val ciphertext: String,
    val version: Int,
)

@Serializable
data class ZkRecordWriteResponse(
    val ok: Boolean = true,
    val record: ZkRecordDto = ZkRecordDto(),
)

@Serializable
data class ZkTagsRequest(val ciphertext: String, val version: Int)

@Serializable
data class ZkTagsWriteResponse(
    val ok: Boolean = true,
    val tagsCiphertext: String? = null,
    val tagsVersion: Int = 0,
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

/** 服务端零知识状态（由 /api/zk/status 决定）；Unknown 表示尚未成功查询，绝不能回退调用旧业务接口。 */
enum class ZkModeUi { Unknown, Legacy, Migrating, Active }

/** 离线包元信息（不含任何明文或密钥）。 */
data class OfflineMeta(val enabled: Boolean = false, val lastSyncAt: Long = 0L)

/** v3 解锁后的装载结果：正常联网装载，或因网络失败自动回退到离线快照（只读）。 */
enum class ZkUnlockOutcome { ONLINE, OFFLINE_FALLBACK }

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
    /** 严格二选一数据源开关：false = 仅在线模式（无本地离线包）；true = 仅离线只读模式（零云端拉取）。 */
    val offlineMode: Boolean = false,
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
    /** 由 /api/zk/status 决定的模式；Unknown 时界面只显示加载/重试，不调用旧业务接口。 */
    val zkMode: ZkModeUi = ZkModeUi.Unknown,
    /** v3 已解锁：VaultKey 与解密缓存只在内存。legacy 模式不使用此字段。 */
    val zkUnlocked: Boolean = false,
    val zkBusy: Boolean = false,
    val zkError: String? = null,
    /** /api/zk/status 查询失败提示；此时 zkMode 仍为 Unknown，界面提供重试。 */
    val zkStatusError: String? = null,
    /** 当前为严格二选一的离线只读数据源（仅由离线模式开关显式开启，与在线模式互斥）。 */
    val offlineMode: Boolean = false,
    /** 与 [offlineMode] 严格一致：仅离线模式保留本地加密快照，在线模式绝不保留离线包。 */
    val offlineEnabled: Boolean = false,
    val offlineLastSyncAt: Long = 0L,
    /** SecureStore 中存在硬件封装的 VaultKey（独立于在线/离线模式，两种模式下均可快捷生物解锁）。 */
    val offlineHardwareWrap: Boolean = false,
    /**
     * 一次性自动硬件封装引导令牌（等于本次解锁代际），仅 Active 下用用户密钥在线解锁成功、
     * 已开启生物识别锁且尚无硬件封装时非 null。UI 通过 [VaultViewModel.beginAutoHardwareWrap] 领取即清空，
     * 同一 token 不会重复/循环弹系统认证；切后台、自锁、退出或新解锁尝试都会把它清为 null。
     */
    val autoHardwareWrapToken: Long? = null,
    /**
     * 应用锁硬件解封成功后调用 unlockZkWithVaultKey(raw) 的异步装载期间为 true：
     * ZkGateDialog 据此只显示被动的「正在解锁保险箱」进度，不显示第二道用户密钥输入框或空门禁。
     */
    val appLockHardwareUnlockInFlight: Boolean = false,
    val offlineBusy: Boolean = false,
    val offlineNotice: String? = null,
) {
    /** 离线只读：任何写操作都必须在 ViewModel 层拒绝，UI 同时禁用入口。 */
    val readOnly: Boolean get() = offlineMode

    /** 当前严格二选一的数据源模式。 */
    val dataMode: VaultDataMode get() = OfflineModePolicy.dataMode(offlineMode)

    /** 面向所有 UI 控件的统一能力矩阵，随模式与解锁态即时变化。 */
    val capabilities: OfflineUiCapabilities
        get() = OfflineModePolicy.capabilitiesFor(
            zkMode = zkMode,
            zkUnlocked = zkUnlocked,
            offlineMode = offlineMode,
        )
}

sealed interface UiEvent {
    data class Toast(val text: String) : UiEvent
}
