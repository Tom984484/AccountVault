package com.muse.vault.ui

import android.os.SystemClock
import android.net.Uri
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.muse.vault.AppContainer
import com.muse.vault.core.AccountMeta
import com.muse.vault.core.AccountWriteRequest
import com.muse.vault.core.AccountsResponse
import com.muse.vault.core.ApiException
import com.muse.vault.core.AppJson
import com.muse.vault.core.AppSettings
import com.muse.vault.core.AppTheme
import com.muse.vault.core.AuthState
import com.muse.vault.core.BackupImportResponse
import com.muse.vault.core.BatchImportResponse
import com.muse.vault.core.BiometricApprovalProof
import com.muse.vault.core.BoundedTextResult
import com.muse.vault.core.GroupFilter
import com.muse.vault.core.LiveTotp
import com.muse.vault.core.LoginRequest
import com.muse.vault.core.LoginUiState
import com.muse.vault.core.MAX_SENSITIVE_TEXT_BYTES
import com.muse.vault.core.offline.OfflineCleanupResult
import com.muse.vault.core.OfflineMeta
import com.muse.vault.core.PairExchangeRequest
import com.muse.vault.core.PairQrPayload
import com.muse.vault.core.PairQrConfirmation
import com.muse.vault.core.RevealedSecret
import com.muse.vault.core.SessionDto
import com.muse.vault.core.ServerAddress
import com.muse.vault.core.SafExportKind
import com.muse.vault.core.SafExportRequest
import com.muse.vault.core.SafImportKind
import com.muse.vault.core.SafImportPayload
import com.muse.vault.core.SafImportReadyMeta
import com.muse.vault.core.SafImportRequest
import com.muse.vault.core.SessionOrigin
import com.muse.vault.core.SessionRevocationPolicy
import com.muse.vault.core.SimpleResponse
import com.muse.vault.core.SortMode
import com.muse.vault.core.TextExportResponse
import com.muse.vault.core.TokenResponse
import com.muse.vault.core.TotpFetchPolicy
import com.muse.vault.core.UiEvent
import com.muse.vault.core.VaultUiState
import com.muse.vault.core.VaultRepository
import com.muse.vault.core.ViewMode
import com.muse.vault.core.WebLoginApproval
import com.muse.vault.core.ZkModeUi
import com.muse.vault.core.ZkStatusResponse
import com.muse.vault.core.formatDateTime
import com.muse.vault.core.readBoundedUtf8Text
import com.muse.vault.core.offline.OfflineKeyResult
import com.muse.vault.core.offline.HardwareUnlockPolicy
import com.muse.vault.core.offline.OfflineKeyWrap
import com.muse.vault.core.offline.OfflineModePolicy
import com.muse.vault.core.offline.OfflineWrapPolicy
import com.muse.vault.core.offline.StartupModeDecision
import com.muse.vault.core.zk.UnlockEpochGuard
import com.muse.vault.core.zk.ZkCryptoException
import com.muse.vault.core.resolve
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.json.JsonObject
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import kotlin.math.floor

/** 自动硬件封装引导的一次性领取结果（纯决策见 [HardwareUnlockPolicy]）。 */
sealed interface AutoHardwareWrapStart {
    /** 条件满足且已初始化加密 Cipher；UI 必须把它原样放入 BiometricPrompt.CryptoObject。 */
    data class Ready(val cipher: javax.crypto.Cipher, val baseUrl: String) : AutoHardwareWrapStart
    /** 硬件初始化失败（不阻塞进入保险箱，可稍后重试）。 */
    data class Failed(val message: String) : AutoHardwareWrapStart
    /** 令牌已过期/代际不符/条件不满足/已有有效 wrap：静默跳过，不弹任何系统认证。 */
    data object Skipped : AutoHardwareWrapStart
}

/** 安全设置中手动开启/重建快捷生物识别硬件封装的启动结果。 */
sealed interface ManualHardwareWrapStart {
    data class Ready(
        val cipher: javax.crypto.Cipher,
        val baseUrl: String,
        val hadExistingWrap: Boolean,
    ) : ManualHardwareWrapStart

    data class Failed(val message: String) : ManualHardwareWrapStart
}

/**
 * 单一 ViewModel 管理登录、账号、TOTP 预取、标签、备份、设备与设置。
 * 安全约束：密码只作为登录/导出函数的短暂参数，不进入任何 StateFlow；所有日志均无敏感值。
 */
class VaultViewModel(private val container: AppContainer) : ViewModel() {

    private val _auth = MutableStateFlow<AuthState>(AuthState.Checking)
    val auth: StateFlow<AuthState> = _auth.asStateFlow()

    val settings: StateFlow<AppSettings> = container.store.settings

    private val _login = MutableStateFlow(LoginUiState())
    val login: StateFlow<LoginUiState> = _login.asStateFlow()

    private val _state = MutableStateFlow(VaultUiState())
    val state: StateFlow<VaultUiState> = _state.asStateFlow()

    private val _events = MutableSharedFlow<UiEvent>(extraBufferCapacity = 16)
    val events: SharedFlow<UiEvent> = _events.asSharedFlow()

    private var tickerJob: Job? = null
    private var totpFetching = false
    private var lastTotpFetchElapsed = 0L
    private var foreground = false
    private var bootstrapJob: Job? = null
    private var searchJob: Job? = null
    private var pageGeneration: Int = 0
    private var groupBeforeSearch: GroupFilter? = null
    /** 待用户确认的扫码配对码：只存在于内存，确认前不发请求，取消、失败或登出即丢弃。 */
    private var pendingPairCode: String? = null
    /** 应用锁（biometricLock）的锁定态；与 v3 的 VaultKey 锁定相互独立。 */
    private var appLocked: Boolean = false
    /** H-2：v3 解锁在途代际守卫（纯 JVM 单测见 UnlockEpochGuardTest）。 */
    private val unlockGate = UnlockEpochGuard()
    private var zkUnlockJob: Job? = null
    /**
     * 已领取、等待 BiometricPrompt 回调的自动硬件封装令牌（= 解锁代际）。
     * 与 UI 的一次性待办 VaultUiState.autoHardwareWrapToken 分离：待办领取即清空，此字段用于提交时校验归属。
     */
    private var autoWrapInFlightToken: Long? = null
    private var logoutCleanupJob: Job? = null
    private val _safExportRequests = MutableSharedFlow<SafExportRequest>(extraBufferCapacity = 4)
    val safExportRequests: SharedFlow<SafExportRequest> = _safExportRequests.asSharedFlow()
    /** R-M6：根部 OpenDocument launcher 请求与非敏感就绪通知；文件文本只在 importAuthorizer 内存槽位。 */
    private val _safImportRequests = MutableSharedFlow<SafImportRequest>(extraBufferCapacity = 4)
    val safImportRequests: SharedFlow<SafImportRequest> = _safImportRequests.asSharedFlow()
    private val _pendingSafImport = MutableStateFlow<SafImportReadyMeta?>(null)
    val pendingSafImport: StateFlow<SafImportReadyMeta?> = _pendingSafImport.asStateFlow()

    init {
        viewModelScope.launch {
            container.session.events.collect { event ->
                if (event is com.muse.vault.core.SessionEvent.Expired) {
                    handleSessionExpired()
                }
            }
        }
        bootstrap()
    }

    fun bootstrap() {
        if (bootstrapJob?.isActive == true) return
        bootstrapJob = viewModelScope.launch { bootstrapInternal() }
    }

    private suspend fun bootstrapInternal() {
        _auth.value = AuthState.Checking
        val store = container.store
        if (!store.hasSession()) {
            stopTicker()
            pendingPairCode = null
            container.session.bumpEpochAndCancel()
            unlockGate.invalidate()
            container.exportAuthorizer.cancel()
            cancelPendingSafImport()
            val staleCleanup = withContext(Dispatchers.IO) {
                runCatching { container.repository.wipeOfflineForRevocation() }.getOrNull()
            }
            _state.value = VaultUiState()
            // 区分「安全存储不可用（检查系统设置）」与「已重建（请重新登录）」两种提示。
            val baseNotice = if (!store.storageAvailable) {
                "本机安全存储不可用，请检查系统设置。"
            } else if (store.consumeSessionClearedNotice()) {
                "本机安全存储已重建，请重新登录。"
            } else {
                null
            }
            val cleanupNotice = if (staleCleanup?.complete == false) {
                "上次会话的离线副本清除未完成（${staleCleanup.failureSummary()}），请重试清理并检查系统设置。"
            } else if (staleCleanup == null) {
                "上次会话的离线副本清除未能确认，请重试清理并检查系统设置。"
            } else {
                null
            }
            val storageNotice = listOfNotNull(baseNotice, cleanupNotice).joinToString(" ").ifBlank { null }
            _login.value = LoginUiState(
                checking = false,
                serverInput = store.baseUrl,
                error = storageNotice,
                hasStoredSession = false,
            )
            _auth.value = AuthState.LoggedOut
            return
        }

        pendingPairCode = null
        _login.update {
            it.copy(
                checking = true,
                busy = false,
                error = null,
                hasStoredSession = false,
                serverInput = store.baseUrl,
                pairConfirmation = null,
            )
        }
        // 严格二选一冷启动：离线模式开关开启时零网络请求直接进入离线只读；在线模式先清任何历史残留快照再联网启动。
        val startupSnapshot = withContext(Dispatchers.IO) {
            val savedOffline = store.offlineModeEnabled
            val meta = runCatching { container.repository.offlineMeta() }.getOrNull() ?: OfflineMeta()
            val wrap = runCatching { container.repository.hasOfflineKeyWrap() }.getOrDefault(false)
            Triple(savedOffline, meta, wrap)
        }
        when (OfflineModePolicy.resolveStartupMode(startupSnapshot.first, startupSnapshot.second.enabled)) {
            StartupModeDecision.OFFLINE -> {
                enterOfflineFromBootstrap(
                    lastSyncAt = startupSnapshot.second.lastSyncAt,
                    hasHardwareWrap = startupSnapshot.third,
                )
                return
            }
            StartupModeDecision.ONLINE_RECOVER_MISSING_SNAPSHOT -> {
                withContext(Dispatchers.IO) {
                    runCatching { container.repository.deleteOfflineSnapshotOnly() }
                }
                emitToast("本机离线快照缺失或已损坏，已自动恢复为在线模式")
            }
            StartupModeDecision.ONLINE -> {
                withContext(Dispatchers.IO) {
                    runCatching { container.repository.purgeStaleSnapshotForOnlineMode() }
                }
            }
        }
        try {
            withContext(Dispatchers.IO) { container.repository.refreshForStartup() }
            enterVault()
            prepareVaultAfterLogin()
        } catch (e: ApiException) {
            if (SessionRevocationPolicy.isRevocation(e)) {
                // 仅 401 且非 invalid_password 的明确吊销才擦除离线包；403/429/5xx/断网绝不擦除（AV-A06）。
                forceRevokedLogout("登录状态已失效，请重新登录或使用扫码绑定。")
            } else {
                // 严格二选一：在线模式断网绝不暗中切入离线模式，明确提示在线连接失败。
                stopTicker()
                _auth.value = AuthState.LoggedOut
                _login.update {
                    it.copy(
                        checking = false,
                        hasStoredSession = store.hasSession(),
                        error = "在线模式自动登录失败：${e.message ?: "网络不可用"}（请检查网络后重试）",
                    )
                }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            stopTicker()
            _auth.value = AuthState.LoggedOut
            _login.update {
                it.copy(
                    checking = false,
                    hasStoredSession = store.hasSession(),
                    error = "自动登录失败，请重试或手动登录。",
                )
            }
        }
    }

    /** 已开启离线模式开关时的零网络冷启动：直接进入离线只读门禁，不发起任何网络请求。 */
    private fun enterOfflineFromBootstrap(lastSyncAt: Long, hasHardwareWrap: Boolean) {
        val store = container.store
        stopTicker()
        _login.update { it.copy(checking = false, busy = false, error = null, hasStoredSession = false, pairConfirmation = null) }
        _state.value = VaultUiState(
            currentDeviceId = store.deviceId,
            currentDeviceName = store.deviceName,
            zkMode = ZkModeUi.Active,
            zkUnlocked = false,
            offlineMode = true,
            offlineEnabled = true,
            offlineLastSyncAt = lastSyncAt,
            offlineHardwareWrap = hasHardwareWrap,
            offlineNotice = "当前为离线只读模式（上次同步：${formatDateTime(lastSyncAt)}）；如需切回在线模式，请在「离线模式」中关闭开关。",
        )
        _auth.value = AuthState.LoggedIn
    }

    /* ==================== v3 零知识状态机：查询 → 用户密钥解锁 → 在线/离线 ==================== */

    private fun isV3(): Boolean = _state.value.zkMode == ZkModeUi.Active

    /**
     * 所有写入/导出/恢复在 ViewModel 层的集中守卫（不只是隐藏按钮）：
     * - 离线只读：拒绝任何新增/编辑/删除账号、标签修改、导入导出与恢复；
     * - v3 未解锁：拒绝；
     * - 状态尚未确认或正在迁移：拒绝，避免误调用旧业务接口。
     */
    private fun writeBlocked(): ApiException? {
        val current = _state.value
        return when {
            appLocked -> ApiException("应用已锁定，请先验证身份后再操作", 423, "app_locked")
            current.offlineMode -> ApiException("离线只读模式下不可新增、编辑、删除账号或修改标签，也不可导入导出；请先在「离线模式」中关闭开关切回在线模式后再试", 0, "offline_read_only")
            current.zkMode == ZkModeUi.Active && !current.zkUnlocked -> ApiException("保险箱已锁定，请先输入用户密钥或完成生物识别解锁", 423, "vault_locked")
            current.zkMode == ZkModeUi.Unknown || current.zkMode == ZkModeUi.Migrating ->
                ApiException("当前保险箱状态不可修改数据，请刷新或完成迁移后重试", 0, "vault_not_ready")
            else -> null
        }
    }

    private suspend fun readHardwareWrapExists(): Boolean = withContext(Dispatchers.IO) {
        runCatching { container.repository.hasOfflineKeyWrap() }.getOrDefault(false)
    }

    /** 远端吊销后的统一擦除：离线包、硬件封装 VaultKey、Keystore 别名、内存 VaultKey/明文、凭证。调用方随后回到登录页。 */
    private suspend fun wipeRevokedOffline(): OfflineCleanupResult {
        stopTicker()
        pendingPairCode = null
        // 先作废所有在途解锁/导出，再尽力执行全部清除步骤并拿到逐步结果（L-7）。
        unlockGate.invalidate()
        zkUnlockJob?.cancel()
        zkUnlockJob = null
        pageGeneration++
        container.exportAuthorizer.cancel()
        cancelPendingSafImport()
        val cleanup = withContext(Dispatchers.IO) {
            val result: OfflineCleanupResult = try {
                container.repository.wipeOfflineForRevocation()
            } catch (_: Exception) {
                OfflineCleanupResult(false, false, false, false, false)
            }
            // L-7：凭证清除同样实际尝试两轮并校验，返回值忽略不得宣称已清除。
            var credentialsOk = false
            repeat(2) {
                if (!credentialsOk) {
                    val committed = runCatching { container.store.clearCredentials() }.getOrDefault(false)
                    val gone = runCatching {
                        container.store.accessToken.isBlank() && container.store.refreshToken.isBlank()
                    }.getOrDefault(false)
                    credentialsOk = committed && gone
                }
            }
            result.copy(credentialsCleared = credentialsOk)
        }
        container.clipboard.clearIfOwned()
        return cleanup
    }

    private suspend fun forceRevokedLogout(message: String) {
        val cleanup = wipeRevokedOffline()
        _state.value = VaultUiState()
        _auth.value = AuthState.LoggedOut
        val finalMessage = if (cleanup.complete) {
            "$message 本机离线包与硬件封装密钥已清除。"
        } else {
            "$message 警告：本机离线副本清除未完成（${cleanup.failureSummary()}），请重试清理并检查系统设置。"
        }
        _login.update {
            it.copy(
                checking = false,
                busy = false,
                hasStoredSession = false,
                serverInput = container.store.baseUrl,
                error = finalMessage,
                pairConfirmation = null,
            )
        }
    }

    /** 登录/绑定/自动刷新成功后：先查询 /api/zk/status，再决定 legacy、迁移提示或零知识解锁。 */
    private suspend fun prepareVaultAfterLogin() {
        autoWrapInFlightToken = null
        _state.update {
            it.copy(
                loading = true, zkBusy = true, zkError = null, zkStatusError = null,
                autoHardwareWrapToken = null, appLockHardwareUnlockInFlight = false,
            )
        }
        val status = try {
            withContext(Dispatchers.IO) { container.repository.fetchZkStatus() }
        } catch (e: ApiException) {
            if (SessionRevocationPolicy.isRevocation(e)) {
                forceRevokedLogout("登录状态已失效，请重新登录或使用扫码绑定。")
                return
            }
            if (e.status == 404 || e.status == 405) {
                // 真正未升级的旧 v2 Worker 没有 /api/zk/status 路由：回退 legacy 旧接口路径（仅此两种状态）。
                applyZkStatus(ZkStatusResponse(ok = false, zkEnabled = false, zkState = "legacy"))
                return
            }
            // 严格二选一：在线模式查询失败绝不暗中切入离线模式，保持 Unknown 并提供在线重试。
            _state.update {
                it.copy(
                    loading = false, zkBusy = false, zkMode = ZkModeUi.Unknown,
                    offlineMode = false, offlineEnabled = false, offlineLastSyncAt = 0L,
                    zkStatusError = "查询零知识加密状态失败：${e.message ?: "请检查网络后重试"}",
                )
            }
            return
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            _state.update {
                it.copy(
                    loading = false, zkBusy = false, zkMode = ZkModeUi.Unknown,
                    offlineMode = false, offlineEnabled = false, offlineLastSyncAt = 0L,
                    zkStatusError = "查询零知识加密状态失败，请重试",
                )
            }
            return
        }
        if (_auth.value !is AuthState.LoggedIn) return
        applyZkStatus(status)
    }

    private suspend fun applyZkStatus(status: ZkStatusResponse) {
        autoWrapInFlightToken = null
        val active = status.zkEnabled || status.zkState.equals("active", ignoreCase = true)
        val migrating = !active && status.zkState.equals("migrating", ignoreCase = true)
        when {
            active -> {
                stopTicker()
                val wrap = withContext(Dispatchers.IO) {
                    runCatching { container.repository.purgeStaleSnapshotForOnlineMode() }
                    runCatching { container.repository.hasOfflineKeyWrap() }.getOrDefault(false)
                }
                _state.update {
                    it.copy(
                        zkMode = ZkModeUi.Active, zkUnlocked = false, zkBusy = false, zkError = null, zkStatusError = null,
                        loading = false, loadingMore = false, refreshing = false,
                        accounts = emptyList(), tags = emptyList(), totp = emptyMap(), revealed = emptyMap(),
                        offlineMode = false, offlineEnabled = false, offlineLastSyncAt = 0L,
                        offlineHardwareWrap = wrap, autoHardwareWrapToken = null,
                        appLockHardwareUnlockInFlight = false, offlineNotice = null,
                    )
                }
            }
            migrating -> {
                stopTicker()
                _state.update {
                    it.copy(
                        zkMode = ZkModeUi.Migrating, zkUnlocked = false, zkBusy = false, zkError = null, zkStatusError = null,
                        loading = false, loadingMore = false, refreshing = false,
                        accounts = emptyList(), tags = emptyList(), totp = emptyMap(), revealed = emptyMap(),
                        offlineMode = false, autoHardwareWrapToken = null, appLockHardwareUnlockInFlight = false,
                    )
                }
            }
            else -> {
                _state.update {
                    it.copy(
                        zkMode = ZkModeUi.Legacy, zkUnlocked = false, zkBusy = false, zkError = null, zkStatusError = null,
                        offlineMode = false, offlineEnabled = false, offlineLastSyncAt = 0L, offlineHardwareWrap = false,
                        autoHardwareWrapToken = null, appLockHardwareUnlockInFlight = false,
                    )
                }
                startTickerIfNeeded()
                loadFirstPage(showLoading = true)
            }
        }
    }

    /** 状态查询失败（Unknown）时由解锁/重试弹窗手动重试。 */
    fun retryZkStatus() {
        if (_state.value.zkBusy || _auth.value !is AuthState.LoggedIn) return
        viewModelScope.launch {
            _state.update {
                it.copy(
                    zkBusy = true, zkStatusError = null, zkError = null,
                    appLockHardwareUnlockInFlight = false,
                )
            }
            prepareVaultAfterLogin()
        }
    }

    /**
     * 输入「用户密钥」解锁 v3 服务器 key bundle（在线）或离线快照内嵌 key bundle。
     * 用户密钥只作为本次 PBKDF2 的瞬时参数；不进入 StateFlow、不写盘、不写日志。
     */
    fun unlockZk(userKey: String) {
        val current = _state.value
        if (current.zkMode != ZkModeUi.Active || current.zkBusy) return
        if (userKey.isEmpty()) {
            _state.update { it.copy(zkError = "请输入用户密钥") }
            return
        }
        val offline = current.offlineMode
        val generation = unlockGate.begin()
        autoWrapInFlightToken = null
        // 新尝试立刻取得内存所有权：清掉前一次已取消但 IO 可能尚未返回的尝试留下的 VaultKey。
        zkUnlockJob?.cancel()
        container.repository.lockZk()
        _state.update {
            it.copy(
                zkBusy = true, zkError = null, autoHardwareWrapToken = null,
                appLockHardwareUnlockInFlight = false,
            )
        }
        zkUnlockJob = viewModelScope.launch {
            var savedAt = 0L
            try {
                withContext(Dispatchers.IO) {
                    if (offline) {
                        savedAt = container.repository.unlockOfflineWithUserKey(userKey)
                    } else {
                        container.repository.unlockZkWithUserKey(userKey)
                    }
                }
                onZkUnlocked(offline = offline, savedAt = savedAt, generation = generation, unlockedWithUserKey = true)
            } catch (e: CancellationException) {
                // 被 onStop / 新尝试 / 退出取消：IO 可能已装入 VaultKey，立即清零，绝不留在内存。
                if (unlockGate.ownsCleanup(generation)) runCatching { container.repository.lockZk() }
                throw e
            } catch (e: ZkCryptoException) {
                finishUnlockError(
                    generation,
                    if (e.kind == ZkCryptoException.Kind.WRONG_KEY) "用户密钥不正确，请重新输入"
                    else "解锁失败：${e.message ?: "密钥包校验失败"}",
                )
            } catch (e: ApiException) {
                finishUnlockError(
                    generation,
                    if (SessionRevocationPolicy.isRevocation(e)) "登录状态已失效，请重新登录"
                    else "解锁失败：${e.message ?: "请稍后重试"}",
                )
            } catch (e: Exception) {
                finishUnlockError(generation, "解锁失败，请稍后重试")
            }
        }
    }

    /** 仅当仍是当前解锁代际且处于登录态时才写回失败提示；后台/新尝试/退出后的迟到失败不得改 UI。 */
    private fun finishUnlockError(generation: Long, message: String) {
        if (unlockGate.isValid(generation, foreground, appLocked, _auth.value is AuthState.LoggedIn)) {
            _state.update { it.copy(zkBusy = false, zkError = message, appLockHardwareUnlockInFlight = false) }
        } else if (unlockGate.ownsCleanup(generation)) {
            // 仍由本次尝试拥有内存但已不满足前台/登录/代际条件：清零残留 Key，不把失败提示写回已锁定的 UI。
            // 已被更新尝试取代则完全静默。
            runCatching { container.repository.lockZk() }
        }
    }

    /**
     * 生物识别/设备凭据回退：raw 是独立 Keystore 密钥通过 BiometricPrompt(CryptoObject) 解封出的
     * VaultKey（32 字节）；只用于本次解锁，随后立即清零，不进入任何 UI 状态。
     * [viaAppLock]=true 表示由 MainActivity 应用锁单次硬件解封调用：异步装载（可能含网络回源）期间
     * ZkGateDialog 只显示被动的「正在解锁保险箱」进度，不再露出第二道用户密钥输入。
     */
    fun unlockZkWithVaultKey(raw: ByteArray, viaAppLock: Boolean = false) {
        val current = _state.value
        if (current.zkMode != ZkModeUi.Active || current.zkBusy) {
            raw.fill(0)
            return
        }
        val offline = current.offlineMode
        val generation = unlockGate.begin()
        autoWrapInFlightToken = null
        zkUnlockJob?.cancel()
        container.repository.lockZk()
        // viaAppLock=true：应用锁的硬件解封成功回调已解除遮罩，异步装载期间让 ZkGateDialog 只显示被动进度，
        // 不再露出第二道用户密钥输入框；任何失败/取消/锁库路径都会把该标记清回 false。
        _state.update {
            it.copy(
                zkBusy = true, zkError = null, autoHardwareWrapToken = null,
                appLockHardwareUnlockInFlight = viaAppLock,
            )
        }
        zkUnlockJob = viewModelScope.launch {
            var savedAt = 0L
            try {
                withContext(Dispatchers.IO) {
                    if (offline) {
                        savedAt = container.repository.unlockOfflineWithVaultKey(raw)
                    } else {
                        container.repository.unlockZkWithVaultKey(raw)
                    }
                }
                onZkUnlocked(offline = offline, savedAt = savedAt, generation = generation, unlockedWithUserKey = false)
            } catch (e: CancellationException) {
                if (unlockGate.ownsCleanup(generation)) runCatching { container.repository.lockZk() }
                throw e
            } catch (e: ZkCryptoException) {
                if (!unlockGate.isValid(generation, foreground, appLocked, _auth.value is AuthState.LoggedIn)) {
                    if (unlockGate.ownsCleanup(generation)) runCatching { container.repository.lockZk() }
                    return@launch
                }
                if (e.kind == ZkCryptoException.Kind.WRONG_KEY || offline) {
                    // 硬件封装解出的 VaultKey 未通过 keyCheck（或与离线快照不匹配）：清除封装并回退用户密钥，绝不放行。
                    withContext(Dispatchers.IO) { runCatching { container.repository.discardOfflineHardwareWrap() } }
                    // 清理封装的 IO 期间可能已切后台/锁定/开始更新尝试：此时不得再写 UI（更不能把旧失败提示盖到新尝试上）。
                    if (!unlockGate.isValid(generation, foreground, appLocked, _auth.value is AuthState.LoggedIn)) {
                        if (unlockGate.ownsCleanup(generation)) runCatching { container.repository.lockZk() }
                        return@launch
                    }
                    _state.update {
                        it.copy(
                            zkBusy = false, offlineHardwareWrap = false, appLockHardwareUnlockInFlight = false,
                            zkError = "本机生物识别封装的 VaultKey 未通过密钥包 keyCheck 校验或无法解密离线包，已清除硬件封装；请输入用户密钥解锁",
                        )
                    }
                } else {
                    _state.update {
                        it.copy(
                            zkBusy = false, appLockHardwareUnlockInFlight = false,
                            zkError = "云端记录无法解密，请重新登录或检查服务器密钥包",
                        )
                    }
                }
            } catch (e: ApiException) {
                finishUnlockError(
                    generation,
                    if (SessionRevocationPolicy.isRevocation(e)) "登录状态已失效，请重新登录"
                    else "解锁失败：${e.message ?: "请稍后重试"}",
                )
            } catch (e: Exception) {
                finishUnlockError(generation, "解锁失败，请稍后重试")
            } finally {
                raw.fill(0)
            }
        }
    }

    /**
     * 解锁 IO 完成后的唯一状态提交点（H-2）：
     * 必须同时满足 代际仍为当前 + 应用在前台 + 未被应用锁锁定 + 仍登录 + 模式仍为 Active。
     * 任一不满足（最典型：PBKDF2/下载/硬件解封在途时切后台）立即清零 VaultKey 与缓存并保持锁定，
     * 回前台后必须重新验证。readOfflineMeta 挂起恢复后再次校验同一条件。
     */
    private suspend fun onZkUnlocked(
        offline: Boolean,
        savedAt: Long,
        generation: Long,
        unlockedWithUserKey: Boolean,
    ) {
        fun stillValid(): Boolean =
            unlockGate.isValid(generation, foreground, appLocked, _auth.value is AuthState.LoggedIn) &&
                _state.value.zkMode == ZkModeUi.Active && !_state.value.zkUnlocked

        fun rejectStaleUnlock() {
            // 更新的一次解锁已开始：旧尝试不再拥有内存/UI，不能清掉新尝试的 VaultKey 或改 zkBusy。
            if (!unlockGate.ownsCleanup(generation)) return
            container.repository.lockZk()
            _state.update {
                it.copy(
                    zkUnlocked = false, zkBusy = false, accounts = emptyList(), tags = emptyList(),
                    totp = emptyMap(), revealed = emptyMap(), tickElapsedMs = 0L,
                    loading = false, loadingMore = false, hasMore = false, nextOffset = 0, totalFiltered = 0,
                    summaryTotal = 0, summaryWithTotp = 0, summaryUntagged = 0, tagCounts = emptyList(),
                    autoHardwareWrapToken = null, appLockHardwareUnlockInFlight = false,
                )
            }
        }

        if (!stillValid()) {
            rejectStaleUnlock()
            return
        }
        val wrap = readHardwareWrapExists()
        if (!stillValid()) {
            rejectStaleUnlock()
            return
        }
        val isOffline = offline && _state.value.offlineMode
        val effectiveLastSyncAt = if (isOffline) {
            if (savedAt > 0L) savedAt else _state.value.offlineLastSyncAt
        } else {
            0L
        }
        // 首次用用户密钥在线解锁成功 + 已开启生物识别锁 + 尚无有效硬件封装 → 安排一次自动封装引导。
        // 硬件解封路径（unlockedWithUserKey=false）、离线模式、已有 wrap 或未开启生物识别锁一律不提议。
        val offerAutoHardwareWrap = HardwareUnlockPolicy.shouldOfferAutoWrap(
            zkMode = ZkModeUi.Active,
            unlockedWithUserKey = unlockedWithUserKey,
            offlineMode = isOffline,
            biometricLockEnabled = container.store.settings.value.biometricLock,
            hasStoredWrap = wrap,
            loggedIn = _auth.value is AuthState.LoggedIn,
        )
        _state.update { old ->
            old.copy(
                zkMode = ZkModeUi.Active, zkUnlocked = true, zkBusy = false, zkError = null, zkStatusError = null,
                offlineMode = isOffline,
                offlineEnabled = isOffline,
                offlineLastSyncAt = effectiveLastSyncAt,
                offlineHardwareWrap = wrap,
                autoHardwareWrapToken = if (offerAutoHardwareWrap) generation else null,
                appLockHardwareUnlockInFlight = false,
                offlineNotice = if (isOffline) "当前为离线只读模式。上次同步：${formatDateTime(effectiveLastSyncAt)}" else null,
                tickElapsedMs = SystemClock.elapsedRealtime(),
                revealed = emptyMap(), totp = emptyMap(),
            )
        }
        startTickerIfNeeded()
        loadFirstPage(showLoading = true)
    }

    /**
     * 硬件封装失效（Keystore 密钥被永久失效/无法恢复/密文不匹配）时清除封装与别名，回退用户密钥。
     * [onDone] 在主线程收到清理并校验后的结果（true = 封装与别名均已确认清除），供应用锁回退在清理完成后
     * 再进入 ZkGateDialog 手动输入；既有调用方不传该参数，行为不变。
     */
    fun discardOfflineHardwareWrap(message: String? = null, onDone: ((Boolean) -> Unit)? = null) {
        viewModelScope.launch {
            val cleared = withContext(Dispatchers.IO) {
                runCatching {
                    container.repository.discardOfflineHardwareWrap() && !container.repository.hasOfflineKeyWrap()
                }.getOrDefault(false)
            }
            _state.update {
                if (cleared) {
                    it.copy(offlineHardwareWrap = false, zkError = message ?: it.zkError)
                } else {
                    // L-7：别名/封装记录删除失败时绝不能宣称“已清除”，保留硬件封装标记供用户重试。
                    it.copy(zkError = "本机硬件封装清除未完成，可能残留失效的密钥别名或封装记录；请再次尝试或检查系统设置。")
                }
            }
            onDone?.invoke(cleared)
        }
    }

    /**
     * 立即锁定 v3：清零 VaultKey 与解密缓存、TOTP、reveal 与列表明文，并让在途请求结果失效。
     * 仅主线程调用；真正的密钥清零/缓存丢弃在 repository 内部同步完成，不阻塞网络。
     */
    private fun lockZkVaultNow() {
        // H-2：递增解锁代际并取消在途解锁 Job，任何迟到的 PBKDF2/下载/硬件解封结果都将被 onZkUnlocked 拒绝。
        // 无论当前 UI 模式/是否已 unlocked，都先无条件作废代际并清零引擎内可能已装载的 Key。
        unlockGate.invalidate()
        zkUnlockJob?.cancel()
        zkUnlockJob = null
        autoWrapInFlightToken = null
        stopTicker()
        container.repository.lockZk()
        pageGeneration++
        if (!isV3()) return
        searchJob?.cancel()
        totpFetching = false
        _state.update {
            it.copy(
                accounts = emptyList(), tags = emptyList(), totp = emptyMap(), revealed = emptyMap(), tickElapsedMs = 0L,
                zkUnlocked = false, zkBusy = false, zkError = null,
                loading = false, loadingMore = false, hasMore = false, nextOffset = 0, totalFiltered = 0,
                summaryTotal = 0, summaryWithTotp = 0, summaryUntagged = 0, tagCounts = emptyList(),
                group = if (it.group is GroupFilter.Overview) it.group else GroupFilter.Overview,
                searchQuery = "", searchExpanded = false, autoHardwareWrapToken = null,
                appLockHardwareUnlockInFlight = false,
            )
        }
    }

    /* ==================== 离线包：启用 / 同步 / 删除 ==================== */

    fun readOfflineKeyWrap(): Pair<String, String>? = container.repository.readOfflineKeyWrap()

    val offlineBaseUrl: String get() = container.store.baseUrl

    /**
     * UI 领取「用户密钥解锁后自动硬件封装」的一次性引导：领取即清空 VaultUiState.autoHardwareWrapToken，
     * 保证同一 token 只发起一次 BiometricPrompt（取消/失败/切后台后不会自动循环重弹）。
     *
     * 只有令牌仍为当前解锁代际、待办未被清理、前台且未被应用锁遮挡、已登录、Active/已解锁/非离线、
     * 已开启生物识别锁、尚无有效硬件封装且 origin 未变，才初始化 [OfflineKeyWrap.beginWrap] 并返回 Ready。
     * 已存在 wrap 或任一条件不满足时静默跳过；不会触碰/覆盖已有有效封装。
     */
    fun beginAutoHardwareWrap(token: Long): AutoHardwareWrapStart {
        val current = _state.value
        val offerToken = current.autoHardwareWrapToken
        if (offerToken == token) {
            // 无论本次能否启动，待办只消费一次；旧 token 的迟到调用不得清除更新的待办。
            _state.update { it.copy(autoHardwareWrapToken = null) }
        }
        val storedWrap = runCatching { container.repository.hasOfflineKeyWrap() }.getOrNull()
            ?: return AutoHardwareWrapStart.Skipped
        if (storedWrap) {
            // 竞态：待办尚未领取时已经出现有效封装 → 不重复封装，只同步状态。
            _state.update { it.copy(offlineHardwareWrap = true) }
            return AutoHardwareWrapStart.Skipped
        }
        val allowed = HardwareUnlockPolicy.canStartAutoWrap(
            token = token,
            offerToken = offerToken,
            currentGeneration = unlockGate.current(),
            foreground = foreground,
            appLocked = appLocked,
            loggedIn = _auth.value is AuthState.LoggedIn,
            zkMode = current.zkMode,
            zkUnlocked = current.zkUnlocked,
            offlineMode = current.offlineMode,
            biometricLockEnabled = container.store.settings.value.biometricLock,
            hasStoredWrap = storedWrap,
        )
        if (!allowed) return AutoHardwareWrapStart.Skipped
        val baseUrl = container.store.baseUrl
        val cipher = try {
            // 当前尚无有效封装（!storedWrap）：强制清理可能残留的旧别名并新建干净的认证绑定密钥。
            OfflineKeyWrap.beginWrap(baseUrl, recreateKey = true)
        } catch (_: Exception) {
            return AutoHardwareWrapStart.Failed(
                "无法初始化安全硬件密钥，未开启生物识别快捷解锁；可稍后在「安全设置」中重试",
            )
        }
        autoWrapInFlightToken = token
        return AutoHardwareWrapStart.Ready(cipher, baseUrl)
    }

    /**
     * 自动封装 BiometricPrompt(CryptoObject) 成功回调：先按纯策略复核令牌归属/当前代际/前台/未锁库/
     * 已登录/Active 已解锁非离线/开启生物识别锁/尚无有效 wrap/服务器 origin 一致，全部通过才用同一个
     * Cipher 实例完成 [OfflineKeyWrap.finishWrap]，并**仅**把硬件封装保存到 SecureStore（不下载离线快照，
     * 严格遵守在线/离线二选一边界）。
     *
     * 任一条件不再成立（切后台、锁库、新解锁/新会话、退出、状态切换、已有 wrap）→ 直接丢弃本次结果，
     * 只清理属于该 token 的 in-flight 标记，绝不改新状态、不把旧 key 标成功；返回 false。
     */
    fun completeAutoHardwareWrap(
        token: Long,
        resultCipher: javax.crypto.Cipher?,
        expectedCipher: javax.crypto.Cipher,
        baseUrl: String,
    ): Boolean {
        if (autoWrapInFlightToken != token) return false
        val current = _state.value
        // 读取失败按“已有封装”处理：宁可不覆盖，也不重复封装已有有效 wrap。
        val storedWrap = runCatching { container.repository.hasOfflineKeyWrap() }.getOrDefault(true)
        val allowed = HardwareUnlockPolicy.canCommitAutoWrap(
            token = token,
            inFlightToken = autoWrapInFlightToken,
            currentGeneration = unlockGate.current(),
            foreground = foreground,
            appLocked = appLocked,
            loggedIn = _auth.value is AuthState.LoggedIn,
            zkMode = current.zkMode,
            zkUnlocked = current.zkUnlocked,
            offlineMode = current.offlineMode,
            biometricLockEnabled = container.store.settings.value.biometricLock,
            hasStoredWrap = storedWrap,
            baseUrlMatches = baseUrl == container.store.baseUrl,
        )
        if (!allowed) {
            if (autoWrapInFlightToken == token) autoWrapInFlightToken = null
            return false
        }
        autoWrapInFlightToken = null
        val result = container.repository.finishOfflineKeyWrap(resultCipher, expectedCipher)
        return when (result) {
            is OfflineKeyResult.Wrapped -> {
                viewModelScope.launch {
                    val saved = withContext(Dispatchers.IO) {
                        runCatching {
                            container.repository.saveHardwareKeyWrap(result.ivB64, result.ciphertextB64)
                        }.getOrDefault(false)
                    }
                    val stillSameSession = unlockGate.isCurrent(token) &&
                        _auth.value is AuthState.LoggedIn &&
                        container.store.baseUrl == baseUrl
                    if (!saved) {
                        withContext(Dispatchers.IO) { runCatching { OfflineKeyWrap.deleteAlias() } }
                        if (stillSameSession) {
                            emitToast("本机安全存储写入失败，快捷生物识别未开启，可在「安全设置」中重试")
                        }
                    } else if (!stillSameSession) {
                        withContext(Dispatchers.IO) { runCatching { container.repository.discardOfflineHardwareWrap() } }
                    } else {
                        _state.update { it.copy(offlineHardwareWrap = true) }
                        emitToast("已开启生物识别快捷解锁")
                    }
                }
                true
            }
            is OfflineKeyResult.Failure -> {
                // 首次建立封装失败：当前无既有封装，清理刚创建的空别名以免残留死钥，并给出准确提示。
                viewModelScope.launch(Dispatchers.IO) {
                    runCatching { OfflineKeyWrap.deleteAlias() }
                }
                val friendly = OfflineWrapPolicy.wrapMessageFor(result.kind, hasExistingWrap = false)
                emitToast("开启快捷生物识别失败：$friendly")
                false
            }
            else -> false
        }
    }

    /**
     * 安全设置中手动开启或重新封装「快捷生物识别解锁」（独立于在线/离线模式，两种模式已解锁时均可用）。
     */
    fun beginManualHardwareWrap(): ManualHardwareWrapStart {
        val current = _state.value
        if (_auth.value !is AuthState.LoggedIn || current.zkMode != ZkModeUi.Active || !current.zkUnlocked) {
            return ManualHardwareWrapStart.Failed("请先解锁零知识保险箱，再开启快捷生物识别")
        }
        val baseUrl = container.store.baseUrl
        if (baseUrl.isBlank()) {
            return ManualHardwareWrapStart.Failed("当前服务器会话无效，请重新登录后重试")
        }
        val hadExisting = runCatching { container.repository.hasOfflineKeyWrap() }.getOrDefault(false)
        val cipher = try {
            OfflineKeyWrap.beginWrap(baseUrl, recreateKey = !hadExisting)
        } catch (_: Exception) {
            return ManualHardwareWrapStart.Failed("无法初始化安全硬件密钥，请检查系统锁屏或生物识别设置后重试")
        }
        return ManualHardwareWrapStart.Ready(cipher = cipher, baseUrl = baseUrl, hadExistingWrap = hadExisting)
    }

    /** 安全设置中 BiometricPrompt(CryptoObject) 成功回调：仅保存独立硬件封装，不下载离线快照。 */
    fun completeManualHardwareWrap(
        resultCipher: javax.crypto.Cipher?,
        expectedCipher: javax.crypto.Cipher,
        baseUrl: String,
        hadExistingWrap: Boolean,
        onDone: (Result<Unit>) -> Unit = {},
    ) {
        val current = _state.value
        if (_auth.value !is AuthState.LoggedIn ||
            current.zkMode != ZkModeUi.Active ||
            !current.zkUnlocked ||
            baseUrl != container.store.baseUrl
        ) {
            onDone(Result.failure(ApiException("保险箱已锁定或会话已变更，请重新解锁后再试", 423)))
            return
        }
        val generation = unlockGate.current()
        val result = container.repository.finishOfflineKeyWrap(resultCipher, expectedCipher)
        when (result) {
            is OfflineKeyResult.Wrapped -> {
                viewModelScope.launch {
                    val saved = withContext(Dispatchers.IO) {
                        runCatching {
                            container.repository.saveHardwareKeyWrap(result.ivB64, result.ciphertextB64)
                        }.getOrDefault(false)
                    }
                    if (!saved) {
                        if (!hadExistingWrap) {
                            withContext(Dispatchers.IO) { runCatching { OfflineKeyWrap.deleteAlias() } }
                        }
                        onDone(Result.failure(ApiException("本机安全存储写入失败，快捷生物识别未保存，请重试", 0)))
                        return@launch
                    }
                    if (!unlockGate.isCurrent(generation) || _auth.value !is AuthState.LoggedIn || container.store.baseUrl != baseUrl) {
                        withContext(Dispatchers.IO) { runCatching { container.repository.discardOfflineHardwareWrap() } }
                        onDone(Result.failure(ApiException("保险箱状态已变更，请重新解锁后再试", 423)))
                        return@launch
                    }
                    _state.update { it.copy(offlineHardwareWrap = true) }
                    emitToast(if (hadExistingWrap) "已重新封装生物识别快捷解锁密钥" else "已开启生物识别快捷解锁")
                    onDone(Result.success(Unit))
                }
            }
            is OfflineKeyResult.Failure -> {
                val friendly = OfflineWrapPolicy.wrapMessageFor(result.kind, hasExistingWrap = hadExistingWrap)
                if (!hadExistingWrap) {
                    viewModelScope.launch(Dispatchers.IO) { runCatching { OfflineKeyWrap.deleteAlias() } }
                } else if (OfflineWrapPolicy.shouldClearStoredWrap(result.kind)) {
                    discardOfflineHardwareWrap(friendly)
                }
                onDone(Result.failure(ApiException(friendly, 0)))
            }
            else -> onDone(Result.failure(ApiException("硬件封装未完成，请重试", 0)))
        }
    }

    /** 主动清除快捷生物识别硬件封装（不影响当前在线/离线模式与离线快照，仍可用用户密钥解锁）。 */
    fun clearHardwareKeyWrap(onDone: (Result<Unit>) -> Unit = {}) {
        viewModelScope.launch {
            val cleared = withContext(Dispatchers.IO) {
                runCatching {
                    container.repository.discardOfflineHardwareWrap() && !container.repository.hasOfflineKeyWrap()
                }.getOrDefault(false)
            }
            if (cleared) {
                _state.update { it.copy(offlineHardwareWrap = false) }
                emitToast("已关闭快捷生物识别硬件封装")
                onDone(Result.success(Unit))
            } else {
                onDone(Result.failure(ApiException("硬件封装清除未完成，请重试或检查系统设置", 0)))
            }
        }
    }

    /**
     * 自动封装引导未完成（用户取消、系统认证错误、无法发起或本机无可用认证器）：
     * 只清理属于该 token 的待办/in-flight 标记并可选提示；绝不阻塞已解锁的保险箱或清空 VaultKey。
     * 已切后台/换代/退出时静默，不向新状态写旧提示。
     */
    fun abortAutoHardwareWrap(token: Long, message: String? = null) {
        if (autoWrapInFlightToken == token) autoWrapInFlightToken = null
        val current = _state.value
        if (current.autoHardwareWrapToken == token) {
            _state.update { it.copy(autoHardwareWrapToken = null) }
        }
        if (message.isNullOrBlank()) return
        val stillCurrent = unlockGate.isValid(token, foreground, appLocked, _auth.value is AuthState.LoggedIn) &&
            current.zkMode == ZkModeUi.Active && current.zkUnlocked && !current.offlineMode
        if (stillCurrent) emitToast(message)
    }

    /**
     * 应用锁硬件解封临时失败（保留封装，可重试）时调用：把原因放到 ZkGateDialog 展示，
     * 由用户手动输入用户密钥（或稍后再次尝试硬件解锁）。绝不在已解锁/已退出/新会话状态写回旧错误。
     */
    fun noteHardwareUnlockFallback(message: String) {
        val current = _state.value
        if (current.zkMode != ZkModeUi.Active || current.zkUnlocked) return
        _state.update { it.copy(zkError = message) }
    }

    /**
     * 离线模式单一开关（严格二选一）：
     * - [enabled]=true（在线 → 离线）：先从云端全量拉取并原子写入本机加密快照、持久化 offlineMode=true，
     *   然后立即切入离线只读模式并通知全部 UI 控件（取消待办导入导出、清空设备列表、暂停云端拉取）。
     * - [enabled]=false（离线 → 在线）：先联网校验状态与密钥包并拉取云端实时数据，确认成功后删除本地离线快照
     *   并持久化 offlineMode=false（保留独立硬件封装 VaultKey），立即恢复在线可编辑并通知全部 UI 控件。
     */
    fun setOfflineModeEnabled(enabled: Boolean) {
        val current = _state.value
        if (enabled == current.offlineMode) return
        if (current.offlineBusy || current.refreshing) return
        if (enabled) {
            if (!OfflineModePolicy.canSwitchToOffline(current.zkMode, current.zkUnlocked, current.offlineMode, false)) {
                emitToast("请先解锁零知识保险箱，再开启离线模式")
                return
            }
            val generation = unlockGate.current()
            val expectedServer = container.store.baseUrl
            _state.update { it.copy(offlineBusy = true, offlineNotice = null) }
            viewModelScope.launch {
                try {
                    val savedAt = withContext(Dispatchers.IO) { container.repository.enableOfflineModeSnapshot() }
                    if (_auth.value !is AuthState.LoggedIn || container.store.baseUrl != expectedServer) {
                        _state.update { it.copy(offlineBusy = false) }
                        return@launch
                    }
                    // 离线包与持久化标记均已落盘：即便在途期间应用切后台/锁定，也必须同步内存状态与磁盘一致，避免撕裂。
                    container.exportAuthorizer.cancel()
                    cancelPendingSafImport()
                    _state.update {
                        it.copy(
                            offlineBusy = false,
                            refreshing = false,
                            offlineMode = true,
                            offlineEnabled = true,
                            offlineLastSyncAt = savedAt,
                            devices = emptyList(),
                            devicesLoading = false,
                            autoHardwareWrapToken = null,
                            offlineNotice = "已开启离线模式（只读）。快照同步时间：${formatDateTime(savedAt)}",
                        )
                    }
                    if (unlockGate.isValid(generation, foreground, appLocked, true) &&
                        _state.value.zkUnlocked && _state.value.zkMode == ZkModeUi.Active
                    ) {
                        loadFirstPage(showLoading = false)
                        emitToast("已开启离线模式（只读），所有在线写入与云端拉取已停用")
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: ApiException) {
                    if (_auth.value !is AuthState.LoggedIn) return@launch
                    if (SessionRevocationPolicy.isRevocation(e)) {
                        emitToast("登录状态已失效，请重新登录")
                        return@launch
                    }
                    val reason = e.message ?: "请检查网络后重试"
                    _state.update {
                        it.copy(
                            offlineBusy = false,
                            offlineMode = false,
                            offlineEnabled = false,
                            offlineLastSyncAt = 0L,
                            offlineNotice = "开启离线模式失败：$reason",
                        )
                    }
                    emitToast("开启离线模式失败：$reason")
                } catch (e: Exception) {
                    if (_auth.value !is AuthState.LoggedIn) return@launch
                    _state.update {
                        it.copy(
                            offlineBusy = false,
                            offlineMode = false,
                            offlineEnabled = false,
                            offlineLastSyncAt = 0L,
                            offlineNotice = "开启离线模式失败，请稍后重试",
                        )
                    }
                    emitToast("开启离线模式失败，请稍后重试")
                }
            }
        } else {
            if (!OfflineModePolicy.canSwitchToOnline(current.zkMode, current.zkUnlocked, current.offlineMode, false)) {
                emitToast("请先解锁零知识保险箱，再切回在线模式")
                return
            }
            val generation = unlockGate.current()
            val expectedServer = container.store.baseUrl
            _state.update { it.copy(offlineBusy = true, offlineNotice = null) }
            viewModelScope.launch {
                try {
                    val cleanup = withContext(Dispatchers.IO) { container.repository.switchToOnlineMode() }
                    if (_auth.value !is AuthState.LoggedIn || container.store.baseUrl != expectedServer) {
                        _state.update { it.copy(offlineBusy = false) }
                        return@launch
                    }
                    val wrap = readHardwareWrapExists()
                    if (_auth.value !is AuthState.LoggedIn || container.store.baseUrl != expectedServer) {
                        _state.update { it.copy(offlineBusy = false) }
                        return@launch
                    }
                    val cleanupWarn = if (cleanup.complete) {
                        null
                    } else {
                        "已切回在线模式，但本机离线快照清理未完全确认（${cleanup.failureSummary()}），下次启动将继续清理。"
                    }
                    // 磁盘离线快照与 offlineMode=false 已提交：即使应用已切后台/锁定也同步内存状态并复位 offlineBusy。
                    _state.update {
                        it.copy(
                            offlineBusy = false,
                            offlineMode = false,
                            offlineEnabled = false,
                            offlineLastSyncAt = 0L,
                            offlineHardwareWrap = wrap,
                            offlineNotice = cleanupWarn,
                            zkError = null,
                            zkStatusError = null,
                        )
                    }
                    if (unlockGate.isValid(generation, foreground, appLocked, true) &&
                        _state.value.zkUnlocked && _state.value.zkMode == ZkModeUi.Active
                    ) {
                        loadFirstPage(showLoading = false)
                        emitToast("已关闭离线模式，切回在线模式并清除本地离线包")
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: ApiException) {
                    if (_auth.value !is AuthState.LoggedIn) return@launch
                    if (SessionRevocationPolicy.isRevocation(e)) {
                        emitToast("登录状态已失效，请重新登录")
                        return@launch
                    }
                    val notice = if (e.status == 0) {
                        "无法连接服务器，已保持离线只读模式；联网后再关闭开关切回在线模式。"
                    } else {
                        "切回在线模式失败：${e.message ?: "请稍后重试"}"
                    }
                    _state.update {
                        it.copy(
                            offlineBusy = false,
                            offlineMode = true,
                            offlineEnabled = true,
                            offlineNotice = notice,
                        )
                    }
                    emitToast(if (e.status == 0) "无法连接服务器，已保持离线模式" else notice)
                } catch (e: Exception) {
                    if (_auth.value !is AuthState.LoggedIn) return@launch
                    _state.update {
                        it.copy(
                            offlineBusy = false,
                            offlineMode = true,
                            offlineEnabled = true,
                            offlineNotice = "切回在线模式失败，已保持离线只读模式，请稍后重试。",
                        )
                    }
                    emitToast("切回在线模式失败，已保持离线模式")
                }
            }
        }
    }

    /** 主动「删除离线包」：清除快照、硬件封装 VaultKey、Keystore 别名与 SecureStore 记录。 */
    fun deleteOfflinePackage() {
        if (_state.value.offlineBusy) return
        _state.update { it.copy(offlineBusy = true) }
        viewModelScope.launch {
            val wasOffline = _state.value.offlineMode
            val cleanup: OfflineCleanupResult = withContext(Dispatchers.IO) {
                try {
                    container.repository.deleteOfflinePackage()
                } catch (_: Exception) {
                    OfflineCleanupResult(false, false, false, false, false)
                }
            }
            if (wasOffline) {
                // 离线只读数据源已删除：清除凭证、退出离线，避免保留任何可用离线副本。
                val second = wipeRevokedOffline()
                val combined = OfflineCleanupResult(
                    cleanup.snapshotDeleted && second.snapshotDeleted,
                    cleanup.tempFilesCleared && second.tempFilesCleared,
                    cleanup.hardwareAliasDeleted && second.hardwareAliasDeleted,
                    cleanup.packageKeyDeleted && second.packageKeyDeleted,
                    cleanup.secureStoreCleared && second.secureStoreCleared,
                    second.credentialsCleared,
                )
                _state.value = VaultUiState()
                _auth.value = AuthState.LoggedOut
                _login.value = LoginUiState(
                    checking = false, serverInput = container.store.baseUrl, busy = false,
                    error = if (combined.complete) "离线包已删除，请联网后重新登录。"
                    else "已退出登录，但离线副本清除未完成（${combined.failureSummary()}）；请重试清理并检查系统设置。",
                    hasStoredSession = false,
                )
                emitToast(if (combined.complete) "离线包与硬件封装密钥已删除，已退出离线模式" else "离线副本清除未完成，请重试")
            } else {
                val wrap = readHardwareWrapExists()
                if (cleanup.complete) {
                    _state.update {
                        it.copy(
                            offlineBusy = false, offlineMode = false, offlineEnabled = false, offlineLastSyncAt = 0L,
                            offlineHardwareWrap = wrap, offlineNotice = "已清除本地离线副本与硬件封装密钥",
                        )
                    }
                    emitToast("已清除本地离线副本与硬件封装密钥")
                } else {
                    _state.update {
                        it.copy(
                            offlineBusy = false, offlineHardwareWrap = wrap,
                            offlineNotice = "离线副本清除未完成（${cleanup.failureSummary()}）。已自动重试仍失败，请再次重试或检查系统设置。",
                        )
                    }
                    emitToast("离线副本清除未完成，请重试")
                }
            }
        }
    }

    /** v3 纯在线云端同步：增量拉取最新云端密文，绝不写入离线快照，网络失败也绝不暗中切入离线模式。 */
    private suspend fun refreshV3() {
        if (_state.value.offlineMode) return
        val generation = unlockGate.current()
        try {
            withContext(Dispatchers.IO) { container.repository.syncCloudOnlineOnly() }
            // 同步在途期间切后台/锁定/新解锁尝试/切入离线：丢弃迟到结果，不修改状态、不重新加载。
            if (!unlockGate.isValid(generation, foreground, appLocked, _auth.value is AuthState.LoggedIn) ||
                !_state.value.zkUnlocked || _state.value.zkMode != ZkModeUi.Active || _state.value.offlineMode
            ) return
            _state.update {
                it.copy(
                    offlineMode = false, offlineEnabled = false, offlineLastSyncAt = 0L,
                    offlineNotice = null, zkError = null, zkStatusError = null,
                )
            }
            loadFirstPage(showLoading = false)
            emitToast("已与云端同步")
        } catch (e: CancellationException) {
            throw e
        } catch (e: ApiException) {
            if (_auth.value !is AuthState.LoggedIn || !unlockGate.isCurrent(generation)) return
            if (e.status == 401 && e.code == SessionRevocationPolicy.INVALID_PASSWORD_CODE) {
                emitToast("请求被拒绝，请重试")
                return
            }
            if (SessionRevocationPolicy.isRevocation(e)) {
                emitToast("登录状态已失效，请重新登录")
                return
            }
            if (e.status == 0) {
                emitToast("无法连接服务器，请检查网络后重试")
            } else {
                emitToast("同步失败：${e.message ?: "请稍后重试"}")
            }
        } catch (e: Exception) {
            if (_auth.value !is AuthState.LoggedIn || !unlockGate.isCurrent(generation)) return
            emitToast("同步失败，请稍后重试")
        }
    }

    fun retryBootstrap() {
        if (container.store.hasSession()) bootstrap() else _auth.value = AuthState.LoggedOut
    }

    fun onServerInputChange(value: String) {
        _login.update { it.copy(serverInput = value, error = null) }
    }

    fun login(serverInput: String, password: String) {
        if (_login.value.busy) return
        if (logoutCleanupJob?.isActive == true) {
            _login.update { it.copy(error = "正在清除本机旧会话数据，请稍候重试") }
            return
        }
        val normalized = try {
            ServerAddress.normalize(serverInput)
        } catch (e: IllegalArgumentException) {
            _login.update { it.copy(error = e.message ?: "服务器地址无效") }
            return
        }
        pendingPairCode = null
        _login.update { it.copy(busy = true, error = null, serverInput = normalized, pairConfirmation = null) }
        viewModelScope.launch {
            try {
                val deviceId = container.store.ensureDeviceId()
                val deviceName = container.defaultDeviceName()
                val tokens = withContext(Dispatchers.IO) {
                    container.repository.login(
                        normalized,
                        LoginRequest(password = password, deviceId = deviceId, deviceName = deviceName),
                    )
                }
                // AV-A02：整组新凭据保存与代际递增/取消旧调用在同一凭据锁内完成。
                val saved = withContext(Dispatchers.IO) {
                    container.session.saveNewSessionAndActivate(normalized, deviceId, deviceName, tokens)
                }
                if (!saved) {
                    _login.update { it.copy(busy = false, error = "本机安全存储写入失败，登录凭证未保存，请重试") }
                    return@launch
                }
                _login.update { it.copy(busy = false, error = null, serverInput = normalized) }
                enterVault()
                prepareVaultAfterLogin()
            } catch (e: ApiException) {
                _login.update { it.copy(busy = false, error = e.message ?: "登录失败") }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                _login.update { it.copy(busy = false, error = "登录失败，请稍后重试") }
            }
        }
    }

    fun loginWithQr(rawPayload: String) {
        if (_login.value.busy) return
        if (_login.value.pairConfirmation != null) return
        val payload = runCatching {
            AppJson.decodeFromString<PairQrPayload>(rawPayload)
        }.getOrNull()
        if (payload == null || payload.serverUrl.isBlank() || payload.pairCode.isBlank()) {
            emitToast("二维码内容无法识别，请使用 AccountVault 网页端生成的绑定二维码")
            return
        }
        val normalized = try {
            ServerAddress.normalize(payload.serverUrl)
        } catch (e: IllegalArgumentException) {
            emitToast("二维码服务器地址无效：${e.message ?: "仅支持 HTTPS"}")
            return
        }
        val pairCode = payload.pairCode.trim()
        if (pairCode.isEmpty()) {
            emitToast("二维码内容无法识别，请使用 AccountVault 网页端生成的绑定二维码")
            return
        }
        val host = normalized.toHttpUrlOrNull()?.host ?: normalized
        // 这里只准备确认信息：不发配对请求、不改 serverInput、不覆盖 store.baseUrl。
        // 只有用户在确认弹窗中手动点「确认并绑定」后，confirmQrLogin() 才会使用目标服务器。
        pendingPairCode = pairCode
        _login.update {
            it.copy(
                error = null,
                pairConfirmation = PairQrConfirmation(origin = normalized, host = host),
            )
        }
    }

    /** 用户取消扫码配对：丢弃待确认的配对码，不发起任何网络请求，也不改变服务器地址。 */
    fun cancelQrLogin() {
        if (_login.value.busy) return
        pendingPairCode = null
        if (_login.value.pairConfirmation != null) {
            _login.update { it.copy(pairConfirmation = null) }
            emitToast("已取消扫码绑定，未连接该服务器")
        }
    }

    /**
     * 用户已在确认弹窗中核对并手动确认规范化后的目标服务器，才真正兑换配对码并保存会话。
     * 配对码一次性消费；请求失败后必须重新扫码，不会残留可重放的待确认目标。
     */
    fun confirmQrLogin() {
        if (_login.value.busy) return
        if (logoutCleanupJob?.isActive == true) {
            _login.update { it.copy(error = "正在清除本机旧会话数据，请稍候重试") }
            return
        }
        val confirmation = _login.value.pairConfirmation ?: return
        val pairCode = pendingPairCode
        pendingPairCode = null
        if (pairCode.isNullOrBlank()) {
            _login.update { it.copy(pairConfirmation = null) }
            emitToast("二维码绑定信息已失效，请重新扫码")
            return
        }
        _login.update {
            it.copy(
                busy = true,
                error = null,
                serverInput = confirmation.origin,
                pairConfirmation = null,
            )
        }
        viewModelScope.launch {
            try {
                val deviceId = container.store.ensureDeviceId()
                val deviceName = container.defaultDeviceName()
                val tokens = withContext(Dispatchers.IO) {
                    container.repository.exchangePair(
                        confirmation.origin,
                        PairExchangeRequest(pairCode, deviceId, deviceName),
                    )
                }
                // AV-A02：整组新凭据保存与代际递增/取消旧调用在同一凭据锁内完成。
                val saved = withContext(Dispatchers.IO) {
                    container.session.saveNewSessionAndActivate(confirmation.origin, deviceId, deviceName, tokens)
                }
                if (!saved) {
                    _login.update { it.copy(busy = false, error = "本机安全存储写入失败，登录凭证未保存，请重新扫码绑定") }
                    return@launch
                }
                _login.update { it.copy(busy = false, error = null, serverInput = confirmation.origin) }
                enterVault()
                prepareVaultAfterLogin()
                emitToast("扫码绑定成功，已进入保险箱")
            } catch (e: ApiException) {
                _login.update { it.copy(busy = false, error = e.message ?: "扫码绑定失败") }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                _login.update { it.copy(busy = false, error = "扫码绑定失败，请重新生成二维码") }
            }
        }
    }

    fun onQrScanError(message: String) {
        emitToast(message)
    }

    private suspend fun enterVault() {
        val store = container.store
        // 新会话/重新进入：递增分页与 TOTP 代际，旧会话的迟到响应一律失效。
        pageGeneration++
        _login.update { it.copy(checking = false, hasStoredSession = false, error = null) }
        _state.update {
            it.copy(
                currentDeviceId = store.deviceId,
                currentDeviceName = store.deviceName,
            )
        }
        _auth.value = AuthState.LoggedIn
        startTickerIfNeeded()
    }

    private fun handleSessionExpired() {
        stopTicker()
        pendingPairCode = null
        // AV-A03：收到明确吊销事件后先同步作废解锁/导出并清零内存，再异步擦除磁盘与凭据，避免等待清理期间仍可查看。
        unlockGate.invalidate()
        zkUnlockJob?.cancel()
        zkUnlockJob = null
        autoWrapInFlightToken = null
        _state.update { it.copy(autoHardwareWrapToken = null, appLockHardwareUnlockInFlight = false) }
        container.exportAuthorizer.cancel()
        cancelPendingSafImport()
        pageGeneration++
        container.repository.lockZk()
        container.clipboard.clearIfOwned()
        // 令牌被吊销（refresh 401 / 明确 401）：擦除离线包、硬件封装 VaultKey、Keystore 别名与内存明文，再回登录页。
        viewModelScope.launch {
            forceRevokedLogout("登录状态已失效，请重新登录或扫码绑定。")
        }
    }

    fun logout() {
        if (logoutCleanupJob?.isActive == true) return
        // AV-A08 / L-6：先同步完成本地锁定（不等待任何网络），立即进入锁态/登录页。
        val capturedBaseUrl = container.store.baseUrl
        val capturedAuthorization = container.store.accessToken.takeIf { it.isNotBlank() }?.let { "Bearer $it" }
        container.session.bumpEpochAndCancel() // 递增代际并取消所有旧会话/旧服务器在途请求
        container.exportAuthorizer.cancel()
        cancelPendingSafImport()
        unlockGate.invalidate()
        zkUnlockJob?.cancel()
        zkUnlockJob = null
        autoWrapInFlightToken = null
        stopTicker()
        pendingPairCode = null
        appLocked = false
        container.repository.lockZk() // 立即清零 VaultKey/解密缓存/TOTP/reveal
        container.clipboard.clearIfOwned()
        pageGeneration++
        searchJob?.cancel()
        _state.value = VaultUiState()
        _login.value = LoginUiState(
            checking = false,
            serverInput = capturedBaseUrl,
            busy = false,
            error = null,
            hasStoredSession = false,
        )
        _auth.value = AuthState.LoggedOut

        // 本地磁盘/Keystore/SecureStore 清除在后台尽快完成并校验；结果未完全确认时绝不宣称已清除。
        logoutCleanupJob = viewModelScope.launch {
            val cleanup = withContext(Dispatchers.IO) {
                val wipe: OfflineCleanupResult = try {
                    container.repository.wipeOfflineForRevocation()
                } catch (_: Exception) {
                    OfflineCleanupResult(false, false, false, false, false)
                }
                val credsCleared = runCatching { container.store.clearCredentials() }.getOrDefault(false)
                val credsGone = runCatching {
                    container.store.accessToken.isBlank() && container.store.refreshToken.isBlank()
                }.getOrDefault(false)
                val wrapGone = runCatching { container.store.loadOfflineKeyWrap() == null }.getOrDefault(false)
                Triple(wipe, credsCleared && credsGone, wrapGone)
            }
            val wipe = cleanup.first
            val credsOk = cleanup.second
            val wrapGone = cleanup.third
            if (_auth.value is AuthState.LoggedOut) {
                if (wipe.complete && credsOk && wrapGone) {
                    _login.update { it.copy(error = null) }
                    emitToast("已退出当前设备，本机离线包与硬件封装密钥已清除")
                } else {
                    val reasons = ArrayList<String>()
                    if (!wipe.complete) reasons.add(wipe.failureSummary())
                    if (!credsOk) reasons.add("本机登录凭证")
                    if (!wrapGone) reasons.add("SecureStore 中的离线封装记录")
                    _login.update {
                        it.copy(error = "已退出登录，但本机清除未完全确认（${reasons.joinToString("、")}）；请重试退出或清理并检查系统设置。")
                    }
                    emitToast("已退出登录，但本机数据清除未完成，请重试")
                }
            }
            logoutCleanupJob = null
            // best-effort 服务端撤销：使用退出前捕获的 token，在本地清除完成后异步执行且不影响新登录。
            if (capturedAuthorization != null && capturedBaseUrl.isNotBlank()) {
                viewModelScope.launch {
                    withTimeoutOrNull(10_000L) {
                        runCatching { container.repository.logoutWithCapturedToken(capturedBaseUrl, capturedAuthorization) }
                    }
                }
            }
        }
    }

    fun setForeground(active: Boolean) {
        val wasForeground = foreground
        foreground = active
        if (active) {
            appLocked = false
            if (_auth.value is AuthState.LoggedIn) {
                startTickerIfNeeded()
                if (!isV3() || _state.value.zkUnlocked) {
                    viewModelScope.launch { fetchTotpIfNeeded(force = true) }
                }
            }
        } else {
            // H-2：任何 setForeground(false)（即使重复调用）都无条件作废解锁代际并取消在途 Job。
            unlockGate.invalidate()
            zkUnlockJob?.cancel()
            zkUnlockJob = null
            // 自动硬件封装待办/在途令牌同样随切后台立即作废：旧提示回调不得再提交或写入新状态。
            autoWrapInFlightToken = null
            if (_state.value.autoHardwareWrapToken != null || _state.value.appLockHardwareUnlockInFlight) {
                _state.update {
                    it.copy(autoHardwareWrapToken = null, appLockHardwareUnlockInFlight = false)
                }
            }
            // 已处于后台时的重复通知（如 onStart 且仍被应用锁遮挡）不是新的 onStop：
            // 不重复消耗 SAF 的一次性 picker onStop 容忍，也不重复清理由第一次已经清过的状态。
            if (!wasForeground) return
            stopTicker()
            clearRevealedSecrets()
            if (_state.value.totp.isNotEmpty()) _state.update { it.copy(totp = emptyMap()) }
            // L-8：后台切换也推进分页/预取代际，legacy TOTP 在途响应回前台后仍因代际不符被丢弃。
            pageGeneration++
            // M-6：普通后台立即丢弃待导出载荷；仅刚声明启动的系统文件选择器所导致的一次 onStop 可保留一次性授权。
            container.exportAuthorizer.onHostStop()
            // R-M6：导入只容忍已声明 picker 的第一次 onStop；READY 后再遇普通后台/二次 onStop 立即清槽。
            container.importAuthorizer.onHostStop()
            if (container.importAuthorizer.readyMeta() == null) {
                _pendingSafImport.value = null
            }
            // H-2：v3 任何切后台/锁屏/onStop 都无条件锁定——包括 PKBDF2/下载/硬件解封仍在途（zkBusy / zkUnlockJob）。
            // 不依赖 zkUnlocked：在途解锁的结果会因代际失效、取消与前台校验而被拒绝并清零。
            if (isV3() || _state.value.zkBusy || _state.value.zkUnlocked) {
                lockZkVaultNow()
            }
            // 即使 UI 模式已不是 Active，也确保共享引擎中不残留任何密钥。
            container.repository.lockZk()
        }
    }

    /** 生物识别锁生效时清空应用内的敏感缓存。 */
    fun onAppLocked() {
        appLocked = true
        container.clipboard.clearIfOwned()
        lockZkVaultNow()
        _state.update { it.copy(revealed = emptyMap(), totp = emptyMap()) }
    }

    /**
     * 供导出 SAF 往返（OneShotPayload）判断：应用已锁定时必须拒绝写盘并提示重新解锁后再导出。
     * - v3：切后台即锁，VaultKey 不在内存即视为锁定；
     * - legacy：仅在启用生物识别锁且尚未通过本机认证时为锁定。
     */
    fun isSensitiveLocked(): Boolean {
        if (_auth.value !is AuthState.LoggedIn) return true
        if (isV3()) return !_state.value.zkUnlocked
        return appLocked
    }

    /** 退到后台（即便未启用生物识别）时也丢弃已显示的明文。 */
    fun clearRevealedSecrets() {
        if (_state.value.revealed.isNotEmpty()) {
            _state.update { it.copy(revealed = emptyMap()) }
        }
    }

    fun refresh() {
        if (_state.value.refreshing) return
        if (_state.value.offlineMode) {
            emitToast("当前为离线模式（只读），不拉取云端数据；如需联网同步，请在「离线模式」中关闭开关")
            return
        }
        viewModelScope.launch {
            _state.update { it.copy(refreshing = true) }
            if (isV3()) refreshV3() else loadFirstPage(showLoading = false)
            _state.update { it.copy(refreshing = false) }
        }
    }

    fun selectGroup(group: GroupFilter) {
        if (_state.value.group == group && _state.value.searchQuery.isBlank()) return
        groupBeforeSearch = null
        pageGeneration++
        _state.update {
            it.copy(
                group = group,
                searchQuery = "",
                searchExpanded = false,
                accounts = emptyList(),
                hasMore = false,
                loadingMore = false,
            )
        }
        viewModelScope.launch { loadFirstPage(showLoading = true) }
    }

    fun updateSearch(query: String) {
        if (_state.value.searchQuery == query) return
        _state.update { it.copy(searchQuery = query) }
        pageGeneration++
        searchJob?.cancel()
        searchJob = viewModelScope.launch {
            delay(280)
            loadFirstPage(showLoading = true)
        }
    }

    fun toggleSearch() {
        if (_state.value.searchExpanded) {
            closeSearch()
            return
        }
        groupBeforeSearch = _state.value.group
        pageGeneration++
        _state.update {
            it.copy(
                searchExpanded = true,
                group = if (it.group is GroupFilter.Overview) GroupFilter.All else it.group,
                accounts = if (it.group is GroupFilter.Overview) emptyList() else it.accounts,
                hasMore = if (it.group is GroupFilter.Overview) false else it.hasMore,
            )
        }
        viewModelScope.launch { loadFirstPage(showLoading = true) }
    }

    fun closeSearch() {
        if (!_state.value.searchExpanded && _state.value.searchQuery.isBlank()) return
        val restoreGroup = groupBeforeSearch ?: _state.value.group
        groupBeforeSearch = null
        pageGeneration++
        searchJob?.cancel()
        _state.update {
            it.copy(
                group = restoreGroup,
                searchExpanded = false,
                searchQuery = "",
                accounts = emptyList(),
                hasMore = false,
            )
        }
        viewModelScope.launch { loadFirstPage(showLoading = true) }
    }

    fun setViewMode(mode: ViewMode) {
        _state.update { it.copy(viewMode = mode) }
    }

    fun setSortMode(mode: SortMode) {
        if (_state.value.sortMode == mode) return
        pageGeneration++
        _state.update { it.copy(sortMode = mode) }
        if (_state.value.group !is GroupFilter.Overview) {
            viewModelScope.launch { loadFirstPage(showLoading = true) }
        }
    }

    fun setTheme(theme: AppTheme) = container.store.setTheme(theme)
    fun setBiometricLock(enabled: Boolean) {
        if (appLocked) return
        container.store.setBiometricLock(enabled)
    }
    fun setBlockScreenshots(enabled: Boolean) {
        if (appLocked) return
        container.store.setBlockScreenshots(enabled)
    }
    fun setClipboardClearSeconds(seconds: Int) {
        if (appLocked) return
        container.store.setClipboardClearSeconds(seconds)
        if (seconds <= 0) container.clipboard.cancelPendingClear()
    }

    fun visibleAccounts(): List<AccountMeta> {
        // 分页由服务端完成筛选/排序；这里只返回已加载的当前页，界面绝不一次性持有全量账号。
        return _state.value.accounts
    }

    fun groupCount(group: GroupFilter): Int {
        val current = _state.value
        return when (group) {
            GroupFilter.Overview, GroupFilter.All -> current.summaryTotal
            GroupFilter.Untagged -> current.summaryUntagged
            is GroupFilter.Tag -> current.tagCounts
                .firstOrNull { it.name.equals(group.name, ignoreCase = true) }?.count ?: 0
        }
    }

    fun suggestedTagsForNewAccount(): List<String> {
        return when (val group = _state.value.group) {
            is GroupFilter.Tag -> listOf(group.name)
            else -> emptyList()
        }
    }

    private fun mergedTagList(response: AccountsResponse): List<String> {
        val merged = LinkedHashMap<String, String>()
        for (tag in response.tags + response.accounts.flatMap { it.tags }) {
            val key = tag.lowercase()
            if (key.isNotEmpty() && key !in merged) merged[key] = tag
        }
        return merged.values.toList()
    }

    private fun sortParam(mode: SortMode): String = when (mode) {
        SortMode.UpdatedDesc -> "updated"
        SortMode.AccountAsc -> "account_asc"
        SortMode.AccountDesc -> "account_desc"
    }

    /**
     * 无感分页：首屏只取一页（总览只取最近 6 条），下滑到接近底部再追加下一页。
     * 通过 generation 丢弃切换分组/搜索后迟到的旧响应，避免串页。
     */
    private suspend fun loadFirstPage(showLoading: Boolean) {
        val modeNow = _state.value.zkMode
        if (modeNow != ZkModeUi.Legacy && (modeNow != ZkModeUi.Active || !_state.value.zkUnlocked)) {
            // Unknown / Migrating / 已锁定的 Active：禁止调用任何业务接口，也不展示残留明文。
            _state.update { it.copy(loading = false, loadingMore = false) }
            return
        }
        val generation = ++pageGeneration
        if (showLoading) {
            _state.update {
                it.copy(
                    loading = true,
                    loadingMore = false,
                    hasMore = false,
                    accounts = emptyList(),
                )
            }
        }
        val request = _state.value
        val group = request.group
        val isOverview = group is GroupFilter.Overview
        val limit = if (isOverview) VaultRepository.OVERVIEW_RECENT_LIMIT else VaultRepository.PAGE_SIZE
        try {
            val response = withContext(Dispatchers.IO) {
                container.repository.getAccounts(
                    limit = limit,
                    offset = 0,
                    group = if (isOverview) null else group.apiTag(),
                    query = request.searchQuery.trim().takeIf { it.isNotEmpty() },
                    sort = if (isOverview) "updated" else sortParam(request.sortMode),
                )
            }
            if (generation != pageGeneration || _auth.value !is AuthState.LoggedIn) return
            val mergedTags = mergedTagList(response)
            val allIds = response.accounts.map { it.id }.toSet()
            val totpIds = response.accounts.filter { it.hasTotp }.map { it.id }.toSet()
            _state.update { old ->
                val currentGroup = old.group
                val safeGroup = if (currentGroup is GroupFilter.Tag &&
                    mergedTags.none { it.equals(currentGroup.name, ignoreCase = true) }
                ) {
                    GroupFilter.Overview
                } else {
                    currentGroup
                }
                val summary = response.summary
                old.copy(
                    accounts = response.accounts,
                    tags = mergedTags,
                    group = safeGroup,
                    loading = false,
                    loadingMore = false,
                    hasMore = if (safeGroup is GroupFilter.Overview) false else response.hasMore,
                    nextOffset = response.nextOffset,
                    totalFiltered = response.total ?: response.accounts.size,
                    summaryTotal = summary.total,
                    summaryWithTotp = summary.withTotp,
                    summaryUntagged = summary.untagged,
                    tagCounts = summary.tagCounts,
                    revealed = old.revealed.filterKeys { it in allIds },
                    totp = old.totp.filterKeys { it in totpIds },
                )
            }
            fetchTotpIfNeeded(force = true)
        } catch (e: CancellationException) {
            throw e
        } catch (e: ApiException) {
            if (generation == pageGeneration) {
                _state.update { it.copy(loading = false, loadingMore = false) }
                if (_auth.value is AuthState.LoggedIn) emitToast("加载账号失败：${e.message ?: "请稍后重试"}")
            }
        } catch (e: Exception) {
            if (generation == pageGeneration) {
                _state.update { it.copy(loading = false, loadingMore = false) }
                if (_auth.value is AuthState.LoggedIn) emitToast("加载账号失败，请稍后重试")
            }
        }
    }

    fun loadMore() {
        val current = _state.value
        if (current.zkMode != ZkModeUi.Legacy && !current.zkUnlocked) return
        if (current.loading || current.loadingMore || !current.hasMore) return
        if (current.group is GroupFilter.Overview) return
        val generation = pageGeneration
        val group = current.group
        val offset = if (current.nextOffset > 0) current.nextOffset else current.accounts.size
        _state.update { it.copy(loadingMore = true) }
        viewModelScope.launch {
            try {
                val response = withContext(Dispatchers.IO) {
                    container.repository.getAccounts(
                        limit = VaultRepository.PAGE_SIZE,
                        offset = offset,
                        group = group.apiTag(),
                        query = current.searchQuery.trim().takeIf { it.isNotEmpty() },
                        sort = sortParam(current.sortMode),
                    )
                }
                if (generation != pageGeneration || _auth.value !is AuthState.LoggedIn) return@launch
                val mergedTags = mergedTagList(response)
                val summary = response.summary
                _state.update { old ->
                    if (generation != pageGeneration) return@update old
                    val existing = old.accounts.map { it.id }.toHashSet()
                    val appended = response.accounts.filter { it.id !in existing }
                    old.copy(
                        accounts = old.accounts + appended,
                        tags = mergedTags,
                        loadingMore = false,
                        hasMore = response.hasMore,
                        nextOffset = response.nextOffset,
                        totalFiltered = response.total ?: old.totalFiltered,
                        summaryTotal = summary.total,
                        summaryWithTotp = summary.withTotp,
                        summaryUntagged = summary.untagged,
                        tagCounts = summary.tagCounts,
                    )
                }
                fetchTotpIfNeeded(force = true)
            } catch (e: CancellationException) {
                throw e
            } catch (e: ApiException) {
                if (generation == pageGeneration) {
                    _state.update { it.copy(loadingMore = false) }
                    emitToast("加载更多失败：${e.message ?: "请稍后重试"}")
                }
            } catch (e: Exception) {
                if (generation == pageGeneration) {
                    _state.update { it.copy(loadingMore = false) }
                    emitToast("加载更多失败，请稍后重试")
                }
            }
        }
    }

    /* ==================== TOTP 预取与每秒倒计时 ==================== */

    private fun startTickerIfNeeded() {
        if (!foreground) return
        // v3 仅在已解锁时运行每秒倒计时；legacy（或尚未判定）不启动。
        val modeNow = _state.value.zkMode
        if (modeNow == ZkModeUi.Active && !_state.value.zkUnlocked) return
        if (modeNow == ZkModeUi.Unknown || modeNow == ZkModeUi.Migrating) return
        if (tickerJob?.isActive == true) return
        tickerJob = viewModelScope.launch {
            while (isActive) {
                _state.update { it.copy(tickElapsedMs = SystemClock.elapsedRealtime()) }
                maybePrefetchTotp()
                val wait = 1000L - (SystemClock.elapsedRealtime() % 1000L)
                delay(wait.coerceAtLeast(50L))
            }
        }
    }

    private fun stopTicker() {
        tickerJob?.cancel()
        tickerJob = null
    }

    private fun maybePrefetchTotp() {
        val current = _state.value
        val accountsWithTotp = current.accounts.filter { it.hasTotp }
        if (accountsWithTotp.isEmpty()) return
        val nowElapsed = current.tickElapsedMs
        if (nowElapsed == 0L) return
        val needs = accountsWithTotp.any { account ->
            val entry = current.totp[account.id]
            if (entry == null) {
                true
            } else {
                val calibrated = entry.serverNowMs + (nowElapsed - entry.baseElapsedMs)
                val currentWindow = floor(calibrated / (entry.period * 1000.0)).toLong()
                val index = (currentWindow - entry.window).toInt()
                index !in entry.codes.indices || index >= entry.codes.size - 1
            }
        }
        if (!needs) return
        if (nowElapsed - lastTotpFetchElapsed < 4_000L) return
        // 不阻塞每秒倒计时：预取在独立协程中完成
        viewModelScope.launch { fetchTotpIfNeeded(force = false) }
    }

    private suspend fun fetchTotpIfNeeded(force: Boolean) {
        if (_auth.value !is AuthState.LoggedIn) return
        if (!force && !foreground) return
        val initial = _state.value
        val expectedMode = initial.zkMode
        val generation = pageGeneration
        fun stillCurrent(): Boolean = TotpFetchPolicy.isStillCurrent(
            capturedGeneration = generation,
            currentGeneration = pageGeneration,
            loggedIn = _auth.value is AuthState.LoggedIn,
            foreground = foreground,
            expectedMode = expectedMode,
            currentMode = _state.value.zkMode,
            unlocked = _state.value.zkUnlocked,
        )
        if (!stillCurrent()) return
        if (totpFetching) return
        val ids = initial.accounts.filter { it.hasTotp }.map { it.id }
        if (ids.isEmpty()) {
            if (_state.value.totp.isNotEmpty()) _state.update { it.copy(totp = emptyMap()) }
            return
        }
        totpFetching = true
        try {
            val entries = LinkedHashMap<String, LiveTotp>()
            var endElapsed = SystemClock.elapsedRealtime()
            if (expectedMode == ZkModeUi.Active) {
                // v3：本机校准时钟计算，无网络请求。
                val startElapsed = SystemClock.elapsedRealtime()
                val response = withContext(Dispatchers.IO) {
                    container.repository.getTotp(ids.joinToString(","), windows = 4)
                }
                endElapsed = SystemClock.elapsedRealtime()
                if (!stillCurrent()) return
                val midpointElapsed = startElapsed + (endElapsed - startElapsed) / 2
                for ((id, dto) in response.codes) {
                    if (dto.error == true || dto.codes.isEmpty()) continue
                    entries[id] = LiveTotp(
                        window = dto.window, period = dto.period.coerceAtLeast(1), digits = dto.digits,
                        codes = dto.codes, serverNowMs = response.serverNow, baseElapsedMs = midpointElapsed,
                    )
                }
            } else {
                // legacy（L-8）：按 40 个 ID 分批请求 /api/totp；每片请求前后校验代际/登录/前台/模式，
                // 任一片失败则整批不写回（保留上一批窗口，下一 tick 重试），不会用迟到或部分结果覆盖当前分组。
                val batches = TotpFetchPolicy.batches(ids, TotpFetchPolicy.LEGACY_BATCH_SIZE)
                for (batch in batches) {
                    if (!stillCurrent()) return
                    val startElapsed = SystemClock.elapsedRealtime()
                    val response = withContext(Dispatchers.IO) {
                        container.repository.getTotp(batch.joinToString(","), windows = 4)
                    }
                    val batchEnd = SystemClock.elapsedRealtime()
                    if (!stillCurrent()) return
                    endElapsed = batchEnd
                    val midpointElapsed = startElapsed + (batchEnd - startElapsed) / 2
                    val batchIds = batch.toHashSet()
                    for ((id, dto) in response.codes) {
                        if (dto.error == true || dto.codes.isEmpty() || id !in batchIds) continue
                        entries[id] = LiveTotp(
                            window = dto.window, period = dto.period.coerceAtLeast(1), digits = dto.digits,
                            codes = dto.codes, serverNowMs = response.serverNow, baseElapsedMs = midpointElapsed,
                        )
                    }
                }
            }
            // 最终写回前最后一次校验（合并期间可能已锁屏/切组/退出/重登）。
            if (!stillCurrent()) return
            lastTotpFetchElapsed = endElapsed
            _state.update { current ->
                val ok = TotpFetchPolicy.isStillCurrent(
                    generation, pageGeneration, _auth.value is AuthState.LoggedIn, foreground,
                    expectedMode, current.zkMode, current.zkUnlocked,
                )
                if (!ok) current else current.copy(totp = entries, tickElapsedMs = endElapsed)
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: ApiException) {
            // 401 吊销由引擎/会话事件处理；其它临时错误保留上一批窗口。
        } catch (e: Exception) {
            // 临时网络错误：保留上一批预取窗口，下一次 tick 自动重试。
        } finally {
            totpFetching = false
        }
    }

    fun copyTotp(accountId: String) {
        val entry = _state.value.totp[accountId]
        val display = entry?.resolve(SystemClock.elapsedRealtime())
        if (display == null) {
            emitToast("验证码正在加载，请稍候")
            return
        }
        copyText("AccountVault 验证码", display.code, "验证码已复制")
    }

    fun copyText(label: String, text: String, successMessage: String) {
        val seconds = container.store.settings.value.clipboardClearSeconds
        container.clipboard.copy(label, text, seconds) {
            if (_auth.value is AuthState.LoggedIn) {
                emitToast("已对剪切板内复制的账号数据执行清除")
            }
        }
        val suffix = if (seconds > 0) "，将在 $seconds 秒后尝试清除剪贴板（尽力而为）" else ""
        emitToast(successMessage + suffix)
    }

    /* ==================== 敏感字段按需读取 ==================== */

    fun revealSecret(accountId: String, onDone: (Result<RevealedSecret>) -> Unit = {}) {
        if (appLocked || _auth.value !is AuthState.LoggedIn || (isV3() && !_state.value.zkUnlocked)) {
            onDone(Result.failure(ApiException("应用已锁定，请重新解锁后再查看", 423, "app_locked")))
            return
        }
        viewModelScope.launch {
            val existing = _state.value.revealed[accountId]
            if (existing != null) {
                onDone(Result.success(existing))
                return@launch
            }
            try {
                val response = withContext(Dispatchers.IO) { container.repository.reveal(accountId) }
                // 在途期间已锁定/退出：不缓存迟到的明文。
                if (appLocked || _auth.value !is AuthState.LoggedIn || (isV3() && !_state.value.zkUnlocked)) {
                    onDone(Result.failure(ApiException("保险箱已锁定，请重新解锁后再查看", 423)))
                    return@launch
                }
                val secret = RevealedSecret(
                    password = response.password.orEmpty(),
                    totpSecret = response.totpSecret.orEmpty(),
                )
                _state.update { it.copy(revealed = it.revealed + (accountId to secret)) }
                onDone(Result.success(secret))
            } catch (e: CancellationException) {
                throw e
            } catch (e: ApiException) {
                onDone(Result.failure(e))
            } catch (e: Exception) {
                onDone(Result.failure(ApiException("读取敏感字段失败", 0)))
            }
        }
    }

    fun hideSecret(accountId: String) {
        if (accountId in _state.value.revealed) {
            _state.update { it.copy(revealed = it.revealed - accountId) }
        }
    }

    fun copyPassword(accountId: String) {
        if (appLocked) {
            emitToast("应用已锁定，请先验证身份")
            return
        }
        val account = _state.value.accounts.firstOrNull { it.id == accountId } ?: return
        if (!account.hasPassword) {
            emitToast("该账号没有保存密码")
            return
        }
        if (isV3() && !_state.value.zkUnlocked) {
            emitToast("保险箱已锁定，请重新解锁")
            return
        }
        // 独立复制路径：直接读取并写入剪贴板，不把密码放进 _state.revealed（避免为了复制而暴露在 UI 状态）。
        viewModelScope.launch {
            try {
                val response = withContext(Dispatchers.IO) { container.repository.reveal(accountId) }
                if (appLocked || _auth.value !is AuthState.LoggedIn || (isV3() && !_state.value.zkUnlocked)) {
                    emitToast("保险箱已锁定，未复制密码")
                    return@launch
                }
                copyText("AccountVault 密码", response.password.orEmpty(), "密码已复制")
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                emitToast("读取密码失败：${e.message ?: "请稍后重试"}")
            }
        }
    }

    /* ==================== 账号与标签 ==================== */

    suspend fun saveAccount(editId: String?, request: AccountWriteRequest): Result<AccountMeta> {
        writeBlocked()?.let { return Result.failure(it) }
        return try {
            val saved = withContext(Dispatchers.IO) {
                if (editId == null) container.repository.createAccount(request)
                else container.repository.updateAccount(editId, request)
            }
            loadFirstPage(showLoading = false)
            Result.success(saved)
        } catch (e: CancellationException) {
            throw e
        } catch (e: ApiException) {
            Result.failure(e)
        } catch (e: Exception) {
            Result.failure(ApiException("保存账号失败，请稍后重试", 0))
        }
    }

    suspend fun deleteAccount(accountId: String): Result<Unit> {
        writeBlocked()?.let { return Result.failure(it) }
        return try {
            withContext(Dispatchers.IO) { container.repository.deleteAccount(accountId) }
            _state.update {
                it.copy(revealed = it.revealed - accountId, totp = it.totp - accountId)
            }
            loadFirstPage(showLoading = false)
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: ApiException) {
            Result.failure(e)
        } catch (e: Exception) {
            Result.failure(ApiException("删除账号失败，请稍后重试", 0))
        }
    }

    suspend fun createTag(name: String): Result<Unit> {
        writeBlocked()?.let { return Result.failure(it) }
        return try {
            withContext(Dispatchers.IO) { container.repository.createTag(name) }
            loadFirstPage(showLoading = false)
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: ApiException) {
            Result.failure(e)
        } catch (e: Exception) {
            Result.failure(ApiException("创建标签失败", 0))
        }
    }

    suspend fun renameTag(oldName: String, newName: String): Result<Unit> {
        writeBlocked()?.let { return Result.failure(it) }
        return try {
            withContext(Dispatchers.IO) { container.repository.renameTag(oldName, newName) }
            val group = _state.value.group
            if (group is GroupFilter.Tag && group.name.equals(oldName, ignoreCase = true)) {
                _state.update { it.copy(group = GroupFilter.Tag(newName)) }
            }
            loadFirstPage(showLoading = false)
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: ApiException) {
            Result.failure(e)
        } catch (e: Exception) {
            Result.failure(ApiException("重命名标签失败", 0))
        }
    }

    suspend fun deleteTag(name: String): Result<Unit> {
        writeBlocked()?.let { return Result.failure(it) }
        return try {
            withContext(Dispatchers.IO) { container.repository.deleteTag(name) }
            val group = _state.value.group
            if (group is GroupFilter.Tag && group.name.equals(name, ignoreCase = true)) {
                _state.update { it.copy(group = GroupFilter.Overview) }
            }
            loadFirstPage(showLoading = false)
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: ApiException) {
            Result.failure(e)
        } catch (e: Exception) {
            Result.failure(ApiException("删除标签失败", 0))
        }
    }

    /* ==================== 分组文本导入 / 导出 ==================== */

    suspend fun importText(text: String): Result<BatchImportResponse> {
        writeBlocked()?.let { return Result.failure(it) }
        val tag = _state.value.group.apiTag()
            ?: return Result.failure(ApiException("文本导入仅在具体标签或未分组内可用", 0))
        return try {
            val response = withContext(Dispatchers.IO) { container.repository.batchImport(tag, text) }
            loadFirstPage(showLoading = false)
            // M-4：部分成功/版本冲突也是一份真实结果，返回计数与 errors 供界面如实展示，不能吞成单一异常。
            Result.success(response)
        } catch (e: CancellationException) {
            throw e
        } catch (e: ApiException) {
            Result.failure(e)
        } catch (e: Exception) {
            Result.failure(ApiException("文本导入失败", 0))
        }
    }

    suspend fun exportText(password: String): Result<TextExportResponse> {
        writeBlocked()?.let { return Result.failure(it) }
        val tag = _state.value.group.apiTag()
            ?: return Result.failure(ApiException("文本导出仅在具体标签或未分组内可用", 0))
        return try {
            Result.success(withContext(Dispatchers.IO) { container.repository.textExport(password, tag) })
        } catch (e: CancellationException) {
            throw e
        } catch (e: ApiException) {
            Result.failure(e)
        } catch (e: Exception) {
            Result.failure(ApiException("文本导出失败", 0))
        }
    }

    /* ==================== 加密 JSON 备份与恢复 ==================== */

    suspend fun exportBackup(password: String): Result<String> {
        writeBlocked()?.let { return Result.failure(it) }
        return try {
            val backup = withContext(Dispatchers.IO) { container.repository.exportBackup(password) }
            // JsonObject 的最外层结构已完整保留；紧凑格式体积更小，适合保存和复制
            Result.success(backup.toString())
        } catch (e: CancellationException) {
            throw e
        } catch (e: ApiException) {
            Result.failure(e)
        } catch (e: Exception) {
            Result.failure(ApiException("导出备份失败", 0))
        }
    }

    suspend fun importBackup(password: String, conflictMode: String, jsonText: String): Result<BackupImportResponse> {
        writeBlocked()?.let { return Result.failure(it) }
        val root = try {
            AppJson.parseToJsonElement(jsonText) as? JsonObject
                ?: return Result.failure(ApiException("备份文件不是有效的 JSON 对象", 0))
        } catch (e: Exception) {
            return Result.failure(ApiException("备份文件 JSON 格式无效", 0))
        }
        val backup = if ("format" !in root && root["backup"] is JsonObject) {
            root["backup"] as JsonObject
        } else {
            root
        }
        return try {
            val response = withContext(Dispatchers.IO) {
                container.repository.importBackup(password, conflictMode, backup)
            }
            loadFirstPage(showLoading = false)
            // M-5/R-M1：恢复可能是部分结果（记录已导入但标签目录未完整同步、创建提交待确认、版本冲突）。
            // 计数、warnings 与待确认必须如实返回界面展示，不能再吞成单一的 409 异常。
            Result.success(response)
        } catch (e: CancellationException) {
            throw e
        } catch (e: ApiException) {
            Result.failure(e)
        } catch (e: Exception) {
            Result.failure(ApiException("恢复备份失败", 0))
        }
    }

    /* ==================== 扫网页码登录：检查环境摘要 → 二次确认 → approve ==================== */

    /**
     * 只做 inspect，不直接 approve；锁住 scanned 状态并把浏览器环境摘要交给界面二次确认。
     * 来自任意其他网页/图片的二维码都会在这里被格式校验拦下。
     */
    fun inspectWebLogin(rawToken: String, onDone: (Result<WebLoginApproval>) -> Unit) {
        if (_state.value.offlineMode) {
            onDone(Result.failure(ApiException("离线只读模式下不可扫码登录网页，请先在「离线模式」中关闭开关切回在线模式", 0, "offline_read_only")))
            return
        }
        val token = rawToken.trim()
        if (!Regex("^[A-Za-z0-9_-]{32,128}$").matches(token)) {
            onDone(Result.failure(ApiException("这不是有效的网页登录二维码", 0)))
            return
        }
        viewModelScope.launch {
            try {
                val response = withContext(Dispatchers.IO) { container.repository.inspectQrLogin(token) }
                if (!response.ok) {
                    onDone(Result.failure(ApiException("二维码无效或已过期", 0)))
                    return@launch
                }
                if (response.zkRequired && response.zkPublicKey.isBlank()) {
                    onDone(Result.failure(ApiException("该网页登录二维码缺少零知识公钥，无法安全确认，请在网页端重新生成", 0)))
                    return@launch
                }
                onDone(
                    Result.success(
                        WebLoginApproval(
                            qrToken = token,
                            browser = response.browser.ifBlank { "未知浏览器" },
                            os = response.os.ifBlank { "未知系统" },
                            ipMasked = response.ipMasked.ifBlank { "未知" },
                            createdAt = response.createdAt,
                            scannedAt = response.scannedAt,
                            expiresAt = response.expiresAt,
                            zkRequired = response.zkRequired,
                            zkPublicKey = response.zkPublicKey,
                        )
                    )
                )
            } catch (e: CancellationException) {
                throw e
            } catch (e: ApiException) {
                onDone(Result.failure(e))
            } catch (e: Exception) {
                onDone(Result.failure(ApiException("读取网页登录信息失败，请稍后重试", 0)))
            }
        }
    }

    /**
     * 管理员密码二次确认（应用锁密码回退、网页登录审批回退共用）。
     * 密码只作为本次请求的一次性参数传给服务器，不进入 StateFlow、日志或持久层；
     * 服务器验证失败（401/429/网络错误）一律返回失败。
     */
    fun reauthenticateAdmin(password: String, onDone: (Result<Unit>) -> Unit) {
        if (_state.value.offlineMode) {
            onDone(Result.failure(ApiException("离线模式下不发起联网管理员密码校验，请改用本机生物识别或用户密钥离线解锁", 0, "offline_read_only")))
            return
        }
        if (password.isEmpty()) {
            onDone(Result.failure(ApiException("请输入管理员密码", 400)))
            return
        }
        if (_auth.value !is AuthState.LoggedIn) {
            onDone(Result.failure(ApiException("登录状态已失效，请重新登录", 401)))
            return
        }
        viewModelScope.launch { onDone(verifyAdminPassword(password)) }
    }

    private suspend fun verifyAdminPassword(password: String): Result<Unit> {
        return try {
            withContext(Dispatchers.IO) { container.repository.reauthenticateAdmin(password) }
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: ApiException) {
            Result.failure(e)
        } catch (e: Exception) {
            Result.failure(ApiException("验证管理员密码失败，请稍后重试", 0))
        }
    }

    /**
     * 生物识别/设备凭据路径：只接受 [com.muse.vault.core.BiometricGate] 在 Keystore CryptoObject
     * 挑战真实完成后签发的一次性凭据。凭据被消费后立即作废；过期或非登录态不会提交 approve。
     */
    fun approveWebLoginWithBiometric(
        proof: BiometricApprovalProof,
        approval: WebLoginApproval,
        onDone: (Result<Unit>) -> Unit,
    ) {
        if (_state.value.offlineMode) {
            proof.consume()
            onDone(Result.failure(ApiException("离线只读模式下不可确认网页登录，请先切回在线模式", 0, "offline_read_only")))
            return
        }
        if (!proof.consume()) {
            onDone(Result.failure(ApiException("身份验证已失效，请重新验证", 401)))
            return
        }
        if (_auth.value !is AuthState.LoggedIn) {
            onDone(Result.failure(ApiException("登录状态已失效，请重新登录", 401)))
            return
        }
        if (System.currentTimeMillis() >= proof.expiresAt) {
            onDone(Result.failure(ApiException("二维码已过期，请重新扫码", 0)))
            return
        }
        if (proof.qrToken != approval.qrToken) {
            onDone(Result.failure(ApiException("身份验证与当前二维码不匹配，请重新扫码", 0)))
            return
        }
        viewModelScope.launch { onDone(performQrApproval(approval)) }
    }

    /**
     * 管理员密码回退路径：先向服务器 POST /api/mobile/reauth 校验密码，成功后才提交 approve。
     * 密码错误、限流、网络失败或二维码过期都不会调用 approve；密码不进入任何状态。
     */
    fun approveWebLoginWithPassword(
        approval: WebLoginApproval,
        password: String,
        onDone: (Result<Unit>) -> Unit,
    ) {
        if (_state.value.offlineMode) {
            onDone(Result.failure(ApiException("离线只读模式下不可确认网页登录，请先切回在线模式", 0, "offline_read_only")))
            return
        }
        if (_auth.value !is AuthState.LoggedIn) {
            onDone(Result.failure(ApiException("登录状态已失效，请重新登录", 401)))
            return
        }
        if (password.isEmpty()) {
            onDone(Result.failure(ApiException("请输入管理员密码", 400)))
            return
        }
        if (System.currentTimeMillis() >= approval.expiresAt) {
            onDone(Result.failure(ApiException("二维码已过期，请重新扫码", 0)))
            return
        }
        viewModelScope.launch {
            val verified = verifyAdminPassword(password)
            if (verified.isFailure) {
                onDone(verified)
                return@launch
            }
            if (System.currentTimeMillis() >= approval.expiresAt) {
                onDone(Result.failure(ApiException("二维码已过期，请重新扫码", 0)))
                return@launch
            }
            onDone(performQrApproval(approval))
        }
    }

    /**
     * v3 零知识扫码审批：先在本机封装 VaultKey（临时 ECDH P-256 → HKDF → AES-GCM，AAD 绑定 qr_token），
     * 提交 `zk_sealed_key`；临时私钥/共享秘密只在 [container.repository.sealQrVaultKey] 本次调用内存在并用后清零。
     * 旧 QR 模式（zk_required=false 且服务端为 legacy）保持不带 zk_sealed_key 的原行为。
     */
    private suspend fun performQrApproval(approval: WebLoginApproval): Result<Unit> {
        val needsSeal = approval.zkRequired || isV3()
        var sealed: String? = null
        if (needsSeal) {
            if (isV3() && !_state.value.zkUnlocked) {
                return Result.failure(ApiException("零知识保险箱已锁定，请重新解锁后再确认网页登录", 423, "vault_locked"))
            }
            if (approval.zkPublicKey.isBlank()) {
                return Result.failure(ApiException("二维码缺少零知识公钥，无法安全确认，请在网页端重新生成二维码", 0))
            }
            sealed = try {
                withContext(Dispatchers.IO) { container.repository.sealQrVaultKey(approval.qrToken, approval.zkPublicKey) }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                null
            }
            if (sealed.isNullOrBlank()) {
                return Result.failure(ApiException("无法封装零知识密钥（保险箱可能已锁定或二维码公钥无效），请重新解锁后再次扫码", 0))
            }
        }
        return try {
            val response = withContext(Dispatchers.IO) { container.repository.approveQrLogin(approval.qrToken, sealed) }
            if (response.ok && response.status == "approved") {
                Result.success(Unit)
            } else {
                Result.failure(ApiException("确认登录网页失败，请重新扫码", 0))
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: ApiException) {
            when {
                e.status == 426 || e.code == "client_upgrade_required" ->
                    Result.failure(ApiException("服务端已启用零知识加密并要求 zk_sealed_key，当前审批未包含有效的密钥封装，旧版审批已被拒绝；请重新解锁并重新扫码", 426, e.code ?: "client_upgrade_required"))
                else -> Result.failure(e)
            }
        } catch (e: Exception) {
            Result.failure(ApiException("确认登录网页失败，请稍后重试", 0))
        }
    }

    /* ==================== 已登录设备管理 ==================== */

    fun loadDevices() {
        if (_state.value.offlineMode) {
            if (_state.value.devicesLoading) _state.update { it.copy(devicesLoading = false) }
            return
        }
        if (_state.value.devicesLoading) return
        viewModelScope.launch {
            _state.update { it.copy(devicesLoading = true) }
            try {
                val response = withContext(Dispatchers.IO) { container.repository.getSessions() }
                if (_state.value.offlineMode) {
                    _state.update { it.copy(devices = emptyList(), devicesLoading = false) }
                    return@launch
                }
                _state.update { it.copy(devices = response.sessions, devicesLoading = false) }
            } catch (e: CancellationException) {
                throw e
            } catch (e: ApiException) {
                _state.update { it.copy(devicesLoading = false) }
                if (!_state.value.offlineMode) emitToast("读取设备列表失败：${e.message ?: "请稍后重试"}")
            } catch (e: Exception) {
                _state.update { it.copy(devicesLoading = false) }
                if (!_state.value.offlineMode) emitToast("读取设备列表失败")
            }
        }
    }

    suspend fun revokeDevice(deviceId: String): Result<SimpleResponse> {
        if (_state.value.offlineMode) {
            return Result.failure(ApiException("离线只读模式下不可管理或退出云端设备，请先切回在线模式", 0, "offline_read_only"))
        }
        if (appLocked) {
            return Result.failure(ApiException("应用已锁定，请先验证身份后再管理设备", 423, "app_locked"))
        }
        return try {
            val response = withContext(Dispatchers.IO) { container.repository.deleteSession(deviceId) }
            if (response.current == true || response.currentDevice == true) {
                // 清除凭证使用同步提交，放在 IO 线程执行，避免阻塞主线程。
                withContext(Dispatchers.IO) { container.session.expire() }
            } else {
                loadDevices()
            }
            Result.success(response)
        } catch (e: CancellationException) {
            throw e
        } catch (e: ApiException) {
            Result.failure(e)
        } catch (e: Exception) {
            Result.failure(ApiException("撤销设备失败", 0))
        }
    }

    private fun emitToast(text: String) {
        _events.tryEmit(UiEvent.Toast(text))
    }

    /* ==================== M-6：SAF 导出的一次性、短 TTL、绑定请求/URI 授权 ==================== */

    /**
     * 用户点击「保存为文件」时调用：把已生成的导出内容放入 [com.muse.vault.core.ExportWriteAuthorizer]
     * （不进入 StateFlow/Bundle/remember），并向根部 SAF launcher 发出一次请求。随后系统 CreateDocument
     * 导致的 onStop 仍会清零 VaultKey，但仅这一次已声明启动的选择器返回时允许写盘（普通切后台立即作废）。
     */
    fun beginSafExport(kind: String, suggestedName: String, payload: String) {
        if (kind != SafExportKind.BACKUP && kind != SafExportKind.TEXT) return
        writeBlocked()?.let { emitToast(it.message ?: "当前不可导出"); return }
        if (payload.isEmpty()) {
            emitToast("没有可保存的导出内容")
            return
        }
        val token = container.exportAuthorizer.begin(kind, payload)
        if (!_safExportRequests.tryEmit(SafExportRequest(token = token, kind = kind, suggestedName = suggestedName))) {
            container.exportAuthorizer.cancel()
            emitToast("无法发起导出，请重试")
        }
    }

    /** 根部 launcher 在实际 launch 前声明“本次 onStop 来自系统文件选择器”；只能成功声明一次。 */
    fun markSafPickerLaunched(token: String): Boolean = container.exportAuthorizer.markPickerLaunched(token)

    fun onSafPickerLaunchFailed() {
        container.exportAuthorizer.cancel()
        emitToast("无法打开系统文件选择器，导出未开始")
    }

    /**
     * 根部 CreateDocument launcher 的结果回调（即使 v3 已因 onStop 锁定、原 Sheet 已关闭，此回调仍在 VaultScreen
     * 根部注册并触发）。只有同一 kind、picker 已声明启动、未过期、未经历普通后台的待授权请求才返回载荷；
     * 写入仅针对系统本次返回的 URI 一次，写后立即失效。
     */
    fun onSafExportResult(kind: String, uri: Uri?) {
        val payload = container.exportAuthorizer.onPickerResult(kind, uri?.toString())
        if (uri == null) {
            emitToast("已取消导出")
            return
        }
        if (payload == null) {
            emitToast("导出授权已失效（应用离开导出流程、已锁定或暂存超过 2 分钟），未写入文件；请重新解锁后再次导出")
            return
        }
        viewModelScope.launch {
            val saved = container.exportSink.writeText(uri, payload)
            emitToast(if (saved) "导出文件已保存" else "写入导出文件失败，请重试或重新导出")
        }
    }

    /* ==================== M-6（R-M6）：根部 OpenDocument 导入选择与跨自锁恢复 ==================== */

    private fun cancelPendingSafImport() {
        container.importAuthorizer.cancel()
        _pendingSafImport.value = null
    }

    /**
     * v3 用户点击选择备份/文本文件时调用：创建一次性 token 并绑定 kind、当前服务器 origin、文本导入目标分组，
     * 然后请求 VaultScreen 根部 launcher 启动。token/文本不进入 Compose remember 或 StateFlow。
     */
    fun beginSafImport(kind: String) {
        if (!isV3() || !SafImportKind.isValid(kind)) return
        writeBlocked()?.let { emitToast(it.message ?: "当前不可导入"); return }
        val targetTag = if (kind == SafImportKind.TEXT) _state.value.group.apiTag() else null
        if (kind == SafImportKind.TEXT && targetTag.isNullOrBlank()) {
            emitToast("文本导入仅在具体标签或未分组内可用")
            return
        }
        val expectedUrl = SessionOrigin.baseOrigin(container.store.baseUrl)
        if (expectedUrl.isBlank()) {
            emitToast("当前服务器地址无效，无法发起导入")
            return
        }
        val token = container.importAuthorizer.begin(kind, expectedUrl, targetTag)
        if (token == null) {
            emitToast("无法发起导入，请重试")
            return
        }
        _pendingSafImport.value = null
        if (!_safImportRequests.tryEmit(SafImportRequest(token, kind))) {
            container.importAuthorizer.cancel()
            emitToast("无法发起导入，请重试")
        }
    }

    fun markSafImportPickerLaunched(token: String): Boolean = container.importAuthorizer.markPickerLaunched(token)

    fun onSafImportPickerLaunchFailed() {
        cancelPendingSafImport()
        emitToast("无法打开系统文件选择器，导入未开始")
    }

    /**
     * 根部 OpenDocument 的结果回调。即使系统选择器导致 v3 已自锁、Sheet 已关闭，根部 launcher 仍存活：
     * 这里只把授权推进到 READING/READY，文本仅暂存在 importAuthorizer；不会在锁定时写入保险箱或任何 StateFlow。
     */
    fun onSafImportPickerResult(kind: String, uri: Uri?) {
        val grant = container.importAuthorizer.onPickerResult(kind, uri?.toString())
        if (grant == null) {
            _pendingSafImport.value = null
            emitToast(
                if (uri == null) "已取消导入文件选择"
                else "导入文件授权已失效（类型不符、重复返回或暂存过期），请重新解锁后再次选择",
            )
            return
        }
        viewModelScope.launch {
            val loaded = readBoundedUtf8Text(container.appContext, uri!!)
            when (loaded) {
                is BoundedTextResult.Loaded -> {
                    val fileName = safImportDisplayName(uri).orEmpty().ifBlank {
                        if (kind == SafImportKind.BACKUP) "已选择的备份文件" else "已选择的 .txt 文件"
                    }
                    if (!container.importAuthorizer.completeRead(grant.token, fileName, loaded.text)) {
                        if (container.importAuthorizer.pendingKind() == null) _pendingSafImport.value = null
                        emitToast("导入文件授权已失效（已登出、会话切换或暂存过期），请重新选择文件")
                        return@launch
                    }
                    val meta = container.importAuthorizer.readyMeta()
                    _pendingSafImport.value = meta
                    if (!(_state.value.zkMode == ZkModeUi.Active && _state.value.zkUnlocked)) {
                        emitToast("文件已载入，请解锁保险箱后继续导入")
                    }
                }
                BoundedTextResult.TooLarge -> {
                    if (container.importAuthorizer.failRead(grant.token)) _pendingSafImport.value = null
                    emitToast(
                        if (kind == SafImportKind.BACKUP) "备份文件过大，最大允许 2 MiB 的加密备份，请重新选择"
                        else "文本文件过大，最大允许 2 MiB（$MAX_SENSITIVE_TEXT_BYTES 字节）的 UTF-8 文本，请拆分后重试",
                    )
                }
                BoundedTextResult.Unreadable -> {
                    if (container.importAuthorizer.failRead(grant.token)) _pendingSafImport.value = null
                    emitToast("读取导入文件失败，请确认文件可访问后重新选择")
                }
                BoundedTextResult.InvalidEncoding -> {
                    if (container.importAuthorizer.failRead(grant.token)) _pendingSafImport.value = null
                    emitToast("导入文件不是合法的 UTF-8 文本（包含非法字节），已拒绝读取")
                }
            }
        }
    }

    /**
     * 解锁后由重新打开的对应 Sheet 调用：再次检查已解锁/在线、同一 token/kind 与当前服务器 origin，
     * 一次性取走文本并立即清槽。锁定时返回 null 但保留槽位；过期、切服务器、登出或普通后台后 fail-closed。
     */
    fun takePendingSafImport(kind: String): SafImportPayload? {
        val meta = _pendingSafImport.value ?: return null
        if (meta.kind != kind) return null
        if (_state.value.zkMode == ZkModeUi.Active && !_state.value.zkUnlocked) return null
        writeBlocked()?.let {
            cancelPendingSafImport()
            emitToast(it.message ?: "当前不可导入")
            return null
        }
        val currentOrigin = SessionOrigin.baseOrigin(container.store.baseUrl)
        val payload = container.importAuthorizer.takeReady(meta.token, kind, currentOrigin)
        _pendingSafImport.value = null
        if (payload == null) {
            emitToast("导入文件授权已失效（服务器/会话已切换、已登出或暂存过期），请重新选择文件")
        }
        return payload
    }

    private fun safImportDisplayName(uri: Uri): String? = runCatching {
        container.appContext.contentResolver.query(uri, arrayOf(android.provider.OpenableColumns.DISPLAY_NAME), null, null, null)
            ?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val index = cursor.getColumnIndex(android.provider.OpenableColumns.DISPLAY_NAME)
                    if (index >= 0) cursor.getString(index) else null
                } else null
            }
    }.getOrNull()

    /** 页面/ViewModel 真正销毁（非配置变更）时也不把导入明文或待用授权留给应用级容器，立即丢弃。 */
    override fun onCleared() {
        container.importAuthorizer.cancel()
        container.exportAuthorizer.cancel()
        _pendingSafImport.value = null
        super.onCleared()
    }

    class Factory(private val container: AppContainer) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            return VaultViewModel(container) as T
        }
    }
}
