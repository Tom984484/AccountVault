package com.muse.vault.ui

import android.os.SystemClock
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.muse.vault.AppContainer
import com.muse.vault.core.AccountMeta
import com.muse.vault.core.AccountWriteRequest
import com.muse.vault.core.ApiException
import com.muse.vault.core.AppJson
import com.muse.vault.core.AppSettings
import com.muse.vault.core.AppTheme
import com.muse.vault.core.AuthState
import com.muse.vault.core.BackupImportResponse
import com.muse.vault.core.BatchImportResponse
import com.muse.vault.core.DeviceDto
import com.muse.vault.core.GroupFilter
import com.muse.vault.core.LiveTotp
import com.muse.vault.core.LoginRequest
import com.muse.vault.core.LoginUiState
import com.muse.vault.core.PairExchangeRequest
import com.muse.vault.core.PairQrPayload
import com.muse.vault.core.RevealedSecret
import com.muse.vault.core.ServerAddress
import com.muse.vault.core.SimpleResponse
import com.muse.vault.core.SortMode
import com.muse.vault.core.TextExportResponse
import com.muse.vault.core.TokenResponse
import com.muse.vault.core.UiEvent
import com.muse.vault.core.VaultUiState
import com.muse.vault.core.ViewMode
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
import kotlinx.serialization.json.JsonObject
import kotlin.math.floor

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
            _state.value = VaultUiState()
            _login.value = LoginUiState(
                checking = false,
                serverInput = store.baseUrl,
                hasStoredSession = false,
            )
            _auth.value = AuthState.LoggedOut
            return
        }

        _login.update {
            it.copy(
                checking = true,
                busy = false,
                error = null,
                hasStoredSession = false,
                serverInput = store.baseUrl,
            )
        }
        try {
            withContext(Dispatchers.IO) { container.repository.refreshForStartup() }
            enterVault()
            loadAccountsInternal(showLoading = true)
        } catch (e: ApiException) {
            if (e.status == 401 || e.status == 403) {
                store.clearCredentials()
                stopTicker()
                _state.value = VaultUiState()
                _auth.value = AuthState.LoggedOut
                _login.update {
                    it.copy(
                        checking = false,
                        hasStoredSession = false,
                        error = "登录状态已失效，请重新登录或使用扫码绑定。",
                    )
                }
            } else {
                stopTicker()
                _auth.value = AuthState.LoggedOut
                _login.update {
                    it.copy(
                        checking = false,
                        hasStoredSession = store.hasSession(),
                        error = "自动登录暂时失败：${e.message ?: "网络不可用"}",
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

    fun retryBootstrap() {
        if (container.store.hasSession()) bootstrap() else _auth.value = AuthState.LoggedOut
    }

    fun onServerInputChange(value: String) {
        _login.update { it.copy(serverInput = value, error = null) }
    }

    fun login(serverInput: String, password: String) {
        if (_login.value.busy) return
        val normalized = try {
            ServerAddress.normalize(serverInput)
        } catch (e: IllegalArgumentException) {
            _login.update { it.copy(error = e.message ?: "服务器地址无效") }
            return
        }
        _login.update { it.copy(busy = true, error = null, serverInput = normalized) }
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
                container.store.saveSession(normalized, deviceId, deviceName, tokens)
                _login.update { it.copy(busy = false, error = null, serverInput = normalized) }
                enterVault()
                loadAccountsInternal(showLoading = true)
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
        val payload = runCatching {
            AppJson.decodeFromString<PairQrPayload>(rawPayload)
        }.getOrNull()
        if (payload == null || payload.serverUrl.isBlank() || payload.pairCode.isBlank()) {
            emitToast("二维码内容无法识别，请使用 Muse 保险箱网页端生成的绑定二维码")
            return
        }
        val normalized = try {
            ServerAddress.normalize(payload.serverUrl)
        } catch (e: IllegalArgumentException) {
            emitToast("二维码服务器地址无效：${e.message ?: "仅支持 HTTPS"}")
            return
        }
        _login.update { it.copy(busy = true, error = null, serverInput = normalized) }
        viewModelScope.launch {
            try {
                val deviceId = container.store.ensureDeviceId()
                val deviceName = container.defaultDeviceName()
                val tokens = withContext(Dispatchers.IO) {
                    container.repository.exchangePair(
                        normalized,
                        PairExchangeRequest(payload.pairCode.trim(), deviceId, deviceName),
                    )
                }
                container.store.saveSession(normalized, deviceId, deviceName, tokens)
                _login.update { it.copy(busy = false, error = null, serverInput = normalized) }
                enterVault()
                loadAccountsInternal(showLoading = true)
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
        _state.value = VaultUiState()
        _auth.value = AuthState.LoggedOut
        _login.update {
            it.copy(
                checking = false,
                busy = false,
                hasStoredSession = false,
                serverInput = container.store.baseUrl,
                error = "登录状态已失效，请重新登录或扫码绑定。",
            )
        }
    }

    fun logout() {
        viewModelScope.launch {
            try {
                withContext(Dispatchers.IO) { container.repository.logout() }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                // 网络不可达时仍然清除本机凭证；服务端设备可稍后在网页端撤销
            }
            container.store.clearCredentials()
            container.clipboard.clearIfOwned()
            stopTicker()
            _state.value = VaultUiState()
            _login.value = LoginUiState(
                checking = false,
                serverInput = container.store.baseUrl,
                busy = false,
                error = null,
                hasStoredSession = false,
            )
            _auth.value = AuthState.LoggedOut
            emitToast("已退出当前设备")
        }
    }

    fun setForeground(active: Boolean) {
        foreground = active
        if (active) {
            if (_auth.value is AuthState.LoggedIn) {
                startTickerIfNeeded()
                viewModelScope.launch { fetchTotpIfNeeded(force = true) }
            }
        } else {
            stopTicker()
        }
    }

    /** 生物识别锁生效时清空应用内的敏感缓存。 */
    fun onAppLocked() {
        container.clipboard.clearIfOwned()
        _state.update { it.copy(revealed = emptyMap(), totp = emptyMap()) }
    }

    /** 退到后台（即便未启用生物识别）时也丢弃已显示的明文。 */
    fun clearRevealedSecrets() {
        if (_state.value.revealed.isNotEmpty()) {
            _state.update { it.copy(revealed = emptyMap()) }
        }
    }

    fun refresh() {
        if (_state.value.refreshing) return
        viewModelScope.launch {
            _state.update { it.copy(refreshing = true) }
            loadAccountsInternal(showLoading = false)
            _state.update { it.copy(refreshing = false) }
        }
    }

    fun selectGroup(group: GroupFilter) {
        _state.update { it.copy(group = group) }
    }

    fun updateSearch(query: String) {
        _state.update { it.copy(searchQuery = query) }
    }

    fun toggleSearch() {
        _state.update {
            if (it.searchExpanded) it.copy(searchExpanded = false, searchQuery = "")
            else it.copy(searchExpanded = true)
        }
    }

    fun closeSearch() {
        _state.update { it.copy(searchExpanded = false, searchQuery = "") }
    }

    fun setViewMode(mode: ViewMode) {
        _state.update { it.copy(viewMode = mode) }
    }

    fun setSortMode(mode: SortMode) {
        _state.update { it.copy(sortMode = mode) }
    }

    fun setTheme(theme: AppTheme) = container.store.setTheme(theme)
    fun setBiometricLock(enabled: Boolean) = container.store.setBiometricLock(enabled)
    fun setBlockScreenshots(enabled: Boolean) = container.store.setBlockScreenshots(enabled)
    fun setClipboardClearSeconds(seconds: Int) = container.store.setClipboardClearSeconds(seconds)

    fun visibleAccounts(): List<AccountMeta> {
        val current = _state.value
        val query = current.searchQuery.trim().lowercase()
        val filtered = current.accounts.filter { account ->
            val groupOk = when (val g = current.group) {
                GroupFilter.All -> true
                GroupFilter.Untagged -> account.tags.isEmpty()
                is GroupFilter.Tag -> account.tags.any { it.equals(g.name, ignoreCase = true) }
            }
            if (!groupOk) return@filter false
            if (query.isEmpty()) return@filter true
            account.account.lowercase().contains(query) ||
                account.email.lowercase().contains(query) ||
                account.tags.any { it.lowercase().contains(query) }
        }
        return when (current.sortMode) {
            SortMode.UpdatedDesc -> filtered.sortedByDescending { it.updatedAt }
            SortMode.AccountAsc -> filtered.sortedBy { it.account.ifBlank { it.email }.lowercase() }
            SortMode.AccountDesc -> filtered.sortedByDescending { it.account.ifBlank { it.email }.lowercase() }
        }
    }

    fun groupCount(group: GroupFilter): Int {
        val accounts = _state.value.accounts
        return when (group) {
            GroupFilter.All -> accounts.size
            GroupFilter.Untagged -> accounts.count { it.tags.isEmpty() }
            is GroupFilter.Tag -> accounts.count { a -> a.tags.any { it.equals(group.name, ignoreCase = true) } }
        }
    }

    fun suggestedTagsForNewAccount(): List<String> {
        return when (val group = _state.value.group) {
            is GroupFilter.Tag -> listOf(group.name)
            else -> emptyList()
        }
    }

    private suspend fun loadAccountsInternal(showLoading: Boolean) {
        if (showLoading) _state.update { it.copy(loading = true) }
        try {
            val response = withContext(Dispatchers.IO) { container.repository.getAccounts() }
            val mergedTags = LinkedHashMap<String, String>()
            for (tag in response.tags + response.accounts.flatMap { it.tags }) {
                val key = tag.lowercase()
                if (key.isNotEmpty() && key !in mergedTags) mergedTags[key] = tag
            }
            val allIds = response.accounts.map { it.id }.toSet()
            val totpIds = response.accounts.filter { it.hasTotp }.map { it.id }.toSet()
            _state.update { old ->
                val currentGroup = old.group
                val safeGroup = if (currentGroup is GroupFilter.Tag && mergedTags.keys.none { it == currentGroup.name.lowercase() }) {
                    GroupFilter.All
                } else {
                    currentGroup
                }
                old.copy(
                    accounts = response.accounts,
                    tags = mergedTags.values.toList(),
                    group = safeGroup,
                    loading = false,
                    revealed = old.revealed.filterKeys { it in allIds },
                    totp = old.totp.filterKeys { it in totpIds },
                )
            }
            fetchTotpIfNeeded(force = true)
        } catch (e: CancellationException) {
            throw e
        } catch (e: ApiException) {
            _state.update { it.copy(loading = false) }
            if (_auth.value is AuthState.LoggedIn) emitToast("加载账号失败：${e.message ?: "请稍后重试"}")
        } catch (e: Exception) {
            _state.update { it.copy(loading = false) }
            if (_auth.value is AuthState.LoggedIn) emitToast("加载账号失败，请稍后重试")
        }
    }

    /* ==================== TOTP 预取与每秒倒计时 ==================== */

    private fun startTickerIfNeeded() {
        if (!foreground) return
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
        if (totpFetching) return
        val ids = _state.value.accounts.filter { it.hasTotp }.map { it.id }
        if (ids.isEmpty()) {
            if (_state.value.totp.isNotEmpty()) _state.update { it.copy(totp = emptyMap()) }
            return
        }
        totpFetching = true
        val startElapsed = SystemClock.elapsedRealtime()
        try {
            val response = withContext(Dispatchers.IO) {
                container.repository.getTotp(ids.joinToString(","), windows = 4)
            }
            val endElapsed = SystemClock.elapsedRealtime()
            val midpointElapsed = startElapsed + (endElapsed - startElapsed) / 2
            val entries = LinkedHashMap<String, LiveTotp>()
            for ((id, dto) in response.codes) {
                if (dto.error == true || dto.codes.isEmpty()) continue
                entries[id] = LiveTotp(
                    window = dto.window,
                    period = dto.period.coerceAtLeast(1),
                    digits = dto.digits,
                    codes = dto.codes,
                    serverNowMs = response.serverNow,
                    baseElapsedMs = midpointElapsed,
                )
            }
            lastTotpFetchElapsed = endElapsed
            _state.update { it.copy(totp = entries, tickElapsedMs = endElapsed) }
        } catch (e: CancellationException) {
            throw e
        } catch (e: ApiException) {
            if (e.status == 401 || e.status == 403) return
        } catch (e: Exception) {
            // 临时网络错误：界面继续显示上一批预取窗口，下一次 tick 会自动重试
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
        copyText("Muse 验证码", display.code, "验证码已复制")
    }

    fun copyText(label: String, text: String, successMessage: String) {
        val seconds = container.store.settings.value.clipboardClearSeconds
        container.clipboard.copy(label, text, seconds)
        val suffix = if (seconds > 0) "，$seconds 秒后自动清空" else ""
        emitToast(successMessage + suffix)
    }

    /* ==================== 敏感字段按需读取 ==================== */

    fun revealSecret(accountId: String, onDone: (Result<RevealedSecret>) -> Unit = {}) {
        viewModelScope.launch {
            val existing = _state.value.revealed[accountId]
            if (existing != null) {
                onDone(Result.success(existing))
                return@launch
            }
            try {
                val response = withContext(Dispatchers.IO) { container.repository.reveal(accountId) }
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
        val account = _state.value.accounts.firstOrNull { it.id == accountId } ?: return
        if (!account.hasPassword) {
            emitToast("该账号没有保存密码")
            return
        }
        val existing = _state.value.revealed[accountId]
        if (existing != null) {
            copyText("Muse 密码", existing.password, "密码已复制")
            return
        }
        revealSecret(accountId) { result ->
            result.onSuccess { copyText("Muse 密码", it.password, "密码已复制") }
                .onFailure { emitToast("读取密码失败：${it.message ?: "请稍后重试"}") }
        }
    }

    /* ==================== 账号与标签 ==================== */

    suspend fun saveAccount(editId: String?, request: AccountWriteRequest): Result<AccountMeta> {
        return try {
            val saved = withContext(Dispatchers.IO) {
                if (editId == null) container.repository.createAccount(request)
                else container.repository.updateAccount(editId, request)
            }
            loadAccountsInternal(showLoading = false)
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
        return try {
            withContext(Dispatchers.IO) { container.repository.deleteAccount(accountId) }
            _state.update {
                it.copy(revealed = it.revealed - accountId, totp = it.totp - accountId)
            }
            loadAccountsInternal(showLoading = false)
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
        return try {
            withContext(Dispatchers.IO) { container.repository.createTag(name) }
            loadAccountsInternal(showLoading = false)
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
        return try {
            withContext(Dispatchers.IO) { container.repository.renameTag(oldName, newName) }
            val group = _state.value.group
            if (group is GroupFilter.Tag && group.name.equals(oldName, ignoreCase = true)) {
                _state.update { it.copy(group = GroupFilter.Tag(newName)) }
            }
            loadAccountsInternal(showLoading = false)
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
        return try {
            withContext(Dispatchers.IO) { container.repository.deleteTag(name) }
            val group = _state.value.group
            if (group is GroupFilter.Tag && group.name.equals(name, ignoreCase = true)) {
                _state.update { it.copy(group = GroupFilter.All) }
            }
            loadAccountsInternal(showLoading = false)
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
        val tag = _state.value.group.apiTag()
            ?: return Result.failure(ApiException("文本导入仅在具体标签或未分组内可用", 0))
        return try {
            val response = withContext(Dispatchers.IO) { container.repository.batchImport(tag, text) }
            loadAccountsInternal(showLoading = false)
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
            loadAccountsInternal(showLoading = false)
            Result.success(response)
        } catch (e: CancellationException) {
            throw e
        } catch (e: ApiException) {
            Result.failure(e)
        } catch (e: Exception) {
            Result.failure(ApiException("恢复备份失败", 0))
        }
    }

    /* ==================== 已登录设备管理 ==================== */

    fun loadDevices() {
        if (_state.value.devicesLoading) return
        viewModelScope.launch {
            _state.update { it.copy(devicesLoading = true) }
            try {
                val response = withContext(Dispatchers.IO) { container.repository.getDevices() }
                _state.update { it.copy(devices = response.devices, devicesLoading = false) }
            } catch (e: CancellationException) {
                throw e
            } catch (e: ApiException) {
                _state.update { it.copy(devicesLoading = false) }
                emitToast("读取设备列表失败：${e.message ?: "请稍后重试"}")
            } catch (e: Exception) {
                _state.update { it.copy(devicesLoading = false) }
                emitToast("读取设备列表失败")
            }
        }
    }

    suspend fun revokeDevice(deviceId: String): Result<SimpleResponse> {
        return try {
            val response = withContext(Dispatchers.IO) { container.repository.deleteDevice(deviceId) }
            if (response.currentDevice == true) {
                container.session.expire()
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

    class Factory(private val container: AppContainer) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            return VaultViewModel(container) as T
        }
    }
}
