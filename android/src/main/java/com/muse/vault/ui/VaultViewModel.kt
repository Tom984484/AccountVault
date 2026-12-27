package com.muse.vault.ui

import android.os.SystemClock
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
import com.muse.vault.core.GroupFilter
import com.muse.vault.core.LiveTotp
import com.muse.vault.core.LoginRequest
import com.muse.vault.core.LoginUiState
import com.muse.vault.core.PairExchangeRequest
import com.muse.vault.core.PairQrPayload
import com.muse.vault.core.PairQrConfirmation
import com.muse.vault.core.RevealedSecret
import com.muse.vault.core.SessionDto
import com.muse.vault.core.ServerAddress
import com.muse.vault.core.SimpleResponse
import com.muse.vault.core.SortMode
import com.muse.vault.core.TextExportResponse
import com.muse.vault.core.TokenResponse
import com.muse.vault.core.UiEvent
import com.muse.vault.core.VaultUiState
import com.muse.vault.core.VaultRepository
import com.muse.vault.core.ViewMode
import com.muse.vault.core.WebLoginApproval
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
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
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
    private var searchJob: Job? = null
    private var pageGeneration: Int = 0
    private var groupBeforeSearch: GroupFilter? = null
    /** 待用户确认的扫码配对码：只存在于内存，确认前不发请求，取消、失败或登出即丢弃。 */
    private var pendingPairCode: String? = null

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
            _state.value = VaultUiState()
            val storageNotice = if (store.consumeSessionClearedNotice()) {
                "本机安全存储已重建，请重新登录。"
            } else {
                null
            }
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
        try {
            withContext(Dispatchers.IO) { container.repository.refreshForStartup() }
            enterVault()
            loadFirstPage(showLoading = true)
        } catch (e: ApiException) {
            if (e.status == 401 || e.status == 403) {
                withContext(Dispatchers.IO) { store.clearCredentials() }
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
                val saved = withContext(Dispatchers.IO) {
                    container.store.saveSession(normalized, deviceId, deviceName, tokens)
                }
                if (!saved) {
                    _login.update { it.copy(busy = false, error = "本机安全存储写入失败，登录凭证未保存，请重试") }
                    return@launch
                }
                _login.update { it.copy(busy = false, error = null, serverInput = normalized) }
                enterVault()
                loadFirstPage(showLoading = true)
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
            emitToast("二维码内容无法识别，请使用账号保险箱（AccountVault）网页端生成的绑定二维码")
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
            emitToast("二维码内容无法识别，请使用账号保险箱（AccountVault）网页端生成的绑定二维码")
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
                val saved = withContext(Dispatchers.IO) {
                    container.store.saveSession(confirmation.origin, deviceId, deviceName, tokens)
                }
                if (!saved) {
                    _login.update { it.copy(busy = false, error = "本机安全存储写入失败，登录凭证未保存，请重新扫码绑定") }
                    return@launch
                }
                _login.update { it.copy(busy = false, error = null, serverInput = confirmation.origin) }
                enterVault()
                loadFirstPage(showLoading = true)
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
        pendingPairCode = null
        _state.value = VaultUiState()
        _auth.value = AuthState.LoggedOut
        _login.update {
            it.copy(
                checking = false,
                busy = false,
                hasStoredSession = false,
                serverInput = container.store.baseUrl,
                error = "登录状态已失效，请重新登录或扫码绑定。",
                pairConfirmation = null,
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
            pendingPairCode = null
            val cleared = withContext(Dispatchers.IO) { container.store.clearCredentials() }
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
            emitToast(
                if (cleared) "已退出当前设备"
                else "已退出当前设备；本机凭证清除未完成，请重新登录"
            )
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
            loadFirstPage(showLoading = false)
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
    fun setBiometricLock(enabled: Boolean) = container.store.setBiometricLock(enabled)
    fun setBlockScreenshots(enabled: Boolean) = container.store.setBlockScreenshots(enabled)
    fun setClipboardClearSeconds(seconds: Int) {
        container.store.setClipboardClearSeconds(seconds)
        if (seconds <= 0) container.clipboard.cancelPendingClear()
    }

    fun visibleAccounts(): List<AccountMeta> {
        // 分页由服务端完成筛选/排序；这里只返回已加载的当前页，界面绝不一次性持有全量账号。
        return _state.value.accounts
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
        copyText("账号保险箱（AccountVault）验证码", display.code, "验证码已复制")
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
            copyText("账号保险箱（AccountVault）密码", existing.password, "密码已复制")
            return
        }
        revealSecret(accountId) { result ->
            result.onSuccess { copyText("账号保险箱（AccountVault）密码", it.password, "密码已复制") }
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
        val tag = _state.value.group.apiTag()
            ?: return Result.failure(ApiException("文本导入仅在具体标签或未分组内可用", 0))
        return try {
            val response = withContext(Dispatchers.IO) { container.repository.batchImport(tag, text) }
            loadFirstPage(showLoading = false)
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
            loadFirstPage(showLoading = false)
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
    fun approveWebLoginWithBiometric(proof: BiometricApprovalProof, onDone: (Result<Unit>) -> Unit) {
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
        viewModelScope.launch { onDone(performQrApproval(proof.qrToken)) }
    }

    /**
     * 管理员密码回退路径：先向服务器 POST /api/mobile/reauth 校验密码，成功后才提交 approve。
     * 密码错误、限流、网络失败或二维码过期都不会调用 approve；密码不进入任何状态。
     */
    fun approveWebLoginWithPassword(
        qrToken: String,
        expiresAt: Long,
        password: String,
        onDone: (Result<Unit>) -> Unit,
    ) {
        if (_auth.value !is AuthState.LoggedIn) {
            onDone(Result.failure(ApiException("登录状态已失效，请重新登录", 401)))
            return
        }
        if (password.isEmpty()) {
            onDone(Result.failure(ApiException("请输入管理员密码", 400)))
            return
        }
        if (System.currentTimeMillis() >= expiresAt) {
            onDone(Result.failure(ApiException("二维码已过期，请重新扫码", 0)))
            return
        }
        viewModelScope.launch {
            val verified = verifyAdminPassword(password)
            if (verified.isFailure) {
                onDone(verified)
                return@launch
            }
            if (System.currentTimeMillis() >= expiresAt) {
                onDone(Result.failure(ApiException("二维码已过期，请重新扫码", 0)))
                return@launch
            }
            onDone(performQrApproval(qrToken))
        }
    }

    private suspend fun performQrApproval(qrToken: String): Result<Unit> {
        return try {
            val response = withContext(Dispatchers.IO) { container.repository.approveQrLogin(qrToken) }
            if (response.ok && response.status == "approved") {
                Result.success(Unit)
            } else {
                Result.failure(ApiException("确认登录网页失败，请重新扫码", 0))
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: ApiException) {
            Result.failure(e)
        } catch (e: Exception) {
            Result.failure(ApiException("确认登录网页失败，请稍后重试", 0))
        }
    }

    /* ==================== 已登录设备管理 ==================== */

    fun loadDevices() {
        if (_state.value.devicesLoading) return
        viewModelScope.launch {
            _state.update { it.copy(devicesLoading = true) }
            try {
                val response = withContext(Dispatchers.IO) { container.repository.getSessions() }
                _state.update { it.copy(devices = response.sessions, devicesLoading = false) }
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

    class Factory(private val container: AppContainer) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            return VaultViewModel(container) as T
        }
    }
}
