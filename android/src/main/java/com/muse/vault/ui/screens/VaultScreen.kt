package com.muse.vault.ui.screens

import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.lazy.grid.rememberLazyGridState
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.Check
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.GridView
import androidx.compose.material.icons.outlined.Menu
import androidx.compose.material.icons.outlined.MoreVert
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material.icons.outlined.SwapVert
import androidx.compose.material.icons.outlined.ViewList
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DrawerValue
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.rememberDrawerState
import androidx.compose.material3.ModalNavigationDrawer
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.snapshotFlow
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.muse.vault.core.AccountMeta
import com.muse.vault.core.GroupFilter
import com.muse.vault.core.SafExportKind
import com.muse.vault.core.SafImportKind
import com.muse.vault.core.SortMode
import com.muse.vault.core.ViewMode
import com.muse.vault.core.WebLoginApproval
import com.muse.vault.core.ZkModeUi
import com.muse.vault.core.formatDateTime
import com.muse.vault.core.resolve
import com.muse.vault.ui.VaultViewModel
import com.muse.vault.ui.components.BrandTitle
import com.muse.vault.ui.components.MuseDivider
import com.muse.vault.ui.theme.LocalMuseColors
import kotlinx.coroutines.launch
import kotlinx.coroutines.flow.distinctUntilChanged

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun VaultScreen(viewModel: VaultViewModel, appLocked: Boolean = false) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    val pendingImport by viewModel.pendingSafImport.collectAsStateWithLifecycle()
    // 首次用用户密钥在线解锁成功且已开启生物识别锁、尚无硬件封装时，自动发起一次封装引导（应用锁激活时不弹）。
    if (!appLocked) {
        AutoHardwareWrapEffect(viewModel = viewModel, offerToken = state.autoHardwareWrapToken)
    }
    val colors = LocalMuseColors.current
    val drawerState = rememberDrawerState(initialValue = DrawerValue.Closed)
    val scope = rememberCoroutineScope()
    val listState = rememberLazyListState()
    val gridState = rememberLazyGridState()
    // M-6：SAF 导出 launcher 必须注册在 VaultScreen 根部（跨 Sheet 关闭与 v3 锁定后仍存活），
    // 由一次性 ExportWriteAuthorizer 授权本次系统选择器返回的 URI 写盘；普通 onStop 仍照常清 VaultKey。
    val jsonExportLauncher = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri ->
        viewModel.onSafExportResult(SafExportKind.BACKUP, uri)
    }
    val textExportLauncher = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("text/plain")) { uri ->
        viewModel.onSafExportResult(SafExportKind.TEXT, uri)
    }
    // R-M6：导入文件选择也注册在根部；v3 被系统选择器触发 onStop 自锁/Sheet 关闭后，launcher 与 token 仍存活。
    // URI 返回只把授权推进到受限读取，真正的写入仍须用户解锁后在重开的 Sheet 中确认。
    val backupImportLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        viewModel.onSafImportPickerResult(SafImportKind.BACKUP, uri)
    }
    val textImportLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        viewModel.onSafImportPickerResult(SafImportKind.TEXT, uri)
    }
    LaunchedEffect(viewModel) {
        viewModel.safExportRequests.collect { request ->
            if (!viewModel.markSafPickerLaunched(request.token)) return@collect
            try {
                when (request.kind) {
                    SafExportKind.BACKUP -> jsonExportLauncher.launch(request.suggestedName)
                    SafExportKind.TEXT -> textExportLauncher.launch(request.suggestedName)
                    else -> viewModel.onSafPickerLaunchFailed()
                }
            } catch (_: Exception) {
                viewModel.onSafPickerLaunchFailed()
            }
        }
    }
    LaunchedEffect(viewModel) {
        viewModel.safImportRequests.collect { request ->
            if (!viewModel.markSafImportPickerLaunched(request.token)) return@collect
            try {
                when (request.kind) {
                    SafImportKind.BACKUP -> backupImportLauncher.launch(SafImportKind.mimeTypes(request.kind))
                    SafImportKind.TEXT -> textImportLauncher.launch(SafImportKind.mimeTypes(request.kind))
                    else -> viewModel.onSafImportPickerLaunchFailed()
                }
            } catch (_: Exception) {
                viewModel.onSafImportPickerLaunchFailed()
            }
        }
    }

    var menuExpanded by remember { mutableStateOf(false) }
    var selectedAccountId by rememberSaveable { mutableStateOf<String?>(null) }
    var showEditor by remember { mutableStateOf(false) }
    var editingAccount by remember { mutableStateOf<AccountMeta?>(null) }
    var returnToDetailAfterEdit by remember { mutableStateOf(false) }
    var showTags by remember { mutableStateOf(false) }
    var showAppearance by remember { mutableStateOf(false) }
    var showSecurity by remember { mutableStateOf(false) }
    var showBackup by remember { mutableStateOf(false) }
    var showTextTransfer by remember { mutableStateOf(false) }
    var showLogoutConfirm by remember { mutableStateOf(false) }
    var pendingWebLogin by remember { mutableStateOf<WebLoginApproval?>(null) }
    var showWebQrScanner by remember { mutableStateOf(false) }
    var showOffline by remember { mutableStateOf(false) }
    val vaultLocked = state.zkMode == ZkModeUi.Active && !state.zkUnlocked
    val capabilities = state.capabilities
    val canEdit = capabilities.canEditAccounts

    // 离线模式切换即时通知所有弹层与交互状态：进入离线只读后立刻关闭编辑、备份、导入导出、扫码及菜单。
    LaunchedEffect(state.readOnly) {
        if (state.readOnly) {
            menuExpanded = false
            showEditor = false
            editingAccount = null
            returnToDetailAfterEdit = false
            showBackup = false
            showTextTransfer = false
            showWebQrScanner = false
            pendingWebLogin = null
        }
    }

    // R-M6：文件已安全暂存在 ViewModel 的 importAuthorizer；等 v3 重新解锁后再重开对应 Sheet 并恢复。
    // 这里只消费非敏感的 kind/token/targetTag 通知，文本始终不进入 Compose remember，直到 Sheet 解锁后主动取走。
    LaunchedEffect(pendingImport?.token, state.zkUnlocked, state.zkMode, state.readOnly, state.group) {
        val notice = pendingImport ?: return@LaunchedEffect
        if (state.zkMode != ZkModeUi.Active || !state.zkUnlocked || state.readOnly) return@LaunchedEffect
        when (notice.kind) {
            SafImportKind.BACKUP -> if (!showBackup) showBackup = true
            SafImportKind.TEXT -> {
                val target = notice.targetTag ?: return@LaunchedEffect
                val desired = if (target == "__UNTAGGED__") GroupFilter.Untagged else GroupFilter.Tag(target)
                if (state.group != desired) {
                    viewModel.selectGroup(desired)
                } else if (!showTextTransfer) {
                    showTextTransfer = true
                }
            }
        }
    }

    val visibleAccounts = state.accounts
    val headerCount = if (state.group is GroupFilter.Overview) state.summaryTotal else state.totalFiltered
    val selectedAccount = selectedAccountId?.let { id -> state.accounts.firstOrNull { it.id == id } }

    LaunchedEffect(state.accounts, selectedAccountId) {
        if (selectedAccountId != null && state.accounts.none { it.id == selectedAccountId }) {
            selectedAccountId = null
        }
    }
    // 应用锁生效或 v3 门禁/迁移/状态未知：立即关闭抽屉、菜单及全部含敏感输入/明文的弹层与选中状态。
    LaunchedEffect(appLocked, vaultLocked, state.zkMode) {
        if (appLocked || vaultLocked || state.zkMode == ZkModeUi.Migrating || state.zkMode == ZkModeUi.Unknown) {
            menuExpanded = false
            selectedAccountId = null
            showEditor = false
            editingAccount = null
            returnToDetailAfterEdit = false
            showTags = false
            showAppearance = false
            showSecurity = false
            showBackup = false
            showTextTransfer = false
            showOffline = false
            showLogoutConfirm = false
            pendingWebLogin = null
            showWebQrScanner = false
            if (drawerState.isOpen) drawerState.close()
        }
    }
    LaunchedEffect(state.group, state.searchQuery, state.sortMode) {
        if (state.group !is GroupFilter.Tag && state.group !is GroupFilter.Untagged) {
            showTextTransfer = false
        }
        if (listState.firstVisibleItemIndex > 0) listState.scrollToItem(0)
        if (gridState.firstVisibleItemIndex > 0) gridState.scrollToItem(0)
    }

    // 无感分页：距离当前已加载列表末尾只剩 5 条时静默预取下一页，不显示网页端那种分页条。
    LaunchedEffect(listState, state.group, state.hasMore, state.loadingMore, state.accounts.size) {
        if (state.group is GroupFilter.Overview || !state.hasMore) return@LaunchedEffect
        snapshotFlow { listState.layoutInfo.visibleItemsInfo.lastOrNull()?.index ?: -1 }
            .distinctUntilChanged()
            .collect { lastVisible ->
                if (lastVisible >= state.accounts.size - 5 && state.hasMore && !state.loadingMore) {
                    viewModel.loadMore()
                }
            }
    }
    LaunchedEffect(gridState, state.group, state.hasMore, state.loadingMore, state.accounts.size) {
        if (state.group is GroupFilter.Overview || !state.hasMore) return@LaunchedEffect
        snapshotFlow { gridState.layoutInfo.visibleItemsInfo.lastOrNull()?.index ?: -1 }
            .distinctUntilChanged()
            .collect { lastVisible ->
                if (lastVisible >= state.accounts.size - 5 && state.hasMore && !state.loadingMore) {
                    viewModel.loadMore()
                }
            }
    }

    val closeDrawerThen: (() -> Unit) -> Unit = { action ->
        scope.launch {
            drawerState.close()
            action()
        }
    }

    val canNavigateBack = selectedAccountId != null ||
        showEditor || showTags || showAppearance || showSecurity || showBackup ||
        showTextTransfer || showLogoutConfirm || pendingWebLogin != null ||
        showWebQrScanner || showOffline ||
        drawerState.isOpen || state.searchExpanded || state.group !is GroupFilter.Overview

    // 系统侧边返回 / 返回键：逐级关闭弹层、详情、搜索与分组，回到「账号总览」后再按一次才退出 App。
    BackHandler(enabled = canNavigateBack) {
        when {
            showLogoutConfirm -> showLogoutConfirm = false
            pendingWebLogin != null -> pendingWebLogin = null
            showWebQrScanner -> {
                showWebQrScanner = false
                viewModel.onQrScanError("本次扫码已取消")
            }
            selectedAccountId != null -> {
                val id = selectedAccountId
                if (id != null) viewModel.hideSecret(id)
                selectedAccountId = null
            }
            showEditor -> {
                val backToDetail = returnToDetailAfterEdit
                val previousId = editingAccount?.id
                showEditor = false
                editingAccount = null
                returnToDetailAfterEdit = false
                if (backToDetail && previousId != null) selectedAccountId = previousId
            }
            showTags -> showTags = false
            showAppearance -> showAppearance = false
            showSecurity -> showSecurity = false
            showBackup -> showBackup = false
            showOffline -> showOffline = false
            showTextTransfer -> showTextTransfer = false
            drawerState.isOpen -> scope.launch { drawerState.close() }
            state.searchExpanded -> viewModel.closeSearch()
            state.group !is GroupFilter.Overview -> viewModel.selectGroup(GroupFilter.Overview)
        }
    }

    ModalNavigationDrawer(
        drawerState = drawerState,
        drawerContent = {
            VaultDrawerContent(
                state = state,
                onSelectGroup = { group ->
                    viewModel.selectGroup(group)
                    closeDrawerThen {}
                },
                onOpenTags = { closeDrawerThen { showTags = true } },
                onOpenAppearance = { closeDrawerThen { showAppearance = true } },
                onOpenSecurity = { closeDrawerThen { showSecurity = true } },
                onOpenBackup = { closeDrawerThen { showBackup = true } },
                onOpenOffline = { closeDrawerThen { showOffline = true } },
                onScanWebLogin = {
                    closeDrawerThen { showWebQrScanner = true }
                },
                onLogout = { closeDrawerThen { showLogoutConfirm = true } },
                readOnly = state.readOnly,
            )
        },
    ) {
        Scaffold(
            modifier = Modifier.fillMaxSize(),
            containerColor = colors.background,
            topBar = {
                Column(modifier = Modifier.background(colors.background)) {
                    TopAppBar(
                        title = {
                            if (state.searchExpanded) {
                                SearchField(
                                    query = state.searchQuery,
                                    onQueryChange = viewModel::updateSearch,
                                    onClear = { viewModel.updateSearch("") },
                                )
                            } else {
                                // 顶栏品牌：统一 BrandTitle，严格左对齐两行（账号保险箱 / AccountVault），
                                // 下方分组计数与品牌共享同一列左边缘；两行均单行省略，窄屏不折出第三行。
                                Column(horizontalAlignment = Alignment.Start) {
                                    BrandTitle(
                                        primaryStyle = MaterialTheme.typography.titleMedium,
                                        secondaryStyle = MaterialTheme.typography.labelSmall,
                                    )
                                    Text(
                                        text = if (state.offlineMode) {
                                            "${state.group.title()} · $headerCount · 离线只读"
                                        } else {
                                            "${state.group.title()} · $headerCount"
                                        },
                                        style = MaterialTheme.typography.labelSmall,
                                        color = if (state.offlineMode) colors.warning else colors.accent,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                            }
                        },
                        navigationIcon = {
                            if (!state.searchExpanded) {
                                IconButton(onClick = { scope.launch { drawerState.open() } }) {
                                    Icon(
                                        imageVector = Icons.Outlined.Menu,
                                        contentDescription = "打开侧边抽屉",
                                        tint = colors.textPrimary,
                                    )
                                }
                            }
                        },
                        actions = {
                            if (state.searchExpanded) {
                                TextButton(onClick = viewModel::closeSearch) {
                                    Text("取消", color = colors.accent)
                                }
                            } else {
                                IconButton(onClick = viewModel::toggleSearch) {
                                    Icon(
                                        imageVector = Icons.Outlined.Search,
                                        contentDescription = "搜索",
                                        tint = colors.textPrimary,
                                    )
                                }
                                Box {
                                    IconButton(onClick = { menuExpanded = true }) {
                                        Icon(
                                            imageVector = Icons.Outlined.MoreVert,
                                            contentDescription = "更多菜单",
                                            tint = colors.textPrimary,
                                        )
                                    }
                                    DropdownMenu(
                                        expanded = menuExpanded && !appLocked,
                                        onDismissRequest = { menuExpanded = false },
                                        containerColor = colors.card,
                                    ) {
                                        if (state.group !is GroupFilter.Overview) {
                                            SortMode.entries.forEach { mode ->
                                                DropdownMenuItem(
                                                    text = { Text(mode.label) },
                                                    leadingIcon = if (state.sortMode == mode) {
                                                        {
                                                            Icon(
                                                                Icons.Outlined.Check,
                                                                contentDescription = null,
                                                                tint = colors.accent,
                                                                modifier = Modifier.size(18.dp),
                                                            )
                                                        }
                                                    } else null,
                                                    onClick = {
                                                        viewModel.setSortMode(mode)
                                                        menuExpanded = false
                                                    },
                                                )
                                            }
                                            HorizontalDivider(color = colors.border)
                                            DropdownMenuItem(
                                                text = {
                                                    Text(
                                                        if (state.viewMode == ViewMode.List) "切换为卡片视图"
                                                        else "切换为列表视图"
                                                    )
                                                },
                                                leadingIcon = {
                                                    Icon(
                                                        imageVector = if (state.viewMode == ViewMode.List) Icons.Outlined.GridView else Icons.Outlined.ViewList,
                                                        contentDescription = null,
                                                        tint = colors.textSecondary,
                                                        modifier = Modifier.size(18.dp),
                                                    )
                                                },
                                                onClick = {
                                                    viewModel.setViewMode(
                                                        if (state.viewMode == ViewMode.List) ViewMode.Cards else ViewMode.List
                                                    )
                                                    menuExpanded = false
                                                },
                                            )
                                            HorizontalDivider(color = colors.border)
                                        }
                                        DropdownMenuItem(
                                            text = {
                                                Text(
                                                    text = if (state.offlineMode) "刷新（离线不可用）" else "刷新",
                                                    color = if (state.offlineMode) colors.textSecondary.copy(alpha = 0.5f) else colors.textPrimary,
                                                )
                                            },
                                            enabled = capabilities.canRefreshFromCloud && !state.refreshing,
                                            leadingIcon = {
                                                Icon(
                                                    Icons.Outlined.Refresh,
                                                    contentDescription = null,
                                                    tint = if (state.offlineMode) colors.textSecondary.copy(alpha = 0.4f) else colors.textSecondary,
                                                    modifier = Modifier.size(18.dp),
                                                )
                                            },
                                            onClick = {
                                                menuExpanded = false
                                                viewModel.refresh()
                                            },
                                        )
                                        if (state.group is GroupFilter.Tag || state.group is GroupFilter.Untagged) {
                                            HorizontalDivider(color = colors.border)
                                            DropdownMenuItem(
                                                text = {
                                                    Text(
                                                        text = if (state.readOnly) "导入与导出（离线不可用）" else "导入与导出",
                                                        color = if (state.readOnly) colors.textSecondary.copy(alpha = 0.5f) else colors.textPrimary,
                                                    )
                                                },
                                                enabled = capabilities.canImportOrExportText,
                                                leadingIcon = {
                                                    Icon(
                                                        Icons.Outlined.SwapVert,
                                                        contentDescription = null,
                                                        tint = if (state.readOnly) colors.textSecondary.copy(alpha = 0.4f) else colors.textSecondary,
                                                        modifier = Modifier.size(18.dp),
                                                    )
                                                },
                                                onClick = {
                                                    menuExpanded = false
                                                    if (capabilities.canImportOrExportText) {
                                                        showTextTransfer = true
                                                    }
                                                },
                                            )
                                        }
                                    }
                                }
                            }
                        },
                        colors = TopAppBarDefaults.topAppBarColors(
                            containerColor = colors.background,
                            scrolledContainerColor = colors.background,
                            titleContentColor = colors.textPrimary,
                            navigationIconContentColor = colors.textPrimary,
                            actionIconContentColor = colors.textPrimary,
                        ),
                    )
                    if (state.refreshing) {
                        LinearProgressIndicator(
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(2.dp),
                            color = colors.accent,
                            trackColor = colors.background,
                        )
                    }
                    if (state.offlineMode) {
                        // 离线只读：顶部常驻提示 + 上次同步时间 + 跳转「离线模式」单一开关。
                        Surface(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 12.dp, vertical = 4.dp),
                            shape = RoundedCornerShape(12.dp),
                            color = colors.accentSoft,
                            border = BorderStroke(1.dp, colors.accentBorder),
                        ) {
                            Row(
                                modifier = Modifier.padding(start = 12.dp, end = 4.dp, top = 6.dp, bottom = 6.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = "离线模式 · 只读",
                                        style = MaterialTheme.typography.labelMedium,
                                        color = colors.accent,
                                        fontWeight = androidx.compose.ui.text.font.FontWeight.SemiBold,
                                    )
                                    Text(
                                        text = "上次同步：${formatDateTime(state.offlineLastSyncAt)} · 本地快照只读",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = colors.accent,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                                TextButton(onClick = { showOffline = true }, enabled = !state.offlineBusy) {
                                    Text(if (state.offlineBusy) "切换中…" else "离线设置", color = colors.accent)
                                }
                            }
                        }
                    }
                }
            },
            floatingActionButton = {
                if (canEdit) {
                    FloatingActionButton(
                        onClick = {
                            editingAccount = null
                            returnToDetailAfterEdit = false
                            showEditor = true
                        },
                        containerColor = colors.accent,
                        contentColor = colors.onAccent,
                        shape = RoundedCornerShape(17.dp),
                    ) {
                        Icon(Icons.Outlined.Add, contentDescription = "新增账号")
                    }
                }
            },
        ) { innerPadding ->
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding),
            ) {
                when {
                    state.group is GroupFilter.Overview -> {
                        if (state.loading && state.accounts.isEmpty()) {
                            AccountLoadingState(
                                text = "正在整理账号总览…",
                                modifier = Modifier.align(Alignment.Center),
                            )
                        } else {
                            OverviewContent(
                                state = state,
                                readOnly = state.readOnly,
                                onAddAccount = {
                                    if (canEdit) {
                                        editingAccount = null
                                        returnToDetailAfterEdit = false
                                        showEditor = true
                                    }
                                },
                                onOpenTags = { showTags = true },
                                onSelectGroup = viewModel::selectGroup,
                                onOpenAccount = { account -> selectedAccountId = account.id },
                                onViewAll = { viewModel.selectGroup(GroupFilter.All) },
                            )
                        }
                    }
                    state.loading && state.accounts.isEmpty() -> {
                        AccountLoadingState(
                            text = "正在解密你的账号…",
                            modifier = Modifier.align(Alignment.Center),
                        )
                    }
                    visibleAccounts.isEmpty() -> {
                        EmptyVaultState(
                            searchActive = state.searchQuery.isNotBlank(),
                            group = state.group,
                            modifier = Modifier.align(Alignment.Center),
                        )
                    }
                    state.viewMode == ViewMode.List -> {
                        LazyColumn(
                            modifier = Modifier.fillMaxSize(),
                            state = listState,
                            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 104.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            items(visibleAccounts, key = { it.id }) { account ->
                                val totp = state.totp[account.id]?.resolve(state.tickElapsedMs)
                                AccountListRow(
                                    account = account,
                                    totp = totp,
                                    onClick = { selectedAccountId = account.id },
                                    onCopyTotp = { viewModel.copyTotp(account.id) },
                                    onCopyPassword = { viewModel.copyPassword(account.id) },
                                )
                            }
                            if (state.loadingMore) {
                                item(key = "loading-more") { ListLoadingFooter() }
                            }
                        }
                    }
                    else -> {
                        LazyVerticalGrid(
                            columns = GridCells.Fixed(1),
                            modifier = Modifier.fillMaxSize(),
                            state = gridState,
                            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 104.dp),
                            verticalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            items(visibleAccounts, key = { it.id }) { account ->
                                val totp = state.totp[account.id]?.resolve(state.tickElapsedMs)
                                AccountCard(
                                    account = account,
                                    totp = totp,
                                    onClick = { selectedAccountId = account.id },
                                    onCopyTotp = { viewModel.copyTotp(account.id) },
                                    onCopyPassword = { viewModel.copyPassword(account.id) },
                                )
                            }
                            if (state.loadingMore) {
                                item(key = "loading-more") { ListLoadingFooter() }
                            }
                        }
                    }
                }
            }
        }
    }

    // 应用锁激活期间不组合任何独立 Dialog/ModalBottomSheet 窗口（含 ZkGateDialog），避免窗口层级盖住 AppLockOverlay。
    if (!appLocked) {
        if (selectedAccount != null) {
            AccountDetailSheet(
                viewModel = viewModel,
                account = selectedAccount,
                onDismiss = {
                    viewModel.hideSecret(selectedAccount.id)
                    selectedAccountId = null
                },
                onEdit = {
                    if (canEdit) {
                        viewModel.hideSecret(selectedAccount.id)
                        selectedAccountId = null
                        editingAccount = selectedAccount
                        returnToDetailAfterEdit = true
                        showEditor = true
                    }
                },
                onDeleted = {
                    viewModel.hideSecret(selectedAccount.id)
                    selectedAccountId = null
                },
            )
        }

        if (showEditor && canEdit) {
            AccountEditorSheet(
                viewModel = viewModel,
                editing = editingAccount,
                initialTags = if (editingAccount == null) viewModel.suggestedTagsForNewAccount() else emptyList(),
                onDismiss = {
                    val backToDetail = returnToDetailAfterEdit
                    val previousId = editingAccount?.id
                    showEditor = false
                    editingAccount = null
                    returnToDetailAfterEdit = false
                    if (backToDetail && previousId != null) selectedAccountId = previousId
                },
                onSaved = {
                    showEditor = false
                    editingAccount = null
                    returnToDetailAfterEdit = false
                },
            )
        }

        if (showTags) {
            TagManagerSheet(viewModel = viewModel, onDismiss = { showTags = false })
        }
        if (showAppearance) {
            AppearanceSheet(viewModel = viewModel, onDismiss = { showAppearance = false })
        }
        if (showSecurity) {
            SecuritySheet(viewModel = viewModel, onDismiss = { showSecurity = false })
        }
        if (showBackup && capabilities.canBackupOrRestore) {
            BackupSheet(viewModel = viewModel, onDismiss = { showBackup = false })
        }
        if (showTextTransfer && capabilities.canImportOrExportText && (state.group is GroupFilter.Tag || state.group is GroupFilter.Untagged)) {
            TextTransferSheet(viewModel = viewModel, group = state.group, onDismiss = { showTextTransfer = false })
        }
        if (showOffline) {
            OfflineModeSheet(viewModel = viewModel, onDismiss = { showOffline = false })
        }

        pendingWebLogin?.takeIf { capabilities.canScanWebLogin }?.let { approval ->
            WebLoginApprovalDialog(
                approval = approval,
                viewModel = viewModel,
                onDismiss = { pendingWebLogin = null },
                onApproved = {
                    pendingWebLogin = null
                    viewModel.onQrScanError("已确认登录网页，浏览器将自动进入 AccountVault")
                },
            )
        }

        if (showWebQrScanner && capabilities.canScanWebLogin) {
            QrScannerDialog(
                title = "扫一扫登录网页",
                onDecoded = { raw ->
                    showWebQrScanner = false
                    viewModel.inspectWebLogin(raw) { result ->
                        result.onSuccess { pendingWebLogin = it }
                            .onFailure {
                                viewModel.onQrScanError(it.message ?: "这不是有效的网页登录二维码")
                            }
                    }
                },
                onCancel = {
                    showWebQrScanner = false
                    viewModel.onQrScanError("本次扫码已取消")
                },
                onUnavailable = { message ->
                    showWebQrScanner = false
                    viewModel.onQrScanError(message)
                },
            )
        }

        if (showLogoutConfirm) {
            AlertDialog(
                onDismissRequest = { showLogoutConfirm = false },
                containerColor = colors.card,
                titleContentColor = colors.textPrimary,
                textContentColor = colors.textSecondary,
                title = { Text("退出当前设备") },
                text = { Text("将立即撤销本机的移动端长期会话，并清除本机离线包与硬件封装密钥；下次打开需要输入管理员密码或重新扫码绑定。") },
                confirmButton = {
                    TextButton(
                        onClick = {
                            showLogoutConfirm = false
                            viewModel.logout()
                        },
                    ) {
                        Text("退出", color = colors.danger)
                    }
                },
                dismissButton = {
                    TextButton(onClick = { showLogoutConfirm = false }) {
                        Text("取消", color = colors.textSecondary)
                    }
                },
            )
        }

        // v3 门禁：状态未知/迁移提示/用户密钥或硬件生物解锁；放在最上层，未解锁时阻断所有底层交互。
        ZkGateDialog(viewModel = viewModel)
    }
}

@Composable
private fun AccountLoadingState(text: String, modifier: Modifier = Modifier) {
    val colors = LocalMuseColors.current
    Column(
        modifier = modifier,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        CircularProgressIndicator(color = colors.accent, strokeWidth = 2.5.dp)
        Spacer(Modifier.height(12.dp))
        Text(text, color = colors.textSecondary, style = MaterialTheme.typography.bodySmall)
    }
}

@Composable
private fun ListLoadingFooter() {
    val colors = LocalMuseColors.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 8.dp),
        horizontalArrangement = Arrangement.Center,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        CircularProgressIndicator(
            modifier = Modifier.size(16.dp),
            color = colors.accent,
            strokeWidth = 2.dp,
        )
        Spacer(Modifier.width(8.dp))
        Text(
            text = "正在加载更多…",
            style = MaterialTheme.typography.labelSmall,
            color = colors.textSecondary,
        )
    }
}

@Composable
private fun SearchField(
    query: String,
    onQueryChange: (String) -> Unit,
    onClear: () -> Unit,
) {
    val colors = LocalMuseColors.current
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .height(40.dp),
        shape = RoundedCornerShape(12.dp),
        color = colors.secondarySurface,
        border = BorderStroke(1.dp, colors.border),
    ) {
        Row(
            modifier = Modifier.padding(start = 10.dp, end = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(
                Icons.Outlined.Search,
                contentDescription = null,
                tint = colors.textSecondary,
                modifier = Modifier.size(17.dp),
            )
            Spacer(Modifier.width(7.dp))
            BasicTextField(
                value = query,
                onValueChange = onQueryChange,
                modifier = Modifier.weight(1f),
                singleLine = true,
                textStyle = MaterialTheme.typography.bodyMedium.copy(color = colors.textPrimary),
                cursorBrush = SolidColor(colors.accent),
                decorationBox = { inner ->
                    Box(contentAlignment = Alignment.CenterStart) {
                        if (query.isEmpty()) {
                            Text(
                                text = "搜索账号、邮箱或标签",
                                style = MaterialTheme.typography.bodySmall,
                                color = colors.textSecondary.copy(alpha = 0.75f),
                                maxLines = 1,
                            )
                        }
                        inner()
                    }
                },
            )
            if (query.isNotEmpty()) {
                IconButton(onClick = onClear, modifier = Modifier.size(30.dp)) {
                    Icon(
                        Icons.Outlined.Close,
                        contentDescription = "清空搜索",
                        tint = colors.textSecondary,
                        modifier = Modifier.size(16.dp),
                    )
                }
            }
        }
    }
}

@Composable
private fun EmptyVaultState(
    searchActive: Boolean,
    group: GroupFilter,
    modifier: Modifier = Modifier,
) {
    val colors = LocalMuseColors.current
    Column(
        modifier = modifier.padding(horizontal = 36.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Box(
            modifier = Modifier
                .size(64.dp)
                .background(colors.secondarySurface, RoundedCornerShape(20.dp)),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                imageVector = Icons.Outlined.Search,
                contentDescription = null,
                tint = colors.accent,
                modifier = Modifier.size(28.dp),
            )
        }
        Spacer(Modifier.height(14.dp))
        Text(
            text = when {
                searchActive -> "没有匹配的账号"
                group is GroupFilter.All || group is GroupFilter.Overview -> "保险箱还是空的"
                else -> "这个分组里还没有账号"
            },
            style = MaterialTheme.typography.titleMedium,
            color = colors.textPrimary,
        )
        Spacer(Modifier.height(5.dp))
        Text(
            text = if (searchActive) "换一个关键词试试" else "点击右下角的 + 添加第一条账号记录",
            style = MaterialTheme.typography.bodySmall,
            color = colors.textSecondary,
            textAlign = TextAlign.Center,
        )
    }
}
