package com.muse.vault.ui.screens

import androidx.activity.compose.BackHandler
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
import com.muse.vault.core.SortMode
import com.muse.vault.core.ViewMode
import com.muse.vault.core.WebLoginApproval
import com.muse.vault.core.resolve
import com.muse.vault.ui.VaultViewModel
import com.muse.vault.ui.components.MuseDivider
import com.muse.vault.ui.theme.LocalMuseColors
import kotlinx.coroutines.launch
import kotlinx.coroutines.flow.distinctUntilChanged

/**
 * 登录后的主界面：账号总览 / 账号列表 / 卡片网格、侧边抽屉、搜索、排序、视图切换与无感分页，
 * 同时是账号详情、编辑、标签管理、安全、备份、外观、文本导入导出与扫码登录等弹层的宿主。
 * 系统返回键逐级关闭弹层、详情、搜索与分组，回到「账号总览」后再按一次才退出 App。
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun VaultScreen(viewModel: VaultViewModel) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    val colors = LocalMuseColors.current
    val drawerState = rememberDrawerState(initialValue = DrawerValue.Closed)
    val scope = rememberCoroutineScope()
    val listState = rememberLazyListState()
    val gridState = rememberLazyGridState()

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

    val visibleAccounts = state.accounts
    val headerCount = if (state.group is GroupFilter.Overview) state.summaryTotal else state.totalFiltered
    val selectedAccount = selectedAccountId?.let { id -> state.accounts.firstOrNull { it.id == id } }

    LaunchedEffect(state.accounts, selectedAccountId) {
        if (selectedAccountId != null && state.accounts.none { it.id == selectedAccountId }) {
            selectedAccountId = null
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
        showWebQrScanner ||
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
                onScanWebLogin = {
                    closeDrawerThen { showWebQrScanner = true }
                },
                onLogout = { closeDrawerThen { showLogoutConfirm = true } },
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
                                Text(
                                    text = "${state.group.title()} · $headerCount",
                                    style = MaterialTheme.typography.titleLarge,
                                    color = colors.textPrimary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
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
                                        expanded = menuExpanded,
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
                                            text = { Text("刷新") },
                                            leadingIcon = {
                                                Icon(
                                                    Icons.Outlined.Refresh,
                                                    contentDescription = null,
                                                    tint = colors.textSecondary,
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
                                                text = { Text("导入与导出") },
                                                leadingIcon = {
                                                    Icon(
                                                        Icons.Outlined.SwapVert,
                                                        contentDescription = null,
                                                        tint = colors.textSecondary,
                                                        modifier = Modifier.size(18.dp),
                                                    )
                                                },
                                                onClick = {
                                                    menuExpanded = false
                                                    showTextTransfer = true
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
                }
            },
            floatingActionButton = {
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
                                onAddAccount = {
                                    editingAccount = null
                                    returnToDetailAfterEdit = false
                                    showEditor = true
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

    if (selectedAccount != null) {
        AccountDetailSheet(
            viewModel = viewModel,
            account = selectedAccount,
            onDismiss = {
                viewModel.hideSecret(selectedAccount.id)
                selectedAccountId = null
            },
            onEdit = {
                viewModel.hideSecret(selectedAccount.id)
                selectedAccountId = null
                editingAccount = selectedAccount
                returnToDetailAfterEdit = true
                showEditor = true
            },
            onDeleted = {
                viewModel.hideSecret(selectedAccount.id)
                selectedAccountId = null
            },
        )
    }

    if (showEditor) {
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
    if (showBackup) {
        BackupSheet(viewModel = viewModel, onDismiss = { showBackup = false })
    }
    if (showTextTransfer && (state.group is GroupFilter.Tag || state.group is GroupFilter.Untagged)) {
        TextTransferSheet(viewModel = viewModel, group = state.group, onDismiss = { showTextTransfer = false })
    }

    pendingWebLogin?.let { approval ->
        WebLoginApprovalDialog(
            approval = approval,
            viewModel = viewModel,
            onDismiss = { pendingWebLogin = null },
            onApproved = {
                pendingWebLogin = null
                viewModel.onQrScanError("已确认登录网页，浏览器将自动进入账号保险箱（AccountVault）")
            },
        )
    }

    if (showWebQrScanner) {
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
            text = { Text("将立即撤销本机的移动端长期会话，下次打开需要输入管理员密码或重新扫码绑定。") },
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
