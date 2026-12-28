package com.muse.vault.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material.icons.outlined.Edit
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.muse.vault.core.AccountMeta
import com.muse.vault.core.TotpMath
import com.muse.vault.core.formatDateTime
import com.muse.vault.core.resolve
import com.muse.vault.ui.VaultViewModel
import com.muse.vault.ui.components.InfoRow
import com.muse.vault.ui.components.MuseAvatar
import com.muse.vault.ui.components.MuseDivider
import com.muse.vault.ui.components.MuseTagPill
import com.muse.vault.ui.components.NoticeBox
import com.muse.vault.ui.components.OnAppStopped
import com.muse.vault.ui.components.SectionLabel
import com.muse.vault.ui.components.TotpPill
import com.muse.vault.ui.theme.LocalMuseColors
import com.muse.vault.ui.theme.MonoNumeric
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun AccountDetailSheet(
    viewModel: VaultViewModel,
    account: AccountMeta,
    onDismiss: () -> Unit,
    onEdit: () -> Unit,
    onDeleted: () -> Unit,
) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    val colors = LocalMuseColors.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val scope = rememberCoroutineScope()
    val readOnly = state.readOnly
    val secret = state.revealed[account.id]
    val totp = state.totp[account.id]?.resolve(state.tickElapsedMs)
    var showSensitive by remember(account.id) { mutableStateOf(false) }
    var revealError by remember(account.id) { mutableStateOf<String?>(null) }
    var deleteError by remember(account.id) { mutableStateOf<String?>(null) }
    var showDeleteConfirm by remember(account.id) { mutableStateOf(false) }

    // 切入离线模式时立即收起删除确认对话框。
    LaunchedEffect(readOnly) {
        if (readOnly) showDeleteConfirm = false
    }

    // 离开前台时收起明文并丢弃缓存的敏感字段；回到前台后需重新点击“显示”或复制。
    OnAppStopped {
        showSensitive = false
        revealError = null
        viewModel.hideSecret(account.id)
    }

    val reveal = {
        revealError = null
        viewModel.revealSecret(account.id) { result ->
            result.onSuccess {
                // 请求在途期间已进入后台：立即丢弃迟到的明文缓存。
                if (!showSensitive) viewModel.hideSecret(account.id)
            }.onFailure {
                showSensitive = false
                revealError = it.message ?: "读取失败，请稍后重试"
            }
        }
    }
    val copySeed = {
        if (account.hasTotp) {
            val current = secret?.totpSecret
            if (current != null) {
                viewModel.copyText("AccountVault 2FA 种子", current, "2FA 种子已复制")
            } else {
                viewModel.revealSecret(account.id) { result ->
                    result.onSuccess {
                        if (lifecycleOwner.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)) {
                            viewModel.copyText("AccountVault 2FA 种子", it.totpSecret, "2FA 种子已复制")
                        } else {
                            viewModel.hideSecret(account.id)
                        }
                    }.onFailure {
                        revealError = it.message ?: "读取失败，请稍后重试"
                    }
                }
            }
        }
    }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = colors.card,
        contentColor = colors.textPrimary,
        tonalElevation = 0.dp,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .navigationBarsPadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp)
                .padding(bottom = 26.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                MuseAvatar(label = account.account.ifBlank { account.email }, size = 46.dp)
                Spacer(Modifier.width(12.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = account.account.ifBlank { account.email }.ifBlank { "账号详情" },
                        style = MaterialTheme.typography.titleLarge,
                        color = colors.textPrimary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = "账号详情",
                        style = MaterialTheme.typography.labelSmall,
                        color = colors.textSecondary,
                    )
                }
                IconButton(
                    enabled = !readOnly,
                    onClick = {
                        deleteError = null
                        showDeleteConfirm = true
                    },
                ) {
                    Icon(
                        Icons.Outlined.Delete,
                        contentDescription = "删除账号",
                        tint = if (readOnly) colors.danger.copy(alpha = 0.35f) else colors.danger,
                    )
                }
            }

            Spacer(Modifier.height(14.dp))
            MuseDivider()
            Spacer(Modifier.height(16.dp))

            if (readOnly) {
                NoticeBox(text = "离线只读模式：可查看账号、复制密码（标记为敏感）、复制种子与本机 TOTP；编辑与删除已禁用，请在「离线模式」关闭开关切回在线模式后再操作。", danger = false)
                Spacer(Modifier.height(12.dp))
            }
            if (revealError != null) {
                NoticeBox(text = revealError.orEmpty())
                Spacer(Modifier.height(12.dp))
            }
            if (deleteError != null) {
                NoticeBox(text = deleteError.orEmpty())
                Spacer(Modifier.height(12.dp))
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "密码与 2FA 种子",
                    style = MaterialTheme.typography.labelSmall,
                    color = colors.textSecondary,
                    modifier = Modifier.weight(1f),
                )
                TextButton(
                    onClick = {
                        if (showSensitive) {
                            showSensitive = false
                            viewModel.hideSecret(account.id)
                        } else {
                            showSensitive = true
                            reveal()
                        }
                    },
                ) {
                    Icon(
                        imageVector = if (showSensitive) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                        contentDescription = null,
                        tint = colors.accent,
                        modifier = Modifier.size(18.dp),
                    )
                    Spacer(Modifier.width(5.dp))
                    Text(if (showSensitive) "隐藏" else "显示", color = colors.accent)
                }
            }

            InfoRow("账号") {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = account.account.ifBlank { "—" },
                        style = MaterialTheme.typography.bodyLarge,
                        color = colors.textPrimary,
                        modifier = Modifier.weight(1f),
                    )
                    if (account.account.isNotBlank()) {
                        IconButton(
                            onClick = { viewModel.copyText("AccountVault 账号", account.account, "账号已复制") },
                            modifier = Modifier.size(34.dp),
                        ) {
                            Icon(
                                Icons.Outlined.ContentCopy,
                                contentDescription = "复制账号",
                                tint = colors.textSecondary,
                                modifier = Modifier.size(17.dp),
                            )
                        }
                    }
                }
            }
            Spacer(Modifier.height(14.dp))

            InfoRow("邮箱") {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = account.email.ifBlank { "—" },
                        style = MaterialTheme.typography.bodyLarge,
                        color = colors.textPrimary,
                        modifier = Modifier.weight(1f),
                    )
                    if (account.email.isNotBlank()) {
                        IconButton(
                            onClick = { viewModel.copyText("AccountVault 邮箱", account.email, "邮箱已复制") },
                            modifier = Modifier.size(34.dp),
                        ) {
                            Icon(
                                Icons.Outlined.ContentCopy,
                                contentDescription = "复制邮箱",
                                tint = colors.textSecondary,
                                modifier = Modifier.size(17.dp),
                            )
                        }
                    }
                }
            }
            Spacer(Modifier.height(14.dp))

            InfoRow("密码") {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = if (showSensitive && secret != null) secret.password.ifBlank { "—" } else "••••••••••••",
                        style = MonoNumeric.copy(
                            fontSize = 15.sp,
                            fontWeight = FontWeight.Medium,
                            letterSpacing = if (!showSensitive || secret == null) 1.2.sp else 0.sp,
                        ),
                        color = if (showSensitive && secret != null) colors.textPrimary else colors.textSecondary,
                        modifier = Modifier.weight(1f),
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                    IconButton(
                        onClick = { viewModel.copyPassword(account.id) },
                        modifier = Modifier.size(36.dp),
                    ) {
                        Icon(
                            Icons.Outlined.ContentCopy,
                            contentDescription = "复制密码",
                            tint = colors.textSecondary,
                            modifier = Modifier.size(18.dp),
                        )
                    }
                }
            }
            Spacer(Modifier.height(14.dp))

            InfoRow("2FA 种子") {
                if (account.hasTotp) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            text = if (showSensitive && secret != null) secret.totpSecret.ifBlank { "—" } else "••••••••••••••••",
                            style = MonoNumeric.copy(fontSize = 13.sp, letterSpacing = 0.8.sp),
                            color = if (showSensitive && secret != null) colors.textPrimary else colors.textSecondary,
                            modifier = Modifier.weight(1f),
                            maxLines = 3,
                            overflow = TextOverflow.Ellipsis,
                        )
                        IconButton(
                            onClick = { copySeed() },
                            modifier = Modifier.size(36.dp),
                        ) {
                            Icon(
                                Icons.Outlined.ContentCopy,
                                contentDescription = "复制 2FA 种子",
                                tint = colors.textSecondary,
                                modifier = Modifier.size(18.dp),
                            )
                        }
                    }
                } else {
                    // 无 2FA 时该区域保持留空，不渲染占位文案
                    Spacer(Modifier.height(1.dp))
                }
            }
            Spacer(Modifier.height(14.dp))

            InfoRow("TOTP 参数") {
                if (account.hasTotp) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = TotpMath.formatParams(account.totpAlgorithm, account.totpDigits, account.totpPeriod),
                            style = MaterialTheme.typography.bodyMedium,
                            color = colors.textPrimary,
                            modifier = Modifier.weight(1f),
                        )
                        TotpPill(
                            display = totp,
                            onClick = { viewModel.copyTotp(account.id) },
                        )
                    }
                } else {
                    Spacer(Modifier.height(1.dp))
                }
            }
            Spacer(Modifier.height(14.dp))

            InfoRow("所属标签") {
                if (account.tags.isEmpty()) {
                    Text(
                        text = "未分组",
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.textSecondary,
                    )
                } else {
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        account.tags.forEach { tag -> MuseTagPill(text = tag, highlighted = true) }
                    }
                }
            }

            Spacer(Modifier.height(16.dp))
            MuseDivider()
            Spacer(Modifier.height(12.dp))
            Text(
                text = "创建于 ${formatDateTime(account.createdAt)} · 更新于 ${formatDateTime(account.updatedAt)}",
                style = MaterialTheme.typography.labelSmall,
                color = colors.textSecondary,
            )
            Spacer(Modifier.height(18.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Button(
                    onClick = onEdit,
                    enabled = !readOnly,
                    modifier = Modifier
                        .weight(1f)
                        .height(48.dp),
                    shape = RoundedCornerShape(13.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = colors.accent,
                        contentColor = colors.onAccent,
                        disabledContainerColor = colors.accent.copy(alpha = 0.35f),
                        disabledContentColor = colors.onAccent.copy(alpha = 0.75f),
                    ),
                ) {
                    Icon(Icons.Outlined.Edit, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(7.dp))
                    Text("编辑")
                }
                OutlinedButton(
                    onClick = onDismiss,
                    modifier = Modifier
                        .weight(1f)
                        .height(48.dp),
                    shape = RoundedCornerShape(13.dp),
                    border = BorderStroke(1.dp, colors.border),
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = colors.textSecondary),
                ) {
                    Text("取消")
                }
            }
        }
    }

    if (showDeleteConfirm) {
        AlertDialog(
            onDismissRequest = { showDeleteConfirm = false },
            containerColor = colors.card,
            titleContentColor = colors.textPrimary,
            textContentColor = colors.textSecondary,
            title = { Text("删除账号") },
            text = {
                Text("确定删除「${account.account.ifBlank { account.email }}」吗？此操作不可恢复。")
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        showDeleteConfirm = false
                        scope.launch {
                            val result = viewModel.deleteAccount(account.id)
                            result.onSuccess { onDeleted() }
                                .onFailure { deleteError = it.message ?: "删除失败，请稍后重试" }
                        }
                    },
                ) {
                    Text("确认删除", color = colors.danger)
                }
            },
            dismissButton = {
                TextButton(onClick = { showDeleteConfirm = false }) {
                    Text("取消", color = colors.textSecondary)
                }
            },
        )
    }
}
