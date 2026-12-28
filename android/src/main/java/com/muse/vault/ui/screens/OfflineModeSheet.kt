package com.muse.vault.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.muse.vault.core.ZkModeUi
import com.muse.vault.core.formatDateTime
import com.muse.vault.ui.VaultViewModel
import com.muse.vault.ui.components.MuseDivider
import com.muse.vault.ui.components.NoticeBox
import com.muse.vault.ui.components.SectionLabel
import com.muse.vault.ui.theme.LocalMuseColors

/**
 * 侧边栏「离线模式」设置：严格二选一单一开关。
 * - 关闭（在线模式）：只实时连接服务器读写，本机绝不保留离线快照包；
 * - 开启（离线只读模式）：拉取并加密保存本地快照，零云端拉取，所有编辑/导入导出/扫码/设备管理即时禁用；
 * - 关闭开关切回在线模式时，先联网校验并拉取实时云端数据，确认成功后删除本地离线包（保留独立的快捷生物识别硬件封装）。
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun OfflineModeSheet(viewModel: VaultViewModel, onDismiss: () -> Unit) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    val colors = LocalMuseColors.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var showEmergencyDeleteConfirm by remember { mutableStateOf(false) }

    val busy = state.offlineBusy || state.refreshing
    val switchEnabled = !busy && state.zkMode == ZkModeUi.Active && state.zkUnlocked

    ModalBottomSheet(
        onDismissRequest = { if (!busy) onDismiss() },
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
                Column(modifier = Modifier.weight(1f)) {
                    Text("离线模式", style = MaterialTheme.typography.titleLarge, color = colors.textPrimary)
                    Text(
                        "在线模式与离线只读模式严格二选一",
                        style = MaterialTheme.typography.labelSmall,
                        color = colors.textSecondary,
                    )
                }
                IconButton(onClick = { if (!busy) onDismiss() }) {
                    Icon(Icons.Outlined.Close, contentDescription = "关闭离线模式设置", tint = colors.textSecondary)
                }
            }
            Spacer(Modifier.height(14.dp))
            MuseDivider()
            Spacer(Modifier.height(16.dp))

            if (state.zkMode != ZkModeUi.Active) {
                NoticeBox(text = "离线模式仅支持已启用零知识加密（v3）的服务器。当前服务器状态尚未确认、正在迁移或仍为 legacy v2，请先完成在线登录或迁移后再使用。")
                Spacer(Modifier.height(12.dp))
                Text(
                    "v2 legacy 模式下的账号由服务器密钥加密，不支持生成零知识本地离线快照。",
                    style = MaterialTheme.typography.labelSmall,
                    color = colors.textSecondary,
                )
            } else {
                // 当前模式实时状态卡片
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(16.dp),
                    color = if (state.offlineMode) colors.accentSoft else colors.secondarySurface,
                    border = BorderStroke(1.dp, if (state.offlineMode) colors.accentBorder else colors.border),
                ) {
                    Column(
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Box(
                                modifier = Modifier
                                    .size(8.dp)
                                    .background(if (state.offlineMode) colors.warning else colors.accent, CircleShape),
                            )
                            Spacer(Modifier.width(7.dp))
                            Text(
                                text = if (state.offlineMode) "当前：离线模式 · 只读" else "当前：在线模式 · 实时读写",
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = if (state.offlineMode) colors.accent else colors.textPrimary,
                            )
                        }
                        Text(
                            text = if (state.offlineMode) {
                                "数据源：本机设备密文快照（上次同步：${formatDateTime(state.offlineLastSyncAt)}）。已停用所有云端拉取与写入。"
                            } else {
                                "数据源：远端服务器实时读写。本机不保留任何离线快照包。"
                            },
                            style = MaterialTheme.typography.labelSmall,
                            color = if (state.offlineMode) colors.accent else colors.textSecondary,
                        )
                    }
                }

                Spacer(Modifier.height(16.dp))

                // 严格二选一单一开关
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(16.dp),
                    color = colors.secondarySurface,
                    border = BorderStroke(1.dp, colors.border),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 14.dp, vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "启用离线模式（只读）",
                                style = MaterialTheme.typography.titleMedium,
                                color = colors.textPrimary,
                            )
                            Spacer(Modifier.height(3.dp))
                            Text(
                                text = if (state.offlineMode) {
                                    "关闭此开关将联网校验并拉取云端实时数据，成功后自动删除本地离线包并恢复在线可编辑。"
                                } else {
                                    "开启此开关将从云端全量下载并加密保存本地快照，随后立即切入离线只读模式并暂停在线拉取。"
                                },
                                style = MaterialTheme.typography.labelSmall,
                                color = colors.textSecondary,
                            )
                        }
                        Spacer(Modifier.width(12.dp))
                        Switch(
                            checked = state.offlineMode,
                            onCheckedChange = { target -> viewModel.setOfflineModeEnabled(target) },
                            enabled = switchEnabled,
                            colors = SwitchDefaults.colors(
                                checkedThumbColor = colors.onAccent,
                                checkedTrackColor = colors.accent,
                                uncheckedThumbColor = colors.textSecondary,
                                uncheckedTrackColor = colors.border,
                                disabledCheckedThumbColor = colors.onAccent.copy(alpha = 0.7f),
                                disabledCheckedTrackColor = colors.accent.copy(alpha = 0.4f),
                                disabledUncheckedThumbColor = colors.textSecondary.copy(alpha = 0.5f),
                                disabledUncheckedTrackColor = colors.border.copy(alpha = 0.5f),
                            ),
                        )
                    }
                }

                if (busy) {
                    Spacer(Modifier.height(12.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(16.dp),
                            color = colors.accent,
                            strokeWidth = 2.dp,
                        )
                        Spacer(Modifier.width(9.dp))
                        Text(
                            text = if (state.offlineMode) {
                                "正在联网校验并切换回在线模式…"
                            } else {
                                "正在下载加密快照并切换至离线模式…"
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.accent,
                        )
                    }
                }

                if (state.offlineNotice != null && !busy) {
                    Spacer(Modifier.height(12.dp))
                    NoticeBox(text = state.offlineNotice.orEmpty(), danger = false)
                }

                Spacer(Modifier.height(18.dp))
                MuseDivider()
                Spacer(Modifier.height(14.dp))
                SectionLabel("模式边界说明（强制二选一）")
                Spacer(Modifier.height(6.dp))
                Text(
                    "• 在线模式（开关关闭）：所有读取、刷新与增删改均实时连接服务器，本机磁盘绝不保留离线快照包，断网时也不会暗中切换。\n" +
                        "• 离线模式（开关开启）：冷启动与解锁零网络请求，仅从 AndroidKeyStore 包密钥加密的本地快照只读浏览、搜索、复制密码与本机 2FA；新增、编辑、删除、标签修改、导入导出、云端刷新、扫码登录网页与设备管理全部即时禁用。\n" +
                        "• 切换回在线模式：关闭开关后先联网核验会话与密钥包并拉取最新云端记录，确认成功后立刻彻底清除本地离线快照；若当前断网则保持离线模式不变；若会话已被远端吊销（401），所有本地副本会被立即擦除并退出。",
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.textSecondary,
                )

                Spacer(Modifier.height(16.dp))
                SectionLabel("快捷生物识别解锁（独立于离线模式）")
                Spacer(Modifier.height(6.dp))
                NoticeBox(
                    text = if (state.offlineHardwareWrap) {
                        "已开启本机硬件封装 VaultKey：在在线模式与离线模式下均可一键生物识别解锁，切回在线模式时会自动保留。如需重建或关闭，请前往「安全设置」。"
                    } else {
                        "尚未开启本机硬件封装 VaultKey：离线或重锁后需输入用户密钥解锁。如需开启一键生物识别解锁，请前往「安全设置」。"
                    },
                    danger = false,
                )

                if (state.offlineMode) {
                    Spacer(Modifier.height(16.dp))
                    OutlinedButton(
                        onClick = { showEmergencyDeleteConfirm = true },
                        enabled = !busy,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(46.dp),
                        shape = RoundedCornerShape(13.dp),
                    ) {
                        Text("清除离线包并退出当前设备", color = colors.danger)
                    }
                    Spacer(Modifier.height(6.dp))
                    Text(
                        "仅在无法联网又需要立即销毁本机离线副本时使用；会同时清除离线快照、硬件封装密钥与当前登录凭证。",
                        style = MaterialTheme.typography.labelSmall,
                        color = colors.textSecondary,
                    )
                }
            }
        }
    }

    if (showEmergencyDeleteConfirm) {
        AlertDialog(
            onDismissRequest = { showEmergencyDeleteConfirm = false },
            containerColor = colors.card,
            titleContentColor = colors.textPrimary,
            textContentColor = colors.textSecondary,
            title = { Text("清除离线包并退出") },
            text = {
                Text("将立即删除本机离线加密快照、硬件封装 VaultKey 密钥与当前设备登录凭证，并退出到登录页。确定继续吗？")
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        showEmergencyDeleteConfirm = false
                        viewModel.deleteOfflinePackage()
                    },
                ) {
                    Text("确认清除并退出", color = colors.danger)
                }
            },
            dismissButton = {
                TextButton(onClick = { showEmergencyDeleteConfirm = false }) {
                    Text("取消", color = colors.textSecondary)
                }
            },
        )
    }
}
