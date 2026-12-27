package com.muse.vault.ui.screens

import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.muse.vault.core.ZkModeUi
import com.muse.vault.core.findFragmentActivity
import com.muse.vault.core.formatDateTime
import com.muse.vault.core.offline.OfflineKeyWrap
import com.muse.vault.ui.VaultViewModel
import com.muse.vault.ui.components.MuseDivider
import com.muse.vault.ui.components.NoticeBox
import com.muse.vault.ui.components.OnAppStopped
import com.muse.vault.ui.components.SectionLabel
import com.muse.vault.ui.theme.LocalMuseColors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * 侧边栏「下载与离线模式」：
 * - 启用/更新离线包：必须先在已解锁状态完成硬件封装（独立 AndroidKeyStore 认证密钥 + BiometricPrompt(CryptoObject)），
 *   再拉全量 v3 密文 → 设备包密钥加密 → 临时文件/fsync/原子替换。
 * - 离线只读时：显示上次同步时间，可「同步并恢复在线可编辑」（遇到 401 吊销会清除离线包并退出登录），
 *   或删除离线包（同时清除硬件封装 VaultKey 与 Keystore 别名）。
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun OfflineModeSheet(viewModel: VaultViewModel, onDismiss: () -> Unit) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    val colors = LocalMuseColors.current
    val context = LocalContext.current
    val activity = remember(context) { context.findFragmentActivity() }
    val cryptoAvailable = remember(context) { OfflineKeyWrap.isAvailable(context) }
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val disposed = remember { AtomicBoolean(false) }
    DisposableEffect(Unit) { onDispose { disposed.set(true) } }

    var promptShowing by remember { mutableStateOf(false) }
    var localError by remember { mutableStateOf<String?>(null) }
    // 系统提示随页面进入后台时可能不再回调；复位本地状态，回前台后需重新发起（已切后台则 VaultKey 已被清零）。
    OnAppStopped { promptShowing = false }
    val busy = state.offlineBusy || state.refreshing || promptShowing

    val startEnable: () -> Unit = start@{
        if (busy) return@start
        localError = null
        val act = activity
        if (act == null) {
            localError = "无法获取系统验证界面，请返回后重试"
            return@start
        }
        if (!cryptoAvailable) {
            localError = "本机当前没有可用的强生物识别或设备锁屏凭据，无法为 VaultKey 完成硬件封装，离线包未启用。请先在系统设置中启用锁屏/生物识别后重试。"
            return@start
        }
        val cipher = try {
            OfflineKeyWrap.beginWrap(viewModel.offlineBaseUrl)
        } catch (_: Exception) {
            localError = "无法初始化硬件封装密钥，离线包未启用；请检查系统锁屏设置后重试"
            return@start
        }
        promptShowing = true
        val prompt = BiometricPrompt(
            act,
            ContextCompat.getMainExecutor(act),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    super.onAuthenticationSucceeded(result)
                    promptShowing = false
                    if (disposed.get()) return
                    val ok = viewModel.completeOfflineHardwareWrap(result.cryptoObject?.cipher, cipher)
                    if (!ok) localError = "硬件封装未完成，离线包未更新。若应用刚刚切到后台，请重新解锁保险箱后再试。"
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    super.onAuthenticationError(errorCode, errString)
                    promptShowing = false
                    if (disposed.get()) return
                    localError = when (errorCode) {
                        BiometricPrompt.ERROR_USER_CANCELED,
                        BiometricPrompt.ERROR_NEGATIVE_BUTTON,
                        BiometricPrompt.ERROR_CANCELED -> "已取消系统验证，离线包未更新"
                        else -> errString.toString().ifBlank { "系统验证失败，离线包未更新" }
                    }
                }

                override fun onAuthenticationFailed() {
                    super.onAuthenticationFailed()
                }
            },
        )
        try {
            prompt.authenticate(
                offlinePromptInfo(
                    title = "启用离线模式",
                    subtitle = "验证身份后由本机安全硬件封装 VaultKey，用于离线只读解锁",
                ),
                BiometricPrompt.CryptoObject(cipher),
            )
        } catch (_: Exception) {
            promptShowing = false
            localError = "无法发起系统验证，离线包未启用"
        }
    }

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
                    Text("下载与离线模式", style = MaterialTheme.typography.titleLarge, color = colors.textPrimary)
                    Text(
                        "离线只读数据源 · 设备密文快照 · 用户密钥或硬件生物解封",
                        style = MaterialTheme.typography.labelSmall,
                        color = colors.textSecondary,
                    )
                }
                IconButton(onClick = { if (!busy) onDismiss() }) {
                    Icon(Icons.Outlined.Close, contentDescription = "关闭下载与离线模式", tint = colors.textSecondary)
                }
            }
            Spacer(Modifier.height(14.dp))
            MuseDivider()
            Spacer(Modifier.height(16.dp))

            if (state.zkMode != ZkModeUi.Active) {
                NoticeBox(text = "离线包仅支持已启用零知识加密（v3）的服务器。当前服务器状态尚未确认、正在迁移或仍为 legacy v2，请先完成在线登录/迁移后再使用离线模式。")
                Spacer(Modifier.height(12.dp))
                Text(
                    "v2 legacy 模式下的账号由服务器密钥加密，无法生成零知识离线副本。",
                    style = MaterialTheme.typography.labelSmall,
                    color = colors.textSecondary,
                )
            } else if (state.offlineMode) {
                NoticeBox(
                    text = "离线模式 · 只读。上次同步：${formatDateTime(state.offlineLastSyncAt)}",
                    danger = false,
                )
                Spacer(Modifier.height(10.dp))
                Text(
                    "当前数据来自本机设备密文快照。可搜索、按标签过滤、查看账号、复制密码（标记为敏感）与本机 TOTP；新增、编辑、删除账号和修改标签均被禁用，ViewModel 层会拒绝写入。恢复联网后点击下方按钮同步，成功即恢复在线可编辑；若会话已被远端吊销（401），离线包会被立即清除并退出。",
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.textSecondary,
                )
                if (localError != null) {
                    Spacer(Modifier.height(10.dp))
                    NoticeBox(text = localError.orEmpty())
                }
                Spacer(Modifier.height(16.dp))
                Button(
                    onClick = { localError = null; viewModel.refresh() },
                    enabled = !busy,
                    modifier = Modifier.fillMaxWidth().height(48.dp),
                    shape = RoundedCornerShape(13.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                ) {
                    if (busy) {
                        CircularProgressIndicator(modifier = Modifier.size(17.dp), color = colors.onAccent, strokeWidth = 2.dp)
                        Spacer(Modifier.width(8.dp))
                        Text("正在同步…")
                    } else {
                        Text("同步并恢复在线可编辑")
                    }
                }
                Spacer(Modifier.height(10.dp))
                OutlinedButton(
                    onClick = { localError = null; viewModel.deleteOfflinePackage() },
                    enabled = !busy,
                    modifier = Modifier.fillMaxWidth().height(46.dp),
                    shape = RoundedCornerShape(13.dp),
                ) {
                    Text("删除离线包并退出离线模式", color = colors.danger)
                }
                Spacer(Modifier.height(10.dp))
                Text(
                    "联网同步会先拉取 /api/zk/records?since=cursor 差异（处理 hasMore、删除 ID、tags，游标失效自动全量回退），成功后原子替换离线密文快照。网络错误不会擦除离线包；401（非 invalid_password）会立即擦除。",
                    style = MaterialTheme.typography.labelSmall,
                    color = colors.textSecondary,
                )
            } else {
                NoticeBox(
                    text = if (state.offlineEnabled) "离线包已启用。上次同步：${formatDateTime(state.offlineLastSyncAt)}" else "尚未启用离线包。下载需要网络，并在启用时完成一次系统验证以硬件封装 VaultKey。",
                    danger = false,
                )
                if (localError != null) {
                    Spacer(Modifier.height(10.dp))
                    NoticeBox(text = localError.orEmpty())
                }
                if (state.offlineNotice != null && !busy) {
                    Spacer(Modifier.height(10.dp))
                    NoticeBox(text = state.offlineNotice.orEmpty(), danger = false)
                }
                Spacer(Modifier.height(16.dp))
                SectionLabel("离线包内容与安全")
                Spacer(Modifier.height(6.dp))
                Text(
                    "• 下载：联网拉取完整 v3 记录密文、tagsCiphertext、key_bundle 与 cursor，先在内存用 Android Keystore 非导出 AES-256-GCM 包密钥加密，再写同目录临时文件、fsync、原子替换 filesDir/offline_vault/vault_snapshot.v3。\n" +
                        "• 离线解锁：输入用户密钥经快照 key_bundle 解包 VaultKey；或由独立 AndroidKeyStore 认证密钥（auth-per-use，API 30+ 兼容设备凭据）通过 BiometricPrompt(CryptoObject) 解封 SecureStore 中的封装 VaultKey。\n" +
                        "• 磁盘只存设备密文；账号/密码明文、VaultKey、用户密钥永不落盘、不入日志、不进云备份/设备迁移。\n" +
                        "• 每次云端增删改成功后自动刷新并原子替换离线密文快照；也可用溢出菜单的「刷新」主动同步差异。\n" +
                        "• 锁屏/切后台立即清零 VaultKey 与明文缓存；再次查看需重新输入用户密钥或生物解封。",
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.textSecondary,
                )
                Spacer(Modifier.height(16.dp))
                Button(
                    onClick = startEnable,
                    enabled = !busy && state.zkUnlocked,
                    modifier = Modifier.fillMaxWidth().height(48.dp),
                    shape = RoundedCornerShape(13.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                ) {
                    if (busy) {
                        CircularProgressIndicator(modifier = Modifier.size(17.dp), color = colors.onAccent, strokeWidth = 2.dp)
                        Spacer(Modifier.width(8.dp))
                        Text(if (promptShowing) "等待系统验证…" else "正在处理离线包…")
                    } else {
                        Text(if (state.offlineEnabled) "更新离线包（全量刷新）" else "下载并启用离线包", fontWeight = FontWeight.SemiBold)
                    }
                }
                Spacer(Modifier.height(8.dp))
                Text(
                    "启用/更新需要先完成硬件封装：系统将要求强生物识别或设备锁屏凭据授权。若本机不支持、验证取消或失败，不会启用或覆盖离线包。",
                    style = MaterialTheme.typography.labelSmall,
                    color = colors.textSecondary,
                )
                if (state.offlineEnabled) {
                    Spacer(Modifier.height(12.dp))
                    OutlinedButton(
                        onClick = { localError = null; viewModel.deleteOfflinePackage() },
                        enabled = !busy,
                        modifier = Modifier.fillMaxWidth().height(46.dp),
                        shape = RoundedCornerShape(13.dp),
                    ) {
                        Text("删除离线包与硬件封装密钥", color = colors.danger)
                    }
                    if (!state.offlineHardwareWrap) {
                        Spacer(Modifier.height(8.dp))
                        NoticeBox(text = "警告：本机未检测到硬件封装的 VaultKey（可能已被系统失效或清除）。离线时仍可用用户密钥解锁；请更新离线包以重新完成硬件封装。")
                    }
                }
                Spacer(Modifier.height(6.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {}
            }
        }
    }
}
