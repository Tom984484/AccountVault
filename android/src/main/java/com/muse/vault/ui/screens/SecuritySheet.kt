package com.muse.vault.ui.screens

import android.os.Build
import androidx.biometric.BiometricManager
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
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.Computer
import androidx.compose.material.icons.outlined.PhoneAndroid
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.muse.vault.core.formatDate
import com.muse.vault.core.formatDateTime
import com.muse.vault.ui.VaultViewModel
import com.muse.vault.ui.components.MuseDivider
import com.muse.vault.ui.components.MuseTagPill
import com.muse.vault.ui.components.NoticeBox
import com.muse.vault.ui.components.SectionLabel
import com.muse.vault.ui.theme.LocalMuseColors
import kotlinx.coroutines.launch

/**
 * 安全设置底部抽屉：应用启动生物识别锁、禁止截屏、剪贴板清除时长与已登录设备列表。
 * 设置修改立即写入 SecureStore；刷新设备与退出设备经 ViewModel 发起，并展示结果/错误。
 */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun SecuritySheet(viewModel: VaultViewModel, onDismiss: () -> Unit) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    val settings by viewModel.settings.collectAsStateWithLifecycle()
    val colors = LocalMuseColors.current
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var revokeError by remember { mutableStateOf<String?>(null) }
    var revokeNotice by remember { mutableStateOf<String?>(null) }

    val biometricAvailable = remember {
        val authenticators = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            BiometricManager.Authenticators.BIOMETRIC_STRONG or
                BiometricManager.Authenticators.DEVICE_CREDENTIAL
        } else {
            BiometricManager.Authenticators.BIOMETRIC_STRONG
        }
        BiometricManager.from(context).canAuthenticate(authenticators) == BiometricManager.BIOMETRIC_SUCCESS
    }

    LaunchedEffect(Unit) {
        viewModel.loadDevices()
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
                Column(modifier = Modifier.weight(1f)) {
                    Text("安全设置", style = MaterialTheme.typography.titleLarge, color = colors.textPrimary)
                    Text(
                        "本机保护、剪贴板清空与已登录设备",
                        style = MaterialTheme.typography.labelSmall,
                        color = colors.textSecondary,
                    )
                }
                IconButton(onClick = onDismiss) {
                    Icon(Icons.Outlined.Close, contentDescription = "关闭安全设置", tint = colors.textSecondary)
                }
            }
            Spacer(Modifier.height(14.dp))
            MuseDivider()
            Spacer(Modifier.height(14.dp))

            SettingSwitchRow(
                title = "应用启动锁",
                subtitle = if (biometricAvailable) {
                    "回到 App 时优先使用强生物识别或设备锁屏凭据解锁；不可用时需输入管理员密码，锁定后清空内存中的明文缓存"
                } else {
                    "此设备未配置可用的强生物识别或锁屏凭据；启用后每次解锁需输入管理员密码并由服务器验证"
                },
                checked = settings.biometricLock,
                enabled = true,
                onCheckedChange = viewModel::setBiometricLock,
            )
            Spacer(Modifier.height(8.dp))
            SettingSwitchRow(
                title = "禁止截屏与最近任务预览",
                subtitle = if (settings.blockScreenshots) {
                    "已启用 FLAG_SECURE，系统截屏和录屏将被阻止（默认开启）"
                } else {
                    "已关闭：截屏和最近任务缩略图可能包含账号敏感信息"
                },
                checked = settings.blockScreenshots,
                enabled = true,
                onCheckedChange = viewModel::setBlockScreenshots,
            )

            Spacer(Modifier.height(18.dp))
            MuseDivider()
            Spacer(Modifier.height(16.dp))
            SectionLabel("剪贴板清除（尽力而为）")
            Spacer(Modifier.height(4.dp))
            Text(
                "复制账号数据后，会在到期时尽力尝试清除剪贴板。受系统权限与后台限制影响，不能保证 100% 成功；用完后仍建议自行清理剪贴板。「关闭」时不会尝试清除，也不会弹出清除提示。",
                style = MaterialTheme.typography.labelSmall,
                color = colors.textSecondary,
            )
            Spacer(Modifier.height(8.dp))
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                listOf(15, 30, 60, 0).forEach { seconds ->
                    FilterChip(
                        selected = settings.clipboardClearSeconds == seconds,
                        onClick = { viewModel.setClipboardClearSeconds(seconds) },
                        label = { Text(if (seconds == 0) "关闭" else "$seconds 秒") },
                        colors = FilterChipDefaults.filterChipColors(
                            containerColor = colors.card,
                            labelColor = colors.textSecondary,
                            selectedContainerColor = colors.accentSoft,
                            selectedLabelColor = colors.accent,
                        ),
                    )
                }
            }

            Spacer(Modifier.height(18.dp))
            MuseDivider()
            Spacer(Modifier.height(16.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                SectionLabel("已登录设备", modifier = Modifier.weight(1f))
                TextButton(
                    onClick = viewModel::loadDevices,
                    enabled = !state.devicesLoading,
                ) {
                    Icon(
                        Icons.Outlined.Refresh,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp),
                    )
                    Spacer(Modifier.width(5.dp))
                    Text("刷新")
                }
            }
            Text(
                "在网页端或 App 端均可查看并踢出设备。当前设备退出后会立即回到登录页。",
                style = MaterialTheme.typography.labelSmall,
                color = colors.textSecondary,
            )
            if (revokeError != null) {
                Spacer(Modifier.height(10.dp))
                NoticeBox(text = revokeError.orEmpty())
            }
            if (revokeNotice != null) {
                Spacer(Modifier.height(10.dp))
                NoticeBox(text = revokeNotice.orEmpty(), danger = false)
            }
            Spacer(Modifier.height(10.dp))

            if (state.devicesLoading && state.devices.isEmpty()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 16.dp),
                    horizontalArrangement = Arrangement.Center,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(18.dp),
                        color = colors.accent,
                        strokeWidth = 2.dp,
                    )
                    Spacer(Modifier.width(8.dp))
                    Text("正在读取设备…", style = MaterialTheme.typography.bodySmall, color = colors.textSecondary)
                }
            } else if (state.devices.isEmpty()) {
                Text(
                    text = "暂无其他已登录设备",
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.textSecondary,
                    modifier = Modifier.padding(vertical = 10.dp),
                )
            } else {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    state.devices.forEach { device ->
                        val isWeb = device.type == "web"
                        val displayName = if (isWeb) {
                            listOf(device.browser, device.os)
                                .filter { it.isNotBlank() }
                                .joinToString(" · ")
                                .ifBlank { device.deviceName.ifBlank { "网页浏览器" } }
                        } else {
                            device.deviceName.ifBlank { "Android 设备" }
                        }
                        Surface(
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(15.dp),
                            color = colors.secondarySurface,
                            border = BorderStroke(1.dp, colors.border),
                        ) {
                            Row(
                                modifier = Modifier.padding(start = 12.dp, end = 6.dp, top = 11.dp, bottom = 11.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Icon(
                                    if (isWeb) Icons.Outlined.Computer else Icons.Outlined.PhoneAndroid,
                                    contentDescription = null,
                                    tint = if (device.current) colors.accent else colors.textSecondary,
                                    modifier = Modifier.size(22.dp),
                                )
                                Spacer(Modifier.width(10.dp))
                                Column(modifier = Modifier.weight(1f)) {
                                    Row(verticalAlignment = Alignment.CenterVertically) {
                                        Text(
                                            text = displayName,
                                            style = MaterialTheme.typography.titleMedium,
                                            color = colors.textPrimary,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                            modifier = Modifier.weight(1f, fill = false),
                                        )
                                        if (device.current) {
                                            Spacer(Modifier.width(6.dp))
                                            MuseTagPill(text = "当前设备", highlighted = true)
                                        } else {
                                            Spacer(Modifier.width(6.dp))
                                            MuseTagPill(text = if (isWeb) "网页" else "手机 App")
                                        }
                                    }
                                    Spacer(Modifier.height(2.dp))
                                    Text(
                                        text = if (isWeb && device.ipMasked.isNotBlank() && device.ipMasked != "—") {
                                            "IP ${device.ipMasked} · 最近活跃 ${formatDateTime(device.lastActiveAt)}"
                                        } else {
                                            "最近活跃 ${formatDateTime(device.lastActiveAt)}"
                                        },
                                        style = MaterialTheme.typography.labelSmall,
                                        color = colors.textSecondary,
                                    )
                                    Text(
                                        text = if (isWeb) "会话到期 ${formatDate(device.expiresAt)}"
                                        else "刷新令牌到期 ${formatDate(device.expiresAt)}",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = colors.textSecondary,
                                    )
                                }
                                TextButton(
                                    onClick = {
                                        if (device.id.isNotBlank()) {
                                            revokeError = null
                                            revokeNotice = null
                                            scope.launch {
                                                val result = viewModel.revokeDevice(device.id)
                                                result.onFailure { revokeError = it.message ?: "撤销设备失败" }
                                                result.onSuccess { response ->
                                                    if (response.current != true && response.currentDevice != true) {
                                                        revokeNotice = "已退出「$displayName」并撤销其登录态"
                                                    }
                                                }
                                            }
                                        }
                                    },
                                    enabled = device.id.isNotBlank(),
                                ) {
                                    Text("退出", color = colors.danger)
                                }
                            }
                        }
                    }
                }
            }

            Spacer(Modifier.height(16.dp))
            NoticeBox(
                text = "网页浏览器会话与移动端 Bearer 令牌都能在此单独清退；修改 ADMIN_PASSWORD / ENCRYPTION_KEY，或在网页端撤销全部会话后，所有登录态立即失效。",
                danger = false,
            )
        }
    }
}

@Composable
private fun SettingSwitchRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    enabled: Boolean,
    onCheckedChange: (Boolean) -> Unit,
) {
    val colors = LocalMuseColors.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleMedium,
                color = if (enabled) colors.textPrimary else colors.textSecondary,
            )
            Spacer(Modifier.height(2.dp))
            Text(
                text = subtitle,
                style = MaterialTheme.typography.labelSmall,
                color = colors.textSecondary,
            )
        }
        Spacer(Modifier.width(10.dp))
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            enabled = enabled,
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
