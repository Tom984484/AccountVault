package com.muse.vault.ui.screens

import android.os.Build
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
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
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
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
import androidx.compose.runtime.DisposableEffect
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
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.muse.vault.core.ZkModeUi
import com.muse.vault.core.findFragmentActivity
import com.muse.vault.core.formatDate
import com.muse.vault.core.formatDateTime
import com.muse.vault.core.offline.OfflineKeyWrap
import com.muse.vault.ui.ManualHardwareWrapStart
import com.muse.vault.ui.VaultViewModel
import com.muse.vault.ui.components.MuseDivider
import com.muse.vault.ui.components.MuseTagPill
import com.muse.vault.ui.components.NoticeBox
import com.muse.vault.ui.components.OnAppStopped
import com.muse.vault.ui.components.SectionLabel
import com.muse.vault.ui.theme.LocalMuseColors
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicBoolean

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun SecuritySheet(viewModel: VaultViewModel, onDismiss: () -> Unit) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    val settings by viewModel.settings.collectAsStateWithLifecycle()
    val colors = LocalMuseColors.current
    val context = LocalContext.current
    val activity = remember(context) { context.findFragmentActivity() }
    val scope = rememberCoroutineScope()
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val disposed = remember { AtomicBoolean(false) }
    DisposableEffect(Unit) { onDispose { disposed.set(true) } }
    var revokeError by remember { mutableStateOf<String?>(null) }
    var revokeNotice by remember { mutableStateOf<String?>(null) }
    var wrapPromptShowing by remember { mutableStateOf(false) }
    var wrapBusy by remember { mutableStateOf(false) }
    var wrapError by remember { mutableStateOf<String?>(null) }
    var wrapNotice by remember { mutableStateOf<String?>(null) }
    OnAppStopped { wrapPromptShowing = false }

    val biometricAvailable = remember {
        val authenticators = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            BiometricManager.Authenticators.BIOMETRIC_STRONG or
                BiometricManager.Authenticators.DEVICE_CREDENTIAL
        } else {
            BiometricManager.Authenticators.BIOMETRIC_STRONG
        }
        BiometricManager.from(context).canAuthenticate(authenticators) == BiometricManager.BIOMETRIC_SUCCESS
    }
    val cryptoWrapAvailable = remember(context) { OfflineKeyWrap.isAvailable(context) }

    val startManualHardwareWrap: () -> Unit = start@{
        if (wrapPromptShowing || wrapBusy) return@start
        wrapError = null
        wrapNotice = null
        val act = activity
        if (act == null || !cryptoWrapAvailable) {
            wrapError = "当前设备没有可用的强生物识别或设备锁屏凭据，无法启用快捷生物识别解锁"
            return@start
        }
        when (val started = viewModel.beginManualHardwareWrap()) {
            is ManualHardwareWrapStart.Failed -> {
                wrapError = started.message
            }
            is ManualHardwareWrapStart.Ready -> {
                wrapPromptShowing = true
                val prompt = BiometricPrompt(
                    act,
                    ContextCompat.getMainExecutor(act),
                    object : BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                            super.onAuthenticationSucceeded(result)
                            wrapPromptShowing = false
                            if (disposed.get()) return
                            wrapBusy = true
                            viewModel.completeManualHardwareWrap(
                                resultCipher = result.cryptoObject?.cipher,
                                expectedCipher = started.cipher,
                                baseUrl = started.baseUrl,
                                hadExistingWrap = started.hadExistingWrap,
                            ) { outcome ->
                                if (disposed.get()) return@completeManualHardwareWrap
                                wrapBusy = false
                                outcome.onSuccess {
                                    wrapNotice = if (started.hadExistingWrap) {
                                        "已重新封装快捷生物识别解锁密钥"
                                    } else {
                                        "已开启快捷生物识别解锁（在线与离线模式均可使用）"
                                    }
                                }.onFailure { err ->
                                    wrapError = err.message ?: "硬件封装未完成，请重试"
                                }
                            }
                        }

                        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                            super.onAuthenticationError(errorCode, errString)
                            wrapPromptShowing = false
                            if (disposed.get()) return
                            wrapError = when (errorCode) {
                                BiometricPrompt.ERROR_USER_CANCELED,
                                BiometricPrompt.ERROR_NEGATIVE_BUTTON,
                                BiometricPrompt.ERROR_CANCELED -> "已取消系统验证，未更改快捷生物识别封装"
                                else -> errString.toString().ifBlank { "系统验证失败，请重试" }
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
                            title = if (started.hadExistingWrap) "重新封装生物识别快捷解锁" else "开启生物识别快捷解锁",
                            subtitle = "验证身份后仅由本机安全硬件封装 VaultKey（不下载离线包）",
                            negativeButtonText = "取消",
                        ),
                        BiometricPrompt.CryptoObject(started.cipher),
                    )
                } catch (_: Exception) {
                    wrapPromptShowing = false
                    wrapError = "无法发起系统验证，请重试"
                }
            }
        }
    }

    // 随离线模式切换即时联动：离线模式零网络请求；切回在线模式立即刷新设备列表。
    LaunchedEffect(state.offlineMode) {
        if (!state.offlineMode) {
            revokeError = null
            viewModel.loadDevices()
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

            if (state.zkMode == ZkModeUi.Active) {
                Spacer(Modifier.height(18.dp))
                MuseDivider()
                Spacer(Modifier.height(16.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    SectionLabel("快捷生物识别解锁（零知识）", modifier = Modifier.weight(1f))
                    MuseTagPill(
                        text = if (state.offlineHardwareWrap) "已开启" else "未开启",
                        highlighted = state.offlineHardwareWrap,
                    )
                }
                Spacer(Modifier.height(4.dp))
                Text(
                    "由 AndroidKeyStore 认证绑定密钥在本机封装 VaultKey（独立于在线/离线模式，不下载离线快照）。下次解锁可用一次生物识别直接解封保险箱，用户密钥始终可作回退。",
                    style = MaterialTheme.typography.labelSmall,
                    color = colors.textSecondary,
                )
                if (wrapError != null) {
                    Spacer(Modifier.height(8.dp))
                    NoticeBox(text = wrapError.orEmpty())
                }
                if (wrapNotice != null) {
                    Spacer(Modifier.height(8.dp))
                    NoticeBox(text = wrapNotice.orEmpty(), danger = false)
                }
                Spacer(Modifier.height(10.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Button(
                        onClick = startManualHardwareWrap,
                        enabled = !wrapPromptShowing && !wrapBusy && state.zkUnlocked && cryptoWrapAvailable,
                        modifier = Modifier
                            .weight(1f)
                            .height(44.dp),
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = colors.accent,
                            contentColor = colors.onAccent,
                        ),
                    ) {
                        Text(
                            when {
                                wrapPromptShowing -> "等待系统验证…"
                                wrapBusy -> "正在封装…"
                                state.offlineHardwareWrap -> "重新封装密钥"
                                else -> "开启快捷生物识别"
                            },
                        )
                    }
                    if (state.offlineHardwareWrap) {
                        OutlinedButton(
                            onClick = {
                                wrapError = null
                                wrapNotice = null
                                wrapBusy = true
                                viewModel.clearHardwareKeyWrap { outcome ->
                                    if (disposed.get()) return@clearHardwareKeyWrap
                                    wrapBusy = false
                                    outcome.onSuccess { wrapNotice = "已清除快捷生物识别硬件封装" }
                                        .onFailure { wrapError = it.message ?: "清除失败，请重试" }
                                }
                            },
                            enabled = !wrapPromptShowing && !wrapBusy,
                            modifier = Modifier.height(44.dp),
                            shape = RoundedCornerShape(12.dp),
                        ) {
                            Text("清除", color = colors.danger)
                        }
                    }
                }
            }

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
                    enabled = !state.devicesLoading && !state.offlineMode,
                ) {
                    Icon(
                        Icons.Outlined.Refresh,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp),
                    )
                    Spacer(Modifier.width(5.dp))
                    Text(if (state.offlineMode) "离线不可用" else "刷新")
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

            if (state.offlineMode) {
                NoticeBox(
                    text = "离线只读模式下不连接服务器，已登录设备列表与远程退出已停用；请先在「离线模式」中关闭开关切回在线模式。",
                    danger = false,
                )
            } else if (state.devicesLoading && state.devices.isEmpty()) {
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
                                    enabled = device.id.isNotBlank() && !state.offlineMode,
                                ) {
                                    Text(
                                        "退出",
                                        color = if (state.offlineMode) colors.danger.copy(alpha = 0.35f) else colors.danger,
                                    )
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
