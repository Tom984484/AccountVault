package com.muse.vault.ui.screens

import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.muse.vault.core.ZkModeUi
import com.muse.vault.core.findFragmentActivity
import com.muse.vault.core.formatDateTime
import com.muse.vault.core.offline.OfflineKeyWrap
import com.muse.vault.core.offline.OfflineKeyResult
import com.muse.vault.core.offline.OfflineUnwrapStart
import com.muse.vault.core.offline.OfflineWrapPolicy
import com.muse.vault.ui.VaultViewModel
import com.muse.vault.ui.components.BrandTitle
import com.muse.vault.ui.components.MusePasswordField
import com.muse.vault.ui.components.NoticeBox
import com.muse.vault.ui.theme.LocalMuseColors
import java.util.concurrent.atomic.AtomicBoolean

/** 系统认证提示的允许认证器：API 30+ 允许强生物识别或设备凭据；API 26-29 仅强生物识别 + 负按钮回退用户密钥。 */
internal fun offlinePromptInfo(
    title: String,
    subtitle: String,
    negativeButtonText: String = "使用用户密钥",
): BiometricPrompt.PromptInfo {
    val builder = BiometricPrompt.PromptInfo.Builder()
        .setTitle(title)
        .setSubtitle(subtitle)
    if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.R) {
        builder.setAllowedAuthenticators(
            BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL
        )
    } else {
        builder.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        builder.setNegativeButtonText(negativeButtonText)
    }
    return builder.build()
}

/**
 * v3 零知识门禁（在 VaultScreen 最上层展示）：
 * - Unknown/状态查询失败：显示错误 + 重试/退出登录（绝不猜测 legacy 调用旧接口）；
 * - Migrating：明确提示「服务器正在迁移，请在 Web 完成迁移」+ 刷新/退出；
 * - Active 且未解锁：输入用户密钥（密码掩码，仅用于本次 PBKDF2，不落盘不记录），或
 *   在已启用离线包且本机支持时通过 BiometricPrompt(CryptoObject) 解封硬件封装的 VaultKey（另一条路始终可用）；
 * - 离线模式额外常驻显示「离线模式 · 只读」与上次同步时间。
 */
@Composable
fun ZkGateDialog(viewModel: VaultViewModel, onOpenLogout: (() -> Unit)? = null) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    val colors = LocalMuseColors.current
    val context = LocalContext.current
    val activity = remember(context) { context.findFragmentActivity() }
    val cryptoAvailable = remember(context) { OfflineKeyWrap.isAvailable(context) }
    val disposed = remember { AtomicBoolean(false) }
    DisposableEffect(Unit) { onDispose { disposed.set(true) } }

    // 每个门禁阶段独立保存输入；切后台/锁屏立即清空，不进入任何 StateFlow。
    var userKey by remember(state.zkMode, state.offlineMode) { mutableStateOf("") }
    var localError by remember(state.zkMode, state.offlineMode) { mutableStateOf<String?>(null) }
    var promptShowing by remember { mutableStateOf(false) }
    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_STOP) {
                userKey = ""
                // 系统提示随 Activity 进入后台时可能不再回调；复位本地提示状态，回前台可重新发起。
                promptShowing = false
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }
    // 当状态变化（如成功解锁/退出登录）时清空敏感输入。
    LaunchedEffect(state.zkUnlocked, state.zkMode) {
        if (state.zkUnlocked || state.zkMode != ZkModeUi.Active) userKey = ""
    }

    if (state.zkMode == ZkModeUi.Legacy || (state.zkMode == ZkModeUi.Active && state.zkUnlocked)) return

    val startHardwareUnlock = start@{
        if (promptShowing || state.zkBusy) return@start
        val act = activity
        val wrap = viewModel.readOfflineKeyWrap()
        if (act == null || !cryptoAvailable) {
            localError = "本机当前无法使用生物识别或设备锁屏验证，请输入用户密钥解锁"
            return@start
        }
        if (wrap == null) {
            // SecureStore 已无封装但 UI 状态滞后：清除任何残留别名并强制回退用户密钥。
            viewModel.discardOfflineHardwareWrap("本机未找到硬件封装的 VaultKey（封装已缺失），已清除硬件封装；请输入用户密钥解锁")
            return@start
        }
        // L-4：beginUnwrap 只加载已存在密钥，缺失/失效时返回专门失败（绝不隐式新建密钥）。
        val unwrapBaseUrl = viewModel.offlineBaseUrl
        val startResult = try {
            OfflineKeyWrap.beginUnwrap(unwrapBaseUrl, wrap.first, wrap.second)
        } catch (_: Exception) {
            OfflineUnwrapStart.Failure(
                com.muse.vault.core.offline.OfflineWrapFailureKind.CRYPTO_ERROR,
                "本机硬件封装暂时无法使用，已保留原有封装；请重试或输入用户密钥解锁",
            )
        }
        val cipher = when (startResult) {
            is OfflineUnwrapStart.Ready -> startResult.cipher
            is OfflineUnwrapStart.Failure -> {
                // 仅永久性失败（缺失/永久失效/不可恢复/GCM 不匹配/格式损坏）清旧封装；可重试错误保留旧封装。
                if (OfflineWrapPolicy.shouldClearStoredWrap(startResult.kind)) {
                    viewModel.discardOfflineHardwareWrap(startResult.message)
                } else {
                    localError = startResult.message
                }
                return@start
            }
        }
        promptShowing = true
        localError = null
        val prompt = BiometricPrompt(
            act,
            ContextCompat.getMainExecutor(act),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    super.onAuthenticationSucceeded(result)
                    promptShowing = false
                    if (disposed.get()) return
                    val outcome = OfflineKeyWrap.finishUnwrap(
                        resultCipher = result.cryptoObject?.cipher,
                        expectedCipher = cipher,
                        baseUrl = unwrapBaseUrl,
                        ciphertextB64 = wrap.second,
                    )
                    when (outcome) {
                        is OfflineKeyResult.Unwrapped -> {
                            if (act.isFinishing || act.isDestroyed ||
                                !lifecycleOwner.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)
                            ) {
                                // 应用不在前台：丢弃刚解出的 VaultKey，保持锁定，回到前台后须重新验证。
                                outcome.vaultKey.fill(0)
                                return
                            }
                            // ViewModel/repository 复制后清零该数组；VaultKey 从不进入 UI state。
                            viewModel.unlockZkWithVaultKey(outcome.vaultKey)
                        }
                        is OfflineKeyResult.Failure -> {
                            // 仅永久性失败清除 SecureStore 封装 + 别名；认证未完成/Cipher 身份不符/临时加密错误
                            // 保留旧封装供重试，不把本次未完成的封装标记为成功。
                            if (OfflineWrapPolicy.shouldClearStoredWrap(outcome.kind)) {
                                viewModel.discardOfflineHardwareWrap(outcome.message)
                            } else {
                                localError = outcome.message
                            }
                        }
                        else -> Unit
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    super.onAuthenticationError(errorCode, errString)
                    promptShowing = false
                    if (disposed.get()) return
                    localError = when (errorCode) {
                        BiometricPrompt.ERROR_USER_CANCELED,
                        BiometricPrompt.ERROR_NEGATIVE_BUTTON,
                        BiometricPrompt.ERROR_CANCELED -> "已取消生物识别验证，请输入用户密钥解锁"
                        else -> errString.toString().ifBlank { "生物识别验证失败，请输入用户密钥解锁" }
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
                    title = if (state.offlineMode) "离线模式 · 解锁保险箱" else "重新解锁保险箱",
                    subtitle = "验证身份后解密本机硬件封装的 VaultKey",
                ),
                BiometricPrompt.CryptoObject(cipher),
            )
        } catch (_: Exception) {
            promptShowing = false
            localError = "无法发起系统验证，请输入用户密钥解锁"
        }
    }

    when {
        state.zkMode == ZkModeUi.Unknown -> {
            AlertDialog(
                onDismissRequest = {},
                containerColor = colors.card,
                titleContentColor = colors.textPrimary,
                textContentColor = colors.textSecondary,
                title = { BrandTitle(primaryStyle = MaterialTheme.typography.titleLarge, secondaryStyle = MaterialTheme.typography.titleSmall) },
                text = {
                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        NoticeBox(text = state.zkStatusError ?: "正在查询服务器的零知识加密状态…")
                        Text(
                            "在确认服务器状态前不会调用任何账号业务接口，也不会回退到旧接口。请检查网络后重试。",
                            style = MaterialTheme.typography.labelSmall,
                            color = colors.textSecondary,
                        )
                    }
                },
                confirmButton = {
                    TextButton(enabled = !state.zkBusy, onClick = { viewModel.retryZkStatus() }) {
                        Text(if (state.zkBusy) "正在查询…" else "重试", color = colors.accent)
                    }
                },
                dismissButton = {
                    TextButton(enabled = !state.zkBusy, onClick = { if (onOpenLogout != null) onOpenLogout() else viewModel.logout() }) {
                        Text("退出登录", color = colors.textSecondary)
                    }
                },
            )
        }

        state.zkMode == ZkModeUi.Migrating -> {
            AlertDialog(
                onDismissRequest = {},
                containerColor = colors.card,
                titleContentColor = colors.textPrimary,
                textContentColor = colors.textSecondary,
                title = { Text("请在 Web 完成迁移", style = MaterialTheme.typography.titleLarge) },
                text = {
                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        NoticeBox(text = "服务器正在把保险箱迁移到零知识加密（v3），迁移期间 Android 客户端不可读取或修改账号数据。")
                        Text(
                            "请使用浏览器登录同一服务器，在 Web 端完成零知识迁移（重新输入用户密钥并等待完成）。完成后回到这里点击「刷新状态」。",
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.textSecondary,
                        )
                    }
                },
                confirmButton = {
                    TextButton(enabled = !state.zkBusy, onClick = { viewModel.retryZkStatus() }) {
                        Text(if (state.zkBusy) "正在刷新…" else "刷新状态", color = colors.accent)
                    }
                },
                dismissButton = {
                    TextButton(enabled = !state.zkBusy, onClick = { if (onOpenLogout != null) onOpenLogout() else viewModel.logout() }) {
                        Text("退出登录", color = colors.textSecondary)
                    }
                },
            )
        }

        // 应用锁硬件解封已成功、正在用 unlockZkWithVaultKey(raw) 异步装载：只显示被动进度，
        // 不显示第二道“输入用户密钥”门禁；失败/取消/锁库会清回标记并落到正常门禁显示原因。
        state.zkMode == ZkModeUi.Active && state.appLockHardwareUnlockInFlight -> {
            AlertDialog(
                onDismissRequest = {},
                containerColor = colors.card,
                titleContentColor = colors.textPrimary,
                textContentColor = colors.textSecondary,
                title = {
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        BrandTitle(primaryStyle = MaterialTheme.typography.titleLarge, secondaryStyle = MaterialTheme.typography.titleSmall)
                        Text(
                            "正在解锁保险箱",
                            style = MaterialTheme.typography.labelMedium,
                            color = colors.accent,
                        )
                    }
                },
                text = {
                    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        CircularProgressIndicator(color = colors.accent, strokeWidth = 2.5.dp)
                        NoticeBox(
                            text = "身份验证已通过，正在用本机硬件封装的 VaultKey 解封保险箱，请稍候…",
                            danger = false,
                        )
                    }
                },
                confirmButton = {},
            )
        }

        else -> {
            AlertDialog(
                onDismissRequest = {},
                containerColor = colors.card,
                titleContentColor = colors.textPrimary,
                textContentColor = colors.textSecondary,
                title = {
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        BrandTitle(primaryStyle = MaterialTheme.typography.titleLarge, secondaryStyle = MaterialTheme.typography.titleSmall)
                        Text(
                            if (state.offlineMode) "离线模式 · 只读 · 解锁保险箱" else "零知识保险箱已锁定 · 输入用户密钥",
                            style = MaterialTheme.typography.labelMedium,
                            color = colors.accent,
                        )
                    }
                },
                text = {
                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        if (state.offlineMode) {
                            NoticeBox(
                                text = "离线模式（只读）。上次同步：${formatDateTime(state.offlineLastSyncAt)}。仅读取本地加密快照，不可编辑或拉取云端；解锁后可在「离线模式」关闭开关切回在线模式。",
                                danger = false,
                            )
                        } else {
                            Text(
                                "服务器已启用零知识加密。请输入你的「用户密钥」在本机解包 VaultKey；用户密钥不会上传、不会保存，VaultKey 只存在于本次解锁后的内存中，切后台即清零。",
                                style = MaterialTheme.typography.bodySmall,
                                color = colors.textSecondary,
                            )
                        }
                        val errorText = localError ?: state.zkError
                        if (errorText != null) NoticeBox(text = errorText)
                        MusePasswordField(
                            value = userKey,
                            onValueChange = { userKey = it; localError = null },
                            label = "用户密钥",
                            placeholder = "输入用户密钥（仅本机内存使用）",
                            enabled = !state.zkBusy && !promptShowing,
                            imeAction = ImeAction.Done,
                            onImeAction = {
                                if (!state.zkBusy && !promptShowing) {
                                    val submitted = userKey
                                    userKey = ""
                                    localError = null
                                    viewModel.unlockZk(submitted)
                                }
                            },
                        )
                        Text(
                            "用户密钥经 NFKC 规范化后在本机做 PBKDF2-HMAC-SHA256（600000 次）派生 KEK，仅用于校验并解包密钥包；忘记用户密钥将无法恢复账号数据。",
                            style = MaterialTheme.typography.labelSmall,
                            color = colors.textSecondary,
                        )
                        if (state.offlineHardwareWrap && cryptoAvailable && activity != null) {
                            TextButton(
                                enabled = !state.zkBusy && !promptShowing,
                                onClick = { startHardwareUnlock() },
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(if (promptShowing) "等待系统验证…" else "用生物识别 / 设备锁屏解锁（硬件封装 VaultKey）", color = colors.accent)
                            }
                        } else if (state.offlineMode) {
                            Text(
                                "本机未启用可用的生物识别硬件封装或当前不可用；请使用用户密钥解锁（回退路径始终可用）。",
                                style = MaterialTheme.typography.labelSmall,
                                color = colors.textSecondary,
                            )
                        }
                    }
                },
                confirmButton = {
                    TextButton(
                        enabled = !state.zkBusy && !promptShowing && userKey.isNotEmpty(),
                        onClick = {
                            val submitted = userKey
                            userKey = ""
                            localError = null
                            viewModel.unlockZk(submitted)
                        },
                    ) {
                        Text(if (state.zkBusy) "正在解锁…" else "解锁", color = if (!state.zkBusy && !promptShowing && userKey.isNotEmpty()) colors.accent else colors.textSecondary)
                    }
                },
                dismissButton = {
                    TextButton(enabled = !state.zkBusy, onClick = { if (onOpenLogout != null) onOpenLogout() else viewModel.logout() }) {
                        Text("退出登录", color = colors.textSecondary)
                    }
                },
            )
        }
    }
}
