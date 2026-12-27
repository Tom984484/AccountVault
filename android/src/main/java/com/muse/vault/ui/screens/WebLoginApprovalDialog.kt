package com.muse.vault.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.muse.vault.core.ApiException
import com.muse.vault.core.BiometricGate
import com.muse.vault.core.WebLoginApproval
import com.muse.vault.core.findFragmentActivity
import com.muse.vault.ui.VaultViewModel
import com.muse.vault.ui.components.MusePasswordField
import com.muse.vault.ui.theme.LocalMuseColors
import kotlinx.coroutines.delay
import java.util.concurrent.atomic.AtomicBoolean

/**
 * App 已登录状态下扫网页登录码后的二次确认。
 *
 * 流程：先展示浏览器/系统/网络摘要与实时倒计时并由用户确认；随后必须完成其中一种验证：
 * 1) Keystore CryptoObject 绑定认证（API 30+ 允许强生物识别或设备锁屏凭据，API 26-29 仅强生物识别）；
 * 2) 管理员密码回退：POST /api/mobile/reauth 由服务器验证成功后，才提交 approve。
 * 设备不支持 CryptoObject、Activity 不可用、认证取消/失败、二维码过期时都不会直接提交 approve。
 * 管理员密码只保存在本对话框的短暂输入状态中，提交时立即清空，不进入 ViewModel 状态或持久层。
 */
@Composable
fun WebLoginApprovalDialog(
    approval: WebLoginApproval,
    viewModel: VaultViewModel,
    onDismiss: () -> Unit,
    onApproved: () -> Unit,
) {
    val colors = LocalMuseColors.current
    val context = LocalContext.current
    val activity = remember(context) { context.findFragmentActivity() }
    val cryptoAvailable = remember(context) { BiometricGate.isAvailable(context) }
    val disposed = remember(approval.qrToken) { AtomicBoolean(false) }
    DisposableEffect(approval.qrToken) {
        onDispose { disposed.set(true) }
    }

    var busy by remember(approval.qrToken) { mutableStateOf(false) }
    var error by remember(approval.qrToken) { mutableStateOf<String?>(null) }
    var promptShowing by remember(approval.qrToken) { mutableStateOf(false) }
    // 没有可用 CryptoObject 或拿不到 Activity 时直接进入管理员密码模式，绝不直接批准。
    var passwordMode by remember(approval.qrToken) { mutableStateOf(!cryptoAvailable || activity == null) }
    var password by remember(approval.qrToken) { mutableStateOf("") }
    var cooldownUntil by remember(approval.qrToken) { mutableStateOf(0L) }
    var nowMs by remember(approval.qrToken) { mutableStateOf(System.currentTimeMillis()) }

    // 切到后台/锁屏时立即清空尚未提交的管理员密码输入，回到前台后必须重新输入。
    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner, approval.qrToken) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_STOP) password = ""
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    // 只在二维码尚未过期或处于 429 冷却期时刷新倒计时；两者都结束后协程退出，不再空转重组。
    LaunchedEffect(approval.qrToken, cooldownUntil) {
        nowMs = System.currentTimeMillis()
        while (nowMs < approval.expiresAt || cooldownUntil > nowMs) {
            delay(500L)
            nowMs = System.currentTimeMillis()
        }
        nowMs = System.currentTimeMillis()
    }
    val expired = nowMs >= approval.expiresAt
    val remainingSeconds = ((approval.expiresAt - nowMs).coerceAtLeast(0L) + 999L) / 1000L
    val cooldownSeconds = ((cooldownUntil - nowMs).coerceAtLeast(0L) + 999L) / 1000L
    val canInteract = !busy && !promptShowing && !expired

    val submitPassword: () -> Unit = submit@{
        if (busy || promptShowing) return@submit
        if (System.currentTimeMillis() >= approval.expiresAt) {
            error = "二维码已过期，请重新扫码"
            return@submit
        }
        val current = password
        if (current.isEmpty()) {
            error = "请输入管理员密码"
            return@submit
        }
        if (System.currentTimeMillis() < cooldownUntil) {
            error = "尝试次数过多，请 $cooldownSeconds 秒后再试"
            return@submit
        }
        // 密码只作为本次服务器校验的一次性参数：先从输入框清除，再交给 ViewModel 在请求中使用。
        password = ""
        error = null
        busy = true
        viewModel.approveWebLoginWithPassword(approval, current) { result ->
            if (disposed.get()) return@approveWebLoginWithPassword
            busy = false
            result.onSuccess { onApproved() }
                .onFailure { failure ->
                    error = failure.message ?: "管理员密码验证失败，请重试"
                    val api = failure as? ApiException
                    if (api?.status == 429) {
                        val waitSeconds = (api.retryAfterSeconds ?: 30).coerceAtLeast(1).toLong()
                        cooldownUntil = System.currentTimeMillis() + waitSeconds * 1000L
                    }
                }
        }
    }

    val approveWithBiometric: () -> Unit = approve@{
        if (busy || promptShowing) return@approve
        val currentActivity = activity
        if (!cryptoAvailable || currentActivity == null) {
            passwordMode = true
            error = "当前设备无法使用生物识别或设备锁屏验证，请输入管理员密码"
            return@approve
        }
        if (System.currentTimeMillis() >= approval.expiresAt) {
            error = "二维码已过期，请重新扫码"
            return@approve
        }
        error = null
        promptShowing = true
        BiometricGate.authenticate(
            activity = currentActivity,
            qrToken = approval.qrToken,
            expiresAt = approval.expiresAt,
            title = "确认登录网页",
            subtitle = "验证身份后允许该浏览器进入 AccountVault",
            onSuccess = { proof ->
                promptShowing = false
                if (!disposed.get() && !busy) {
                    busy = true
                    viewModel.approveWebLoginWithBiometric(proof, approval) { result ->
                        // 对话框/页面已销毁：不写已释放的 Compose 状态，也不在过期界面触发后续回调。
                        if (disposed.get()) return@approveWebLoginWithBiometric
                        busy = false
                        result.onSuccess { onApproved() }
                            .onFailure { error = it.message ?: "确认登录网页失败，请重新扫码" }
                    }
                }
            },
            onFallback = { message ->
                promptShowing = false
                if (!disposed.get()) {
                    passwordMode = true
                    if (!message.isNullOrBlank()) error = message
                }
            },
        )
    }

    val confirmEnabled = !busy && !promptShowing && !expired &&
        (!passwordMode || (password.isNotEmpty() && cooldownSeconds == 0L))

    AlertDialog(
        onDismissRequest = { if (!busy && !promptShowing) onDismiss() },
        containerColor = colors.card,
        titleContentColor = colors.textPrimary,
        textContentColor = colors.textSecondary,
        title = {
            Text(
                text = "确认登录网页？",
                style = MaterialTheme.typography.titleLarge,
            )
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = "请在手机上核对这些信息，确认这是你刚刚在浏览器打开的 AccountVault 登录页。",
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.textSecondary,
                )
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp),
                    color = colors.secondarySurface,
                    border = BorderStroke(1.dp, colors.border),
                ) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        ApprovalSummaryRow("浏览器", approval.browser)
                        ApprovalSummaryRow("系统", approval.os)
                        ApprovalSummaryRow("网络地址", approval.ipMasked)
                        ApprovalSummaryRow("剩余有效期", if (expired) "已过期" else "$remainingSeconds 秒")
                    }
                }
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(12.dp),
                    color = colors.accentSoft,
                    border = BorderStroke(1.dp, colors.accentBorder),
                ) {
                    Text(
                        text = "确认后，该浏览器会获得与你当前 App 相同的账号访问权限。不是你本人操作时请点「取消」。",
                        modifier = Modifier.padding(10.dp),
                        style = MaterialTheme.typography.labelSmall,
                        color = colors.accent,
                    )
                }
                if (expired) {
                    Text(
                        text = "二维码已过期，请重新扫码。",
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.danger,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
                if (approval.zkRequired) {
                    Text(
                        text = "零知识登录：确认后本机将用一次性 ECDH 密钥封装 VaultKey 交给该浏览器，服务器无法看到用户密钥或账号明文。请保持保险箱处于解锁状态。",
                        style = MaterialTheme.typography.labelSmall,
                        color = colors.textSecondary,
                    )
                }
                if (error != null) {
                    Text(
                        text = error.orEmpty(),
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.danger,
                    )
                }
                if (passwordMode) {
                    Text(
                        text = if (cryptoAvailable && activity != null) {
                            "请输入管理员密码，由服务器校验成功后再批准本次登录。"
                        } else {
                            "当前设备没有可用的强生物识别或设备锁屏凭据，请输入管理员密码，由服务器校验成功后再批准本次登录。"
                        },
                        style = MaterialTheme.typography.labelSmall,
                        color = colors.textSecondary,
                    )
                    MusePasswordField(
                        value = password,
                        onValueChange = { password = it },
                        label = "管理员密码",
                        placeholder = "ADMIN_PASSWORD",
                        enabled = canInteract && cooldownSeconds == 0L,
                        imeAction = ImeAction.Done,
                        onImeAction = submitPassword,
                    )
                    Text(
                        text = "管理员密码仅用于本次服务器二次验证，不会保存到本机。",
                        style = MaterialTheme.typography.labelSmall,
                        color = colors.textSecondary,
                    )
                    if (cooldownSeconds > 0L) {
                        Text(
                            text = "尝试次数过多，请 $cooldownSeconds 秒后再试。",
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.danger,
                        )
                    }
                    if (cryptoAvailable && activity != null) {
                        TextButton(
                            onClick = {
                                password = ""
                                error = null
                                passwordMode = false
                            },
                            enabled = canInteract,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text("改用生物识别或设备锁屏验证", color = colors.accent)
                        }
                    }
                } else {
                    Text(
                        text = "继续需要先通过本机强生物识别或设备锁屏验证；验证结果会绑定到 Android Keystore 密钥。",
                        style = MaterialTheme.typography.labelSmall,
                        color = colors.textSecondary,
                    )
                    TextButton(
                        onClick = {
                            error = null
                            passwordMode = true
                        },
                        enabled = canInteract,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("改用管理员密码验证", color = colors.accent)
                    }
                }
            }
        },
        confirmButton = {
            TextButton(
                enabled = confirmEnabled,
                onClick = {
                    if (passwordMode) submitPassword() else approveWithBiometric()
                },
            ) {
                if (busy) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(15.dp),
                            color = colors.accent,
                            strokeWidth = 2.dp,
                        )
                        Spacer(Modifier.size(7.dp))
                        Text("正在确认…", color = colors.accent)
                    }
                } else {
                    Text(
                        text = "验证并确认",
                        color = if (confirmEnabled) colors.accent else colors.textSecondary,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
            }
        },
        dismissButton = {
            TextButton(enabled = !busy && !promptShowing, onClick = onDismiss) {
                Text("取消", color = colors.textSecondary)
            }
        },
    )
}

@Composable
private fun ApprovalSummaryRow(label: String, value: String) {
    val colors = LocalMuseColors.current
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = colors.textSecondary,
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodySmall,
            color = colors.textPrimary,
            fontWeight = FontWeight.Medium,
            modifier = Modifier.padding(start = 12.dp),
        )
    }
}
