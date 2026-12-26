package com.muse.vault.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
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
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.muse.vault.core.BiometricGate
import com.muse.vault.core.WebLoginApproval
import com.muse.vault.core.findFragmentActivity
import com.muse.vault.ui.VaultViewModel
import com.muse.vault.ui.theme.LocalMuseColors

/**
 * App 已登录状态下扫网页登录码后的二次确认。
 * 必须先展示浏览器/系统/网络摘要，用户确认；设备支持时再叠加生物识别或锁屏凭据。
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
    val biometricAvailable = remember(context) { BiometricGate.isAvailable(context) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    val remaining = ((approval.expiresAt - System.currentTimeMillis()) / 1000L).coerceAtLeast(0L)

    val approveAction: () -> Unit = {
        if (!busy) {
            busy = true
            error = null
            viewModel.approveWebLogin(approval.qrToken) { result ->
                busy = false
                result.onSuccess { onApproved() }
                    .onFailure { error = it.message ?: "确认登录网页失败，请重新扫码" }
            }
        }
    }

    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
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
                    text = "请在手机上核对这些信息，确认这是你刚刚在浏览器打开的账号保险箱登录页。",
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
                        ApprovalSummaryRow("剩余有效期", "$remaining 秒")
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
                if (error != null) {
                    Text(
                        text = error.orEmpty(),
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.danger,
                    )
                }
                if (biometricAvailable) {
                    Text(
                        text = "继续需要先通过本机生物识别或锁屏验证。",
                        style = MaterialTheme.typography.labelSmall,
                        color = colors.textSecondary,
                    )
                }
            }
        },
        confirmButton = {
            TextButton(
                enabled = !busy,
                onClick = {
                    if (biometricAvailable && activity != null) {
                        error = null
                        BiometricGate.authenticate(
                            activity = activity,
                            title = "确认登录网页",
                            subtitle = "验证身份后允许该浏览器进入账号保险箱",
                            onSuccess = { approveAction() },
                            onError = { error = it },
                        )
                    } else {
                        approveAction()
                    }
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
                        text = if (biometricAvailable) "验证并确认" else "确认登录",
                        color = colors.accent,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
            }
        },
        dismissButton = {
            TextButton(enabled = !busy, onClick = onDismiss) {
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
