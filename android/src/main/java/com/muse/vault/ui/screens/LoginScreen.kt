package com.muse.vault.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.QrCodeScanner
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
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
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.muse.vault.ui.VaultViewModel
import com.muse.vault.ui.components.BrandMark
import com.muse.vault.ui.components.BrandTitle
import com.muse.vault.ui.components.MuseDivider
import com.muse.vault.ui.components.MusePasswordField
import com.muse.vault.ui.components.MuseTextField
import com.muse.vault.ui.components.NoticeBox
import com.muse.vault.ui.components.OnAppStopped
import com.muse.vault.ui.theme.LocalMuseColors

@Composable
fun LoginScreen(viewModel: VaultViewModel) {
    val login by viewModel.login.collectAsStateWithLifecycle()
    val colors = LocalMuseColors.current
    var password by remember { mutableStateOf("") }
    var showScanner by remember { mutableStateOf(false) }
    val scrollState = rememberScrollState()
    // L-5：管理员密码只存在于本次组合的 remember 中（绝不 rememberSaveable/存 Bundle）；
    // 切后台、锁屏或离开登录页时立即清空，返回后不会预填可登录。
    OnAppStopped { password = "" }

    val submit: () -> Unit = {
        if (!login.busy && login.serverInput.isNotBlank() && password.isNotBlank()) {
            val submittedPassword = password
            // 立即清空输入框；主密码只作为本次请求的一次性参数，不进入 ViewModel 状态、不写盘
            password = ""
            viewModel.login(login.serverInput, submittedPassword)
        }
    }
    val startScan: () -> Unit = {
        if (!login.busy) showScanner = true
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(colors.background)
            .statusBarsPadding()
            .navigationBarsPadding()
            .imePadding(),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 6.dp),
            horizontalArrangement = Arrangement.End,
        ) {
            TextButton(onClick = startScan, enabled = !login.busy) {
                Icon(
                    imageVector = Icons.Outlined.QrCodeScanner,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp),
                )
                Spacer(Modifier.width(6.dp))
                Text("扫码登录")
            }
        }

        Box(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .verticalScroll(scrollState)
                .padding(horizontal = 22.dp),
            contentAlignment = Alignment.Center,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .widthIn(max = 430.dp)
                    .padding(vertical = 20.dp),
                horizontalAlignment = Alignment.Start,
            ) {
                BrandMark(size = 54.dp)
                Spacer(Modifier.height(14.dp))
                // 与品牌标记、标语及下方登录卡片共享同一左边缘；品牌严格两行且单行省略，不出现第三行。
                BrandTitle(
                    modifier = Modifier.fillMaxWidth(),
                    primaryStyle = MaterialTheme.typography.headlineMedium,
                    secondaryStyle = MaterialTheme.typography.titleMedium,
                )
                Spacer(Modifier.height(5.dp))
                Text(
                    text = "私人账号与 2FA，安全保存在你的 Worker",
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.textSecondary,
                    textAlign = TextAlign.Start,
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(22.dp))

                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(24.dp),
                    color = colors.card,
                    border = BorderStroke(1.dp, colors.border),
                    shadowElevation = 2.dp,
                ) {
                    Column(modifier = Modifier.padding(horizontal = 22.dp, vertical = 22.dp)) {
                        Text(
                            text = "登录",
                            style = MaterialTheme.typography.titleLarge,
                            color = colors.textPrimary,
                        )
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = "连接你自己的 Cloudflare Worker",
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.textSecondary,
                        )
                        Spacer(Modifier.height(18.dp))

                        MuseTextField(
                            value = login.serverInput,
                            onValueChange = viewModel::onServerInputChange,
                            label = "服务器地址",
                            placeholder = "your-worker.workers.dev",
                            enabled = !login.busy,
                            keyboardType = KeyboardType.Uri,
                            imeAction = ImeAction.Next,
                        )
                        Spacer(Modifier.height(6.dp))
                        Text(
                            text = "自动补全 https:// 并去掉末尾斜杠；仅支持公网 HTTPS 地址，http:// 明文、本机回环、内网与保留地址会被拦截",
                            style = MaterialTheme.typography.labelSmall,
                            color = colors.textSecondary,
                        )
                        Spacer(Modifier.height(14.dp))
                        MusePasswordField(
                            value = password,
                            onValueChange = { password = it },
                            label = "管理员密码",
                            placeholder = "ADMIN_PASSWORD",
                            enabled = !login.busy,
                            imeAction = ImeAction.Done,
                            onImeAction = submit,
                        )
                        Spacer(Modifier.height(6.dp))
                        Text(
                            text = "主密码仅用于本次换取双令牌，不会持久化保存在设备上",
                            style = MaterialTheme.typography.labelSmall,
                            color = colors.textSecondary,
                        )

                        if (login.error != null) {
                            Spacer(Modifier.height(14.dp))
                            NoticeBox(text = login.error.orEmpty())
                        }

                        if (login.hasStoredSession) {
                            Spacer(Modifier.height(8.dp))
                            TextButton(
                                onClick = viewModel::retryBootstrap,
                                enabled = !login.busy,
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text("使用已保存的凭证重试自动登录")
                            }
                        }

                        Spacer(Modifier.height(18.dp))
                        Button(
                            onClick = submit,
                            enabled = !login.busy && login.serverInput.isNotBlank() && password.isNotBlank(),
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(50.dp),
                            shape = RoundedCornerShape(13.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = colors.accent,
                                contentColor = colors.onAccent,
                                disabledContainerColor = colors.accent.copy(alpha = 0.35f),
                                disabledContentColor = colors.onAccent.copy(alpha = 0.75f),
                            ),
                        ) {
                            if (login.busy) {
                                CircularProgressIndicator(
                                    modifier = Modifier.size(18.dp),
                                    color = colors.onAccent,
                                    strokeWidth = 2.dp,
                                )
                                Spacer(Modifier.width(9.dp))
                                Text("正在登录…")
                            } else {
                                Text("登录", style = MaterialTheme.typography.labelLarge)
                            }
                        }

                        Spacer(Modifier.height(16.dp))
                        MuseDivider()
                        Spacer(Modifier.height(14.dp))
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                imageVector = Icons.Outlined.Lock,
                                contentDescription = null,
                                tint = colors.accent,
                                modifier = Modifier.size(15.dp),
                            )
                            Spacer(Modifier.width(8.dp))
                            Text(
                                text = "或者点击右上角「扫码登录」，扫描网页端安全设置中的绑定二维码",
                                style = MaterialTheme.typography.labelSmall,
                                color = colors.textSecondary,
                                lineHeight = 17.sp,
                            )
                        }
                    }
                }

                Spacer(Modifier.height(18.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = Icons.Outlined.Shield,
                        contentDescription = null,
                        tint = colors.textSecondary,
                        modifier = Modifier.size(14.dp),
                    )
                    Spacer(Modifier.width(6.dp))
                    Text(
                        text = "强制 HTTPS · 仅连接公网地址 · 令牌由 Keystore 加密保存 · 不记录敏感日志",
                        style = MaterialTheme.typography.labelSmall,
                        color = colors.textSecondary,
                        textAlign = TextAlign.Center,
                    )
                }
            }
        }
    }

    if (showScanner) {
        QrScannerDialog(
            title = "扫码登录",
            onDecoded = { raw ->
                showScanner = false
                viewModel.loginWithQr(raw)
            },
            onCancel = {
                showScanner = false
                viewModel.onQrScanError("本次扫码已取消")
            },
            onUnavailable = { message ->
                showScanner = false
                viewModel.onQrScanError(message)
            },
        )
    }

    // 扫码配对前的目标确认：展示规范化后的主机名与完整源站，用户手动确认前不兑换配对码、不改服务器地址。
    login.pairConfirmation?.let { confirmation ->
        AlertDialog(
            onDismissRequest = { if (!login.busy) viewModel.cancelQrLogin() },
            containerColor = colors.card,
            titleContentColor = colors.textPrimary,
            textContentColor = colors.textSecondary,
            title = {
                Text(
                    text = "确认绑定到该服务器？",
                    style = MaterialTheme.typography.titleLarge,
                )
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        text = "二维码要求把此设备绑定到下面的服务器。请仅在你本人刚刚通过网页端生成绑定二维码，并且完全认得该地址时继续。",
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.textSecondary,
                    )
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(14.dp),
                        color = colors.secondarySurface,
                        border = BorderStroke(1.dp, colors.border),
                    ) {
                        Column(
                            modifier = Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Text(
                                text = "目标主机",
                                style = MaterialTheme.typography.labelSmall,
                                color = colors.textSecondary,
                            )
                            Text(
                                text = confirmation.host,
                                style = MaterialTheme.typography.titleMedium,
                                color = colors.textPrimary,
                                fontWeight = FontWeight.SemiBold,
                            )
                            Text(
                                text = "完整地址",
                                style = MaterialTheme.typography.labelSmall,
                                color = colors.textSecondary,
                            )
                            Text(
                                text = confirmation.origin,
                                style = MaterialTheme.typography.bodySmall,
                                color = colors.textPrimary,
                            )
                        }
                    }
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(12.dp),
                        color = colors.accentSoft,
                        border = BorderStroke(1.dp, colors.accentBorder),
                    ) {
                        Text(
                            text = "确认后，本机会把绑定请求与登录凭证发送到上述服务器。如果这不是你的服务器，请立即取消；取消不会发起网络请求，也不会更改当前服务器地址。",
                            modifier = Modifier.padding(10.dp),
                            style = MaterialTheme.typography.labelSmall,
                            color = colors.accent,
                        )
                    }
                }
            },
            confirmButton = {
                TextButton(
                    enabled = !login.busy,
                    onClick = { viewModel.confirmQrLogin() },
                ) {
                    Text("确认并绑定", color = colors.accent, fontWeight = FontWeight.SemiBold)
                }
            },
            dismissButton = {
                TextButton(
                    enabled = !login.busy,
                    onClick = { viewModel.cancelQrLogin() },
                ) {
                    Text("取消", color = colors.textSecondary)
                }
            },
        )
    }
}
