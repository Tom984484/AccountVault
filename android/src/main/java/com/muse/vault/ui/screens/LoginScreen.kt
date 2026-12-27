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
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.muse.vault.ui.VaultViewModel
import com.muse.vault.ui.components.BrandMark
import com.muse.vault.ui.components.MuseDivider
import com.muse.vault.ui.components.MusePasswordField
import com.muse.vault.ui.components.MuseTextField
import com.muse.vault.ui.components.NoticeBox
import com.muse.vault.ui.theme.LocalMuseColors

@Composable
fun LoginScreen(viewModel: VaultViewModel) {
    val login by viewModel.login.collectAsStateWithLifecycle()
    val colors = LocalMuseColors.current
    var password by remember { mutableStateOf("") }
    var showScanner by remember { mutableStateOf(false) }
    val scrollState = rememberScrollState()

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
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                BrandMark(size = 54.dp)
                Spacer(Modifier.height(14.dp))
                Text(
                    text = "账号保险箱",
                    style = MaterialTheme.typography.headlineMedium,
                    color = colors.textPrimary,
                )
                Spacer(Modifier.height(5.dp))
                Text(
                    text = "私人账号与 2FA，安全保存在你的 Worker",
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.textSecondary,
                    textAlign = TextAlign.Center,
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
                            text = "自动补全 https:// 并去掉末尾斜杠；http:// 明文地址会被拦截",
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
                        text = "强制 HTTPS · 令牌由 Keystore 加密保存 · 不记录敏感日志",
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
}
