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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.muse.vault.core.AccountMeta
import com.muse.vault.core.TotpDisplay
import com.muse.vault.ui.components.MuseAvatar
import com.muse.vault.ui.components.MuseTagPill
import com.muse.vault.ui.components.SectionLabel
import com.muse.vault.ui.components.TotpPill
import com.muse.vault.ui.components.TotpRing
import com.muse.vault.ui.theme.LocalMuseColors
import com.muse.vault.ui.theme.MonoNumeric

/**
 * 账号行/卡片的展示组件。
 * 只接收账号元数据与当前 TOTP 展示状态，点击与复制通过回调交给上层；
 * 不在本文件发起网络请求或读取明文。
 */
private fun displayTitle(account: AccountMeta): String =
    account.account.ifBlank { account.email }.ifBlank { "（无法读取的记录）" }

@Composable
fun AccountListRow(
    account: AccountMeta,
    totp: TotpDisplay?,
    onClick: () -> Unit,
    onCopyTotp: () -> Unit,
    onCopyPassword: () -> Unit,
) {
    val colors = LocalMuseColors.current
    Surface(
        onClick = onClick,
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        color = colors.card,
        contentColor = colors.textPrimary,
        border = BorderStroke(1.dp, colors.border),
    ) {
        Row(
            modifier = Modifier.padding(start = 12.dp, end = 6.dp, top = 11.dp, bottom = 11.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            MuseAvatar(label = displayTitle(account))
            Spacer(Modifier.width(11.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = displayTitle(account),
                    style = MaterialTheme.typography.titleMedium,
                    color = colors.textPrimary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Spacer(Modifier.height(4.dp))
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(5.dp),
                ) {
                    if (account.email.isNotBlank()) {
                        Text(
                            text = account.email,
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.textSecondary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f, fill = false),
                        )
                    }
                    account.tags.take(2).forEach { tag ->
                        MuseTagPill(text = tag)
                    }
                    if (account.tags.size > 2) {
                        Text(
                            text = "+${account.tags.size - 2}",
                            style = MaterialTheme.typography.labelSmall,
                            color = colors.textSecondary,
                        )
                    }
                }
            }
            if (account.hasTotp) {
                Spacer(Modifier.width(6.dp))
                TotpPill(
                    display = totp,
                    onClick = onCopyTotp,
                    modifier = Modifier,
                )
            }
            IconButton(
                onClick = onCopyPassword,
                modifier = Modifier.size(36.dp),
                enabled = account.hasPassword,
            ) {
                Icon(
                    imageVector = Icons.Outlined.ContentCopy,
                    contentDescription = "复制密码",
                    tint = if (account.hasPassword) colors.textSecondary else colors.border,
                    modifier = Modifier.size(18.dp),
                )
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AccountCard(
    account: AccountMeta,
    totp: TotpDisplay?,
    onClick: () -> Unit,
    onCopyTotp: () -> Unit,
    onCopyPassword: () -> Unit,
) {
    val colors = LocalMuseColors.current
    val warning = totp != null && totp.remainingSeconds <= 5
    Surface(
        onClick = onClick,
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        color = colors.card,
        contentColor = colors.textPrimary,
        border = BorderStroke(1.dp, colors.border),
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                MuseAvatar(label = displayTitle(account), size = 46.dp)
                Spacer(Modifier.width(12.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = displayTitle(account),
                        style = MaterialTheme.typography.titleLarge,
                        color = colors.textPrimary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Spacer(Modifier.height(2.dp))
                    Text(
                        text = account.email.ifBlank { "未填写邮箱" },
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.textSecondary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }

            Spacer(Modifier.height(14.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                SectionLabel("密码")
                Spacer(Modifier.width(12.dp))
                Text(
                    text = if (account.hasPassword) "••••••••••••" else "未保存密码",
                    style = if (account.hasPassword) {
                        MonoNumeric.copy(fontSize = 14.sp, letterSpacing = 1.2.sp)
                    } else {
                        MaterialTheme.typography.bodySmall
                    },
                    color = if (account.hasPassword) colors.textPrimary else colors.textSecondary,
                    modifier = Modifier.weight(1f),
                    maxLines = 1,
                )
                IconButton(
                    onClick = onCopyPassword,
                    modifier = Modifier.size(34.dp),
                    enabled = account.hasPassword,
                ) {
                    Icon(
                        imageVector = Icons.Outlined.ContentCopy,
                        contentDescription = "复制密码",
                        tint = if (account.hasPassword) colors.textSecondary else colors.border,
                        modifier = Modifier.size(18.dp),
                    )
                }
            }

            Spacer(Modifier.height(12.dp))
            if (account.hasTotp) {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(16.dp),
                    color = if (warning) colors.dangerSoft else colors.accentSoft,
                    border = BorderStroke(
                        1.dp,
                        if (warning) colors.danger.copy(alpha = 0.3f) else colors.accentBorder,
                    ),
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            SectionLabel("实时验证码")
                            Spacer(Modifier.height(3.dp))
                            Text(
                                text = totp?.code ?: "••••••",
                                style = MonoNumeric.copy(
                                    fontSize = 27.sp,
                                    fontWeight = FontWeight.Bold,
                                    letterSpacing = 3.sp,
                                ),
                                color = if (warning) colors.danger else colors.textPrimary,
                                maxLines = 1,
                            )
                        }
                        if (totp != null) {
                            TotpRing(
                                progress = totp.remainingSeconds.toFloat() / totp.period.toFloat(),
                                remainingSeconds = totp.remainingSeconds,
                                size = 36.dp,
                            )
                        }
                        Spacer(Modifier.width(4.dp))
                        IconButton(onClick = onCopyTotp, modifier = Modifier.size(36.dp)) {
                            Icon(
                                imageVector = Icons.Outlined.ContentCopy,
                                contentDescription = "复制验证码",
                                tint = if (warning) colors.danger else colors.accent,
                                modifier = Modifier.size(19.dp),
                            )
                        }
                    }
                }
            } else {
                Text(
                    text = "未启用 2FA",
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.textSecondary,
                )
            }

            Spacer(Modifier.height(12.dp))
            if (account.tags.isEmpty()) {
                MuseTagPill(text = "未分组")
            } else {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    account.tags.forEach { tag -> MuseTagPill(text = tag, highlighted = true) }
                }
            }
        }
    }
}
