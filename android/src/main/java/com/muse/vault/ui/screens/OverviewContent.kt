package com.muse.vault.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.ArrowForward
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.Folder
import androidx.compose.material.icons.outlined.Inbox
import androidx.compose.material.icons.outlined.Label
import androidx.compose.material.icons.outlined.Dashboard
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.muse.vault.core.AccountMeta
import com.muse.vault.core.GroupFilter
import com.muse.vault.core.VaultUiState
import com.muse.vault.ui.theme.LocalMuseColors
import com.muse.vault.ui.theme.MonoNumeric
import kotlin.math.roundToInt

/**
 * 账号总览：登录后的默认落地页。
 * 只展示聚合状态、分组分布与最近 6 条账号，不会把全部账号一次性甩到屏幕上。
 */
@Composable
fun OverviewContent(
    state: VaultUiState,
    readOnly: Boolean = false,
    onAddAccount: () -> Unit,
    onOpenTags: () -> Unit,
    onSelectGroup: (GroupFilter) -> Unit,
    onOpenAccount: (AccountMeta) -> Unit,
    onViewAll: () -> Unit,
) {
    val colors = LocalMuseColors.current
    val total = state.summaryTotal
    val withTotp = state.summaryWithTotp
    val untagged = state.summaryUntagged
    val totpRatio = if (total > 0) withTotp.toFloat() / total.toFloat() else 0f
    val totpPercent = (totpRatio * 100f).roundToInt()
    val recent = state.accounts.take(6)
    val distribution = state.tags
        .map { tag -> tag to (state.tagCounts.firstOrNull { it.name.equals(tag, ignoreCase = true) }?.count ?: 0) }
        .sortedByDescending { it.second }
        .take(6)

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 108.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item(key = "hero") {
            OverviewHeroCard(
                total = total,
                withTotp = withTotp,
                totpRatio = totpRatio,
                totpPercent = totpPercent,
                readOnly = readOnly,
                onAddAccount = onAddAccount,
                onOpenTags = onOpenTags,
            )
        }

        item(key = "stats") {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    OverviewStatCard(
                        label = "全部账号",
                        value = total,
                        icon = Icons.Outlined.Folder,
                        modifier = Modifier.weight(1f),
                        onClick = onViewAll,
                    )
                    OverviewStatCard(
                        label = "标签分组",
                        value = state.tags.size,
                        icon = Icons.Outlined.Dashboard,
                        modifier = Modifier.weight(1f),
                        onClick = onOpenTags,
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    OverviewStatCard(
                        label = "已启用 2FA",
                        value = withTotp,
                        icon = Icons.Outlined.CheckCircle,
                        valueColor = colors.accent,
                        modifier = Modifier.weight(1f),
                        onClick = onViewAll,
                    )
                    OverviewStatCard(
                        label = "未分组",
                        value = untagged,
                        icon = Icons.Outlined.Inbox,
                        valueColor = if (untagged > 0) colors.warning else colors.textSecondary,
                        modifier = Modifier.weight(1f),
                        onClick = { onSelectGroup(GroupFilter.Untagged) },
                    )
                }
            }
        }

        item(key = "distribution") {
            OverviewCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text(
                        text = "分组账号分布",
                        style = MaterialTheme.typography.titleMedium,
                        color = colors.textPrimary,
                    )
                    Text(
                        text = "未分组 $untagged",
                        style = MaterialTheme.typography.labelSmall,
                        color = colors.textSecondary,
                    )
                }
                Spacer(Modifier.height(14.dp))
                if (distribution.isEmpty() && untagged == 0) {
                    Text(
                        text = if (readOnly) {
                            "当前离线快照中没有标签分组；请先在「离线模式」关闭开关切回在线模式后再管理标签。"
                        } else {
                            "还没有标签分组。点右上角进入标签管理，或在新增账号时直接输入新标签。"
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.textSecondary,
                    )
                } else {
                    val maxCount = (distribution.maxOfOrNull { it.second } ?: 0).coerceAtLeast(1)
                    distribution.forEachIndexed { index, (tag, count) ->
                        OverviewDistributionRow(
                            label = tag,
                            count = count,
                            fraction = count.toFloat() / maxCount.toFloat(),
                            tint = if (index % 2 == 0) colors.accent else colors.warning,
                            onClick = { onSelectGroup(GroupFilter.Tag(tag)) },
                        )
                        if (index < distribution.lastIndex || untagged > 0) {
                            Spacer(Modifier.height(12.dp))
                        }
                    }
                    if (untagged > 0) {
                        OverviewDistributionRow(
                            label = "未分组",
                            count = untagged,
                            fraction = untagged.toFloat() / maxCount.toFloat(),
                            tint = colors.textSecondary,
                            onClick = { onSelectGroup(GroupFilter.Untagged) },
                        )
                    }
                    if (state.tags.size > 6) {
                        Spacer(Modifier.height(10.dp))
                        TextButton(onClick = onOpenTags, contentPadding = PaddingValues(0.dp)) {
                            Text(
                                text = "还有 ${state.tags.size - 6} 个标签，进入标签管理",
                                style = MaterialTheme.typography.labelSmall,
                                color = colors.accent,
                            )
                        }
                    }
                }
            }
        }

        item(key = "quick-head") {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(
                    text = "快速进入账号",
                    style = MaterialTheme.typography.titleMedium,
                    color = colors.textPrimary,
                )
                TextButton(onClick = onViewAll, contentPadding = PaddingValues(horizontal = 4.dp)) {
                    Text(
                        text = "查看全部",
                        style = MaterialTheme.typography.labelMedium,
                        color = colors.accent,
                    )
                }
            }
        }

        if (recent.isEmpty()) {
            item(key = "quick-empty") {
                OverviewCard {
                    Text(
                        text = "添加账号后，这里会展示最近更新的记录，方便快速进入。",
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.textSecondary,
                    )
                }
            }
        } else {
            item(key = "quick-cards") {
                LazyRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    items(recent, key = { it.id }) { account ->
                        OverviewQuickAccountCard(
                            account = account,
                            modifier = Modifier.width(214.dp),
                            onClick = { onOpenAccount(account) },
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun OverviewCard(
    modifier: Modifier = Modifier,
    content: @Composable () -> Unit,
) {
    val colors = LocalMuseColors.current
    Box(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(20.dp))
            .background(colors.card)
            .border(1.dp, colors.border, RoundedCornerShape(20.dp))
            .padding(16.dp),
    ) {
        Column { content() }
    }
}

@Composable
private fun OverviewHeroCard(
    total: Int,
    withTotp: Int,
    totpRatio: Float,
    totpPercent: Int,
    readOnly: Boolean = false,
    onAddAccount: () -> Unit,
    onOpenTags: () -> Unit,
) {
    val colors = LocalMuseColors.current
    val shape = RoundedCornerShape(22.dp)
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(shape)
            .background(
                Brush.linearGradient(
                    listOf(colors.accentSoft, colors.card),
                )
            )
            .border(1.dp, colors.accentBorder, shape)
            .padding(18.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier.size(76.dp),
                contentAlignment = Alignment.Center,
            ) {
                Canvas(modifier = Modifier.size(76.dp)) {
                    val stroke = 7.dp.toPx()
                    val inset = stroke / 2f
                    val arcSize = Size(size.width - stroke, size.height - stroke)
                    drawArc(
                        color = colors.border,
                        startAngle = -90f,
                        sweepAngle = 360f,
                        useCenter = false,
                        topLeft = Offset(inset, inset),
                        size = arcSize,
                        style = Stroke(width = stroke, cap = StrokeCap.Round),
                    )
                    if (total > 0 && totpRatio > 0f) {
                        drawArc(
                            color = colors.accent,
                            startAngle = -90f,
                            sweepAngle = 360f * totpRatio.coerceIn(0f, 1f),
                            useCenter = false,
                            topLeft = Offset(inset, inset),
                            size = arcSize,
                            style = Stroke(width = stroke, cap = StrokeCap.Round),
                        )
                    }
                }
                Text(
                    text = if (total == 0) "—" else "$totpPercent%",
                    style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
                    color = colors.accent,
                )
            }
            Spacer(Modifier.width(15.dp))
            Column(modifier = Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        modifier = Modifier
                            .size(7.dp)
                            .background(if (readOnly) colors.warning else colors.accent, CircleShape),
                    )
                    Spacer(Modifier.width(6.dp))
                    Text(
                        text = if (readOnly) "离线模式 · 只读" else "在线模式",
                        style = MaterialTheme.typography.labelSmall,
                        color = if (readOnly) colors.warning else colors.textSecondary,
                    )
                }
                Spacer(Modifier.height(4.dp))
                Text(
                    text = when {
                        readOnly && total == 0 -> "离线快照暂无账号"
                        readOnly -> "离线快照只读浏览"
                        total == 0 -> "还没有账号，先添加第一条记录"
                        withTotp == total -> "全部账号已开启 2FA"
                        else -> "${(total - withTotp).coerceAtLeast(0)} 个账号未开启 2FA"
                    },
                    style = MaterialTheme.typography.titleLarge,
                    color = colors.textPrimary,
                )
                Spacer(Modifier.height(5.dp))
                Text(
                    text = when {
                        readOnly && total == 0 -> "当前仅读取本地快照；如需新增账号，请在「离线模式」关闭开关切回在线"
                        readOnly -> "仅读取本地快照 · $withTotp / $total 个账号已启用本机 2FA"
                        total == 0 -> "新增账号时可顺手创建标签，数据只加密保存在你的 Worker"
                        else -> "$withTotp / $total 个账号已启用实时 2FA"
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.textSecondary,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
        Spacer(Modifier.height(17.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Button(
                onClick = onAddAccount,
                enabled = !readOnly,
                modifier = Modifier
                    .weight(1f)
                    .height(44.dp),
                shape = RoundedCornerShape(12.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = colors.accent,
                    contentColor = colors.onAccent,
                    disabledContainerColor = colors.accent.copy(alpha = 0.35f),
                    disabledContentColor = colors.onAccent.copy(alpha = 0.7f),
                ),
                contentPadding = PaddingValues(horizontal = 10.dp),
            ) {
                Icon(Icons.Outlined.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(5.dp))
                Text("新增账号", maxLines = 1)
            }
            OutlinedButton(
                onClick = onOpenTags,
                modifier = Modifier
                    .weight(1f)
                    .height(44.dp),
                shape = RoundedCornerShape(12.dp),
                border = BorderStroke(1.dp, colors.border),
                colors = ButtonDefaults.outlinedButtonColors(contentColor = colors.textPrimary),
                contentPadding = PaddingValues(horizontal = 10.dp),
            ) {
                Icon(Icons.Outlined.Label, contentDescription = null, modifier = Modifier.size(17.dp))
                Spacer(Modifier.width(5.dp))
                Text(if (readOnly) "查看标签" else "标签管理", maxLines = 1)
            }
        }
    }
}

@Composable
private fun OverviewStatCard(
    label: String,
    value: Int,
    icon: ImageVector,
    modifier: Modifier = Modifier,
    valueColor: Color? = null,
    onClick: () -> Unit,
) {
    val colors = LocalMuseColors.current
    val shape = RoundedCornerShape(20.dp)
    Box(
        modifier = modifier
            .height(118.dp)
            .clip(shape)
            .background(colors.card)
            .border(1.dp, colors.border, shape)
            .clickable(onClick = onClick)
            .padding(15.dp),
    ) {
        Column(modifier = Modifier.fillMaxSize()) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = label,
                    style = MaterialTheme.typography.labelMedium,
                    color = colors.textSecondary,
                )
                Box(
                    modifier = Modifier
                        .size(32.dp)
                        .clip(RoundedCornerShape(9.dp))
                        .background(colors.accentSoft),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        imageVector = icon,
                        contentDescription = null,
                        tint = valueColor ?: colors.accent,
                        modifier = Modifier.size(17.dp),
                    )
                }
            }
            Spacer(Modifier.weight(1f))
            Text(
                text = value.toString(),
                style = MaterialTheme.typography.headlineMedium.copy(
                    fontFamily = MonoNumeric.fontFamily,
                    fontFeatureSettings = MonoNumeric.fontFeatureSettings,
                    fontSize = 30.sp,
                    fontWeight = FontWeight.SemiBold,
                ),
                color = valueColor ?: colors.accent,
                maxLines = 1,
            )
        }
    }
}

@Composable
private fun OverviewDistributionRow(
    label: String,
    count: Int,
    fraction: Float,
    tint: Color,
    onClick: () -> Unit,
) {
    val colors = LocalMuseColors.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(8.dp))
            .clickable(onClick = onClick)
            .padding(vertical = 2.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            modifier = Modifier
                .size(8.dp)
                .background(tint, CircleShape),
        )
        Spacer(Modifier.width(10.dp))
        Text(
            text = label,
            modifier = Modifier.width(92.dp),
            style = MaterialTheme.typography.bodySmall,
            color = colors.textSecondary,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
        Box(
            modifier = Modifier
                .weight(1f)
                .height(5.dp)
                .clip(RoundedCornerShape(999.dp))
                .background(colors.border),
        ) {
            Box(
                modifier = Modifier
                    .fillMaxWidth(fraction.coerceIn(0.04f, 1f))
                    .height(5.dp)
                    .clip(RoundedCornerShape(999.dp))
                    .background(tint),
            )
        }
        Spacer(Modifier.width(10.dp))
        Text(
            text = count.toString(),
            style = MonoNumeric.copy(fontSize = 12.sp, fontWeight = FontWeight.Medium),
            color = colors.textSecondary,
        )
    }
}

@Composable
private fun OverviewQuickAccountCard(
    account: AccountMeta,
    modifier: Modifier = Modifier,
    onClick: () -> Unit,
) {
    val colors = LocalMuseColors.current
    val shape = RoundedCornerShape(18.dp)
    Column(
        modifier = modifier
            .clip(shape)
            .background(colors.secondarySurface)
            .border(1.dp, colors.border, shape)
            .clickable(onClick = onClick)
            .padding(13.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            OverviewPill(
                text = account.tags.firstOrNull() ?: "未分组",
                tint = colors.textSecondary,
                background = colors.card,
                modifier = Modifier.weight(1f, fill = false),
            )
            Spacer(Modifier.width(6.dp))
            OverviewPill(
                text = if (account.hasTotp) "2FA 正常" else "未启用 2FA",
                tint = if (account.hasTotp) colors.accent else colors.textSecondary,
                background = if (account.hasTotp) colors.accentSoft else colors.card,
            )
        }
        Spacer(Modifier.height(11.dp))
        Text(
            text = account.account.ifBlank { account.email }.ifBlank { "未命名账号" },
            style = MaterialTheme.typography.titleSmall,
            color = colors.textPrimary,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
        Spacer(Modifier.height(3.dp))
        Text(
            text = account.email.ifBlank { "未填写邮箱" },
            style = MaterialTheme.typography.labelSmall,
            color = colors.textSecondary,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
        Spacer(Modifier.height(10.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = if (account.email.isNotBlank()) "邮箱账号" else "平台账号",
                style = MaterialTheme.typography.labelSmall,
                color = colors.textSecondary,
            )
            Icon(
                imageVector = Icons.Outlined.ArrowForward,
                contentDescription = "查看详情",
                tint = colors.accent,
                modifier = Modifier.size(17.dp),
            )
        }
    }
}

@Composable
private fun OverviewPill(
    text: String,
    tint: Color,
    background: Color,
    modifier: Modifier = Modifier,
) {
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(999.dp))
            .background(background)
            .border(1.dp, tint.copy(alpha = 0.35f), RoundedCornerShape(999.dp))
            .padding(horizontal = 8.dp, vertical = 3.dp),
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelSmall.copy(fontSize = 10.5.sp),
            color = tint,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}
