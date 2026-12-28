package com.muse.vault.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Backup
import androidx.compose.material.icons.outlined.CloudDownload
import androidx.compose.material.icons.outlined.Folder
import androidx.compose.material.icons.outlined.Inbox
import androidx.compose.material.icons.outlined.Label
import androidx.compose.material.icons.outlined.Logout
import androidx.compose.material.icons.outlined.Palette
import androidx.compose.material.icons.outlined.QrCodeScanner
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.Dashboard
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalDrawerSheet
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.muse.vault.core.GroupFilter
import com.muse.vault.core.VaultUiState
import com.muse.vault.ui.components.BrandTitle
import com.muse.vault.ui.components.BrandMark
import com.muse.vault.ui.components.MuseDivider
import com.muse.vault.ui.components.SectionLabel
import com.muse.vault.ui.theme.LocalMuseColors

@Composable
fun VaultDrawerContent(
    state: VaultUiState,
    onSelectGroup: (GroupFilter) -> Unit,
    onOpenTags: () -> Unit,
    onOpenAppearance: () -> Unit,
    onOpenSecurity: () -> Unit,
    onOpenBackup: () -> Unit,
    onOpenOffline: () -> Unit,
    onScanWebLogin: () -> Unit,
    onLogout: () -> Unit,
    readOnly: Boolean = false,
) {
    val colors = LocalMuseColors.current
    ModalDrawerSheet(
        modifier = Modifier.width(316.dp),
        drawerContainerColor = colors.card,
        drawerContentColor = colors.textPrimary,
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .statusBarsPadding()
                .navigationBarsPadding(),
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp, vertical = 18.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                BrandMark(size = 42.dp)
                Spacer(Modifier.width(12.dp))
                // 品牌严格左对齐两行；设备名紧随其后、同一左边缘，窄屏两行均单行省略不折出第三行。
                Column(
                    modifier = Modifier.weight(1f),
                    horizontalAlignment = Alignment.Start,
                ) {
                    BrandTitle(
                        primaryStyle = MaterialTheme.typography.titleLarge,
                        secondaryStyle = MaterialTheme.typography.labelMedium,
                    )
                    Spacer(Modifier.height(2.dp))
                    Text(
                        text = state.currentDeviceName.ifBlank { "账号与 2FA" },
                        style = MaterialTheme.typography.labelSmall,
                        color = colors.textSecondary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(Modifier.height(4.dp))
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            modifier = Modifier
                                .size(6.dp)
                                .background(
                                    if (state.offlineMode) colors.warning else colors.accent,
                                    CircleShape,
                                ),
                        )
                        Spacer(Modifier.width(5.dp))
                        Text(
                            text = if (state.offlineMode) "离线模式 · 只读" else "在线模式",
                            style = MaterialTheme.typography.labelSmall,
                            color = if (state.offlineMode) colors.warning else colors.accent,
                            maxLines = 1,
                        )
                    }
                }
            }
            MuseDivider()

            LazyColumn(
                modifier = Modifier.weight(1f),
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
            ) {
                item {
                    DrawerGroupRow(
                        icon = Icons.Outlined.Dashboard,
                        label = "账号总览",
                        count = state.summaryTotal,
                        selected = state.group is GroupFilter.Overview,
                        onClick = { onSelectGroup(GroupFilter.Overview) },
                    )
                }
                item {
                    DrawerGroupRow(
                        icon = Icons.Outlined.Folder,
                        label = "全部账号",
                        count = state.summaryTotal,
                        selected = state.group is GroupFilter.All,
                        onClick = { onSelectGroup(GroupFilter.All) },
                    )
                }
                item {
                    DrawerGroupRow(
                        icon = Icons.Outlined.Inbox,
                        label = "未分组",
                        count = state.summaryUntagged,
                        selected = state.group is GroupFilter.Untagged,
                        onClick = { onSelectGroup(GroupFilter.Untagged) },
                    )
                }
                if (state.tags.isNotEmpty()) {
                    item {
                        SectionLabel(
                            text = "标签",
                            modifier = Modifier.padding(start = 12.dp, top = 16.dp, bottom = 6.dp),
                        )
                    }
                }
                items(state.tags, key = { it.lowercase() }) { tag ->
                    DrawerGroupRow(
                        icon = Icons.Outlined.Label,
                        label = tag,
                        count = state.tagCounts.firstOrNull { it.name.equals(tag, ignoreCase = true) }?.count ?: 0,
                        selected = (state.group as? GroupFilter.Tag)?.name?.equals(tag, ignoreCase = true) == true,
                        onClick = { onSelectGroup(GroupFilter.Tag(tag)) },
                    )
                }
            }

            MuseDivider()
            Column(modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp)) {
                DrawerActionRow(
                    icon = Icons.Outlined.Label,
                    label = "标签管理",
                    onClick = onOpenTags,
                    badge = if (readOnly) "只读" else null,
                )
                DrawerActionRow(
                    icon = Icons.Outlined.Palette,
                    label = "外观切换",
                    onClick = onOpenAppearance,
                )
                DrawerActionRow(
                    icon = Icons.Outlined.Settings,
                    label = "安全设置",
                    onClick = onOpenSecurity,
                )
                DrawerActionRow(
                    icon = Icons.Outlined.QrCodeScanner,
                    label = "扫一扫登录网页",
                    onClick = onScanWebLogin,
                    enabled = !readOnly,
                    badge = if (readOnly) "离线不可用" else null,
                )
                DrawerActionRow(
                    icon = Icons.Outlined.Backup,
                    label = "加密备份与恢复",
                    onClick = onOpenBackup,
                    enabled = !readOnly,
                    badge = if (readOnly) "离线不可用" else null,
                )
                DrawerActionRow(
                    icon = Icons.Outlined.CloudDownload,
                    label = "离线模式",
                    onClick = onOpenOffline,
                    badge = if (state.offlineMode) "已开启" else "在线",
                )
                Spacer(Modifier.height(2.dp))
                DrawerActionRow(
                    icon = Icons.Outlined.Logout,
                    label = "退出当前设备",
                    onClick = onLogout,
                    tint = colors.danger,
                )
            }
        }
    }
}

@Composable
private fun DrawerGroupRow(
    icon: ImageVector,
    label: String,
    count: Int,
    selected: Boolean,
    onClick: () -> Unit,
) {
    val colors = LocalMuseColors.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(if (selected) colors.accentSoft else androidx.compose.ui.graphics.Color.Transparent)
            .clickable(onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = if (selected) colors.accent else colors.textSecondary,
            modifier = Modifier.size(19.dp),
        )
        Spacer(Modifier.width(11.dp))
        Text(
            text = label,
            modifier = Modifier.weight(1f),
            style = MaterialTheme.typography.bodyMedium,
            color = if (selected) colors.accent else colors.textPrimary,
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
            maxLines = 1,
        )
        Text(
            text = count.toString(),
            style = MaterialTheme.typography.labelMedium,
            color = if (selected) colors.accent else colors.textSecondary,
        )
    }
}

@Composable
private fun DrawerActionRow(
    icon: ImageVector,
    label: String,
    onClick: () -> Unit,
    tint: androidx.compose.ui.graphics.Color? = null,
    enabled: Boolean = true,
    badge: String? = null,
) {
    val colors = LocalMuseColors.current
    val foreground = (tint ?: colors.textPrimary).let { if (enabled) it else it.copy(alpha = 0.42f) }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(11.dp))
            .clickable(enabled = enabled, onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = (tint ?: colors.textSecondary).let { if (enabled) it else it.copy(alpha = 0.42f) },
            modifier = Modifier.size(19.dp),
        )
        Spacer(Modifier.width(11.dp))
        Text(
            text = label,
            modifier = Modifier.weight(1f),
            style = MaterialTheme.typography.bodyMedium,
            color = foreground,
        )
        if (badge != null) {
            Spacer(Modifier.width(6.dp))
            Text(
                text = badge,
                style = MaterialTheme.typography.labelSmall,
                color = if (stateBadgeAccent(badge)) colors.accent else colors.textSecondary,
                maxLines = 1,
            )
        }
    }
}

private fun stateBadgeAccent(badge: String): Boolean = badge == "已开启" || badge == "离线只读"
