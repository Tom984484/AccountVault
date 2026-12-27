package com.muse.vault.ui.components

import androidx.compose.foundation.layout.Column
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import com.muse.vault.core.BrandCopy
import com.muse.vault.ui.theme.LocalMuseColors

/**
 * 统一品牌标题：严格左对齐两行，主标题「账号保险箱」+ 副标题「AccountVault」。
 * - 两行都 maxLines=1、softWrap=false、Ellipsis：窄屏/大字号也不会折出第三行；
 * - 与设备名或下方信息共享同一左边缘（调用方把 BrandTitle 后的信息放进同一 Column 或同宽容器）；
 * - semantics 合并为完整描述「账号保险箱 AccountVault」，保留可访问性语义。
 */
@Composable
fun BrandTitle(
    modifier: Modifier = Modifier,
    primaryStyle: TextStyle = MaterialTheme.typography.titleLarge,
    secondaryStyle: TextStyle = MaterialTheme.typography.labelMedium,
    primaryColor: Color = LocalMuseColors.current.textPrimary,
    secondaryColor: Color = LocalMuseColors.current.textSecondary,
    emphasizeSubtitle: Boolean = true,
) {
    Column(
        modifier = modifier.semantics(mergeDescendants = true) { contentDescription = BrandCopy.ACCESSIBILITY },
        horizontalAlignment = Alignment.Start,
    ) {
        Text(
            text = BrandCopy.TITLE,
            style = primaryStyle,
            color = primaryColor,
            fontWeight = FontWeight.Bold,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis,
        )
        Text(
            text = BrandCopy.SUBTITLE,
            style = secondaryStyle,
            color = secondaryColor,
            fontWeight = if (emphasizeSubtitle) FontWeight.SemiBold else FontWeight.Normal,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis,
        )
    }
}
