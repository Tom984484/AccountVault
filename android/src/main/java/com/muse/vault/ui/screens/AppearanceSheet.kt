package com.muse.vault.ui.screens

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.RadioButton
import androidx.compose.material3.RadioButtonDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.muse.vault.core.AppTheme
import com.muse.vault.ui.VaultViewModel
import com.muse.vault.ui.components.MuseDivider
import com.muse.vault.ui.theme.LocalMuseColors

/**
 * 外观底部抽屉：在跟随系统 / 浅色 / 深色之间切换，选择后立即写入 SecureStore。
 *
 * @param viewModel 提供 settings 并接收 setTheme
 * @param onDismiss 关闭抽屉
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AppearanceSheet(viewModel: VaultViewModel, onDismiss: () -> Unit) {
    val settings by viewModel.settings.collectAsStateWithLifecycle()
    val colors = LocalMuseColors.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)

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
                .padding(horizontal = 20.dp)
                .padding(bottom = 26.dp),
        ) {
            Text("外观切换", style = MaterialTheme.typography.titleLarge, color = colors.textPrimary)
            Spacer(Modifier.height(4.dp))
            Text(
                "配色与网页版保持一致，密码和验证码始终使用等宽数字",
                style = MaterialTheme.typography.labelSmall,
                color = colors.textSecondary,
            )
            Spacer(Modifier.height(14.dp))
            MuseDivider()
            Spacer(Modifier.height(8.dp))
            AppTheme.entries.forEach { option ->
                val selected = settings.theme == option
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { viewModel.setTheme(option) }
                        .padding(vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    RadioButton(
                        selected = selected,
                        onClick = null,
                        colors = RadioButtonDefaults.colors(
                            selectedColor = colors.accent,
                            unselectedColor = colors.textSecondary,
                        ),
                    )
                    Column(modifier = Modifier.weight(1f)) {
                        Text(option.label, style = MaterialTheme.typography.titleMedium, color = colors.textPrimary)
                        Text(
                            text = when (option) {
                                AppTheme.System -> "跟随手机的深色模式设置自动切换"
                                AppTheme.Light -> "暖白背景，适合白天使用"
                                AppTheme.Dark -> "低亮度深色背景，适合夜间使用"
                            },
                            style = MaterialTheme.typography.labelSmall,
                            color = colors.textSecondary,
                        )
                    }
                }
            }
            Spacer(Modifier.height(16.dp))
            Button(
                onClick = onDismiss,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp),
                shape = RoundedCornerShape(13.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = colors.accent,
                    contentColor = colors.onAccent,
                ),
            ) {
                Text("完成")
            }
        }
    }
}
