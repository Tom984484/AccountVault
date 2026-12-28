package com.muse.vault.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Check
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material.icons.outlined.Edit
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.muse.vault.ui.VaultViewModel
import com.muse.vault.ui.components.MuseDivider
import com.muse.vault.ui.components.MuseTextField
import com.muse.vault.ui.components.NoticeBox
import com.muse.vault.ui.components.SectionLabel
import com.muse.vault.ui.theme.LocalMuseColors
import kotlinx.coroutines.launch

private val PRESET_PLATFORMS = listOf(
    "Google", "GitHub", "X", "Discord", "TikTok",
    "PayPal", "OpenAI", "Apple", "Microsoft", "Telegram",
)

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun TagManagerSheet(viewModel: VaultViewModel, onDismiss: () -> Unit) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    val colors = LocalMuseColors.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val scope = rememberCoroutineScope()
    val readOnly = state.readOnly

    var newName by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var renamingTag by remember { mutableStateOf<String?>(null) }
    var renameValue by remember { mutableStateOf("") }
    var deletingTag by remember { mutableStateOf<String?>(null) }

    // 切入离线只读时立即退出重命名与删除确认状态。
    LaunchedEffect(readOnly) {
        if (readOnly) {
            renamingTag = null
            renameValue = ""
            deletingTag = null
        }
    }

    val addTag: (String) -> Unit = { raw ->
        val clean = raw.trim().take(32)
        when {
            readOnly -> error = "离线只读模式下不可修改标签；请先在「离线模式」关闭开关切回在线模式后再试"
            clean.isEmpty() -> error = "请输入标签名称"
            clean == "未分组" || clean == "全部账号" -> error = "不能使用系统保留分组名"
            state.tags.any { it.equals(clean, ignoreCase = true) } -> error = "该标签已存在"
            busy -> Unit
            else -> {
                error = null
                busy = true
                scope.launch {
                    val result = viewModel.createTag(clean)
                    busy = false
                    result.onSuccess {
                        if (raw == newName) newName = ""
                    }.onFailure { error = it.message ?: "创建标签失败" }
                }
            }
        }
    }
    val confirmRename: () -> Unit = {
        val old = renamingTag
        val clean = renameValue.trim().take(32)
        when {
            old == null || busy -> Unit
            readOnly -> error = "离线只读模式下不可修改标签；请先在「离线模式」关闭开关切回在线模式后再试"
            clean.isEmpty() -> error = "新标签名称不能为空"
            clean == "未分组" || clean == "全部账号" -> error = "不能使用系统保留分组名"
            clean.equals(old, ignoreCase = true) -> {
                renamingTag = null
                error = null
            }
            state.tags.any { !it.equals(old, ignoreCase = true) && it.equals(clean, ignoreCase = true) } -> {
                error = "该标签已存在"
            }
            else -> {
                error = null
                busy = true
                scope.launch {
                    val result = viewModel.renameTag(old, clean)
                    busy = false
                    result.onSuccess {
                        renamingTag = null
                        renameValue = ""
                    }.onFailure { error = it.message ?: "重命名标签失败" }
                }
            }
        }
    }

    ModalBottomSheet(
        onDismissRequest = { if (!busy) onDismiss() },
        sheetState = sheetState,
        containerColor = colors.card,
        contentColor = colors.textPrimary,
        tonalElevation = 0.dp,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .navigationBarsPadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp)
                .padding(bottom = 26.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("标签管理", style = MaterialTheme.typography.titleLarge, color = colors.textPrimary)
                    Text(
                        "新增、重命名或删除分组；删除标签不会删除账号",
                        style = MaterialTheme.typography.labelSmall,
                        color = colors.textSecondary,
                    )
                }
                IconButton(onClick = { if (!busy) onDismiss() }) {
                    Icon(Icons.Outlined.Close, contentDescription = "关闭标签管理", tint = colors.textSecondary)
                }
            }
            Spacer(Modifier.height(14.dp))
            MuseDivider()
            Spacer(Modifier.height(16.dp))

            if (readOnly) {
                NoticeBox(text = "离线只读模式：标签的新增、重命名与删除已禁用，请在「离线模式」关闭开关切回在线模式后再操作。", danger = false)
                Spacer(Modifier.height(12.dp))
            }
            if (error != null) {
                NoticeBox(text = error.orEmpty())
                Spacer(Modifier.height(12.dp))
            }

            SectionLabel("新增标签")
            Spacer(Modifier.height(8.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(modifier = Modifier.weight(1f)) {
                    MuseTextField(
                        value = newName,
                        onValueChange = { newName = it },
                        label = "标签名称",
                        placeholder = "例如：工作、社交",
                        enabled = !busy && !readOnly,
                    )
                }
                Spacer(Modifier.width(8.dp))
                Button(
                    onClick = { addTag(newName) },
                    enabled = !busy && !readOnly && newName.isNotBlank(),
                    shape = androidx.compose.foundation.shape.RoundedCornerShape(12.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = colors.accent,
                        contentColor = colors.onAccent,
                    ),
                    modifier = Modifier.height(52.dp),
                ) {
                    Text("添加")
                }
            }

            Spacer(Modifier.height(14.dp))
            SectionLabel("常用平台快捷添加")
            Spacer(Modifier.height(8.dp))
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                PRESET_PLATFORMS.forEach { platform ->
                    val exists = state.tags.any { it.equals(platform, ignoreCase = true) }
                    AssistChip(
                        onClick = { addTag(platform) },
                        label = { Text(platform) },
                        enabled = !busy && !readOnly && !exists,
                        leadingIcon = if (exists) {
                            {
                                Icon(
                                    Icons.Outlined.Check,
                                    contentDescription = null,
                                    modifier = Modifier.size(15.dp),
                                )
                            }
                        } else null,
                    )
                }
            }

            Spacer(Modifier.height(20.dp))
            SectionLabel("全部标签（${state.tags.size}）")
            Spacer(Modifier.height(8.dp))
            if (state.tags.isEmpty()) {
                Text(
                    text = "还没有自定义标签，可在上方添加或从常用平台快捷创建。",
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.textSecondary,
                )
            } else {
                state.tags.forEachIndexed { index, tag ->
                    val count = state.tagCounts
                        .firstOrNull { it.name.equals(tag, ignoreCase = true) }?.count ?: 0
                    if (index > 0) MuseDivider()
                    if (renamingTag.equals(tag, ignoreCase = true)) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Box(modifier = Modifier.weight(1f)) {
                                MuseTextField(
                                    value = renameValue,
                                    onValueChange = { renameValue = it },
                                    label = "新名称",
                                    enabled = !busy && !readOnly,
                                )
                            }
                            IconButton(onClick = confirmRename, enabled = !busy && !readOnly) {
                                Icon(Icons.Outlined.Check, contentDescription = "确认重命名", tint = colors.accent)
                            }
                            IconButton(
                                onClick = {
                                    renamingTag = null
                                    renameValue = ""
                                    error = null
                                },
                                enabled = !busy && !readOnly,
                            ) {
                                Icon(Icons.Outlined.Close, contentDescription = "取消重命名", tint = colors.textSecondary)
                            }
                        }
                    } else {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = tag,
                                    style = MaterialTheme.typography.titleMedium,
                                    color = colors.textPrimary,
                                )
                                Text(
                                    text = "$count 个账号",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = colors.textSecondary,
                                )
                            }
                            IconButton(
                                onClick = {
                                    error = null
                                    renamingTag = tag
                                    renameValue = tag
                                },
                                enabled = !busy && !readOnly,
                            ) {
                                Icon(
                                    Icons.Outlined.Edit,
                                    contentDescription = "重命名 $tag",
                                    tint = if (readOnly) colors.textSecondary.copy(alpha = 0.35f) else colors.textSecondary,
                                )
                            }
                            IconButton(
                                onClick = {
                                    error = null
                                    deletingTag = tag
                                },
                                enabled = !busy && !readOnly,
                            ) {
                                Icon(
                                    Icons.Outlined.Delete,
                                    contentDescription = "删除 $tag",
                                    tint = if (readOnly) colors.danger.copy(alpha = 0.35f) else colors.danger,
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    if (deletingTag != null) {
        AlertDialog(
            onDismissRequest = { deletingTag = null },
            containerColor = colors.card,
            titleContentColor = colors.textPrimary,
            textContentColor = colors.textSecondary,
            title = { Text("删除标签") },
            text = { Text("确定删除标签「$deletingTag」吗？账号本身不会被删除，只会解除与该标签的关联。") },
            confirmButton = {
                TextButton(
                    onClick = {
                        val target = deletingTag ?: return@TextButton
                        if (readOnly) {
                            deletingTag = null
                            error = "离线只读模式下不可修改标签；请先在「离线模式」关闭开关切回在线模式后再试"
                            return@TextButton
                        }
                        busy = true
                        error = null
                        scope.launch {
                            val result = viewModel.deleteTag(target)
                            busy = false
                            deletingTag = null
                            result.onFailure { error = it.message ?: "删除标签失败" }
                        }
                    },
                ) {
                    Text("删除", color = colors.danger)
                }
            },
            dismissButton = {
                TextButton(onClick = { deletingTag = null }) {
                    Text("取消", color = colors.textSecondary)
                }
            },
        )
    }
}
