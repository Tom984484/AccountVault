package com.muse.vault.ui.screens

import android.content.Context
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.FileOpen
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.muse.vault.core.BoundedTextResult
import com.muse.vault.core.MAX_SENSITIVE_TEXT_BYTES
import com.muse.vault.core.fileDateStamp
import com.muse.vault.core.readBoundedUtf8Text
import com.muse.vault.ui.VaultViewModel
import com.muse.vault.ui.components.MuseDivider
import com.muse.vault.ui.components.MusePasswordField
import com.muse.vault.ui.components.NoticeBox
import com.muse.vault.ui.components.OnAppStopped
import com.muse.vault.ui.components.OneShotPayload
import com.muse.vault.ui.components.SectionLabel
import com.muse.vault.ui.theme.LocalMuseColors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * 加密 JSON 备份底部抽屉：导出前验证管理员密码并把结果写入用户选择的文件；
 * 导入时读取备份文件、再次验证密码，并选择冲突策略（skip / merge-new / overwrite）。
 * 密码只在输入框与本次请求间传递，不写入持久化状态。
 */
private const val CONFLICT_SKIP = "skip"
private const val CONFLICT_MERGE_NEW = "merge-new"
private const val CONFLICT_OVERWRITE = "overwrite"

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun BackupSheet(viewModel: VaultViewModel, onDismiss: () -> Unit) {
    val colors = LocalMuseColors.current
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)

    var exportPassword by remember { mutableStateOf("") }
    var exporting by remember { mutableStateOf(false) }
    var exportedJson by remember { mutableStateOf<String?>(null) }
    var exportError by remember { mutableStateOf<String?>(null) }
    var exportNotice by remember { mutableStateOf<String?>(null) }

    var importPassword by remember { mutableStateOf("") }
    var importing by remember { mutableStateOf(false) }
    var importJson by remember { mutableStateOf<String?>(null) }
    var importFileName by remember { mutableStateOf("") }
    var conflictMode by remember { mutableStateOf(CONFLICT_SKIP) }
    var importError by remember { mutableStateOf<String?>(null) }
    var importNotice by remember { mutableStateOf<String?>(null) }

    // 每次进入后台推进一代：在途请求或文件读取返回时若代数已变，不再把敏感内容写回界面状态。
    var sensitiveEpoch by remember { mutableStateOf(0) }
    // 仅一次系统“另存为”往返期间保管待写备份 JSON；界面 remember 状态在 ON_STOP 时照常清空。
    val pendingExportJson = remember { OneShotPayload<String>() }

    fun clearSensitiveState() {
        sensitiveEpoch += 1
        exportPassword = ""
        exportedJson = null
        exportError = null
        exportNotice = null
        importPassword = ""
        importJson = null
        importFileName = ""
        importError = null
        importNotice = null
    }

    OnAppStopped { clearSensitiveState() }
    DisposableEffect(Unit) {
        onDispose { pendingExportJson.clear() }
    }

    val exportFileLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/json"),
    ) { uri: Uri? ->
        val json = pendingExportJson.take()
        if (uri != null && json != null) {
            val epochAtStart = sensitiveEpoch
            scope.launch {
                val saved = writeTextFile(context, uri, json)
                if (epochAtStart != sensitiveEpoch) return@launch
                exportNotice = if (saved) "加密备份已保存到所选文件" else null
                exportError = if (saved) null else "写入备份文件失败，请重试或改用复制"
            }
        }
    }
    val importFileLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri: Uri? ->
        if (uri != null) {
            scope.launch {
                val epochAtStart = sensitiveEpoch
                importError = null
                importNotice = null
                val loaded = readBoundedUtf8Text(context, uri)
                if (epochAtStart != sensitiveEpoch) return@launch
                when (loaded) {
                    is BoundedTextResult.Loaded -> {
                        importJson = loaded.text
                        importFileName = displayName(context, uri) ?: "已选择的备份文件"
                    }
                    BoundedTextResult.TooLarge -> {
                        importJson = null
                        importFileName = ""
                        importError = "备份文件过大，最大允许 2 MiB（$MAX_SENSITIVE_TEXT_BYTES 字节）的加密备份"
                    }
                    BoundedTextResult.Unreadable -> {
                        importJson = null
                        importFileName = ""
                        importError = "读取备份文件失败，请确认文件可访问"
                    }
                }
            }
        }
    }

    ModalBottomSheet(
        onDismissRequest = { if (!exporting && !importing) onDismiss() },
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
                    Text("加密备份与恢复", style = MaterialTheme.typography.titleLarge, color = colors.textPrimary)
                    Text(
                        "AES-256-GCM + 完整性签名；恢复优先用当前 ENCRYPTION_KEY，轮换期可用 ENCRYPTION_KEY_OLD 解密旧备份，恢复后以当前主密钥重新加密保存",
                        style = MaterialTheme.typography.labelSmall,
                        color = colors.textSecondary,
                    )
                }
                IconButton(onClick = { if (!exporting && !importing) onDismiss() }) {
                    Icon(Icons.Outlined.Close, contentDescription = "关闭备份与恢复", tint = colors.textSecondary)
                }
            }
            Spacer(Modifier.height(14.dp))
            MuseDivider()
            Spacer(Modifier.height(16.dp))

            SectionLabel("导出加密备份")
            Spacer(Modifier.height(4.dp))
            Text(
                "导出前需要再次验证管理员密码。生成的 JSON 已加密，可安全保存到文件或剪贴板。",
                style = MaterialTheme.typography.labelSmall,
                color = colors.textSecondary,
            )
            Spacer(Modifier.height(10.dp))
            if (exportError != null) {
                NoticeBox(text = exportError.orEmpty())
                Spacer(Modifier.height(10.dp))
            }
            if (exportNotice != null) {
                NoticeBox(text = exportNotice.orEmpty(), danger = false)
                Spacer(Modifier.height(10.dp))
            }
            MusePasswordField(
                value = exportPassword,
                onValueChange = { exportPassword = it },
                label = "管理员密码",
                placeholder = "验证身份后生成备份",
                enabled = !exporting && exportedJson == null,
            )
            Spacer(Modifier.height(10.dp))
            if (exportedJson == null) {
                Button(
                    onClick = {
                        if (exportPassword.isBlank()) {
                            exportError = "请先输入管理员密码"
                        } else {
                            exportError = null
                            exportNotice = null
                            exporting = true
                            val epochAtStart = sensitiveEpoch
                            val password = exportPassword
                            scope.launch {
                                val result = viewModel.exportBackup(password)
                                exporting = false
                                if (epochAtStart != sensitiveEpoch) return@launch
                                result.onSuccess { json ->
                                    exportedJson = json
                                    exportPassword = ""
                                    exportNotice = "已生成加密备份（${json.toByteArray(Charsets.UTF_8).size} 字节），可保存为文件或复制"
                                }.onFailure { exportError = it.message ?: "导出备份失败" }
                            }
                        }
                    },
                    enabled = !exporting && exportPassword.isNotBlank(),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp),
                    shape = RoundedCornerShape(13.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = colors.accent,
                        contentColor = colors.onAccent,
                    ),
                ) {
                    if (exporting) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(17.dp),
                            color = colors.onAccent,
                            strokeWidth = 2.dp,
                        )
                        Spacer(Modifier.width(8.dp))
                        Text("正在加密导出…")
                    } else {
                        Text("生成加密备份")
                    }
                }
            } else {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Button(
                        onClick = {
                            exportedJson?.let { json ->
                                pendingExportJson.put(json)
                                exportFileLauncher.launch("vault-backup-${fileDateStamp()}.json")
                            }
                        },
                        modifier = Modifier
                            .weight(1f)
                            .height(46.dp),
                        shape = RoundedCornerShape(13.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = colors.accent,
                            contentColor = colors.onAccent,
                        ),
                    ) {
                        Text("保存 .json 文件")
                    }
                    OutlinedButton(
                        onClick = {
                            exportedJson?.let { json ->
                                viewModel.copyText("账号保险箱（AccountVault）加密备份", json, "加密备份已复制")
                            }
                        },
                        modifier = Modifier
                            .weight(1f)
                            .height(46.dp),
                        shape = RoundedCornerShape(13.dp),
                    ) {
                        Text("复制 JSON")
                    }
                }
                Spacer(Modifier.height(8.dp))
                OutlinedButton(
                    onClick = {
                        exportedJson = null
                        exportNotice = null
                        exportError = null
                        exportPassword = ""
                    },
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(12.dp),
                ) {
                    Text("重新生成另一份备份")
                }
            }

            Spacer(Modifier.height(20.dp))
            MuseDivider()
            Spacer(Modifier.height(16.dp))

            SectionLabel("从加密备份恢复")
            Spacer(Modifier.height(4.dp))
            Text(
                "选择之前导出的加密 JSON 文件。恢复优先用当前 Worker 的 ENCRYPTION_KEY；密钥轮换期可配置 ENCRYPTION_KEY_OLD 解密旧备份，恢复后以当前主密钥重新加密保存。",
                style = MaterialTheme.typography.labelSmall,
                color = colors.textSecondary,
            )
            Spacer(Modifier.height(10.dp))
            if (importError != null) {
                NoticeBox(text = importError.orEmpty())
                Spacer(Modifier.height(10.dp))
            }
            if (importNotice != null) {
                NoticeBox(text = importNotice.orEmpty(), danger = false)
                Spacer(Modifier.height(10.dp))
            }
            OutlinedButton(
                onClick = {
                    importFileLauncher.launch(
                        arrayOf("application/json", "text/plain", "application/octet-stream")
                    )
                },
                enabled = !importing,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(46.dp),
                shape = RoundedCornerShape(13.dp),
            ) {
                Icon(Icons.Outlined.FileOpen, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(7.dp))
                Text(if (importJson == null) "选择备份 .json 文件" else "更换备份文件")
            }
            if (importJson != null) {
                Spacer(Modifier.height(6.dp))
                Text(
                    text = "已载入：$importFileName",
                    style = MaterialTheme.typography.labelSmall,
                    color = colors.accent,
                )
            }

            Spacer(Modifier.height(12.dp))
            SectionLabel("遇到已存在的记录时")
            Spacer(Modifier.height(8.dp))
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                listOf(
                    CONFLICT_SKIP to "跳过",
                    CONFLICT_MERGE_NEW to "另存为新记录",
                    CONFLICT_OVERWRITE to "覆盖现有记录",
                ).forEach { (value, label) ->
                    FilterChip(
                        selected = conflictMode == value,
                        onClick = { conflictMode = value },
                        label = { Text(label) },
                        enabled = !importing,
                        colors = FilterChipDefaults.filterChipColors(
                            containerColor = colors.card,
                            labelColor = colors.textSecondary,
                            selectedContainerColor = colors.accentSoft,
                            selectedLabelColor = colors.accent,
                        ),
                    )
                }
            }
            Spacer(Modifier.height(4.dp))
            Text(
                text = when (conflictMode) {
                    CONFLICT_SKIP -> "保留现有记录，备份里重复的记录会被跳过。"
                    CONFLICT_MERGE_NEW -> "保留现有记录，把备份里的记录另存为一条新记录。"
                    else -> "用备份里的内容覆盖现有同 ID 记录，请确认备份来源可靠。"
                },
                style = MaterialTheme.typography.labelSmall,
                color = colors.textSecondary,
            )

            Spacer(Modifier.height(12.dp))
            MusePasswordField(
                value = importPassword,
                onValueChange = { importPassword = it },
                label = "管理员密码",
                placeholder = "校验备份并确认恢复",
                enabled = !importing,
            )
            Spacer(Modifier.height(10.dp))
            Button(
                onClick = {
                    val json = importJson
                    when {
                        json == null -> importError = "请先选择加密备份文件"
                        importPassword.isBlank() -> importError = "请先输入管理员密码"
                        else -> {
                            importError = null
                            importNotice = null
                            importing = true
                            val epochAtStart = sensitiveEpoch
                            val password = importPassword
                            val mode = conflictMode
                            scope.launch {
                                val result = viewModel.importBackup(password, mode, json)
                                importing = false
                                if (epochAtStart != sensitiveEpoch) return@launch
                                result.onSuccess { response ->
                                    importNotice = "恢复完成：新增 ${response.imported}，跳过 ${response.skipped}，覆盖 ${response.overwritten}（备份共 ${response.totalInBackup} 条）"
                                    importPassword = ""
                                    importJson = null
                                    importFileName = ""
                                    importError = null
                                }.onFailure { importError = it.message ?: "恢复备份失败" }
                            }
                        }
                    }
                },
                enabled = !importing && importJson != null && importPassword.isNotBlank(),
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp),
                shape = RoundedCornerShape(13.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = colors.accent,
                    contentColor = colors.onAccent,
                ),
            ) {
                if (importing) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(17.dp),
                        color = colors.onAccent,
                        strokeWidth = 2.dp,
                    )
                    Spacer(Modifier.width(8.dp))
                    Text("正在校验并恢复…")
                } else {
                    Text("校验并恢复")
                }
            }
        }
    }
}

private suspend fun writeTextFile(context: Context, uri: Uri, text: String): Boolean =
    withContext(Dispatchers.IO) {
        runCatching {
            context.contentResolver.openOutputStream(uri, "w")?.use { out ->
                out.write(text.toByteArray(Charsets.UTF_8))
            } ?: return@runCatching false
            true
        }.getOrDefault(false)
    }

private fun displayName(context: Context, uri: Uri): String? {
    return runCatching {
        context.contentResolver.query(uri, arrayOf(android.provider.OpenableColumns.DISPLAY_NAME), null, null, null)
            ?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val index = cursor.getColumnIndex(android.provider.OpenableColumns.DISPLAY_NAME)
                    if (index >= 0) cursor.getString(index) else null
                } else null
            }
    }.getOrNull()
}
