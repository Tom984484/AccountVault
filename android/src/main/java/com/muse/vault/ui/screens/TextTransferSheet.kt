package com.muse.vault.ui.screens

import android.content.Context
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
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
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.muse.vault.core.BatchImportResponse
import com.muse.vault.core.BoundedTextResult
import com.muse.vault.core.GroupFilter
import com.muse.vault.core.MAX_SENSITIVE_TEXT_BYTES
import com.muse.vault.core.SafExportKind
import com.muse.vault.core.SafImportKind
import com.muse.vault.core.ZkModeUi
import com.muse.vault.core.fileDateStamp
import com.muse.vault.core.readBoundedUtf8Text
import com.muse.vault.ui.VaultViewModel
import com.muse.vault.ui.components.MuseDivider
import com.muse.vault.ui.components.MusePasswordField
import com.muse.vault.ui.components.MuseTextField
import com.muse.vault.ui.components.NoticeBox
import com.muse.vault.ui.components.OnAppStopped
import com.muse.vault.ui.components.SectionLabel
import com.muse.vault.ui.theme.LocalMuseColors
import com.muse.vault.ui.theme.MonoNumeric
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun TextTransferSheet(
    viewModel: VaultViewModel,
    group: GroupFilter,
    onDismiss: () -> Unit,
) {
    val colors = LocalMuseColors.current
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val uiState by viewModel.state.collectAsStateWithLifecycle()
    val pendingImport by viewModel.pendingSafImport.collectAsStateWithLifecycle()
    val zkActive = uiState.zkMode == ZkModeUi.Active

    var tab by remember { mutableStateOf(0) } // 0 导入，1 导出
    var importText by remember { mutableStateOf("") }
    var importing by remember { mutableStateOf(false) }
    var importError by remember { mutableStateOf<String?>(null) }
    var importResult by remember { mutableStateOf<BatchImportResponse?>(null) }
    var importFileName by remember { mutableStateOf("") }

    var exportPassword by remember { mutableStateOf("") }
    var exporting by remember { mutableStateOf(false) }
    var exportError by remember { mutableStateOf<String?>(null) }
    var exportNotice by remember { mutableStateOf<String?>(null) }
    var exportedText by remember { mutableStateOf<String?>(null) }

    // 每次进入后台推进一代：在途请求返回时若代数已变，不再把明文或结果写回界面状态。
    var sensitiveEpoch by remember { mutableStateOf(0) }
    fun clearSensitiveState() {
        sensitiveEpoch += 1
        importText = ""
        importError = null
        importResult = null
        importFileName = ""
        exportPassword = ""
        exportError = null
        exportNotice = null
        exportedText = null
    }

    OnAppStopped { clearSensitiveState() }

    val importFileLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri: Uri? ->
        // v3 的 OpenDocument 由 VaultScreen 根部 launcher 承接（R-M6）；这里仅保留 legacy 本地选择器。
        if (uri != null && !zkActive) {
            scope.launch {
                val epochAtStart = sensitiveEpoch
                importError = null
                importResult = null
                val loaded = readBoundedUtf8Text(context, uri)
                if (epochAtStart != sensitiveEpoch) return@launch
                when (loaded) {
                    is BoundedTextResult.Loaded -> {
                        importText = loaded.text
                        importFileName = transferDisplayName(context, uri) ?: "已选择的 .txt 文件"
                    }
                    BoundedTextResult.TooLarge -> {
                        importText = ""
                        importFileName = ""
                        importError = "文本文件过大，最大允许 2 MiB（$MAX_SENSITIVE_TEXT_BYTES 字节）的 UTF-8 文本，请拆分为较小的文件"
                    }
                    BoundedTextResult.Unreadable -> {
                        importText = ""
                        importFileName = ""
                        importError = "读取 .txt 文件失败，请确认文件可访问且为 UTF-8 文本"
                    }
                    BoundedTextResult.InvalidEncoding -> {
                        importText = ""
                        importFileName = ""
                        importError = "文本文件不是合法的 UTF-8 文本（包含非法字节），已拒绝读取"
                    }
                }
            }
        }
    }
    // R-M6：root 在重新解锁并恢复目标分组后重开本 Sheet；此处才取回暂存的 UTF-8 文本供用户确认导入。
    LaunchedEffect(pendingImport?.token, zkActive) {
        val notice = pendingImport ?: return@LaunchedEffect
        if (!zkActive || notice.kind != SafImportKind.TEXT) return@LaunchedEffect
        val payload = viewModel.takePendingSafImport(SafImportKind.TEXT) ?: return@LaunchedEffect
        tab = 0
        importText = payload.text
        importFileName = payload.fileName.ifBlank { "已选择的 .txt 文件" }
        importError = null
        importResult = null
    }
    val sanitizedGroup = group.title().replace(Regex("[\\\\/:*?\"<>|\\s]+"), "_").ifBlank { "group" }
    val targetText = group.title()

    ModalBottomSheet(
        onDismissRequest = { if (!importing && !exporting) onDismiss() },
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
                    Text("导入与导出", style = MaterialTheme.typography.titleLarge, color = colors.textPrimary)
                    Text(
                        "当前分组：$targetText",
                        style = MaterialTheme.typography.labelSmall,
                        color = colors.accent,
                    )
                }
                IconButton(onClick = { if (!importing && !exporting) onDismiss() }) {
                    Icon(Icons.Outlined.Close, contentDescription = "关闭导入与导出", tint = colors.textSecondary)
                }
            }
            Spacer(Modifier.height(12.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterChip(
                    selected = tab == 0,
                    onClick = { if (!importing && !exporting) tab = 0 },
                    enabled = !importing && !exporting,
                    label = { Text("导入文本") },
                    colors = FilterChipDefaults.filterChipColors(
                        containerColor = colors.card,
                        labelColor = colors.textSecondary,
                        selectedContainerColor = colors.accentSoft,
                        selectedLabelColor = colors.accent,
                    ),
                )
                FilterChip(
                    selected = tab == 1,
                    onClick = { if (!importing && !exporting) tab = 1 },
                    enabled = !importing && !exporting,
                    label = { Text("导出文本") },
                    colors = FilterChipDefaults.filterChipColors(
                        containerColor = colors.card,
                        labelColor = colors.textSecondary,
                        selectedContainerColor = colors.accentSoft,
                        selectedLabelColor = colors.accent,
                    ),
                )
            }
            Spacer(Modifier.height(12.dp))
            MuseDivider()
            Spacer(Modifier.height(16.dp))

            if (tab == 0) {
                SectionLabel("粘贴或选择 .txt 文件导入到「$targetText」")
                Spacer(Modifier.height(6.dp))
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = colors.secondarySurface,
                    border = BorderStroke(1.dp, colors.border),
                ) {
                    Text(
                        text = "每行一条，支持：\n账号----密码----2fa\n账号----密码----\n账号----密码",
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 12.dp, vertical = 10.dp),
                        style = MonoNumeric.copy(fontSize = 12.sp, fontWeight = FontWeight.Normal),
                        color = colors.textSecondary,
                    )
                }
                Spacer(Modifier.height(10.dp))
                if (importError != null) {
                    NoticeBox(text = importError.orEmpty())
                    Spacer(Modifier.height(10.dp))
                }
                importResult?.let { result ->
                    val detail = buildString {
                        append(
                            when {
                                result.ok -> "导入完成："
                                result.pending > 0 && result.failedCount == 0 -> "导入结果待确认："
                                else -> "导入未完全成功："
                            },
                        )
                        append("读取 ${result.total} 行，新增 ${result.imported}，更新 ${result.updated}")
                        if (result.attached > 0) append("，多标签剥离后另存 ${result.attached}")
                        append("，批内去重 ${result.dedupedInBatch}，失败 ${result.failedCount}")
                        if (result.pending > 0) append("，待确认 ${result.pending}")
                        if (result.errors.isNotEmpty()) {
                            append("\n")
                            append(result.errors.take(3).joinToString("\n"))
                        }
                    }
                    NoticeBox(
                        text = detail,
                        danger = result.failedCount > 0 || result.pending > 0,
                    )
                    Spacer(Modifier.height(10.dp))
                }
                MuseTextField(
                    value = importText,
                    onValueChange = {
                        importText = it
                        importResult = null
                        importError = null
                    },
                    label = "待导入文本",
                    placeholder = "account@example.com----P@ssw0rd----JBSWY3DPEHPK3PXP",
                    enabled = !importing,
                    singleLine = false,
                    minLines = 6,
                    maxLines = 11,
                    keyboardType = KeyboardType.Ascii,
                    autoCorrectEnabled = false,
                )
                Spacer(Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    OutlinedButton(
                        onClick = {
                            if (zkActive) {
                                viewModel.beginSafImport(SafImportKind.TEXT)
                            } else {
                                importFileLauncher.launch(SafImportKind.mimeTypes(SafImportKind.TEXT))
                            }
                        },
                        enabled = !importing,
                        shape = RoundedCornerShape(12.dp),
                    ) {
                        Text("选择 .txt 文件")
                    }
                    if (importText.isNotBlank()) {
                        OutlinedButton(
                            onClick = {
                                importText = ""
                                importFileName = ""
                                importResult = null
                                importError = null
                            },
                            enabled = !importing,
                            shape = RoundedCornerShape(12.dp),
                        ) {
                            Text("清空")
                        }
                    }
                }
                if (importFileName.isNotBlank()) {
                    Spacer(Modifier.height(5.dp))
                    Text(
                        "已读入：$importFileName",
                        style = MaterialTheme.typography.labelSmall,
                        color = colors.accent,
                    )
                }
                Spacer(Modifier.height(12.dp))
                Button(
                    onClick = {
                        if (importText.isBlank()) {
                            importError = "请先粘贴内容或选择 .txt 文件"
                        } else {
                            importError = null
                            importResult = null
                            importing = true
                            val epochAtStart = sensitiveEpoch
                            val submittedText = importText
                            scope.launch {
                                val result = viewModel.importText(submittedText)
                                importing = false
                                if (epochAtStart != sensitiveEpoch) return@launch
                                result.onSuccess { importResult = it }
                                    .onFailure { importError = it.message ?: "导入失败" }
                            }
                        }
                    },
                    enabled = !importing,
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
                        Text("正在导入…")
                    } else {
                        Text("导入到「$targetText」")
                    }
                }
            } else {
                SectionLabel("导出「$targetText」内的账号文本")
                Spacer(Modifier.height(4.dp))
                Text(
                    if (zkActive) {
                        "零知识模式（v3）：导出前仍会向服务器验证管理员密码；导出文本仅在本机解密后生成，不调用旧服务端文本接口。格式为「账号----密码----2fa」，可用复制或保存为 .txt。"
                    } else {
                        "导出前必须再次验证管理员密码。导出内容按「账号----密码----2fa」输出，可用复制或保存为 .txt。"
                    },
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
                    placeholder = "二次验证后生成导出文本",
                    enabled = !exporting && exportedText == null,
                    imeAction = ImeAction.Done,
                )
                Spacer(Modifier.height(10.dp))
                if (exportedText == null) {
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
                                    val result = viewModel.exportText(password)
                                    exporting = false
                                    if (epochAtStart != sensitiveEpoch) return@launch
                                    result.onSuccess { response ->
                                        exportedText = response.text
                                        exportPassword = ""
                                        exportNotice = "已生成导出内容：${response.count} 条（去重 ${response.dedupedCount}，跳过损坏 ${response.brokenCount}" +
                                            (if (response.unsafeCount > 0) "，跳过含 ---- 或换行 ${response.unsafeCount}" else "") + "）" +
                                            (if (response.warning.isNotBlank()) "\n${response.warning}" else "")
                                    }.onFailure { exportError = it.message ?: "导出文本失败" }
                                }
                            }
                        },
                        enabled = !exporting,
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
                            Text("正在验证并导出…")
                        } else {
                            Text("验证密码并生成导出内容")
                        }
                    }
                } else {
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(14.dp),
                        color = colors.secondarySurface,
                        border = BorderStroke(1.dp, colors.border),
                    ) {
                        Text(
                            text = exportedText.orEmpty().ifBlank { "（当前分组没有可导出的账号）" },
                            modifier = Modifier.padding(12.dp),
                            style = MonoNumeric.copy(fontSize = 12.sp, fontWeight = FontWeight.Normal),
                            color = colors.textPrimary,
                            maxLines = 7,
                        )
                    }
                    Spacer(Modifier.height(10.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Button(
                            onClick = {
                                exportedText?.let { text ->
                                    // M-6/AV-A09：与加密备份共用根部 SAF launcher + 一次性短 TTL 授权。
                                    // 系统 CreateDocument 导致的 onStop 仍会锁定 v3，但不会夺走这次已授权的写盘。
                                    viewModel.beginSafExport(
                                        SafExportKind.TEXT,
                                        "vault-${sanitizedGroup}-${fileDateStamp()}.txt",
                                        text,
                                    )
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
                            Text("保存为 .txt")
                        }
                        OutlinedButton(
                            onClick = {
                                exportedText?.let { text ->
                                    viewModel.copyText("AccountVault 文本导出", text, "导出文本已复制")
                                }
                            },
                            modifier = Modifier
                                .weight(1f)
                                .height(46.dp),
                            shape = RoundedCornerShape(13.dp),
                        ) {
                            Text("复制到剪贴板")
                        }
                    }
                    Spacer(Modifier.height(8.dp))
                    OutlinedButton(
                        onClick = {
                            exportedText = null
                            exportNotice = null
                            exportError = null
                            exportPassword = ""
                        },
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(12.dp),
                    ) {
                        Text("重新生成导出内容")
                    }
                }
            }
        }
    }
}

private fun transferDisplayName(context: Context, uri: Uri): String? {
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
