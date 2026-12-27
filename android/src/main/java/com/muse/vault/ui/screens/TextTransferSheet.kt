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
import androidx.compose.runtime.DisposableEffect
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
import com.muse.vault.core.BatchImportResponse
import com.muse.vault.core.BoundedTextResult
import com.muse.vault.core.GroupFilter
import com.muse.vault.core.MAX_SENSITIVE_TEXT_BYTES
import com.muse.vault.core.fileDateStamp
import com.muse.vault.core.readBoundedUtf8Text
import com.muse.vault.ui.VaultViewModel
import com.muse.vault.ui.components.MuseDivider
import com.muse.vault.ui.components.MusePasswordField
import com.muse.vault.ui.components.MuseTextField
import com.muse.vault.ui.components.NoticeBox
import com.muse.vault.ui.components.OnAppStopped
import com.muse.vault.ui.components.OneShotPayload
import com.muse.vault.ui.components.SectionLabel
import com.muse.vault.ui.theme.LocalMuseColors
import com.muse.vault.ui.theme.MonoNumeric
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * 当前分组的文本导入 / 导出底部抽屉。
 * 导入按 `账号----密码----2FA种子` 解析后调用批量导入接口；导出需再次输入管理员密码；
 * 文件读写通过系统文件选择器完成，结果显示在本地状态中，不持久化敏感内容。
 */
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
    // 仅一次系统“另存为”往返期间保管待写文本；界面 remember 状态在 ON_STOP 时照常清空。
    val pendingExportText = remember { OneShotPayload<String>() }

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
    DisposableEffect(Unit) {
        onDispose { pendingExportText.clear() }
    }

    val importFileLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri: Uri? ->
        if (uri != null) {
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
                }
            }
        }
    }
    val exportFileLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("text/plain"),
    ) { uri: Uri? ->
        val data = pendingExportText.take()
        if (uri != null && data != null) {
            val epochAtStart = sensitiveEpoch
            scope.launch {
                val saved = writeTransferText(context, uri, data)
                if (epochAtStart != sensitiveEpoch) return@launch
                exportNotice = if (saved) "导出文本已保存为 .txt 文件" else null
                exportError = if (saved) null else "写入 .txt 文件失败，请重试或改用复制"
            }
        }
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
                    onClick = { tab = 0 },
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
                    onClick = { tab = 1 },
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
                        append("导入完成：读取 ${result.total} 行，新增 ${result.imported}，更新 ${result.updated}，批内去重 ${result.dedupedInBatch}，失败 ${result.failedCount}")
                        if (result.errors.isNotEmpty()) {
                            append("\n")
                            append(result.errors.take(3).joinToString("\n"))
                        }
                    }
                    NoticeBox(
                        text = detail,
                        danger = result.failedCount > 0 && result.imported == 0 && result.updated == 0,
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
                            importFileLauncher.launch(arrayOf("text/plain", "text/*"))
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
                    "导出前必须再次验证管理员密码。导出内容按「账号----密码----2fa」输出，可用复制或保存为 .txt。",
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
                                        exportNotice = "已生成导出内容：${response.count} 条（去重 ${response.dedupedCount}，跳过损坏 ${response.brokenCount}）"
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
                                    pendingExportText.put(text)
                                    exportFileLauncher.launch("vault-${sanitizedGroup}-${fileDateStamp()}.txt")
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
                                    viewModel.copyText("账号保险箱（AccountVault）文本导出", text, "导出文本已复制")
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

private suspend fun writeTransferText(context: Context, uri: Uri, text: String): Boolean =
    withContext(Dispatchers.IO) {
        runCatching {
            context.contentResolver.openOutputStream(uri, "w")?.use { out ->
                out.write(text.toByteArray(Charsets.UTF_8))
            } ?: return@runCatching false
            true
        }.getOrDefault(false)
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
