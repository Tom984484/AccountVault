package com.muse.vault.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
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
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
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
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.muse.vault.core.AccountMeta
import com.muse.vault.core.AccountWriteRequest
import com.muse.vault.core.TotpMath
import com.muse.vault.core.TotpParseOutcome
import com.muse.vault.ui.VaultViewModel
import com.muse.vault.ui.components.MuseDivider
import com.muse.vault.ui.components.MusePasswordField
import com.muse.vault.ui.components.MuseTextField
import com.muse.vault.ui.components.NoticeBox
import com.muse.vault.ui.components.OnAppStopped
import com.muse.vault.ui.components.SectionLabel
import com.muse.vault.ui.components.TotpRing
import com.muse.vault.ui.theme.LocalMuseColors
import com.muse.vault.ui.theme.MonoNumeric
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun AccountEditorSheet(
    viewModel: VaultViewModel,
    editing: AccountMeta?,
    initialTags: List<String>,
    onDismiss: () -> Unit,
    onSaved: () -> Unit,
) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    val readOnly = state.readOnly
    val colors = LocalMuseColors.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val scope = rememberCoroutineScope()
    val key = editing?.id

    var account by remember(key) { mutableStateOf(editing?.account.orEmpty()) }
    var email by remember(key) { mutableStateOf(editing?.email.orEmpty()) }
    var password by remember(key) { mutableStateOf("") }
    var totpSecret by remember(key) { mutableStateOf("") }
    var clearTotp by remember(key) { mutableStateOf(false) }
    var algorithm by remember(key) { mutableStateOf(editing?.totpAlgorithm ?: "SHA1") }
    var digits by remember(key) { mutableStateOf(editing?.totpDigits ?: 6) }
    var periodText by remember(key) { mutableStateOf((editing?.totpPeriod ?: 30).toString()) }
    var selectedTags by remember(key) {
        mutableStateOf(
            (if (editing == null) initialTags else editing.tags)
                .distinctBy { it.lowercase() }
        )
    }
    var newTagText by remember(key) { mutableStateOf("") }
    var error by remember(key) { mutableStateOf<String?>(null) }
    var tagError by remember(key) { mutableStateOf<String?>(null) }
    var tagBusy by remember(key) { mutableStateOf(false) }
    var saving by remember { mutableStateOf(false) }

    // 密码与 2FA 种子仅保存在本组件的 remember 中；进入后台或锁屏时立即丢弃，回来需重新输入。
    OnAppStopped {
        password = ""
        totpSecret = ""
    }

    // 选中项也并入候选：新标签创建成功后无需等下一次界面重组就能立即出现并保持勾选。
    val allTagOptions = (state.tags + editing?.tags.orEmpty() + initialTags + selectedTags)
        .distinctBy { it.lowercase() }
    val hasExistingTotp = editing?.hasTotp == true
    val showTotpFields = !clearTotp && (totpSecret.isNotBlank() || hasExistingTotp)

    LaunchedEffect(totpSecret) {
        if (totpSecret.trim().startsWith("otpauth://", ignoreCase = true)) {
            val parsed = TotpMath.parse(totpSecret, algorithm, digits, periodText.toIntOrNull() ?: 30)
            if (parsed is TotpParseOutcome.Valid) {
                algorithm = parsed.config.algorithm
                digits = parsed.config.digits
                periodText = parsed.config.period.toString()
            }
        }
    }

    val submit: () -> Unit = submit@{
        // tagBusy 期间禁止保存（标签创建请求仍在途）；离线只读也在此兜底拒绝。
        if (saving || tagBusy || readOnly) return@submit
        error = null
        val cleanAccount = account.trim()
        val cleanEmail = email.trim()
        val cleanNewTag = newTagText.trim().take(32)
        val finalTags = (selectedTags + if (cleanNewTag.isNotEmpty()) listOf(cleanNewTag) else emptyList())
            .distinctBy { it.lowercase() }
        val parsedPeriod = periodText.toIntOrNull()
        // 复用同一次解析结果（原实现最多重复调用 3 次 PBKDF2 无关但较重的 Base32/URI 解析）。
        val parsedTotp: TotpParseOutcome? = if (!clearTotp && totpSecret.isNotBlank()) {
            TotpMath.parse(totpSecret, algorithm, digits, parsedPeriod ?: 30)
        } else null

        when {
            cleanAccount.isEmpty() && cleanEmail.isEmpty() -> error = "账号和邮箱至少填写一项"
            cleanAccount.length > 128 -> error = "账号长度不能超过 128 个字符"
            cleanEmail.length > 254 -> error = "邮箱长度不能超过 254 个字符"
            editing == null && password.isEmpty() -> error = "请输入账号密码"
            password.length > 512 -> error = "密码长度不能超过 512 个字符"
            !clearTotp && parsedTotp is TotpParseOutcome.Invalid -> {
                error = parsedTotp.message
            }
            !clearTotp && (hasExistingTotp || totpSecret.isNotBlank()) && (parsedPeriod == null || parsedPeriod !in 15..300) -> {
                error = "TOTP 刷新周期须为 15 至 300 秒之间的整数"
            }
            else -> {
                var finalAlgorithm = algorithm
                var finalDigits = digits
                var finalPeriod = parsedPeriod ?: 30
                var finalSecret = if (clearTotp) "" else totpSecret.trim()
                if (!clearTotp && finalSecret.isNotEmpty()) {
                    when (val parsed = parsedTotp ?: TotpMath.parse(finalSecret, finalAlgorithm, finalDigits, finalPeriod)) {
                        is TotpParseOutcome.Invalid -> {
                            error = parsed.message
                            return@submit
                        }
                        is TotpParseOutcome.Valid -> {
                            finalSecret = parsed.config.secret
                            finalAlgorithm = parsed.config.algorithm
                            finalDigits = parsed.config.digits
                            finalPeriod = parsed.config.period
                        }
                    }
                }
                val request = AccountWriteRequest(
                    account = cleanAccount,
                    email = cleanEmail,
                    password = password,
                    totpSecret = finalSecret,
                    totpAlgorithm = finalAlgorithm,
                    totpDigits = finalDigits,
                    totpPeriod = finalPeriod,
                    tags = finalTags,
                    clearTotp = clearTotp,
                    version = editing?.version,
                )
                saving = true
                scope.launch {
                    val result = viewModel.saveAccount(editing?.id, request)
                    saving = false
                    result.onSuccess {
                        password = ""
                        totpSecret = ""
                        onSaved()
                    }.onFailure {
                        error = it.message ?: "保存失败，请稍后重试"
                    }
                }
            }
        }
    }

    ModalBottomSheet(
        onDismissRequest = { if (!saving) onDismiss() },
        sheetState = sheetState,
        containerColor = colors.card,
        contentColor = colors.textPrimary,
        tonalElevation = 0.dp,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .navigationBarsPadding()
                .imePadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp)
                .padding(bottom = 26.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = if (editing == null) "新增账号" else "编辑账号",
                        style = MaterialTheme.typography.titleLarge,
                        color = colors.textPrimary,
                    )
                    Text(
                        text = if (editing == null) "密码与 2FA 种子会加密保存到你的 Worker" else "密码 / 2FA 留空表示保留原值",
                        style = MaterialTheme.typography.labelSmall,
                        color = colors.textSecondary,
                    )
                }
                IconButton(onClick = { if (!saving) onDismiss() }) {
                    Icon(Icons.Outlined.Close, contentDescription = "关闭", tint = colors.textSecondary)
                }
            }
            Spacer(Modifier.height(14.dp))
            MuseDivider()
            Spacer(Modifier.height(16.dp))

            if (readOnly) {
                NoticeBox(text = "当前为离线只读模式，不可编辑或保存账号；请先在「离线模式」关闭开关切回在线模式。", danger = false)
                Spacer(Modifier.height(12.dp))
            }

            MuseTextField(
                value = account,
                onValueChange = { account = it },
                label = "账号",
                placeholder = "平台账号或用户名",
                enabled = !saving && !readOnly,
            )
            Spacer(Modifier.height(12.dp))
            MuseTextField(
                value = email,
                onValueChange = { email = it },
                label = "邮箱（可选）",
                placeholder = "name@example.com",
                enabled = !saving && !readOnly,
                keyboardType = KeyboardType.Email,
            )
            Spacer(Modifier.height(12.dp))
            MusePasswordField(
                value = password,
                onValueChange = { password = it },
                label = "密码",
                placeholder = if (editing == null) "必填" else "留空则保留原密码",
                enabled = !saving && !readOnly,
            )

            Spacer(Modifier.height(18.dp))
            SectionLabel("两步验证（2FA）")
            Spacer(Modifier.height(8.dp))
            if (hasExistingTotp) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Checkbox(
                        checked = clearTotp,
                        onCheckedChange = { checked ->
                            clearTotp = checked
                            if (checked) {
                                totpSecret = ""
                                error = null
                            }
                        },
                        enabled = !saving && !readOnly,
                        colors = CheckboxDefaults.colors(
                            checkedColor = colors.danger,
                            uncheckedColor = colors.textSecondary,
                        ),
                    )
                    Spacer(Modifier.width(4.dp))
                    Text(
                        text = "清除 2FA（保存后移除现有种子）",
                        style = MaterialTheme.typography.bodySmall,
                        color = if (clearTotp) colors.danger else colors.textSecondary,
                    )
                }
                Spacer(Modifier.height(4.dp))
            }
            MuseTextField(
                value = totpSecret,
                onValueChange = {
                    if (clearTotp) clearTotp = false
                    totpSecret = it
                    error = null
                },
                label = "2FA 种子（可选）",
                placeholder = "Base32 种子或 otpauth://totp/... 链接",
                enabled = !saving && !readOnly && !clearTotp,
                singleLine = false,
                minLines = 2,
                maxLines = 4,
                keyboardType = KeyboardType.Ascii,
                autoCorrectEnabled = false,
            )
            Spacer(Modifier.height(5.dp))
            Text(
                text = when {
                    hasExistingTotp && !clearTotp -> "留空保留原 2FA；粘贴新种子或 otpauth:// 链接可替换参数。"
                    else -> "2FA 种子为可选项，留空表示该账号未启用 2FA。"
                },
                style = MaterialTheme.typography.labelSmall,
                color = colors.textSecondary,
            )

            if (showTotpFields) {
                Spacer(Modifier.height(16.dp))
                SectionLabel("TOTP 参数")
                Spacer(Modifier.height(8.dp))
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    listOf("SHA1", "SHA256", "SHA512").forEach { algo ->
                        FilterChip(
                            selected = algorithm.equals(algo, ignoreCase = true),
                            onClick = { algorithm = algo },
                            label = { Text(algo) },
                            enabled = !saving && !readOnly,
                            colors = FilterChipDefaults.filterChipColors(
                                containerColor = colors.card,
                                labelColor = colors.textSecondary,
                                selectedContainerColor = colors.accentSoft,
                                selectedLabelColor = colors.accent,
                            ),
                        )
                    }
                }
                Spacer(Modifier.height(6.dp))
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    listOf(6, 8).forEach { option ->
                        FilterChip(
                            selected = digits == option,
                            onClick = { digits = option },
                            label = { Text("$option 位") },
                            enabled = !saving && !readOnly,
                            colors = FilterChipDefaults.filterChipColors(
                                containerColor = colors.card,
                                labelColor = colors.textSecondary,
                                selectedContainerColor = colors.accentSoft,
                                selectedLabelColor = colors.accent,
                            ),
                        )
                    }
                    Box(modifier = Modifier.width(120.dp)) {
                        MuseTextField(
                            value = periodText,
                            onValueChange = { periodText = it.filter { ch -> ch.isDigit() }.take(3) },
                            label = "周期（秒）",
                            enabled = !saving && !readOnly,
                            keyboardType = KeyboardType.Number,
                        )
                    }
                }
                Spacer(Modifier.height(12.dp))
                LocalTotpPreview(
                    secret = totpSecret,
                    editingHasTotp = hasExistingTotp && totpSecret.isBlank() && !clearTotp,
                    algorithm = algorithm,
                    digits = digits,
                    period = periodText.toIntOrNull() ?: 0,
                )
            }

            Spacer(Modifier.height(18.dp))
            SectionLabel("所属标签")
            Spacer(Modifier.height(8.dp))
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                allTagOptions.forEach { tag ->
                    val isSelected = selectedTags.any { it.equals(tag, ignoreCase = true) }
                    FilterChip(
                        selected = isSelected,
                        onClick = {
                            selectedTags = if (isSelected) {
                                selectedTags.filterNot { it.equals(tag, ignoreCase = true) }
                            } else {
                                selectedTags + tag
                            }
                        },
                        label = { Text(tag) },
                        enabled = !saving && !readOnly,
                        colors = FilterChipDefaults.filterChipColors(
                            containerColor = colors.card,
                            labelColor = colors.textSecondary,
                            selectedContainerColor = colors.accentSoft,
                            selectedLabelColor = colors.accent,
                        ),
                    )
                }
            }
            Spacer(Modifier.height(6.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(modifier = Modifier.weight(1f)) {
                    MuseTextField(
                        value = newTagText,
                        onValueChange = { newTagText = it },
                        label = "新标签",
                        placeholder = "输入后点右侧添加",
                        enabled = !saving && !readOnly,
                    )
                }
                Spacer(Modifier.width(8.dp))
                OutlinedButton(
                    onClick = {
                        val clean = newTagText.trim().take(32)
                        if (clean.isEmpty() || tagBusy || readOnly) return@OutlinedButton
                        if (selectedTags.any { it.equals(clean, ignoreCase = true) }) {
                            newTagText = ""
                            return@OutlinedButton
                        }
                        // 先立即显示并选中，再调用与「标签管理」相同的 createTag 接口持久化；失败回滚。
                        tagBusy = true
                        tagError = null
                        selectedTags = (selectedTags + clean).distinctBy { it.lowercase() }
                        newTagText = ""
                        scope.launch {
                            val result = viewModel.createTag(clean)
                            result.onFailure {
                                // 服务端创建失败时回滚选中，避免留下未持久化的假标签
                                selectedTags = selectedTags.filterNot { it.equals(clean, ignoreCase = true) }
                                newTagText = clean
                                tagError = it.message ?: "添加标签失败，请稍后重试"
                            }
                            tagBusy = false
                        }
                    },
                    enabled = !saving && !tagBusy && !readOnly && newTagText.isNotBlank(),
                    shape = RoundedCornerShape(12.dp),
                ) {
                    Text(if (tagBusy) "添加中…" else "添加")
                }
            }
            if (tagError != null) {
                Spacer(Modifier.height(8.dp))
                Text(
                    text = tagError.orEmpty(),
                    style = MaterialTheme.typography.labelSmall,
                    color = colors.danger,
                )
            }

            if (error != null) {
                Spacer(Modifier.height(14.dp))
                NoticeBox(text = error.orEmpty())
            }
            Spacer(Modifier.height(20.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                OutlinedButton(
                    onClick = onDismiss,
                    enabled = !saving,
                    modifier = Modifier
                        .weight(1f)
                        .height(48.dp),
                    shape = RoundedCornerShape(13.dp),
                ) {
                    Text("取消")
                }
                Button(
                    onClick = submit,
                    enabled = !saving && !tagBusy && !readOnly,
                    modifier = Modifier
                        .weight(1f)
                        .height(48.dp),
                    shape = RoundedCornerShape(13.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = colors.accent,
                        contentColor = colors.onAccent,
                        disabledContainerColor = colors.accent.copy(alpha = 0.35f),
                        disabledContentColor = colors.onAccent.copy(alpha = 0.75f),
                    ),
                ) {
                    if (saving) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(17.dp),
                            color = colors.onAccent,
                            strokeWidth = 2.dp,
                        )
                        Spacer(Modifier.width(8.dp))
                        Text("保存中…")
                    } else {
                        Text("保存")
                    }
                }
            }
        }
    }
}

@Composable
private fun LocalTotpPreview(
    secret: String,
    editingHasTotp: Boolean,
    algorithm: String,
    digits: Int,
    period: Int,
) {
    val colors = LocalMuseColors.current
    if (secret.isBlank()) {
        if (editingHasTotp) {
            Text(
                text = "本地预览：请输入新种子可立即预览验证码",
                style = MaterialTheme.typography.labelSmall,
                color = colors.textSecondary,
            )
        }
        return
    }
    val parsed = remember(secret, algorithm, digits, period) {
        TotpMath.parse(secret, algorithm, digits, if (period > 0) period else 30)
    }
    when (parsed) {
        is TotpParseOutcome.Invalid -> {
            NoticeBox(text = "无法预览：${parsed.message}")
        }
        is TotpParseOutcome.Valid -> {
            var nowSeconds by remember { mutableStateOf(System.currentTimeMillis() / 1000) }
            LaunchedEffect(Unit) {
                while (isActive) {
                    nowSeconds = System.currentTimeMillis() / 1000
                    delay(500L)
                }
            }
            val config = parsed.config
            val code = remember(config, nowSeconds) { TotpMath.generate(config, nowSeconds) }
            val remaining = (config.period - (nowSeconds % config.period).toInt()).coerceIn(1, config.period)
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(15.dp),
                color = colors.accentSoft,
                border = BorderStroke(1.dp, colors.accentBorder),
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 11.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        SectionLabel("本地实时预览")
                        Spacer(Modifier.height(2.dp))
                        Text(
                            text = code,
                            style = MonoNumeric.copy(
                                fontSize = 23.sp,
                                fontWeight = FontWeight.Bold,
                                letterSpacing = 2.5.sp,
                            ),
                            color = if (remaining <= 5) colors.danger else colors.textPrimary,
                        )
                        Text(
                            text = TotpMath.formatParams(config.algorithm, config.digits, config.period),
                            style = MaterialTheme.typography.labelSmall,
                            color = colors.textSecondary,
                        )
                    }
                    TotpRing(
                        progress = remaining.toFloat() / config.period.toFloat(),
                        remainingSeconds = remaining,
                        size = 32.dp,
                    )
                }
            }
        }
    }
}
