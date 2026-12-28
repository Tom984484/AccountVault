package com.muse.vault.ui.screens

import androidx.biometric.BiometricPrompt
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.muse.vault.core.findFragmentActivity
import com.muse.vault.core.offline.OfflineKeyWrap
import com.muse.vault.ui.AutoHardwareWrapStart
import com.muse.vault.ui.VaultViewModel
import com.muse.vault.ui.components.OnAppStopped
import kotlinx.coroutines.delay
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * v3「手动用户密钥解锁 → 自动硬件封装」的一次性引导（仅由 VaultUiState.autoHardwareWrapToken 驱动）。
 *
 * 交互：已开启应用锁（生物识别锁）且尚无硬件封装时，用户首次手动输入用户密钥并在线解锁成功后，
 * 保险箱直接进入（可立即使用），同时系统只弹一次指纹/面容/设备凭据提示；验证通过即由独立
 * AndroidKeyStore 密钥封装 VaultKey 并复用离线包持久化流程，下次冷启动应用锁即可一次生物识别
 * 同时解除应用锁与 v3 锁定。用户取消/失败不阻塞进入保险箱、不自动循环重弹；切后台/自锁/新会话由
 * ViewModel 代际校验拒绝旧回调；下次手动解锁若仍无 wrap 会再引导一次，也可在离线模式中手动启用。
 *
 * 安全约束：
 * - 待办令牌在 [VaultViewModel.beginAutoHardwareWrap] 领取时即清空，同一 token 不会重复弹提示；
 * - 真正完成封装必须由 [VaultViewModel.completeAutoHardwareWrap] 复核当前解锁代际/前台/未锁库/
 *   已登录/Active 已解锁非离线/开启生物识别锁/尚无有效 wrap/origin，任一不满足只丢弃本次结果；
 * - 本地 attempt 序号在切后台/销毁时推进，迟到回调不再触碰本地 UI 状态，也不会提交；
 * - Cipher 只来自 OfflineKeyWrap.beginWrap（既有 nonce/AAD/别名/认证绑定语义不变）。
 */
@Composable
internal fun AutoHardwareWrapEffect(viewModel: VaultViewModel, offerToken: Long?) {
    val context = LocalContext.current
    val activity = remember(context) { context.findFragmentActivity() }
    val lifecycleOwner = LocalLifecycleOwner.current
    val cryptoAvailable = remember(context) { OfflineKeyWrap.isAvailable(context) }
    val disposed = remember { AtomicBoolean(false) }
    val attemptSeq = remember { AtomicLong(0L) }
    var promptShowing by remember { mutableStateOf(false) }
    DisposableEffect(Unit) {
        onDispose {
            disposed.set(true)
            attemptSeq.incrementAndGet()
        }
    }
    // 系统提示随应用进入后台时可能不再回调：推进本地序号使旧回调失效；ViewModel 已清空待办/在途/代际。
    OnAppStopped {
        promptShowing = false
        attemptSeq.incrementAndGet()
    }

    LaunchedEffect(offerToken) {
        val token = offerToken ?: return@LaunchedEffect
        if (disposed.get()) return@LaunchedEffect
        // 等待 ZkGateDialog 关闭及软键盘收起，避免与系统生物识别窗口争抢焦点。
        delay(150L)
        if (disposed.get()) return@LaunchedEffect
        if (promptShowing) {
            // 已有系统提示在途：不使用户看到第二道提示，只清掉重复待办。
            viewModel.abortAutoHardwareWrap(token)
            return@LaunchedEffect
        }
        val act = activity
        if (act == null || act.isFinishing || act.isDestroyed ||
            !lifecycleOwner.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)
        ) {
            viewModel.abortAutoHardwareWrap(token)
            return@LaunchedEffect
        }
        if (!cryptoAvailable) {
            viewModel.abortAutoHardwareWrap(
                token,
                "本机当前没有可用的强生物识别或设备锁屏凭据，未自动开启生物识别快捷解锁",
            )
            return@LaunchedEffect
        }
        when (val start = viewModel.beginAutoHardwareWrap(token)) {
            is AutoHardwareWrapStart.Skipped -> Unit
            is AutoHardwareWrapStart.Failed -> viewModel.abortAutoHardwareWrap(token, start.message)
            is AutoHardwareWrapStart.Ready -> {
                val attempt = attemptSeq.incrementAndGet()
                promptShowing = true
                val prompt = BiometricPrompt(
                    act,
                    ContextCompat.getMainExecutor(act),
                    object : BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                            super.onAuthenticationSucceeded(result)
                            if (attemptSeq.get() != attempt) return
                            promptShowing = false
                            if (disposed.get()) return
                            // 所有代际/生命周期/状态复核在 ViewModel 内完成；失败时已按原因提示或静默。
                            viewModel.completeAutoHardwareWrap(
                                token = token,
                                resultCipher = result.cryptoObject?.cipher,
                                expectedCipher = start.cipher,
                                baseUrl = start.baseUrl,
                            )
                        }

                        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                            super.onAuthenticationError(errorCode, errString)
                            if (attemptSeq.get() != attempt) return
                            promptShowing = false
                            if (disposed.get()) return
                            val message = when (errorCode) {
                                BiometricPrompt.ERROR_USER_CANCELED,
                                BiometricPrompt.ERROR_NEGATIVE_BUTTON,
                                BiometricPrompt.ERROR_CANCELED ->
                                    "已跳过生物识别快捷解锁，仍可正常使用；可随时在「安全设置」中开启"
                                else -> "生物识别快捷解锁未完成：${errString.toString().ifBlank { "系统验证失败" }}；不影响当前使用，可稍后在「安全设置」中重试"
                            }
                            viewModel.abortAutoHardwareWrap(token, message)
                        }

                        override fun onAuthenticationFailed() {
                            super.onAuthenticationFailed()
                            // 单次不匹配：系统提示保留在同一挑战上，不重复弹新提示、不阻塞保险箱使用。
                        }
                    },
                )
                try {
                    prompt.authenticate(
                        offlinePromptInfo(
                            title = "开启生物识别快捷解锁",
                            subtitle = "验证身份后仅由本机安全硬件封装 VaultKey（不下载离线包）；下次打开可用一次生物识别同时解锁应用锁与保险箱",
                            negativeButtonText = "暂不启用",
                        ),
                        BiometricPrompt.CryptoObject(start.cipher),
                    )
                } catch (_: Exception) {
                    if (attemptSeq.get() == attempt) {
                        promptShowing = false
                        viewModel.abortAutoHardwareWrap(
                            token,
                            "无法发起系统验证，未开启生物识别快捷解锁；可稍后在「安全设置」中重试",
                        )
                    }
                }
            }
        }
    }
}
