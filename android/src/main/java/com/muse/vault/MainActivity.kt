package com.muse.vault

import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.muse.vault.core.ApiException
import com.muse.vault.core.AuthFinishResult
import com.muse.vault.core.AuthCrypto
import com.muse.vault.core.AuthPurpose
import com.muse.vault.core.AuthState
import com.muse.vault.core.BiometricGate
import com.muse.vault.core.KeystoreAuthChallenge
import com.muse.vault.ui.MuseVaultRoot
import com.muse.vault.ui.VaultViewModel
import com.muse.vault.ui.components.BrandTitle
import com.muse.vault.ui.components.MusePasswordField
import com.muse.vault.ui.theme.LocalMuseColors
import com.muse.vault.ui.theme.MuseVaultTheme
import kotlinx.coroutines.delay
import java.util.concurrent.atomic.AtomicBoolean

class MainActivity : FragmentActivity() {
    private val container: AppContainer
        get() = (application as MuseVaultApp).container

    private val viewModel: VaultViewModel by viewModels {
        VaultViewModel.Factory(container)
    }

    private var locked by mutableStateOf(false)
    /** 系统认证提示是否正在展示；只在主线程读写，防止并发重复发起。 */
    private var promptShowing = false
    /** 本次认证提示绑定的 Keystore 挑战；成功回调必须带回同一个 Cipher 才算通过。 */
    private var pendingUnlock: KeystoreAuthChallenge? = null
    /** 认证已在后台完成（如设备凭据确认页短暂覆盖本 Activity），等回到前台再解除锁定遮罩。 */
    private var authSucceededAwaitingForeground = false
    private var unlockFallbackVisible by mutableStateOf(false)
    private var unlockNotice by mutableStateOf<String?>(null)
    private lateinit var biometricPrompt: BiometricPrompt

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val initialSettings = container.store.settings.value
        if (initialSettings.blockScreenshots) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
        enableEdgeToEdge()

        if (initialSettings.biometricLock && container.store.hasSession()) {
            locked = true
        }

        biometricPrompt = BiometricPrompt(
            this,
            ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    super.onAuthenticationSucceeded(result)
                    handleUnlockSucceeded(result)
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    super.onAuthenticationError(errorCode, errString)
                    handleUnlockError(errorCode, errString)
                }

                override fun onAuthenticationFailed() {
                    super.onAuthenticationFailed()
                    // 单次生物识别不匹配：系统提示保留在同一挑战上，应用保持锁定。
                }
            },
        )

        setContent {
            val settings by container.store.settings.collectAsStateWithLifecycle()
            val auth by viewModel.auth.collectAsStateWithLifecycle()
            LaunchedEffect(auth) {
                when (auth) {
                    is AuthState.LoggedOut -> {
                        // 仅当会话确实不存在（登出、失效或安全存储重建）才解除锁定状态；
                        // 自动登录因网络失败暂未完成时保留锁，重试成功后仍须通过本机认证。
                        if (!container.store.hasSession()) resetLockState()
                    }
                    is AuthState.LoggedIn -> {
                        if (locked && !promptShowing && !unlockFallbackVisible) {
                            if (authSucceededAwaitingForeground) {
                                unlockAfterVerifiedAuth()
                            } else if (BiometricGate.isAvailable(this@MainActivity)) {
                                authenticate()
                            } else {
                                showUnlockFallback("当前设备没有可用的强生物识别或设备锁屏凭据，请输入管理员密码解锁")
                            }
                        }
                    }
                    else -> Unit
                }
            }
            MuseVaultTheme(theme = settings.theme) {
                LaunchedEffect(settings.blockScreenshots) {
                    if (settings.blockScreenshots) {
                        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                    } else {
                        window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                    }
                }
                MuseVaultRoot(
                    viewModel = viewModel,
                    locked = locked,
                    onRequestUnlock = { requestUnlock() },
                )
                // 不在组合体内直接做 IPC：仅在锁屏回退对话框需要时一次性求值并 remember。
                var cryptoAvailable by remember { mutableStateOf(false) }
                LaunchedEffect(locked, auth, unlockFallbackVisible) {
                    if (locked && auth is AuthState.LoggedIn && unlockFallbackVisible) {
                        cryptoAvailable = BiometricGate.isAvailable(this@MainActivity)
                    }
                }
                if (locked && auth is AuthState.LoggedIn && unlockFallbackVisible) {
                    AppUnlockPasswordDialog(
                        viewModel = viewModel,
                        notice = unlockNotice,
                        canRetryBiometric = cryptoAvailable,
                        onRetryBiometric = {
                            if (promptShowing) {
                                unlockNotice = "系统验证提示仍在处理中，请先完成或取消它"
                            } else {
                                unlockFallbackVisible = false
                                unlockNotice = null
                                authenticate()
                            }
                        },
                        onDismiss = {
                            unlockFallbackVisible = false
                            unlockNotice = null
                        },
                        onUnlocked = { completePasswordUnlock() },
                    )
                }
            }
        }
    }

    override fun onStart() {
        super.onStart()
        container.clipboard.onAppForeground()
        if (locked) {
            viewModel.setForeground(false)
            if (authSucceededAwaitingForeground) {
                unlockAfterVerifiedAuth()
                return
            }
            // 只在会话已进入 LoggedIn 后发起认证；重试自动登录成功后由 LaunchedEffect(auth) 触发。
            if (viewModel.auth.value is AuthState.LoggedIn && !promptShowing && !unlockFallbackVisible) {
                if (BiometricGate.isAvailable(this)) {
                    authenticate()
                } else {
                    showUnlockFallback("当前设备没有可用的强生物识别或设备锁屏凭据，请输入管理员密码解锁")
                }
            }
        } else {
            viewModel.setForeground(true)
        }
    }

    override fun onStop() {
        super.onStop()
        viewModel.setForeground(false)
        viewModel.clearRevealedSecrets()
        // 收起密码回退对话框：输入中的管理员密码随组合销毁而清空，不会保留在内存状态中。
        unlockFallbackVisible = false
        unlockNotice = null
        if (!isChangingConfigurations &&
            container.store.settings.value.biometricLock &&
            container.store.hasSession()
        ) {
            authSucceededAwaitingForeground = false
            viewModel.onAppLocked()
            locked = true
        }
    }

    /** 用户点击锁屏遮罩上的「验证身份」，或密码回退里选择重试生物识别。 */
    private fun requestUnlock() {
        if (!locked) return
        if (!container.store.hasSession()) {
            locked = false
            return
        }
        if (promptShowing) {
            // 系统认证提示可能仍在前台：不并发再发起第二个提示，只给出管理员密码回退入口，
            // 避免提示已被系统关闭但状态未及时复位时无路可走。
            showUnlockFallback("如系统验证提示已关闭，请输入管理员密码解锁")
            return
        }
        if (BiometricGate.isAvailable(this)) {
            unlockFallbackVisible = false
            unlockNotice = null
            authenticate()
        } else {
            showUnlockFallback("当前设备没有可用的强生物识别或设备锁屏凭据，请输入管理员密码解锁")
        }
    }

    /**
     * 发起绑定 CryptoObject 的解锁认证。
     * 无法初始化 Keystore 挑战或设备不满足认证器组合时，直接显示应用内管理员密码回退，不解除锁定。
     */
    private fun authenticate() {
        if (!locked || promptShowing) return
        if (!container.store.hasSession()) {
            locked = false
            return
        }
        if (!BiometricGate.isAvailable(this)) {
            showUnlockFallback("当前设备没有可用的强生物识别或设备锁屏凭据，请输入管理员密码解锁")
            return
        }
        val challenge = try {
            AuthCrypto.beginChallenge(AuthPurpose.APP_UNLOCK, "app-unlock")
        } catch (e: Exception) {
            showUnlockFallback("本机暂时无法完成生物识别校验，请输入管理员密码解锁")
            return
        }
        pendingUnlock = challenge
        promptShowing = true
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("解锁账号保险箱")
            .setSubtitle("AccountVault · 验证身份后继续查看账号与验证码")
            .apply {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    // API 30+：Keystore 密钥允许强生物识别或设备凭据授权本次加密操作。
                    setAllowedAuthenticators(
                        BiometricManager.Authenticators.BIOMETRIC_STRONG or
                            BiometricManager.Authenticators.DEVICE_CREDENTIAL
                    )
                } else {
                    // API 26-29：只有强生物识别能授权 CryptoObject，负按钮转到管理员密码回退。
                    setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                    setNegativeButtonText("使用管理员密码")
                }
            }
            .build()
        try {
            biometricPrompt.authenticate(info, BiometricPrompt.CryptoObject(challenge.cipher))
        } catch (e: Exception) {
            promptShowing = false
            pendingUnlock = null
            challenge.destroy()
            showUnlockFallback("本机暂时无法完成生物识别校验，请输入管理员密码解锁")
        }
    }

    private fun handleUnlockSucceeded(result: BiometricPrompt.AuthenticationResult) {
        val challenge = pendingUnlock
        pendingUnlock = null
        promptShowing = false
        if (isFinishing || isDestroyed) {
            challenge?.destroy()
            return
        }
        // 必须是与本次认证提示绑定的同一个 Cipher 实例；在成功回调中由 Keystore 完成一次 AES-GCM 加密。
        // 仅 AuthFinishResult.Success 才放行；密钥永久失效/无法恢复时 AuthCrypto 已删除别名，下次验证会重建。
        val outcome = challenge?.verifyAndFinish(result.cryptoObject?.cipher)
        if (outcome !is AuthFinishResult.Success) {
            challenge?.destroy()
            if (locked && lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)) {
                val reason = (outcome as? AuthFinishResult.Failure)?.message ?: "身份验证结果校验失败，请输入管理员密码解锁"
                unlockNotice = reason
                unlockFallbackVisible = true
            }
            return
        }
        if (lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)) {
            unlockAfterVerifiedAuth()
        } else {
            authSucceededAwaitingForeground = true
            locked = true
        }
    }

    private fun handleUnlockError(errorCode: Int, errString: CharSequence) {
        promptShowing = false
        pendingUnlock?.destroy()
        pendingUnlock = null
        if (!locked) return
        if (!lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)) {
            // 退到后台时系统会取消提示；回到前台后由 onStart 重新发起认证或显示密码回退。
            return
        }
        unlockNotice = when (errorCode) {
            BiometricPrompt.ERROR_USER_CANCELED,
            BiometricPrompt.ERROR_NEGATIVE_BUTTON,
            BiometricPrompt.ERROR_CANCELED -> "已取消生物识别验证，请输入管理员密码解锁"
            else -> errString.toString().ifBlank { "生物识别验证失败，请输入管理员密码解锁" }
        }
        unlockFallbackVisible = true
    }

    private fun showUnlockFallback(message: String?) {
        if (!locked) return
        if (message != null) unlockNotice = message
        unlockFallbackVisible = true
    }

    /** 只有服务器校验管理员密码成功且界面仍在前台时才会走到这里。 */
    private fun completePasswordUnlock() {
        if (!locked || isFinishing || isDestroyed) return
        if (!lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)) {
            unlockNotice = "应用已不在前台，请重新验证"
            return
        }
        unlockAfterVerifiedAuth()
    }

    private fun unlockAfterVerifiedAuth() {
        pendingUnlock?.destroy()
        pendingUnlock = null
        promptShowing = false
        authSucceededAwaitingForeground = false
        unlockFallbackVisible = false
        unlockNotice = null
        locked = false
        viewModel.setForeground(true)
    }

    private fun resetLockState() {
        if (promptShowing) {
            promptShowing = false
            runCatching { biometricPrompt.cancelAuthentication() }
        }
        pendingUnlock?.destroy()
        pendingUnlock = null
        authSucceededAwaitingForeground = false
        locked = false
        unlockFallbackVisible = false
        unlockNotice = null
        viewModel.setForeground(true)
    }
}

/**
 * 应用锁的管理员密码回退对话框。
 * 设备没有可绑定 CryptoObject 的强生物识别/设备凭据、Keystore 初始化失败或认证被取消/出错时显示。
 * 密码只存在于本对话框的短暂输入状态，提交时立即清空；必须经服务器 /api/mobile/reauth 校验成功才解锁。
 */
@Composable
private fun AppUnlockPasswordDialog(
    viewModel: VaultViewModel,
    notice: String?,
    canRetryBiometric: Boolean,
    onRetryBiometric: () -> Unit,
    onDismiss: () -> Unit,
    onUnlocked: () -> Unit,
) {
    val colors = LocalMuseColors.current
    val disposed = remember { AtomicBoolean(false) }
    DisposableEffect(Unit) {
        onDispose { disposed.set(true) }
    }
    var password by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var cooldownUntil by remember { mutableStateOf(0L) }
    var nowMs by remember { mutableStateOf(System.currentTimeMillis()) }

    // 只在 429 冷却期内按秒刷新倒计时；无冷却或到期后协程自动退出，不再空转重组。
    LaunchedEffect(cooldownUntil) {
        nowMs = System.currentTimeMillis()
        while (cooldownUntil > System.currentTimeMillis()) {
            nowMs = System.currentTimeMillis()
            delay(500L)
        }
        nowMs = System.currentTimeMillis()
    }
    val cooldownSeconds = ((cooldownUntil - nowMs).coerceAtLeast(0L) + 999L) / 1000L
    val submit: () -> Unit = submit@{
        if (busy) return@submit
        val current = password
        if (current.isEmpty()) {
            error = "请输入管理员密码"
            return@submit
        }
        if (System.currentTimeMillis() < cooldownUntil) {
            error = "尝试次数过多，请 $cooldownSeconds 秒后再试"
            return@submit
        }
        // 先从输入框清除，再交给 ViewModel 作为本次服务器校验的一次性参数。
        password = ""
        error = null
        busy = true
        viewModel.reauthenticateAdmin(current) { result ->
            busy = false
            if (disposed.get()) return@reauthenticateAdmin
            result.onSuccess { onUnlocked() }
                .onFailure { failure ->
                    error = failure.message ?: "管理员密码验证失败，请重试"
                    val api = failure as? ApiException
                    if (api?.status == 429) {
                        val waitSeconds = (api.retryAfterSeconds ?: 30).coerceAtLeast(1).toLong()
                        cooldownUntil = System.currentTimeMillis() + waitSeconds * 1000L
                    }
                }
        }
    }
    val confirmEnabled = !busy && password.isNotEmpty() && cooldownSeconds == 0L

    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        containerColor = colors.card,
        titleContentColor = colors.textPrimary,
        textContentColor = colors.textSecondary,
        title = {
            Column {
                BrandTitle(
                    primaryStyle = MaterialTheme.typography.titleLarge,
                    secondaryStyle = MaterialTheme.typography.titleSmall,
                )
                Text(
                    text = "解锁保险箱",
                    style = MaterialTheme.typography.labelMedium,
                    color = colors.accent,
                )
            }
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = "验证身份后继续查看账号与验证码。当前需要使用管理员密码完成本机解锁。",
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.textSecondary,
                )
                if (!notice.isNullOrBlank()) {
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(12.dp),
                        color = colors.accentSoft,
                        border = androidx.compose.foundation.BorderStroke(1.dp, colors.accentBorder),
                    ) {
                        Text(
                            text = notice,
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                            style = MaterialTheme.typography.labelSmall,
                            color = colors.accent,
                        )
                    }
                }
                if (error != null) {
                    Text(
                        text = error.orEmpty(),
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.danger,
                    )
                }
                MusePasswordField(
                    value = password,
                    onValueChange = { password = it },
                    label = "管理员密码",
                    placeholder = "ADMIN_PASSWORD",
                    enabled = !busy && cooldownSeconds == 0L,
                    imeAction = ImeAction.Done,
                    onImeAction = submit,
                )
                Text(
                    text = "管理员密码由服务器校验，仅用于本次解锁，不会保存到本机。",
                    style = MaterialTheme.typography.labelSmall,
                    color = colors.textSecondary,
                )
                if (cooldownSeconds > 0L) {
                    Text(
                        text = "尝试次数过多，请 $cooldownSeconds 秒后再试。",
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.danger,
                    )
                }
                if (canRetryBiometric) {
                    TextButton(
                        onClick = onRetryBiometric,
                        enabled = !busy,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("重试生物识别或设备锁屏验证", color = colors.accent)
                    }
                }
            }
        },
        confirmButton = {
            TextButton(
                enabled = confirmEnabled || busy,
                onClick = submit,
            ) {
                if (busy) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(15.dp),
                            color = colors.accent,
                            strokeWidth = 2.dp,
                        )
                        Spacer(Modifier.size(7.dp))
                        Text("正在验证…", color = colors.accent)
                    }
                } else {
                    Text(
                        text = "验证并解锁",
                        color = if (confirmEnabled) colors.accent else colors.textSecondary,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
            }
        },
        dismissButton = {
            TextButton(enabled = !busy, onClick = onDismiss) {
                Text("取消", color = colors.textSecondary)
            }
        },
    )
}
