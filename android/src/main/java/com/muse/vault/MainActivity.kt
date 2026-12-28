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
import com.muse.vault.core.ZkModeUi
import com.muse.vault.core.offline.AppLockBiometricPlan
import com.muse.vault.core.offline.HardwareUnlockPolicy
import com.muse.vault.core.offline.OfflineKeyResult
import com.muse.vault.core.offline.OfflineKeyWrap
import com.muse.vault.core.offline.OfflineUnwrapStart
import com.muse.vault.core.offline.OfflineWrapFailureKind
import com.muse.vault.core.offline.OfflineWrapPolicy
import com.muse.vault.core.offline.WrapFailureAction
import com.muse.vault.ui.MuseVaultRoot
import com.muse.vault.ui.VaultViewModel
import com.muse.vault.ui.components.BrandTitle
import com.muse.vault.ui.components.MusePasswordField
import com.muse.vault.ui.theme.LocalMuseColors
import com.muse.vault.ui.theme.MuseVaultTheme
import kotlinx.coroutines.delay
import java.util.concurrent.atomic.AtomicBoolean
import javax.crypto.Cipher

/** 当前应用锁生物识别提示绑定的挑战：AuthCrypto 应用锁挑战或 OfflineKeyWrap 硬件解封 Cipher。 */
private sealed interface PendingBiometric {
    fun destroy()

    class AppLockChallenge(val challenge: KeystoreAuthChallenge) : PendingBiometric {
        override fun destroy() = challenge.destroy()
    }

    class HardwareVaultKey(
        val cipher: Cipher,
        val ciphertextB64: String,
        val baseUrl: String,
    ) : PendingBiometric {
        // Cipher 只是认证绑定句柄，不持有可导出的明文密钥；丢弃引用即可，不调用 doFinal。
        override fun destroy() = Unit
    }
}

class MainActivity : FragmentActivity() {
    private val container: AppContainer
        get() = (application as MuseVaultApp).container

    private val viewModel: VaultViewModel by viewModels {
        VaultViewModel.Factory(container)
    }

    private var locked by mutableStateOf(false)
    /** 系统认证提示是否正在展示；只在主线程读写，防止并发重复发起。 */
    private var promptShowing = false
    /** 本次认证提示绑定的挑战；成功回调必须带回同一个 Cipher 才算通过。 */
    private var pendingUnlock: PendingBiometric? = null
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
            val vaultState by viewModel.state.collectAsStateWithLifecycle()
            // 同时观察 zkMode / zkStatusError：冷启动时 /api/zk/status 尚在查询则先不弹生物识别，
            // 等模式确认后再决定走 AuthCrypto（Legacy/无 wrap）还是 OfflineKeyWrap 一次解封（Active 有 wrap）。
            LaunchedEffect(auth, vaultState.zkMode, vaultState.zkStatusError) {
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
                            } else if (!HardwareUnlockPolicy.isAppLockPlanReady(vaultState.zkMode, vaultState.zkStatusError)) {
                                // 等 /api/zk/status 明确（成功或失败）后本效果会以新 key 重新运行并发起认证。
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
                    val canFallbackToUserKey = vaultState.offlineMode &&
                        vaultState.zkMode == ZkModeUi.Active && !vaultState.zkUnlocked
                    AppUnlockPasswordDialog(
                        viewModel = viewModel,
                        notice = unlockNotice,
                        offlineMode = vaultState.offlineMode,
                        canRetryBiometric = cryptoAvailable,
                        canFallbackToUserKey = canFallbackToUserKey,
                        onRetryBiometric = {
                            if (promptShowing) {
                                unlockNotice = "系统验证提示仍在处理中，请先完成或取消它"
                            } else {
                                unlockFallbackVisible = false
                                unlockNotice = null
                                authenticate()
                            }
                        },
                        onFallbackToUserKey = {
                            if (!releaseAppLockToLockedVault()) {
                                unlockNotice = "当前状态暂无法切换到用户密钥解锁，请重试"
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
                val vaultState = viewModel.state.value
                if (!HardwareUnlockPolicy.isAppLockPlanReady(vaultState.zkMode, vaultState.zkStatusError)) {
                    // zk 状态查询在途：由 Compose 的 LaunchedEffect(auth, zkMode, zkStatusError) 在就绪后发起。
                } else if (BiometricGate.isAvailable(this)) {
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
     * 决定并拉起应用锁的系统认证：
     * - Legacy / 状态未确认或查询失败 / Active 但尚无硬件封装：沿用 AuthCrypto 应用锁挑战（成功后再由 ZkGateDialog 用用户密钥解锁）；
     * - Active 且本地已有 OfflineKeyWrap（保险箱当前锁定）：直接使用 OfflineKeyWrap.beginUnwrap 的 Cipher 拉起 BiometricPrompt，
     *   认证通过后 finishUnwrap 一次同时解除应用锁并调用 unlockZkWithVaultKey(raw) 解封 v3 保险箱。
     * 冷启动时 /api/zk/status 尚在查询则先不弹任何生物识别，等模式明确后再决定路径。
     * 无法初始化/临时失败按策略回退手动用户密钥（ZkGateDialog）；永久失败先清理失效封装/别名再回退。
     */
    private fun authenticate() {
        if (!locked || promptShowing) return
        if (!container.store.hasSession()) {
            locked = false
            return
        }
        val vaultState = viewModel.state.value
        if (!HardwareUnlockPolicy.isAppLockPlanReady(vaultState.zkMode, vaultState.zkStatusError)) return
        if (!BiometricGate.isAvailable(this)) {
            showUnlockFallback("当前设备没有可用的强生物识别或设备锁屏凭据，请输入管理员密码解锁")
            return
        }
        // 只在 Active 且保险箱仍锁定时读取硬件封装；读失败按“无封装”沿用 AuthCrypto，随后由 ZkGateDialog 输入用户密钥。
        val wrap = if (vaultState.zkMode == ZkModeUi.Active && !vaultState.zkUnlocked) {
            try {
                viewModel.readOfflineKeyWrap()
            } catch (_: Exception) {
                null
            }
        } else {
            null
        }
        when (
            HardwareUnlockPolicy.appLockPlan(
                zkMode = vaultState.zkMode,
                hasStoredWrap = wrap != null,
                vaultUnlocked = vaultState.zkUnlocked,
            )
        ) {
            AppLockBiometricPlan.OFFLINE_WRAP -> startHardwareVaultKeyUnlock(wrap!!)
            AppLockBiometricPlan.AUTH_CRYPTO -> startAuthCryptoUnlock()
        }
    }

    /** 既有应用锁路径：AuthCrypto 一次性挑战（Legacy、状态未确认/查询失败或 Active 尚未建立硬件封装）。 */
    private fun startAuthCryptoUnlock() {
        val challenge = try {
            AuthCrypto.beginChallenge(AuthPurpose.APP_UNLOCK, "app-unlock")
        } catch (e: Exception) {
            showUnlockFallback("本机暂时无法完成生物识别校验，请输入管理员密码解锁")
            return
        }
        pendingUnlock = PendingBiometric.AppLockChallenge(challenge)
        promptShowing = true
        val info = appUnlockPromptInfo("AccountVault · 验证身份后继续查看账号与验证码")
        try {
            biometricPrompt.authenticate(info, BiometricPrompt.CryptoObject(challenge.cipher))
        } catch (e: Exception) {
            promptShowing = false
            pendingUnlock = null
            challenge.destroy()
            showUnlockFallback("本机暂时无法完成生物识别校验，请输入管理员密码解锁")
        }
    }

    /** 应用锁提示：API 30+ 允许强生物识别或设备凭据；API 26-29 仅强生物识别 + 负按钮转管理员密码回退。 */
    private fun appUnlockPromptInfo(subtitle: String): BiometricPrompt.PromptInfo =
        BiometricPrompt.PromptInfo.Builder()
            .setTitle("解锁账号保险箱")
            .setSubtitle(subtitle)
            .apply {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    // API 30+：硬件封装密钥允许强生物识别或设备凭据授权本次解密。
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

    /**
     * v3 Active + 已有硬件封装：直接用 OfflineKeyWrap.beginUnwrap 的 CryptoObject 做应用锁认证。
     * 成功回调中 finishUnwrap 解出 VaultKey；一次认证同时解除应用锁并调用 ViewModel 解封保险箱。
     */
    private fun startHardwareVaultKeyUnlock(wrap: Pair<String, String>) {
        val baseUrl = viewModel.offlineBaseUrl
        val started: OfflineUnwrapStart = try {
            OfflineKeyWrap.beginUnwrap(baseUrl, wrap.first, wrap.second)
        } catch (_: Exception) {
            OfflineUnwrapStart.Failure(
                OfflineWrapFailureKind.CRYPTO_ERROR,
                OfflineWrapPolicy.messageFor(OfflineWrapFailureKind.CRYPTO_ERROR),
            )
        }
        when (started) {
            is OfflineUnwrapStart.Ready -> {
                pendingUnlock = PendingBiometric.HardwareVaultKey(
                    cipher = started.cipher,
                    ciphertextB64 = wrap.second,
                    baseUrl = baseUrl,
                )
                promptShowing = true
                val info = appUnlockPromptInfo("验证身份后一次解封本机硬件封装的 VaultKey，同时解除应用锁并解锁保险箱")
                try {
                    biometricPrompt.authenticate(info, BiometricPrompt.CryptoObject(started.cipher))
                } catch (_: Exception) {
                    promptShowing = false
                    pendingUnlock = null
                    viewModel.noteHardwareUnlockFallback("无法发起系统验证，未自动解锁保险箱；请输入用户密钥解锁")
                    fallbackToManualVaultGate("无法发起系统验证，请输入管理员密码解锁")
                }
            }
            is OfflineUnwrapStart.Failure -> handleHardwareUnwrapStartFailure(started.kind, started.message)
        }
    }

    /**
     * beginUnwrap 失败（尚未发生任何系统认证）：
     * - 仅不可重试的永久失败（KEY_MISSING / KEY_INVALIDATED / KEY_UNRECOVERABLE / AUTH_TAG_MISMATCH /
     *   WRAP_MALFORMED）通过现有 ViewModel/repository 清理持久化封装 + Keystore 别名（清理校验完成后）再回退；
     * - USER_NOT_AUTHENTICATED / CIPHER_MISMATCH / CRYPTO_ERROR 等临时错误保留封装与别名，直接回退；
     * - 两条路径都只解除应用锁遮罩，v3 保险箱仍保持锁定，由 ZkGateDialog 要求手动输入用户密钥（临时失败仍可重试硬件解锁）。
     */
    private fun handleHardwareUnwrapStartFailure(kind: OfflineWrapFailureKind, message: String) {
        when (HardwareUnlockPolicy.wrapFailureAction(kind)) {
            WrapFailureAction.CLEAR_STORED_WRAP -> {
                viewModel.discardOfflineHardwareWrap(message) { _ ->
                    fallbackToManualVaultGate("本机硬件封装已失效并已清理，请输入用户密钥解锁")
                }
            }
            WrapFailureAction.KEEP_STORED_WRAP -> {
                viewModel.noteHardwareUnlockFallback(message)
                fallbackToManualVaultGate("本机硬件封装暂时不可用，请输入管理员密码后继续用用户密钥解锁")
            }
        }
    }

    /** 清理/回退落点：仍在前台且锁定、模式仍为 Active 锁定时，把门禁交还 ZkGateDialog（VaultKey 保持清零）。 */
    private fun fallbackToManualVaultGate(fallbackNotice: String) {
        if (!locked || isFinishing || isDestroyed) return
        if (!lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)) return
        if (!releaseAppLockToLockedVault()) showUnlockFallback(fallbackNotice)
    }

    /**
     * 仅把仍处于锁定态的 Active 保险箱门禁交还给 ZkGateDialog（VaultKey/解密缓存保持清零，zkUnlocked 仍为 false）。
     * 绝不用于 Legacy；若状态已不再满足（已解锁/模式变化/不在前台），返回 false 由调用方选择安全回退。
     */
    private fun releaseAppLockToLockedVault(): Boolean {
        if (!locked || isFinishing || isDestroyed) return false
        if (!lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)) return false
        val vaultState = viewModel.state.value
        if (vaultState.zkMode != ZkModeUi.Active || vaultState.zkUnlocked) return false
        pendingUnlock?.destroy()
        pendingUnlock = null
        promptShowing = false
        authSucceededAwaitingForeground = false
        unlockFallbackVisible = false
        unlockNotice = null
        locked = false
        viewModel.setForeground(true)
        return true
    }

    private fun handleUnlockSucceeded(result: BiometricPrompt.AuthenticationResult) {
        val pending = pendingUnlock
        pendingUnlock = null
        promptShowing = false
        if (isFinishing || isDestroyed) {
            pending?.destroy()
            return
        }
        when (pending) {
            is PendingBiometric.AppLockChallenge -> handleAppLockChallengeSucceeded(pending, result)
            is PendingBiometric.HardwareVaultKey -> handleHardwareVaultKeySucceeded(pending, result)
            null -> Unit
        }
    }

    private fun handleAppLockChallengeSucceeded(
        pending: PendingBiometric.AppLockChallenge,
        result: BiometricPrompt.AuthenticationResult,
    ) {
        // 必须是与本次认证提示绑定的同一个 Cipher 实例；在成功回调中由 Keystore 完成一次 AES-GCM 加密。
        // 仅 AuthFinishResult.Success 才放行；密钥永久失效/无法恢复时 AuthCrypto 已删除别名，下次验证会重建。
        val outcome = pending.challenge.verifyAndFinish(result.cryptoObject?.cipher)
        if (outcome !is AuthFinishResult.Success) {
            pending.challenge.destroy()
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

    /**
     * 硬件封装生物识别成功回调：finishUnwrap 校验同一 Cipher 实例与 GCM 标签并取得 raw VaultKey。
     * - 前台且仍锁定：先解除应用锁并恢复前台，再由 ViewModel 在 IO 线程 adopt raw；此后不得再写 raw
     *   （repository 复制并清零，ViewModel finally 再次清零）。成功后不会触发自动封装。
     * - 已切后台/非前台：raw 立即清零，绝不在后台持有或提交 VaultKey；仅置 authSucceededAwaitingForeground，
     *   回前台后只解除应用锁遮罩，保险箱保持锁定（ZkGateDialog 重新验证），避免旧 key 被标成功。
     * - finishUnwrap 失败：按 OfflineWrapPolicy 清/留封装；系统认证已成功但没能解出 VaultKey 时保险箱仍锁定，
     *   前台仅解除应用锁遮罩并由 ZkGateDialog 要求用户密钥（临时失败仍可在其中重试硬件解锁）。
     */
    private fun handleHardwareVaultKeySucceeded(
        pending: PendingBiometric.HardwareVaultKey,
        result: BiometricPrompt.AuthenticationResult,
    ) {
        val outcome = OfflineKeyWrap.finishUnwrap(
            resultCipher = result.cryptoObject?.cipher,
            expectedCipher = pending.cipher,
            baseUrl = pending.baseUrl,
            ciphertextB64 = pending.ciphertextB64,
        )
        when (outcome) {
            is OfflineKeyResult.Unwrapped -> {
                val raw = outcome.vaultKey
                if (isFinishing || isDestroyed || !locked) {
                    raw.fill(0)
                    return
                }
                val foregroundNow = lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)
                val stateNow = viewModel.state.value
                val sameSession = container.store.hasSession() && container.store.baseUrl == pending.baseUrl
                if (!foregroundNow) {
                    raw.fill(0)
                    if (sameSession && stateNow.zkMode == ZkModeUi.Active) {
                        // 系统认证在后台完成：只允许回前台后解除应用锁，保险箱仍保持锁定；不保留 raw。
                        authSucceededAwaitingForeground = true
                    }
                    return
                }
                if (sameSession && stateNow.zkMode == ZkModeUi.Active && !stateNow.zkUnlocked) {
                    // 先恢复前台并解除应用锁（foreground=true / appLocked=false），再移交 raw；此后不得再写 raw。
                    unlockAfterVerifiedAuth()
                    // viaAppLock=true：异步装载期间由 ZkGateDialog 显示被动进度，不再露出第二道用户密钥输入。
                    viewModel.unlockZkWithVaultKey(raw, viaAppLock = true)
                    return
                }
                raw.fill(0)
                if (sameSession && stateNow.zkMode == ZkModeUi.Active && stateNow.zkUnlocked) {
                    // 保险箱已在别处解锁：只需解除应用锁。
                    unlockAfterVerifiedAuth()
                } else {
                    showUnlockFallback("保险箱状态已变化，请重新验证身份")
                }
            }
            is OfflineKeyResult.Failure -> {
                when (HardwareUnlockPolicy.wrapFailureAction(outcome.kind)) {
                    WrapFailureAction.CLEAR_STORED_WRAP -> viewModel.discardOfflineHardwareWrap(outcome.message)
                    WrapFailureAction.KEEP_STORED_WRAP -> viewModel.noteHardwareUnlockFallback(outcome.message)
                }
                if (isFinishing || isDestroyed || !locked) return
                if (!lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)) {
                    // 已在后台：回前台后最多解除应用锁遮罩，保险箱仍锁定；放弃本次失败提示的旧 UI 写入。
                    authSucceededAwaitingForeground = true
                    return
                }
                val stateNow = viewModel.state.value
                if (stateNow.zkMode != ZkModeUi.Active || stateNow.zkUnlocked) {
                    // 非 Active 锁定态（状态已切换或已解锁）：系统认证本身已成功，按既有方式解除应用锁即可。
                    unlockAfterVerifiedAuth()
                } else if (!releaseAppLockToLockedVault()) {
                    showUnlockFallback("身份验证已完成，但保险箱未能解封，请重新验证或输入管理员密码")
                }
            }
            else -> Unit
        }
    }

    private fun handleUnlockError(errorCode: Int, errString: CharSequence) {
        val wasHardwareVaultKey = pendingUnlock is PendingBiometric.HardwareVaultKey
        promptShowing = false
        pendingUnlock?.destroy()
        pendingUnlock = null
        if (!locked) return
        if (!lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)) {
            // 退到后台时系统会取消提示；回到前台后由 onStart 重新发起认证或显示密码回退。
            return
        }
        val offlineNow = viewModel.state.value.offlineMode
        unlockNotice = when (errorCode) {
            BiometricPrompt.ERROR_USER_CANCELED,
            BiometricPrompt.ERROR_NEGATIVE_BUTTON,
            BiometricPrompt.ERROR_CANCELED ->
                when {
                    offlineNow -> "已取消生物识别验证；可重试，或改用用户密钥离线解锁保险箱"
                    wasHardwareVaultKey -> "已取消生物识别验证；可重试，或输入管理员密码后继续用用户密钥解锁保险箱"
                    else -> "已取消生物识别验证，请输入管理员密码解锁"
                }
            else -> errString.toString().ifBlank {
                if (offlineNow) "生物识别验证失败；可重试，或改用用户密钥离线解锁" else "生物识别验证失败，请输入管理员密码解锁"
            }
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
    offlineMode: Boolean,
    canRetryBiometric: Boolean,
    canFallbackToUserKey: Boolean,
    onRetryBiometric: () -> Unit,
    onFallbackToUserKey: () -> Unit,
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
        if (busy || offlineMode) return@submit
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
            // 对话框已随组合销毁：不再写已释放的 busy/error 状态，也不触发过期的 onUnlocked 回调。
            if (disposed.get()) return@reauthenticateAdmin
            busy = false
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
    val confirmEnabled = !offlineMode && !busy && password.isNotEmpty() && cooldownSeconds == 0L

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
                    text = if (offlineMode) "离线解锁保险箱" else "解锁保险箱",
                    style = MaterialTheme.typography.labelMedium,
                    color = colors.accent,
                )
            }
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = if (offlineMode) {
                        "当前处于离线只读模式，不会发起联网管理员密码校验。请重试本机生物识别/设备锁屏验证，或直接改用用户密钥离线解锁。"
                    } else {
                        "验证身份后继续查看账号与验证码。当前需要使用管理员密码完成本机解锁。"
                    },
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
                if (!offlineMode) {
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
            if (offlineMode) {
                if (canFallbackToUserKey) {
                    TextButton(
                        onClick = onFallbackToUserKey,
                        enabled = !busy,
                    ) {
                        Text(
                            text = "改用用户密钥离线解锁",
                            color = colors.accent,
                            fontWeight = FontWeight.SemiBold,
                        )
                    }
                }
            } else {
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
            }
        },
        dismissButton = {
            TextButton(enabled = !busy, onClick = onDismiss) {
                Text("取消", color = colors.textSecondary)
            }
        },
    )
}
