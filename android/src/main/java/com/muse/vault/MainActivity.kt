package com.muse.vault

import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.activity.compose.setContent
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.muse.vault.core.AuthState
import com.muse.vault.ui.MuseVaultRoot
import com.muse.vault.ui.VaultViewModel
import com.muse.vault.ui.theme.MuseVaultTheme

class MainActivity : FragmentActivity() {
    private val container: AppContainer
        get() = (application as MuseVaultApp).container

    private val viewModel: VaultViewModel by viewModels {
        VaultViewModel.Factory(container)
    }

    private var locked by mutableStateOf(false)
    private var promptShowing = false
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
                    promptShowing = false
                    locked = false
                    viewModel.setForeground(true)
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    super.onAuthenticationError(errorCode, errString)
                    promptShowing = false
                    // 取消或失败时保持锁定；用户可点击遮罩上的「验证身份」再次尝试
                }

                override fun onAuthenticationFailed() {
                    super.onAuthenticationFailed()
                    // 单次指纹不匹配：系统提示会自动保留，仍保持锁定
                }
            },
        )

        setContent {
            val settings by container.store.settings.collectAsStateWithLifecycle()
            val auth by viewModel.auth.collectAsStateWithLifecycle()
            LaunchedEffect(auth) {
                if (auth is AuthState.LoggedOut) {
                    locked = false
                    promptShowing = false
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
                    onRequestUnlock = { authenticate() },
                )
            }
        }
    }

    override fun onStart() {
        super.onStart()
        if (locked) {
            viewModel.setForeground(false)
            authenticate()
        } else {
            viewModel.setForeground(true)
        }
    }

    override fun onStop() {
        super.onStop()
        viewModel.setForeground(false)
        viewModel.clearRevealedSecrets()
        if (!isChangingConfigurations && !promptShowing &&
            container.store.settings.value.biometricLock &&
            container.store.hasSession()
        ) {
            viewModel.onAppLocked()
            locked = true
        }
    }

    private fun authenticate() {
        if (!locked || promptShowing) return
        if (!container.store.hasSession()) {
            locked = false
            return
        }
        promptShowing = true
        biometricPrompt.authenticate(
            BiometricPrompt.PromptInfo.Builder()
                .setTitle("解锁 Muse 保险箱")
                .setSubtitle("验证身份后继续查看账号与验证码")
                .apply {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                        setAllowedAuthenticators(
                            BiometricManager.Authenticators.BIOMETRIC_STRONG or
                                BiometricManager.Authenticators.DEVICE_CREDENTIAL
                        )
                    } else {
                        setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                        setNegativeButtonText("取消")
                    }
                }
                .build()
        )
    }
}
