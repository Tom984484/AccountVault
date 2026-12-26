package com.muse.vault

import android.app.Application
import android.content.Context
import android.os.Build
import com.muse.vault.core.ClipboardHelper
import com.muse.vault.core.NetworkHub
import com.muse.vault.core.SecureStore
import com.muse.vault.core.SessionManager
import com.muse.vault.core.VaultRepository

/**
 * 轻量手动 DI 容器：避免注解处理器带来的编译不确定性，同时保持依赖关系清晰、可测试。
 * 注意：这里绝不保存管理员密码或任何明文种子；令牌由 SecureStore 加密保存。
 */
class AppContainer(context: Context) {
    val store: SecureStore = SecureStore(context)
    val clipboard: ClipboardHelper = ClipboardHelper(context)
    val session: SessionManager = SessionManager(store)
    val hub: NetworkHub = NetworkHub(store, session)
    val repository: VaultRepository = VaultRepository(hub, store)

    fun defaultDeviceName(): String {
        val manufacturer = Build.MANUFACTURER?.trim().orEmpty()
        val model = Build.MODEL?.trim().orEmpty()
        val combined = listOf(manufacturer, model)
            .filter { it.isNotBlank() }
            .distinctBy { it.lowercase() }
            .joinToString(" ")
        return combined.ifBlank { "Android 设备" }.take(64)
    }
}

class MuseVaultApp : Application() {
    lateinit var container: AppContainer
        private set

    override fun onCreate() {
        super.onCreate()
        container = AppContainer(this)
    }
}
