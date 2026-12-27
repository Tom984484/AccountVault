package com.muse.vault

import android.app.Application
import android.content.Context
import android.os.Build
import com.muse.vault.core.ClipboardHelper
import com.muse.vault.core.ExportSink
import com.muse.vault.core.ExportWriteAuthorizer
import com.muse.vault.core.NetworkHub
import com.muse.vault.core.SafImportAuthorizer
import com.muse.vault.core.SecureStore
import com.muse.vault.core.SessionManager
import com.muse.vault.core.VaultRepository
import java.io.File

/**
 * 轻量手动 DI 容器：避免注解处理器带来的编译不确定性，同时保持依赖关系清晰、可测试。
 * 注意：这里绝不保存管理员密码或任何明文种子；令牌由 SecureStore 加密保存。
 */
class AppContainer(context: Context) {
    /** 仅用于无界面依赖的核心 I/O（如 SAF 受限读取）；不保存或暴露任何明文凭证。 */
    val appContext: Context = context.applicationContext

    /**
     * 安全存储初始化自行处理 Keystore / 加密首选项损坏并重建；若构造阶段仍抛出未预期异常，
     * 这里退回不落盘的只读空态（sessionCleared 为 true），让应用进入登录页而不是启动崩溃循环。
     */
    val store: SecureStore = try {
        SecureStore(appContext)
    } catch (_: Exception) {
        SecureStore.unavailable(appContext)
    }
    val clipboard: ClipboardHelper = ClipboardHelper(appContext)
    val session: SessionManager = SessionManager(store)
    val hub: NetworkHub = NetworkHub(store, session)
    val repository: VaultRepository = VaultRepository(hub, store, File(appContext.filesDir, "offline_vault"))
    /** M-6：一次性 SAF 导出授权状态机与落盘器（与 Compose remember/StateFlow 分离，onStop 清密钥后仍可完成已授权的一次写盘）。 */
    val exportAuthorizer: ExportWriteAuthorizer = ExportWriteAuthorizer()
    /** M-6（R-M6）：根部 OpenDocument 导入选择的 token/上下文/已读内容，只在进程内存，自锁时可跨 Sheet 关闭保留。 */
    val importAuthorizer: SafImportAuthorizer = SafImportAuthorizer()
    val exportSink: ExportSink = ExportSink(appContext)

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
        // 容器在应用进程启动时一次性创建；安全存储损坏不会以异常形式逃逸到这里。
        container = AppContainer(this)
    }
}
