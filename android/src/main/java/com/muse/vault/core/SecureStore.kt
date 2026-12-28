package com.muse.vault.core

import android.content.Context
import android.content.SharedPreferences
import android.os.Looper
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.io.File
import java.security.KeyStore
import java.util.UUID

/**
 * 设备机密存储：域名、设备标识、Access/Refresh Token 与安全偏好全部由 Android Keystore
 * 主密钥保护的 EncryptedSharedPreferences 保存。管理员主密码从不写入这里。
 *
 * 初始化遇到 Keystore 主密钥失效或加密首选项损坏（无法解密、格式损坏、读取失败等）时，
 * 只清理本存储自己的加密首选项文件与 Keystore 主密钥别名，再用全新的 Keystore 密钥重建；
 * 不降级为明文，也不改动其他 SharedPreferences、账号数据或 Keystore 条目。重建后旧令牌
 * 不再可解密，必须重新登录，并在本次进程内通过 [sessionCleared] 标记该状态。
 * 若重建仍失败则进入内存空态：[storageAvailable] 为 false，读取返回空值、关键写入返回 false，
 * 应用照常启动到登录页而不是崩溃循环。
 *
 * [saveSession]、[saveTokens]、[clearCredentials] 用同步 commit() 落盘并返回是否成功，
 * 必须在后台/IO 线程调用；主线程调用会抛 IllegalStateException，避免阻塞界面。
 * 非关键设置（主题、锁屏开关、设备名称等）仍用 apply()。
 */
@Suppress("DEPRECATION")
class SecureStore private constructor(context: Context, fallbackOnly: Boolean) {
    private val appContext = context.applicationContext
    private val prefs: SharedPreferences?

    private val _settings: MutableStateFlow<AppSettings>
    val settings: StateFlow<AppSettings>

    @Volatile
    private var sessionClearedNotice: Boolean = false

    /**
     * 本次初始化是否因安全存储损坏而清理重建（或已无法打开加密存储）。
     * 进程内保持为 true，供界面在展示登录页时读取；[consumeSessionClearedNotice] 可消费一次提示。
     */
    val sessionCleared: Boolean
        get() = sessionClearedNotice

    /** 加密首选项当前是否可用；false 表示初始化与清理重建都失败，此时不会写入任何明文替代存储。 */
    val storageAvailable: Boolean
        get() = prefs != null

    /** 正常入口：打开加密首选项，损坏时清理并重建，重建仍失败则进入内存空态。 */
    constructor(context: Context) : this(context, false)

    init {
        var opened: Opened? = null
        var wasCleared = fallbackOnly
        if (!fallbackOnly) {
            opened = tryOpenStorage()
            if (opened == null) {
                wasCleared = true
                clearBrokenStorage()
                opened = tryOpenStorage()
            }
        }
        prefs = opened?.prefs
        sessionClearedNotice = wasCleared
        _settings = MutableStateFlow(opened?.settings ?: AppSettings())
        settings = _settings.asStateFlow()
    }

    private data class Opened(val prefs: SharedPreferences, val settings: AppSettings)

    /**
     * 打开加密首选项并完整读取设置项以验证可解密性。
     * 任一步抛异常都返回 null，由调用方执行一次性清理重建；不记录异常内容，避免泄露密钥材料。
     */
    private fun tryOpenStorage(): Opened? {
        return try {
            val masterKey = MasterKey.Builder(appContext)
                .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                .build()
            val opened = EncryptedSharedPreferences.create(
                appContext,
                FILE_NAME,
                masterKey,
                EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
            )
            Opened(opened, readSettings(opened))
        } catch (_: Exception) {
            null
        }
    }

    /**
     * 清理损坏的加密首选项与本存储使用的 Keystore 主密钥别名。
     * AndroidX 的加密首选项把 Tink 密钥集加密后存放在同名首选项文件内部（由 Keystore 默认别名
     * 的主密钥保护），因此删除该文件即同时移除失效密钥集；AndroidKeyStore 中只需删除默认主密钥别名。
     */
    private fun clearBrokenStorage() {
        val name = FILE_NAME
        runCatching { appContext.deleteSharedPreferences(name) }
        // 若进程内仍缓存旧的首选项实例，清空其内容并再次从缓存与磁盘移除。
        runCatching {
            appContext.getSharedPreferences(name, Context.MODE_PRIVATE).edit().clear().commit()
        }
        runCatching { appContext.deleteSharedPreferences(name) }
        // 已落盘的首选项及崩溃恢复备份位于应用私有目录 shared_prefs 下，仅删除本存储自己的文件。
        runCatching {
            val prefsDir = File(appContext.dataDir, SHARED_PREFS_DIR)
            File(prefsDir, "$name.xml").delete()
            File(prefsDir, "$name.xml.bak").delete()
        }
        runCatching {
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (keyStore.containsAlias(MasterKey.DEFAULT_MASTER_KEY_ALIAS)) {
                keyStore.deleteEntry(MasterKey.DEFAULT_MASTER_KEY_ALIAS)
            }
        }
    }

    private fun requireBackgroundThread(operation: String) {
        val main = Looper.getMainLooper()
        check(main == null || Looper.myLooper() != main) {
            "$operation 必须在后台或 IO 线程调用，避免在主线程执行加密与同步落盘"
        }
    }

    val baseUrl: String
        @Synchronized get() = readString(KEY_BASE_URL)

    val accessToken: String
        @Synchronized get() = readString(KEY_ACCESS_TOKEN)

    val refreshToken: String
        @Synchronized get() = readString(KEY_REFRESH_TOKEN)

    val deviceId: String
        @Synchronized get() = readString(KEY_DEVICE_ID)

    val deviceName: String
        @Synchronized get() = readString(KEY_DEVICE_NAME)

    private fun readString(key: String): String {
        val current = prefs ?: return ""
        return try {
            current.getString(key, "").orEmpty()
        } catch (_: Exception) {
            ""
        }
    }

    @Synchronized
    fun hasSession(): Boolean = baseUrl.isNotBlank() && refreshToken.isNotBlank()

    @Synchronized
    fun ensureDeviceId(): String {
        val existing = deviceId
        if (existing.matches(Regex("^[A-Za-z0-9_-]{16,128}$"))) return existing
        val fresh = UUID.randomUUID().toString()
        applySetting { it.putString(KEY_DEVICE_ID, fresh) }
        return fresh
    }

    @Synchronized
    fun setDeviceName(name: String) {
        applySetting { it.putString(KEY_DEVICE_NAME, name.take(64)) }
    }

    /**
     * 登录/扫码绑定成功后保存服务器地址、设备信息与整组令牌。
     * 同步 commit()，返回是否成功写入磁盘；只能在后台/IO 线程调用，失败时调用方不得进入保险箱。
     */
    @Synchronized
    fun saveSession(baseUrl: String, deviceId: String, deviceName: String, tokens: TokenResponse): Boolean {
        requireBackgroundThread("saveSession")
        val current = prefs ?: return false
        return try {
            current.edit()
                .putString(KEY_BASE_URL, baseUrl)
                .putString(KEY_DEVICE_ID, deviceId)
                .putString(KEY_DEVICE_NAME, deviceName.take(64))
                .putString(KEY_ACCESS_TOKEN, tokens.accessToken)
                .putString(KEY_REFRESH_TOKEN, tokens.refreshToken)
                .putLong(KEY_ACCESS_EXPIRES_AT, tokens.accessExpiresAt)
                .putLong(KEY_REFRESH_EXPIRES_AT, tokens.refreshExpiresAt)
                .commit()
        } catch (_: Exception) {
            false
        }
    }

    /**
     * 刷新令牌轮换后保存新一组令牌。同步 commit()，返回是否成功写入磁盘；只能在后台/IO 线程调用。
     * 写入失败时旧 refreshToken 已被服务端轮换，继续保留会导致重放吊销，因此尽力移除本地令牌，
     * 由调用方把失败当作登录失效处理（重新登录）。
     */
    @Synchronized
    fun saveTokens(tokens: TokenResponse): Boolean {
        requireBackgroundThread("saveTokens")
        val current = prefs ?: return false
        val saved = try {
            current.edit()
                .putString(KEY_ACCESS_TOKEN, tokens.accessToken)
                .putString(KEY_REFRESH_TOKEN, tokens.refreshToken)
                .putLong(KEY_ACCESS_EXPIRES_AT, tokens.accessExpiresAt)
                .putLong(KEY_REFRESH_EXPIRES_AT, tokens.refreshExpiresAt)
                .commit()
        } catch (_: Exception) {
            false
        }
        if (!saved) removeCredentialEntries(current)
        return saved
    }

    /**
     * 清除凭证但保留上次服务器地址、deviceId 与设备名，便于再次登录。
     * 同步 commit()，返回是否成功写入磁盘；只能在后台/IO 线程调用。
     */
    @Synchronized
    fun clearCredentials(): Boolean {
        requireBackgroundThread("clearCredentials")
        val current = prefs ?: return false
        return removeCredentialEntries(current)
    }

    private fun removeCredentialEntries(current: SharedPreferences): Boolean {
        return try {
            current.edit()
                .remove(KEY_ACCESS_TOKEN)
                .remove(KEY_REFRESH_TOKEN)
                .remove(KEY_ACCESS_EXPIRES_AT)
                .remove(KEY_REFRESH_EXPIRES_AT)
                .commit()
        } catch (_: Exception) {
            false
        }
    }

    /** 读取并消费一次「安全存储已重建、需重新登录」提示；同一进程内只返回一次 true。 */
    @Synchronized
    fun consumeSessionClearedNotice(): Boolean {
        val value = sessionClearedNotice
        sessionClearedNotice = false
        return value
    }

    /* ---------- 离线包：仅保存硬件封装后的 VaultKey 密文（IV + ciphertext）与同步时间，绝不保存明文 ---------- */

    /** 保存独立 Keystore 认证密钥封装后的 VaultKey（Base64URL 的 IV 与密文）；同步 commit，必须后台线程调用。 */
    @Synchronized
    fun saveOfflineKeyWrap(ivB64: String, ciphertextB64: String): Boolean {
        requireBackgroundThread("saveOfflineKeyWrap")
        val current = prefs ?: return false
        if (ivB64.isBlank() || ciphertextB64.isBlank()) return false
        return try {
            current.edit()
                .putString(KEY_OFFLINE_WRAP_IV, ivB64)
                .putString(KEY_OFFLINE_WRAP_CT, ciphertextB64)
                .commit()
        } catch (_: Exception) {
            false
        }
    }

    @Synchronized
    fun loadOfflineKeyWrap(): Pair<String, String>? {
        val iv = readString(KEY_OFFLINE_WRAP_IV)
        val ct = readString(KEY_OFFLINE_WRAP_CT)
        if (iv.isBlank() || ct.isBlank()) return null
        return iv to ct
    }

    /** 清除硬件封装的 VaultKey；返回是否已成功提交（失败时调用方仍会删除 Keystore 别名与离线包）。 */
    @Synchronized
    fun clearOfflineKeyWrap(): Boolean {
        requireBackgroundThread("clearOfflineKeyWrap")
        val current = prefs ?: return false
        return try {
            current.edit()
                .remove(KEY_OFFLINE_WRAP_IV)
                .remove(KEY_OFFLINE_WRAP_CT)
                .commit()
        } catch (_: Exception) {
            false
        }
    }

    val offlineLastSyncAt: Long
        @Synchronized get() = try {
            prefs?.getLong(KEY_OFFLINE_LAST_SYNC, 0L)?.coerceAtLeast(0L) ?: 0L
        } catch (_: Exception) {
            0L
        }

    val offlineModeEnabled: Boolean
        @Synchronized get() = try {
            prefs?.getBoolean(KEY_OFFLINE_MODE, false) ?: false
        } catch (_: Exception) {
            false
        }

    @Synchronized
    fun setOfflineMode(enabled: Boolean): Boolean {
        requireBackgroundThread("setOfflineMode")
        val current = prefs ?: return false
        val saved = try {
            current.edit().putBoolean(KEY_OFFLINE_MODE, enabled).commit()
        } catch (_: Exception) {
            false
        }
        if (saved) {
            _settings.value = _settings.value.copy(offlineMode = enabled)
        }
        return saved
    }

    @Synchronized
    fun setOfflineLastSyncAt(timestampMs: Long): Boolean {
        requireBackgroundThread("setOfflineLastSyncAt")
        val current = prefs ?: return false
        return try {
            current.edit().putLong(KEY_OFFLINE_LAST_SYNC, timestampMs.coerceAtLeast(0L)).commit()
        } catch (_: Exception) {
            false
        }
    }

    /** 仅清除离线快照元数据（关闭离线模式并清同步时间），保留独立硬件封装 VaultKey 供在线快捷生物解锁继续使用。 */
    @Synchronized
    fun clearOfflineSnapshotMetadata(): Boolean {
        requireBackgroundThread("clearOfflineSnapshotMetadata")
        val current = prefs ?: return false
        val saved = try {
            current.edit()
                .putBoolean(KEY_OFFLINE_MODE, false)
                .remove(KEY_OFFLINE_LAST_SYNC)
                .commit()
        } catch (_: Exception) {
            false
        }
        if (saved) {
            _settings.value = _settings.value.copy(offlineMode = false)
        }
        return saved
    }

    /** 清除离线包相关全部 SecureStore 条目（硬件封装 VaultKey、离线模式开关、同步时间）；不触碰登录令牌。 */
    @Synchronized
    fun clearOfflineArtifacts(): Boolean {
        requireBackgroundThread("clearOfflineArtifacts")
        val current = prefs ?: return false
        val saved = try {
            current.edit()
                .remove(KEY_OFFLINE_WRAP_IV)
                .remove(KEY_OFFLINE_WRAP_CT)
                .remove(KEY_OFFLINE_LAST_SYNC)
                .remove(KEY_OFFLINE_MODE)
                .commit()
        } catch (_: Exception) {
            false
        }
        if (saved) {
            _settings.value = _settings.value.copy(offlineMode = false)
        }
        return saved
    }

    @Synchronized
    fun setTheme(theme: AppTheme) {
        applySetting { it.putString(KEY_THEME, theme.storageValue) }
        _settings.value = _settings.value.copy(theme = theme)
    }

    @Synchronized
    fun setBiometricLock(enabled: Boolean) {
        applySetting { it.putBoolean(KEY_BIOMETRIC_LOCK, enabled) }
        _settings.value = _settings.value.copy(biometricLock = enabled)
    }

    @Synchronized
    fun setBlockScreenshots(enabled: Boolean) {
        applySetting { it.putBoolean(KEY_BLOCK_SCREENSHOTS, enabled) }
        _settings.value = _settings.value.copy(blockScreenshots = enabled)
    }

    @Synchronized
    fun setClipboardClearSeconds(seconds: Int) {
        val safe = if (seconds in ALLOWED_CLIPBOARD_SECONDS) seconds else 30
        applySetting { it.putInt(KEY_CLIPBOARD_SECONDS, safe) }
        _settings.value = _settings.value.copy(clipboardClearSeconds = safe)
    }

    /** 非关键设置走异步 apply()；存储不可用时只更新进程内状态，不抛出也不降级写明文。 */
    private fun applySetting(change: (SharedPreferences.Editor) -> SharedPreferences.Editor) {
        val current = prefs ?: return
        try {
            change(current.edit()).apply()
        } catch (_: Exception) {
            // 非关键设置写入失败不影响界面状态更新，下次启动回到默认值。
        }
    }

    /** 仅用于初始化阶段的严格读取：任何条目无法解密都会抛出，由调用方触发清理重建。 */
    private fun readSettings(current: SharedPreferences): AppSettings {
        val clipboard = current.getInt(KEY_CLIPBOARD_SECONDS, 30)
        return AppSettings(
            theme = AppTheme.from(current.getString(KEY_THEME, AppTheme.System.storageValue).orEmpty()),
            biometricLock = current.getBoolean(KEY_BIOMETRIC_LOCK, false),
            blockScreenshots = current.getBoolean(KEY_BLOCK_SCREENSHOTS, true),
            clipboardClearSeconds = if (clipboard in ALLOWED_CLIPBOARD_SECONDS) clipboard else 30,
            offlineMode = current.getBoolean(KEY_OFFLINE_MODE, false),
        )
    }

    companion object {
        private const val FILE_NAME = "muse_vault_secure_prefs_v1"
        private const val SHARED_PREFS_DIR = "shared_prefs"
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEY_BASE_URL = "server_base_url"
        private const val KEY_DEVICE_ID = "mobile_device_id"
        private const val KEY_DEVICE_NAME = "mobile_device_name"
        private const val KEY_ACCESS_TOKEN = "mobile_access_token"
        private const val KEY_REFRESH_TOKEN = "mobile_refresh_token"
        private const val KEY_ACCESS_EXPIRES_AT = "mobile_access_expires_at"
        private const val KEY_REFRESH_EXPIRES_AT = "mobile_refresh_expires_at"
        private const val KEY_THEME = "theme"
        private const val KEY_BIOMETRIC_LOCK = "biometric_lock"
        private const val KEY_BLOCK_SCREENSHOTS = "block_screenshots"
        private const val KEY_CLIPBOARD_SECONDS = "clipboard_clear_seconds"
        private const val KEY_OFFLINE_WRAP_IV = "offline_keywrap_iv"
        private const val KEY_OFFLINE_WRAP_CT = "offline_keywrap_ciphertext"
        private const val KEY_OFFLINE_LAST_SYNC = "offline_last_sync_at"
        private const val KEY_OFFLINE_MODE = "offline_mode_enabled"
        val ALLOWED_CLIPBOARD_SECONDS = setOf(0, 15, 30, 60)

        /**
         * 初始化阶段出现未预期异常时的只读空态：不读写任何首选项或 Keystore，
         * 设置取安全默认值，所有关键写入返回 false，由登录页引导重新登录。
         */
        internal fun unavailable(context: Context): SecureStore = SecureStore(context, true)
    }
}
