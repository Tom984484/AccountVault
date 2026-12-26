package com.muse.vault.core

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.UUID

/**
 * 设备机密存储：域名、设备标识、Access/Refresh Token 与安全偏好全部由 Android Keystore
 * 主密钥保护的 EncryptedSharedPreferences 保存。管理员主密码从不写入这里。
 */
@Suppress("DEPRECATION")
class SecureStore(context: Context) {
    private val appContext = context.applicationContext
    private val prefs: SharedPreferences

    private val _settings: MutableStateFlow<AppSettings>
    val settings: StateFlow<AppSettings>

    init {
        val masterKey = MasterKey.Builder(appContext)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build()
        prefs = EncryptedSharedPreferences.create(
            appContext,
            FILE_NAME,
            masterKey,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
        )
        _settings = MutableStateFlow(readSettings())
        settings = _settings.asStateFlow()
    }

    val baseUrl: String
        @Synchronized get() = prefs.getString(KEY_BASE_URL, "").orEmpty()

    val accessToken: String
        @Synchronized get() = prefs.getString(KEY_ACCESS_TOKEN, "").orEmpty()

    val refreshToken: String
        @Synchronized get() = prefs.getString(KEY_REFRESH_TOKEN, "").orEmpty()

    val deviceId: String
        @Synchronized get() = prefs.getString(KEY_DEVICE_ID, "").orEmpty()

    val deviceName: String
        @Synchronized get() = prefs.getString(KEY_DEVICE_NAME, "").orEmpty()

    @Synchronized
    fun hasSession(): Boolean = baseUrl.isNotBlank() && refreshToken.isNotBlank()

    @Synchronized
    fun ensureDeviceId(): String {
        val existing = deviceId
        if (existing.matches(Regex("^[A-Za-z0-9_-]{16,128}$"))) return existing
        val fresh = UUID.randomUUID().toString()
        prefs.edit().putString(KEY_DEVICE_ID, fresh).apply()
        return fresh
    }

    @Synchronized
    fun setDeviceName(name: String) {
        prefs.edit().putString(KEY_DEVICE_NAME, name.take(64)).apply()
    }

    @Synchronized
    fun saveSession(baseUrl: String, deviceId: String, deviceName: String, tokens: TokenResponse) {
        prefs.edit()
            .putString(KEY_BASE_URL, baseUrl)
            .putString(KEY_DEVICE_ID, deviceId)
            .putString(KEY_DEVICE_NAME, deviceName.take(64))
            .putString(KEY_ACCESS_TOKEN, tokens.accessToken)
            .putString(KEY_REFRESH_TOKEN, tokens.refreshToken)
            .putLong(KEY_ACCESS_EXPIRES_AT, tokens.accessExpiresAt)
            .putLong(KEY_REFRESH_EXPIRES_AT, tokens.refreshExpiresAt)
            .apply()
    }

    @Synchronized
    fun saveTokens(tokens: TokenResponse) {
        prefs.edit()
            .putString(KEY_ACCESS_TOKEN, tokens.accessToken)
            .putString(KEY_REFRESH_TOKEN, tokens.refreshToken)
            .putLong(KEY_ACCESS_EXPIRES_AT, tokens.accessExpiresAt)
            .putLong(KEY_REFRESH_EXPIRES_AT, tokens.refreshExpiresAt)
            .apply()
    }

    /**
     * 清除凭证但保留上次服务器地址、deviceId 与设备名，便于再次登录。
     */
    @Synchronized
    fun clearCredentials() {
        prefs.edit()
            .remove(KEY_ACCESS_TOKEN)
            .remove(KEY_REFRESH_TOKEN)
            .remove(KEY_ACCESS_EXPIRES_AT)
            .remove(KEY_REFRESH_EXPIRES_AT)
            .apply()
    }

    @Synchronized
    fun setTheme(theme: AppTheme) {
        prefs.edit().putString(KEY_THEME, theme.storageValue).apply()
        _settings.value = _settings.value.copy(theme = theme)
    }

    @Synchronized
    fun setBiometricLock(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_BIOMETRIC_LOCK, enabled).apply()
        _settings.value = _settings.value.copy(biometricLock = enabled)
    }

    @Synchronized
    fun setBlockScreenshots(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_BLOCK_SCREENSHOTS, enabled).apply()
        _settings.value = _settings.value.copy(blockScreenshots = enabled)
    }

    @Synchronized
    fun setClipboardClearSeconds(seconds: Int) {
        val safe = if (seconds in ALLOWED_CLIPBOARD_SECONDS) seconds else 30
        prefs.edit().putInt(KEY_CLIPBOARD_SECONDS, safe).apply()
        _settings.value = _settings.value.copy(clipboardClearSeconds = safe)
    }

    private fun readSettings(): AppSettings {
        val clipboard = prefs.getInt(KEY_CLIPBOARD_SECONDS, 30)
        return AppSettings(
            theme = AppTheme.from(prefs.getString(KEY_THEME, AppTheme.System.storageValue).orEmpty()),
            biometricLock = prefs.getBoolean(KEY_BIOMETRIC_LOCK, false),
            blockScreenshots = prefs.getBoolean(KEY_BLOCK_SCREENSHOTS, true),
            clipboardClearSeconds = if (clipboard in ALLOWED_CLIPBOARD_SECONDS) clipboard else 30,
        )
    }

    companion object {
        private const val FILE_NAME = "muse_vault_secure_prefs_v1"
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
        val ALLOWED_CLIPBOARD_SECONDS = setOf(0, 15, 30, 60)
    }
}
