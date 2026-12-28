package com.muse.vault.core.offline

import com.muse.vault.core.ZkModeUi

/**
 * 严格的二选一数据源模式（纯 JVM 可测）：
 * - [ONLINE]：只从远端服务器实时拉取与写入，磁盘绝不保留离线快照包；
 * - [OFFLINE]：只从本机加密快照读取（只读），绝不发起云端业务拉取或修改。
 *
 * 快捷生物识别硬件封装（[OfflineKeyWrap]）独立于本模式存在，两种模式下均可使用。
 */
enum class VaultDataMode {
    ONLINE,
    OFFLINE,
}

/** 冷启动时的模式路由结果。 */
enum class StartupModeDecision {
    /** 用户已显式开启离线模式且本机存在有效快照：零网络请求直接进入离线只读门禁。 */
    OFFLINE,

    /** 用户处于在线模式：清理任何历史残留快照后正常联网启动，断网时绝不暗中切离线。 */
    ONLINE,

    /** 持久化记录为离线模式但快照缺失或已损坏：清理残留并恢复为在线模式，向用户提示后联网启动。 */
    ONLINE_RECOVER_MISSING_SNAPSHOT,
}

/**
 * 当前模式对全部 UI 控件与交互入口的即时能力矩阵（纯 JVM 可测）。
 * 任何控件都可直接观察 [com.muse.vault.core.VaultUiState.capabilities] / `offlineMode` / `readOnly`，
 * 确保开启或关闭离线模式开关时所有界面状态即时同步。
 */
data class OfflineUiCapabilities(
    val dataMode: VaultDataMode,
    val canEditAccounts: Boolean,
    val canEditTags: Boolean,
    val canImportOrExportText: Boolean,
    val canBackupOrRestore: Boolean,
    val canScanWebLogin: Boolean,
    val canManageDevices: Boolean,
    val canRefreshFromCloud: Boolean,
    val keepsLocalOfflineSnapshot: Boolean,
    val usesCloudFetch: Boolean,
    val shouldAutoDismissWriteSheets: Boolean,
)

/**
 * 离线模式 / 在线模式严格互斥策略（纯 Kotlin，无 Android 依赖）。
 */
object OfflineModePolicy {
    /** 强制二选一不变量：在线模式下绝不保留离线快照。 */
    fun allowsSnapshotInOnlineMode(): Boolean = false

    /** 强制二选一不变量：离线模式下绝不发起云端业务拉取。 */
    fun allowsOnlineFetchInOfflineMode(): Boolean = false

    fun dataMode(offlineMode: Boolean): VaultDataMode =
        if (offlineMode) VaultDataMode.OFFLINE else VaultDataMode.ONLINE

    fun resolveStartupMode(
        savedOfflineMode: Boolean,
        hasValidSnapshot: Boolean,
    ): StartupModeDecision = when {
        savedOfflineMode && hasValidSnapshot -> StartupModeDecision.OFFLINE
        savedOfflineMode && !hasValidSnapshot -> StartupModeDecision.ONLINE_RECOVER_MISSING_SNAPSHOT
        else -> StartupModeDecision.ONLINE
    }

    fun capabilitiesFor(
        zkMode: ZkModeUi,
        zkUnlocked: Boolean,
        offlineMode: Boolean,
    ): OfflineUiCapabilities {
        val ready = zkMode == ZkModeUi.Legacy || (zkMode == ZkModeUi.Active && zkUnlocked)
        val onlineReady = ready && !offlineMode
        val mode = dataMode(offlineMode)
        return OfflineUiCapabilities(
            dataMode = mode,
            canEditAccounts = onlineReady,
            canEditTags = onlineReady,
            canImportOrExportText = onlineReady,
            canBackupOrRestore = onlineReady,
            canScanWebLogin = onlineReady,
            canManageDevices = !offlineMode,
            canRefreshFromCloud = !offlineMode && ready,
            keepsLocalOfflineSnapshot = offlineMode,
            usesCloudFetch = !offlineMode,
            shouldAutoDismissWriteSheets = offlineMode,
        )
    }

    fun canSwitchToOffline(
        zkMode: ZkModeUi,
        zkUnlocked: Boolean,
        currentlyOffline: Boolean,
        busy: Boolean,
    ): Boolean = !busy && !currentlyOffline && zkMode == ZkModeUi.Active && zkUnlocked

    fun canSwitchToOnline(
        zkMode: ZkModeUi,
        zkUnlocked: Boolean,
        currentlyOffline: Boolean,
        busy: Boolean,
    ): Boolean = !busy && currentlyOffline && zkMode == ZkModeUi.Active && zkUnlocked
}
