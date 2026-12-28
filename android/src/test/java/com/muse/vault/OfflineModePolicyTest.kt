package com.muse.vault

import com.muse.vault.core.AppSettings
import com.muse.vault.core.VaultUiState
import com.muse.vault.core.ZkModeUi
import com.muse.vault.core.offline.OfflineModePolicy
import com.muse.vault.core.offline.StartupModeDecision
import com.muse.vault.core.offline.VaultDataMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 任务 2 回归测试：在线模式与离线模式严格二选一策略、冷启动路由以及面向所有 UI 控件的即时能力矩阵。
 */
class OfflineModePolicyTest {

    @Test
    fun strictMutualExclusionInvariantsAlwaysHold() {
        assertFalse(OfflineModePolicy.allowsSnapshotInOnlineMode())
        assertFalse(OfflineModePolicy.allowsOnlineFetchInOfflineMode())
        assertFalse(AppSettings().offlineMode)

        for (zkMode in ZkModeUi.entries) {
            for (unlocked in listOf(false, true)) {
                for (offline in listOf(false, true)) {
                    val caps = OfflineModePolicy.capabilitiesFor(zkMode, unlocked, offline)
                    // 任何时刻都不允许同时“保留离线快照”又“在线拉取云端”
                    assertTrue(
                        "online fetch and local offline snapshot must be strictly exclusive",
                        caps.keepsLocalOfflineSnapshot xor caps.usesCloudFetch,
                    )
                    assertEquals(if (offline) VaultDataMode.OFFLINE else VaultDataMode.ONLINE, caps.dataMode)
                    assertEquals(offline, caps.shouldAutoDismissWriteSheets)
                }
            }
        }
    }

    @Test
    fun startupModeHonorsSavedSwitchAndNeverSilentlySwitchesOnlineToOffline() {
        // 显式开启离线开关且有有效快照 → 零网络进入离线模式
        assertEquals(
            StartupModeDecision.OFFLINE,
            OfflineModePolicy.resolveStartupMode(savedOfflineMode = true, hasValidSnapshot = true),
        )
        // 显式开启离线开关但快照损坏/缺失 → 恢复在线模式并清理残留
        assertEquals(
            StartupModeDecision.ONLINE_RECOVER_MISSING_SNAPSHOT,
            OfflineModePolicy.resolveStartupMode(savedOfflineMode = true, hasValidSnapshot = false),
        )
        // 在线模式即使磁盘存在历史残留快照也必须留在在线模式（并在启动时清理残留）
        assertEquals(
            StartupModeDecision.ONLINE,
            OfflineModePolicy.resolveStartupMode(savedOfflineMode = false, hasValidSnapshot = true),
        )
        assertEquals(
            StartupModeDecision.ONLINE,
            OfflineModePolicy.resolveStartupMode(savedOfflineMode = false, hasValidSnapshot = false),
        )
    }

    @Test
    fun offlineModeImmediatelyDisablesAllWriteAndNetworkUiCapabilities() {
        val onlineCaps = OfflineModePolicy.capabilitiesFor(
            zkMode = ZkModeUi.Active,
            zkUnlocked = true,
            offlineMode = false,
        )
        assertEquals(VaultDataMode.ONLINE, onlineCaps.dataMode)
        assertTrue(onlineCaps.canEditAccounts)
        assertTrue(onlineCaps.canEditTags)
        assertTrue(onlineCaps.canImportOrExportText)
        assertTrue(onlineCaps.canBackupOrRestore)
        assertTrue(onlineCaps.canScanWebLogin)
        assertTrue(onlineCaps.canManageDevices)
        assertTrue(onlineCaps.canRefreshFromCloud)
        assertFalse(onlineCaps.keepsLocalOfflineSnapshot)
        assertTrue(onlineCaps.usesCloudFetch)
        assertFalse(onlineCaps.shouldAutoDismissWriteSheets)

        val offlineCaps = OfflineModePolicy.capabilitiesFor(
            zkMode = ZkModeUi.Active,
            zkUnlocked = true,
            offlineMode = true,
        )
        assertEquals(VaultDataMode.OFFLINE, offlineCaps.dataMode)
        assertFalse(offlineCaps.canEditAccounts)
        assertFalse(offlineCaps.canEditTags)
        assertFalse(offlineCaps.canImportOrExportText)
        assertFalse(offlineCaps.canBackupOrRestore)
        assertFalse(offlineCaps.canScanWebLogin)
        assertFalse(offlineCaps.canManageDevices)
        assertFalse(offlineCaps.canRefreshFromCloud)
        assertTrue(offlineCaps.keepsLocalOfflineSnapshot)
        assertFalse(offlineCaps.usesCloudFetch)
        assertTrue(offlineCaps.shouldAutoDismissWriteSheets)
    }

    @Test
    fun modeSwitchGuardsAreMutuallyExclusiveAndRequireUnlockedActiveVault() {
        assertTrue(OfflineModePolicy.canSwitchToOffline(ZkModeUi.Active, zkUnlocked = true, currentlyOffline = false, busy = false))
        assertFalse(OfflineModePolicy.canSwitchToOnline(ZkModeUi.Active, zkUnlocked = true, currentlyOffline = false, busy = false))

        assertFalse(OfflineModePolicy.canSwitchToOffline(ZkModeUi.Active, zkUnlocked = true, currentlyOffline = true, busy = false))
        assertTrue(OfflineModePolicy.canSwitchToOnline(ZkModeUi.Active, zkUnlocked = true, currentlyOffline = true, busy = false))

        // 锁定、忙碌、Legacy/Unknown/Migrating 一律禁止切换
        assertFalse(OfflineModePolicy.canSwitchToOffline(ZkModeUi.Active, zkUnlocked = false, currentlyOffline = false, busy = false))
        assertFalse(OfflineModePolicy.canSwitchToOnline(ZkModeUi.Active, zkUnlocked = false, currentlyOffline = true, busy = false))
        assertFalse(OfflineModePolicy.canSwitchToOffline(ZkModeUi.Active, zkUnlocked = true, currentlyOffline = false, busy = true))
        assertFalse(OfflineModePolicy.canSwitchToOnline(ZkModeUi.Active, zkUnlocked = true, currentlyOffline = true, busy = true))
        for (nonActive in listOf(ZkModeUi.Legacy, ZkModeUi.Unknown, ZkModeUi.Migrating)) {
            assertFalse(OfflineModePolicy.canSwitchToOffline(nonActive, zkUnlocked = true, currentlyOffline = false, busy = false))
            assertFalse(OfflineModePolicy.canSwitchToOnline(nonActive, zkUnlocked = true, currentlyOffline = true, busy = false))
        }
    }

    @Test
    fun vaultUiStateDerivesDataModeReadOnlyAndCapabilitiesReactively() {
        val onlineState = VaultUiState(
            zkMode = ZkModeUi.Active,
            zkUnlocked = true,
            offlineMode = false,
            offlineEnabled = false,
        )
        assertEquals(VaultDataMode.ONLINE, onlineState.dataMode)
        assertFalse(onlineState.readOnly)
        assertTrue(onlineState.capabilities.canEditAccounts)
        assertTrue(onlineState.capabilities.canScanWebLogin)
        assertTrue(onlineState.capabilities.canManageDevices)
        assertTrue(onlineState.capabilities.canRefreshFromCloud)

        val offlineState = onlineState.copy(offlineMode = true, offlineEnabled = true)
        assertEquals(VaultDataMode.OFFLINE, offlineState.dataMode)
        assertTrue(offlineState.readOnly)
        assertFalse(offlineState.capabilities.canEditAccounts)
        assertFalse(offlineState.capabilities.canEditTags)
        assertFalse(offlineState.capabilities.canImportOrExportText)
        assertFalse(offlineState.capabilities.canBackupOrRestore)
        assertFalse(offlineState.capabilities.canScanWebLogin)
        assertFalse(offlineState.capabilities.canManageDevices)
        assertFalse(offlineState.capabilities.canRefreshFromCloud)
        assertTrue(offlineState.capabilities.shouldAutoDismissWriteSheets)
    }
}
