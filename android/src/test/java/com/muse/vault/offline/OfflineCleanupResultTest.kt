package com.muse.vault.offline

import com.muse.vault.core.offline.OfflineCleanupResult
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** L-7：只有每一步都确认成功才允许宣称清除完成；失败项必须如实列出。 */
class OfflineCleanupResultTest {
    private val allOk = OfflineCleanupResult(
        snapshotDeleted = true,
        tempFilesCleared = true,
        hardwareAliasDeleted = true,
        packageKeyDeleted = true,
        secureStoreCleared = true,
    )

    @Test
    fun completeRequiresEveryOfflineStepAndCredentialsConfirmation() {
        assertTrue(allOk.complete)
        assertEquals("", allOk.failureSummary())
        val failures = listOf(
            allOk.copy(snapshotDeleted = false) to "离线快照文件",
            allOk.copy(tempFilesCleared = false) to "离线快照临时文件",
            allOk.copy(hardwareAliasDeleted = false) to "Keystore 别名",
            allOk.copy(packageKeyDeleted = false) to "离线包密钥别名",
            allOk.copy(secureStoreCleared = false) to "离线封装记录",
            allOk.copy(credentialsCleared = false) to "登录凭证",
        )
        for ((result, expectedText) in failures) {
            assertFalse(result.complete)
            assertTrue("summary should mention $expectedText: ${result.failureSummary()}", result.failureSummary().contains(expectedText))
        }
    }

    @Test
    fun multipleFailuresAreAllReportedAndDefaultDoesNotInventCredentialFailure() {
        val multi = allOk.copy(snapshotDeleted = false, packageKeyDeleted = false, credentialsCleared = false)
        assertFalse(multi.complete)
        val summary = multi.failureSummary()
        assertTrue(summary.contains("离线快照文件"))
        assertTrue(summary.contains("离线包密钥别名"))
        assertTrue(summary.contains("登录凭证"))
        assertFalse(summary.contains("临时文件"))
        // 仓库层只负责离线产物时默认不声称也不误报凭证清理状态。
        val offlineOnly = allOk.copy(snapshotDeleted = false)
        assertTrue(offlineOnly.credentialsCleared)
        assertEquals("离线快照文件", offlineOnly.failureSummary())
    }
}
