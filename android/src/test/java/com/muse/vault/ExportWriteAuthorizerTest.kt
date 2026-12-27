package com.muse.vault

import com.muse.vault.core.ExportWriteAuthorizer
import com.muse.vault.core.SafExportKind
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ExportWriteAuthorizerTest {
    private var now = 1_000L
    private val auth = ExportWriteAuthorizer(clock = { now }, ttlMs = 120_000L)

    @Test
    fun normalPickerFlowWritesExactlyOnceToReturnedUriForMatchingRequest() {
        val token = auth.begin(SafExportKind.BACKUP, "{\"encrypted\":true}")
        assertTrue(auth.markPickerLaunched(token))
        auth.onHostStop() // 系统文件选择器导致的一次 onStop：载荷仍被授权
        assertTrue(auth.hasPending())
        assertEquals("{\"encrypted\":true}", auth.onPickerResult(SafExportKind.BACKUP, "content://provider/doc/1"))
        assertNull(auth.onPickerResult(SafExportKind.BACKUP, "content://provider/doc/1")) // 一次性，重复回调不再写
        assertNull(auth.onPickerResult(SafExportKind.BACKUP, "content://provider/doc/2")) // 第二个 URI 不再授权
        assertFalse(auth.hasPending())
    }

    @Test
    fun ordinaryBackgroundBeforePickerLaunchDiscardsPayload() {
        auth.begin(SafExportKind.TEXT, "account----password----totp")
        // 还未声明启动 picker 就 onStop（用户按 Home / 锁屏）：普通后台，必须丢弃。
        auth.onHostStop()
        assertFalse(auth.hasPending())
        assertNull(auth.onPickerResult(SafExportKind.TEXT, "content://provider/doc/x"))
    }

    @Test
    fun secondOnStopDuringAuthorizationDiscardsPayload() {
        val token = auth.begin(SafExportKind.TEXT, "plaintext export")
        assertTrue(auth.markPickerLaunched(token))
        auth.onHostStop() // 第一次：容忍（picker）
        assertTrue(auth.hasPending())
        auth.onHostStop() // 授权期间再次进入后台：不再容忍
        assertFalse(auth.hasPending())
        assertNull(auth.onPickerResult(SafExportKind.TEXT, "content://provider/doc/x"))
    }

    @Test
    fun pickerWithoutOnStopStillAllowsResultButOnlyOnce() {
        // 某些系统/窗口模式下选择器不一定触发 onStop：仍必须声明过 picker 启动才允许返回载荷。
        val token = auth.begin(SafExportKind.BACKUP, "backup-json")
        assertTrue(auth.markPickerLaunched(token))
        assertEquals("backup-json", auth.onPickerResult(SafExportKind.BACKUP, "content://provider/doc/b"))
        assertNull(auth.onPickerResult(SafExportKind.BACKUP, "content://provider/doc/b"))
    }

    @Test
    fun wrongKindWrongUriCancelOrEmptyUriNeverReturnsPayload() {
        var token = auth.begin(SafExportKind.BACKUP, "backup-json")
        auth.markPickerLaunched(token)
        auth.onHostStop()
        assertNull(auth.onPickerResult(SafExportKind.TEXT, "content://provider/doc/b")) // 类型不匹配，且立即清除
        assertFalse(auth.hasPending())

        token = auth.begin(SafExportKind.BACKUP, "backup-json-2")
        auth.markPickerLaunched(token)
        auth.onHostStop()
        assertNull(auth.onPickerResult(SafExportKind.BACKUP, null)) // 用户取消
        assertFalse(auth.hasPending())

        token = auth.begin(SafExportKind.TEXT, "text-2")
        auth.markPickerLaunched(token)
        auth.onHostStop()
        assertNull(auth.onPickerResult(SafExportKind.TEXT, "  "))
        assertFalse(auth.hasPending())

        token = auth.begin(SafExportKind.TEXT, "text-3")
        auth.markPickerLaunched(token)
        auth.cancel() // 登出/吊销/页面销毁
        assertNull(auth.onPickerResult(SafExportKind.TEXT, "content://provider/doc/t"))
    }

    @Test
    fun resultWithoutDeclaredPickerLaunchIsRejected() {
        auth.begin(SafExportKind.TEXT, "text-no-launch")
        assertNull(auth.onPickerResult(SafExportKind.TEXT, "content://provider/doc/t"))
        assertFalse(auth.hasPending())
    }

    @Test
    fun authorizationExpiresAfterShortTtl() {
        assertEquals(120_000L, ExportWriteAuthorizer.DEFAULT_TTL_MS)
        val token = auth.begin(SafExportKind.BACKUP, "backup-expiring")
        assertTrue(auth.markPickerLaunched(token))
        auth.onHostStop()
        now += 120_000L // 恰好到期仍有效
        assertEquals("backup-expiring", auth.onPickerResult(SafExportKind.BACKUP, "content://provider/doc/e"))

        now += 1L
        val token2 = auth.begin(SafExportKind.BACKUP, "backup-expired")
        assertTrue(auth.markPickerLaunched(token2))
        now += 120_001L
        assertNull(auth.onPickerResult(SafExportKind.BACKUP, "content://provider/doc/e2"))
        assertFalse(auth.hasPending())
    }

    @Test
    fun expiredBeforePickerLaunchCannotBeArmed() {
        val token = auth.begin(SafExportKind.BACKUP, "late")
        now += 120_001L
        assertFalse(auth.markPickerLaunched(token))
        assertFalse(auth.hasPending())
    }

    @Test
    fun newBeginReplacesPreviousPendingAndWrongTokenCannotArm() {
        val first = auth.begin(SafExportKind.TEXT, "first-secret")
        assertFalse(auth.markPickerLaunched("not-the-token"))
        val second = auth.begin(SafExportKind.BACKUP, "second-payload")
        assertFalse(auth.markPickerLaunched(first))
        assertEquals(SafExportKind.BACKUP, auth.pendingKind())
        assertTrue(auth.markPickerLaunched(second))
        auth.onHostStop()
        // 任何 kind 不匹配的返回都是失败关闭：不给载荷，同时作废本次授权（不能继续等待被污染的流程）。
        assertNull(auth.onPickerResult(SafExportKind.TEXT, "content://provider/doc/first"))
        assertFalse(auth.hasPending())
        assertNull(auth.onPickerResult(SafExportKind.BACKUP, "content://provider/doc/second"))
        // 重新明确发起一次新授权后，只接受这次自己的匹配返回且仍只能写一次。
        val third = auth.begin(SafExportKind.BACKUP, "second-payload")
        assertTrue(auth.markPickerLaunched(third))
        auth.onHostStop()
        assertEquals("second-payload", auth.onPickerResult(SafExportKind.BACKUP, "content://provider/doc/third"))
        assertFalse(auth.hasPending())
        assertNull(auth.onPickerResult(SafExportKind.BACKUP, "content://provider/doc/third"))
    }

    @Test
    fun doubleArmOrResultAfterCancelIsSafe() {
        val token = auth.begin(SafExportKind.BACKUP, "payload")
        assertTrue(auth.markPickerLaunched(token))
        assertFalse(auth.markPickerLaunched(token))
        auth.cancel()
        assertFalse(auth.hasPending())
        assertNull(auth.onPickerResult(SafExportKind.BACKUP, "content://provider/doc/b"))
    }
}
