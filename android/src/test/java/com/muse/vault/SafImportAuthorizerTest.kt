package com.muse.vault

import com.muse.vault.core.SafImportAuthorizer
import com.muse.vault.core.SafImportKind
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** R-M6：根部 OpenDocument 导入 token 的一次性/上下文绑定/跨 onStop 自锁保留与失败关闭矩阵。 */
class SafImportAuthorizerTest {
    private var now = 5_000L
    private val auth = SafImportAuthorizer(clock = { now }, ttlMs = 180_000L)
    private val originA = "https://vault-a.example.com:443"
    private val originB = "https://vault-b.example.com:443"
    private val backupUri = "content://provider/doc/backup"
    private val textUri = "content://provider/doc/accounts"

    private fun beginBackup(): String = auth.begin(SafImportKind.BACKUP, originA) ?: throw AssertionError("begin failed")

    @Test
    fun R_M6_pickerOnStopSelfLockThenUnlockRetainsTokenAndReturnsTextExactlyOnce() {
        val token = beginBackup()
        assertTrue(auth.markPickerLaunched(token))
        auth.onHostStop() // 系统 OpenDocument 导致 onStop；v3 此时照常自锁/清 VaultKey/关闭旧 Sheet。
        assertTrue("picker-caused first stop must not discard pending import", auth.hasPending())
        assertEquals(SafImportKind.BACKUP, auth.pendingKind())
        // 自锁期间仅能拿到非敏感就绪描述，没有文本可泄漏；也不因锁定本身丢 token。
        assertNull(auth.readyMeta())
        val grant = auth.onPickerResult(SafImportKind.BACKUP, backupUri) ?: throw AssertionError("valid result rejected")
        assertEquals(token, grant.token)
        assertEquals(originA, grant.expectedUrl)
        assertEquals(backupUri, grant.uri)
        // URI 返回后的自锁期间仍保留；读取完成后仅发布非敏感元数据。
        assertTrue(auth.completeRead(token, "vault-backup.json", "{\"ciphertext\":\"opaque\"}"))
        val meta = auth.readyMeta() ?: throw AssertionError("ready meta missing")
        assertEquals(token, meta.token)
        assertEquals(SafImportKind.BACKUP, meta.kind)
        assertEquals(originA, meta.expectedUrl)
        // 用户重新解锁后取走：内容完整、只一次、随后整个槽位清空。
        val payload = auth.takeReady(token, SafImportKind.BACKUP, originA) ?: throw AssertionError("ready payload missing")
        assertEquals("{\"ciphertext\":\"opaque\"}", payload.text)
        assertEquals("vault-backup.json", payload.fileName)
        assertNull(payload.targetTag)
        assertNull(auth.takeReady(token, SafImportKind.BACKUP, originA))
        assertFalse(auth.hasPending())
    }

    @Test
    fun R_M6_textImportBindsTargetGroupAndExpectedOrigin() {
        val token = auth.begin(SafImportKind.TEXT, originA, "工作") ?: throw AssertionError("begin failed")
        assertTrue(auth.markPickerLaunched(token))
        auth.onHostStop()
        val grant = auth.onPickerResult(SafImportKind.TEXT, textUri) ?: throw AssertionError("valid result rejected")
        assertEquals("工作", grant.targetTag)
        assertTrue(auth.completeRead(token, "accounts.txt", "alice----secret----"))
        val payload = auth.takeReady(token, SafImportKind.TEXT, originA) ?: throw AssertionError("ready payload missing")
        assertEquals("工作", payload.targetTag)
        assertEquals("alice----secret----", payload.text)
        // 文本导入必须有明确目标分组；缺失上下文直接拒绝，不创建可被误用到别的分组的 token。
        assertNull(auth.begin(SafImportKind.TEXT, originA, null))
        assertNull(auth.begin(SafImportKind.TEXT, originA, " "))
        assertNull(auth.begin("unknown", originA))
        assertNull(auth.begin(SafImportKind.BACKUP, " "))
    }

    @Test
    fun R_M6_ordinaryBackgroundBeforePickerLaunchDiscardsAuthorization() {
        val token = beginBackup()
        auth.onHostStop()
        assertFalse(auth.hasPending())
        assertNull(auth.onPickerResult(SafImportKind.BACKUP, backupUri))
        assertNull(auth.takeReady(token, SafImportKind.BACKUP, originA))
    }

    @Test
    fun R_M6_secondOnStopOrBackgroundAfterReadyClearsTokenAndPlaintext() {
        val first = beginBackup()
        assertTrue(auth.markPickerLaunched(first))
        auth.onHostStop()
        auth.onHostStop() // 授权期间第二次 onStop：不再容忍
        assertFalse(auth.hasPending())
        assertNull(auth.onPickerResult(SafImportKind.BACKUP, backupUri))

        val second = beginBackup()
        assertTrue(auth.markPickerLaunched(second))
        auth.onHostStop()
        assertNotNull(auth.onPickerResult(SafImportKind.BACKUP, backupUri))
        assertTrue(auth.completeRead(second, "backup.json", "sensitive-plaintext"))
        assertNotNull(auth.readyMeta())
        auth.onHostStop() // READY 后普通切后台：清掉文本，解锁后也不能再取
        assertNull(auth.readyMeta())
        assertNull(auth.takeReady(second, SafImportKind.BACKUP, originA))
        assertFalse(auth.hasPending())
    }

    @Test
    fun R_M6_withoutSystemOnStopResultStillWorksOnlyWhenPickerWasDeclaredAndOnlyOnce() {
        val token = beginBackup()
        assertNull(auth.onPickerResult(SafImportKind.BACKUP, backupUri)) // 未声明 launch：失败关闭并清槽
        assertFalse(auth.hasPending())

        val again = beginBackup()
        assertTrue(auth.markPickerLaunched(again))
        assertFalse(auth.markPickerLaunched(again))
        val grant = auth.onPickerResult(SafImportKind.BACKUP, backupUri) ?: throw AssertionError("expected grant")
        assertEquals(again, grant.token)
        assertNotEquals(token, again)
        assertNull("duplicate ActivityResult cannot regain authorization", auth.onPickerResult(SafImportKind.BACKUP, backupUri))
        assertFalse("duplicate result fails closed and clears the slot", auth.completeRead(again, "b.json", "opaque"))
        assertFalse(auth.hasPending())

        val third = beginBackup()
        assertTrue(auth.markPickerLaunched(third))
        assertNotNull(auth.onPickerResult(SafImportKind.BACKUP, backupUri))
        assertTrue(auth.completeRead(third, "b.json", "opaque"))
        assertNotNull(auth.takeReady(third, SafImportKind.BACKUP, originA))
        assertNull(auth.takeReady(third, SafImportKind.BACKUP, originA))
    }

    @Test
    fun R_M6_wrongKindCancelBlankUriAndWrongTokenNeverLeakPayload() {
        var token = beginBackup()
        assertTrue(auth.markPickerLaunched(token))
        auth.onHostStop()
        assertNull(auth.onPickerResult(SafImportKind.TEXT, backupUri)) // 错 launcher/kind：清槽
        assertFalse(auth.hasPending())

        token = beginBackup()
        assertTrue(auth.markPickerLaunched(token))
        auth.onHostStop()
        assertNull(auth.onPickerResult(SafImportKind.BACKUP, null)) // 用户取消
        assertFalse(auth.hasPending())

        token = beginBackup()
        assertTrue(auth.markPickerLaunched(token))
        auth.onHostStop()
        assertNull(auth.onPickerResult(SafImportKind.BACKUP, "  "))

        token = beginBackup()
        assertTrue(auth.markPickerLaunched(token))
        auth.onHostStop()
        val grant = auth.onPickerResult(SafImportKind.BACKUP, backupUri)!!
        assertFalse(auth.completeRead("not-the-token", "b.json", "secret")) // 错 token 不能写入
        assertTrue(auth.completeRead(token, "b.json", "secret"))
        assertNull(auth.takeReady("not-the-token", SafImportKind.BACKUP, originA))
        assertNull(auth.takeReady(grant.token, SafImportKind.TEXT, originA))
        assertNotNull("wrong token/kind probes must not consume owner's payload", auth.takeReady(grant.token, SafImportKind.BACKUP, originA))
    }

    @Test
    fun R_M6_originMismatchOrLogoutCancelFailsClosedAndConsumesSlot() {
        var token = beginBackup()
        assertTrue(auth.markPickerLaunched(token))
        auth.onHostStop()
        assertNotNull(auth.onPickerResult(SafImportKind.BACKUP, backupUri))
        assertTrue(auth.completeRead(token, "b.json", "secret"))
        assertNull("session moved to another server: payload must not be delivered", auth.takeReady(token, SafImportKind.BACKUP, originB))
        assertFalse(auth.hasPending())
        assertNull(auth.takeReady(token, SafImportKind.BACKUP, originA))

        token = beginBackup()
        assertTrue(auth.markPickerLaunched(token))
        auth.onHostStop()
        assertNotNull(auth.onPickerResult(SafImportKind.BACKUP, backupUri))
        assertTrue(auth.completeRead(token, "b.json", "secret"))
        auth.cancel() // 登出/吊销/会话重建立即丢弃
        assertFalse(auth.hasPending())
        assertNull(auth.readyMeta())
        assertNull(auth.takeReady(token, SafImportKind.BACKUP, originA))
    }

    @Test
    fun R_M6_readFailuresAndReadResultAfterCancelOrReplacementNeverReviveOldPayload() {
        var token = beginBackup()
        assertTrue(auth.markPickerLaunched(token))
        assertNotNull(auth.onPickerResult(SafImportKind.BACKUP, backupUri))
        assertTrue(auth.failRead(token))
        assertFalse(auth.hasPending())
        assertFalse("stale read failure cannot clear a newer flow", auth.failRead(token))

        token = beginBackup()
        assertTrue(auth.markPickerLaunched(token))
        assertNotNull(auth.onPickerResult(SafImportKind.BACKUP, backupUri))
        auth.cancel()
        assertFalse("late IO completion after logout cannot stage plaintext", auth.completeRead(token, "b.json", "secret"))
        assertNull(auth.readyMeta())

        val old = beginBackup()
        assertTrue(auth.markPickerLaunched(old))
        val oldGrant = auth.onPickerResult(SafImportKind.BACKUP, backupUri)!!
        val newer = auth.begin(SafImportKind.TEXT, originA, "个人")!!
        assertFalse(auth.completeRead(oldGrant.token, "old.json", "old-secret"))
        assertTrue(auth.markPickerLaunched(newer))
        assertNotNull(auth.onPickerResult(SafImportKind.TEXT, textUri))
        assertTrue(auth.completeRead(newer, "new.txt", "new-text"))
        assertEquals("new-text", auth.takeReady(newer, SafImportKind.TEXT, originA)?.text)
        assertNull(auth.takeReady(old, SafImportKind.BACKUP, originA))
    }

    @Test
    fun R_M6_expiryAtEveryPhaseFailsClosedForBothPickerAndReady() {
        assertEquals(180_000L, SafImportAuthorizer.DEFAULT_TTL_MS)
        var token = beginBackup()
        assertTrue(auth.markPickerLaunched(token))
        auth.onHostStop()
        now += 180_000L // 恰好到期仍有效
        assertNotNull(auth.onPickerResult(SafImportKind.BACKUP, backupUri))
        assertTrue(auth.completeRead(token, "b.json", "exact-boundary"))
        assertEquals("exact-boundary", auth.takeReady(token, SafImportKind.BACKUP, originA)?.text)

        now += 1L
        val neverLaunched = beginBackup()
        now += 180_001L
        assertFalse("expired picking token cannot be armed", auth.markPickerLaunched(neverLaunched))
        assertFalse(auth.hasPending())
        assertNull(auth.onPickerResult(SafImportKind.BACKUP, backupUri))

        token = beginBackup()
        assertTrue(auth.markPickerLaunched(token))
        assertNotNull(auth.onPickerResult(SafImportKind.BACKUP, backupUri))
        now += 180_001L
        assertFalse(auth.completeRead(token, "late.json", "late-secret"))
        assertFalse(auth.hasPending())

        token = beginBackup()
        assertTrue(auth.markPickerLaunched(token))
        assertNotNull(auth.onPickerResult(SafImportKind.BACKUP, backupUri))
        assertTrue(auth.completeRead(token, "b.json", "ready-expires"))
        now += 180_001L
        assertNull(auth.readyMeta())
        assertNull(auth.takeReady(token, SafImportKind.BACKUP, originA))
        assertFalse(auth.hasPending())
    }
}
