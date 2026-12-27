package com.muse.vault

import com.muse.vault.core.AuthFailureKind
import com.muse.vault.core.offline.OfflineKeyResult
import com.muse.vault.core.offline.OfflineKeyWrap
import com.muse.vault.core.offline.OfflineUnwrapStart
import com.muse.vault.core.offline.OfflineWrapFailureKind
import com.muse.vault.core.offline.OfflineWrapPolicy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * L-4 / AV-A10：离线硬件封装失败处置策略的可测部分。
 * AndroidKeyStore 内“绝不隐式新建密钥”的运行时保证需真机/instrumented 验证；这里覆盖失败分类、
 * 清封装/删别名决策，以及 beginUnwrap 在触碰 Keystore 之前对畸形封装的拒绝。
 */
class OfflineWrapPolicyTest {
    private val allKinds = OfflineWrapFailureKind.entries

    @Test
    fun retryableFailuresKeepStoredWrapAndAliasWhilePermanentFailuresClear() {
        val keep = setOf(
            OfflineWrapFailureKind.USER_NOT_AUTHENTICATED,
            OfflineWrapFailureKind.CIPHER_MISMATCH,
            OfflineWrapFailureKind.CRYPTO_ERROR,
        )
        for (kind in allKinds) {
            val expectKeep = kind in keep
            assertEquals("shouldClearStoredWrap $kind", !expectKeep, OfflineWrapPolicy.shouldClearStoredWrap(kind))
            assertEquals("shouldDeleteAlias $kind", !expectKeep, OfflineWrapPolicy.shouldDeleteAlias(kind))
            assertEquals("shouldClearStoredWrap must be the inverse of retryable for $kind", !OfflineWrapPolicy.isRetryable(kind), OfflineWrapPolicy.shouldClearStoredWrap(kind))
        }
        assertTrue(OfflineWrapPolicy.messageFor(OfflineWrapFailureKind.CRYPTO_ERROR).contains("保留"))
        assertFalse(OfflineWrapPolicy.messageFor(OfflineWrapFailureKind.CRYPTO_ERROR).contains("已清除"))
    }

    @Test
    fun missingOrInvalidatedHardwareKeyIsNeverRetryableButTransientCryptoErrorsAre() {
        val retryable = allKinds.filter { OfflineWrapPolicy.isRetryable(it) }.toSet()
        assertEquals(
            setOf(
                OfflineWrapFailureKind.USER_NOT_AUTHENTICATED,
                OfflineWrapFailureKind.CIPHER_MISMATCH,
                OfflineWrapFailureKind.CRYPTO_ERROR,
            ),
            retryable,
        )
        assertFalse(OfflineWrapPolicy.isRetryable(OfflineWrapFailureKind.KEY_MISSING))
        assertFalse(OfflineWrapPolicy.isRetryable(OfflineWrapFailureKind.AUTH_TAG_MISMATCH))
        for (kind in allKinds) {
            val failure = OfflineWrapPolicy.failure(kind)
            assertEquals(kind, failure.kind)
            assertEquals(OfflineWrapPolicy.isRetryable(kind), failure.retryable)
            assertEquals(OfflineWrapPolicy.messageFor(kind), failure.message)
            assertTrue(failure.message.isNotBlank())
        }
    }

    @Test
    fun missingKeyMessageDirectsUserToFallbackWithoutClaimingRetryIsPossible() {
        val message = OfflineWrapPolicy.messageFor(OfflineWrapFailureKind.KEY_MISSING)
        assertTrue(message.contains("不存在"))
        assertTrue(message.contains("已清除"))
        assertTrue(message.contains("用户密钥"))
        assertEquals(
            OfflineWrapFailureKind.KEY_MISSING,
            OfflineWrapPolicy.failure(OfflineWrapFailureKind.KEY_MISSING).kind,
        )
    }

    @Test
    fun authFailureKindsMapToOfflineSpecificKinds() {
        assertEquals(OfflineWrapFailureKind.KEY_INVALIDATED, OfflineWrapPolicy.fromAuthFailure(AuthFailureKind.KEY_INVALIDATED))
        assertEquals(OfflineWrapFailureKind.KEY_UNRECOVERABLE, OfflineWrapPolicy.fromAuthFailure(AuthFailureKind.KEY_UNRECOVERABLE))
        assertEquals(OfflineWrapFailureKind.USER_NOT_AUTHENTICATED, OfflineWrapPolicy.fromAuthFailure(AuthFailureKind.USER_NOT_AUTHENTICATED))
        assertEquals(OfflineWrapFailureKind.CIPHER_MISMATCH, OfflineWrapPolicy.fromAuthFailure(AuthFailureKind.CIPHER_MISMATCH))
        assertEquals(OfflineWrapFailureKind.CRYPTO_ERROR, OfflineWrapPolicy.fromAuthFailure(AuthFailureKind.CRYPTO_ERROR))
        assertEquals(OfflineWrapFailureKind.CRYPTO_ERROR, OfflineWrapPolicy.fromAuthFailure(AuthFailureKind.ALREADY_USED))
    }

    @Test
    fun beginUnwrapRejectsMalformedOrWrongLengthWrapBeforeAnyKeystoreAccess() {
        val url = "https://vault.example.com"
        val cases = listOf(
            Triple(url, "!!!not-base64!!!", "AAAA"),
            Triple(url, "AAAA", "!!!"),
        // 合法 Base64URL 但长度不符合 12 字节 IV / 32+16 字节密文：在查 Keystore 之前判为永久坏封装（需清理）。
            Triple(url, "A".repeat(8), "A".repeat(64)),
            Triple(url, "A".repeat(12), "A".repeat(64)), // 9 字节 IV
            Triple(url, "A".repeat(16), "A".repeat(48)),
        )
        for ((baseUrl, iv, ciphertext) in cases) {
            val result = OfflineKeyWrap.beginUnwrap(baseUrl, iv, ciphertext)
            assertTrue("expected Failure for iv=${iv.length} ct=${ciphertext.length}", result is OfflineUnwrapStart.Failure)
            val failure = result as OfflineUnwrapStart.Failure
            assertEquals(OfflineWrapFailureKind.WRAP_MALFORMED, failure.kind)
            assertEquals(OfflineWrapPolicy.messageFor(OfflineWrapFailureKind.WRAP_MALFORMED), failure.message)
            assertTrue(OfflineWrapPolicy.shouldClearStoredWrap(failure.kind))
        }
    }

    @Test
    fun wrappedAndUnwrappedResultsCarryExpectedShapes() {
        val wrapped = OfflineKeyResult.Wrapped("iv", "ct")
        assertEquals("iv", wrapped.ivB64)
        assertEquals("ct", wrapped.ciphertextB64)
        val key = ByteArray(32) { it.toByte() }
        val unwrapped = OfflineKeyResult.Unwrapped(key)
        assertEquals(32, unwrapped.vaultKey.size)
    }
}
