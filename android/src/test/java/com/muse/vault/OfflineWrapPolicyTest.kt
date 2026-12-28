package com.muse.vault

import com.muse.vault.core.AuthFailureKind
import com.muse.vault.core.offline.OfflineKeyResult
import com.muse.vault.core.offline.OfflineKeyWrap
import com.muse.vault.core.offline.OfflineUnwrapStart
import com.muse.vault.core.offline.OfflineWrapFailureKind
import com.muse.vault.core.offline.OfflineWrapPayloadCodec
import com.muse.vault.core.offline.OfflineWrapPolicy
import com.muse.vault.core.zk.ZkBase64Url
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.ProviderException
import java.security.UnrecoverableKeyException
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.IllegalBlockSizeException
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec

/**
 * L-4 / AV-A10 + 任务 1 回归测试：
 * 覆盖硬件封装失败分类与异常 cause 链解包、v2 单次 doFinal 载荷编解码、真实 AES-256-GCM
 * finishWrap/finishUnwrap 往返（含 v1 兼容解封与域绑定防篡改），以及 beginUnwrap 对畸形封装的预校验。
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
            assertEquals(
                "shouldClearStoredWrap must be the inverse of retryable for $kind",
                !OfflineWrapPolicy.isRetryable(kind),
                OfflineWrapPolicy.shouldClearStoredWrap(kind),
            )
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
    fun wrapMessageDistinguishesFirstTimeWrapFromExistingWrap() {
        for (kind in allKinds) {
            assertEquals(OfflineWrapPolicy.messageFor(kind), OfflineWrapPolicy.wrapMessageFor(kind, hasExistingWrap = true))
            val fresh = OfflineWrapPolicy.wrapMessageFor(kind, hasExistingWrap = false)
            assertTrue("fresh wrap message must be non-blank for $kind", fresh.isNotBlank())
            assertFalse("fresh wrap failure must not falsely claim existing wrap was kept: $fresh", fresh.contains("已保留原有封装"))
        }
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
    fun classifyThrowableWalksCauseChainForWrappedAndroidKeystoreExceptions() {
        val wrappedUnauth = IllegalBlockSizeException("wrap failed").apply {
            initCause(RuntimeException("Key user not authenticated"))
        }
        assertEquals(OfflineWrapFailureKind.USER_NOT_AUTHENTICATED, OfflineWrapPolicy.classifyThrowable(wrappedUnauth))

        val wrappedTagFail = ProviderException("Keystore operation failed", RuntimeException("Signature/MAC verification failed"))
        assertEquals(OfflineWrapFailureKind.AUTH_TAG_MISMATCH, OfflineWrapPolicy.classifyThrowable(wrappedTagFail))

        val wrappedInvalidated = IllegalStateException("cipher failed", RuntimeException("Key permanently invalidated"))
        assertEquals(OfflineWrapFailureKind.KEY_INVALIDATED, OfflineWrapPolicy.classifyThrowable(wrappedInvalidated))

        val wrappedMissing = ProviderException("missing", RuntimeException("Key does not exist"))
        assertEquals(OfflineWrapFailureKind.KEY_MISSING, OfflineWrapPolicy.classifyThrowable(wrappedMissing))

        val wrappedAead = IllegalStateException(AEADBadTagException("Tag mismatch"))
        assertEquals(OfflineWrapFailureKind.AUTH_TAG_MISMATCH, OfflineWrapPolicy.classifyThrowable(wrappedAead))

        val wrappedUnrecoverable = RuntimeException(UnrecoverableKeyException("broken"))
        assertEquals(OfflineWrapFailureKind.KEY_UNRECOVERABLE, OfflineWrapPolicy.classifyThrowable(wrappedUnrecoverable))

        // extraInspect 模拟 API 33 android.security.KeyStoreException numericErrorCode=-26 识别
        val customMarker = RuntimeException("opaque keystore error")
        val inspected = OfflineWrapPolicy.classifyThrowable(IllegalBlockSizeException().apply { initCause(customMarker) }) { t ->
            if (t === customMarker) OfflineWrapFailureKind.USER_NOT_AUTHENTICATED else null
        }
        assertEquals(OfflineWrapFailureKind.USER_NOT_AUTHENTICATED, inspected)

        // 未知异常回落 CRYPTO_ERROR
        assertEquals(OfflineWrapFailureKind.CRYPTO_ERROR, OfflineWrapPolicy.classifyThrowable(RuntimeException("transient")))
    }

    @Test
    fun payloadCodecV2BindsOriginAndValidatesSizes() {
        val urlA = "https://vault-a.example.com"
        val urlB = "https://vault-b.example.com"
        val key = ByteArray(32) { (it * 7 + 3).toByte() }

        val encoded = OfflineWrapPayloadCodec.encodeV2(urlA, key)
        assertEquals(OfflineWrapPayloadCodec.V2_PLAIN_BYTES, encoded.size)
        assertEquals(OfflineWrapPayloadCodec.FORMAT_V2, encoded[0])

        val decoded = OfflineWrapPayloadCodec.decodeV2(urlA, encoded)
        assertNotNull(decoded)
        assertArrayEquals(key, decoded)

        // 跨服务器 origin 拒绝解包
        assertNull(OfflineWrapPayloadCodec.decodeV2(urlB, encoded))

        // 篡改版本号或长度拒绝解包
        val badVersion = encoded.copyOf().apply { this[0] = 0x01 }
        assertNull(OfflineWrapPayloadCodec.decodeV2(urlA, badVersion))
        assertNull(OfflineWrapPayloadCodec.decodeV2(urlA, encoded.copyOf(encoded.size - 1)))

        // 合法封装尺寸：12B IV + 81B v2 或 48B v1
        assertTrue(OfflineWrapPayloadCodec.isValidWrapSizes(12, OfflineWrapPayloadCodec.V2_CIPHERTEXT_BYTES))
        assertTrue(OfflineWrapPayloadCodec.isValidWrapSizes(12, OfflineWrapPayloadCodec.V1_CIPHERTEXT_BYTES))
        assertFalse(OfflineWrapPayloadCodec.isValidWrapSizes(12, 36))
        assertFalse(OfflineWrapPayloadCodec.isValidWrapSizes(9, OfflineWrapPayloadCodec.V2_CIPHERTEXT_BYTES))
    }

    @Test
    fun finishWrapAndFinishUnwrapV2RoundTripWithRealAesGcmAndWipesInputKey() {
        val baseUrl = "https://vault.example.com"
        val aesKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val originalVaultKey = ByteArray(32) { (0xA0 + it).toByte() }
        val inputCopy = originalVaultKey.copyOf()

        val encryptCipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.ENCRYPT_MODE, aesKey)
        }
        val wrapped = OfflineKeyWrap.finishWrap(encryptCipher, encryptCipher, baseUrl, inputCopy)
        assertTrue("expected Wrapped result, got $wrapped", wrapped is OfflineKeyResult.Wrapped)
        wrapped as OfflineKeyResult.Wrapped
        // 输入的 VaultKey 副本必须在 finally 中清零
        assertArrayEquals(ByteArray(32), inputCopy)

        val ivBytes = ZkBase64Url.decode(wrapped.ivB64)
        val ctBytes = ZkBase64Url.decode(wrapped.ciphertextB64)
        assertEquals(OfflineWrapPayloadCodec.IV_BYTES, ivBytes.size)
        assertEquals(OfflineWrapPayloadCodec.V2_CIPHERTEXT_BYTES, ctBytes.size)

        // 正确 baseUrl 单次 doFinal 解封成功
        val decryptCipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.DECRYPT_MODE, aesKey, GCMParameterSpec(128, ivBytes))
        }
        val unwrapped = OfflineKeyWrap.finishUnwrap(decryptCipher, decryptCipher, baseUrl, wrapped.ciphertextB64)
        assertTrue("expected Unwrapped result, got $unwrapped", unwrapped is OfflineKeyResult.Unwrapped)
        assertArrayEquals(originalVaultKey, (unwrapped as OfflineKeyResult.Unwrapped).vaultKey)

        // 错误 baseUrl 必须拒绝并归类为 AUTH_TAG_MISMATCH
        val wrongOriginCipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.DECRYPT_MODE, aesKey, GCMParameterSpec(128, ivBytes))
        }
        val rejected = OfflineKeyWrap.finishUnwrap(wrongOriginCipher, wrongOriginCipher, "https://evil.example.com", wrapped.ciphertextB64)
        assertTrue(rejected is OfflineKeyResult.Failure)
        assertEquals(OfflineWrapFailureKind.AUTH_TAG_MISMATCH, (rejected as OfflineKeyResult.Failure).kind)
        assertTrue(OfflineWrapPolicy.shouldClearStoredWrap(rejected.kind))
    }

    @Test
    fun finishWrapRejectsCipherMismatchAndStillWipesVaultKey() {
        val aesKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val expected = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, aesKey) }
        val other = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, aesKey) }
        val keyCopy = ByteArray(32) { (it + 1).toByte() }

        val result = OfflineKeyWrap.finishWrap(other, expected, "https://vault.example.com", keyCopy)
        assertTrue(result is OfflineKeyResult.Failure)
        assertEquals(OfflineWrapFailureKind.CIPHER_MISMATCH, (result as OfflineKeyResult.Failure).kind)
        assertArrayEquals(ByteArray(32), keyCopy)
    }

    @Test
    fun finishUnwrapRemainsBackwardCompatibleWithLegacyV1WrapFormat() {
        val baseUrl = "https://vault.example.com"
        val aesKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val originalVaultKey = ByteArray(32) { (0x30 + it).toByte() }
        val iv = ByteArray(12) { (it + 5).toByte() }

        // 构造旧版 v1（48 字节密文 + AAD 绑定）
        val enc = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.ENCRYPT_MODE, aesKey, GCMParameterSpec(128, iv))
            updateAAD("AccountVault|offline-vault-key-wrap|v1|$baseUrl".toByteArray(Charsets.UTF_8))
        }
        val v1Ct = enc.doFinal(originalVaultKey)
        assertEquals(OfflineWrapPayloadCodec.V1_CIPHERTEXT_BYTES, v1Ct.size)
        val v1CtB64 = ZkBase64Url.encode(v1Ct)

        // 不在认证前喂 AAD；finishUnwrap 内部在认证通过后补 AAD 并解密成功
        val decOk = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.DECRYPT_MODE, aesKey, GCMParameterSpec(128, iv))
        }
        val unwrapped = OfflineKeyWrap.finishUnwrap(decOk, decOk, baseUrl, v1CtB64)
        assertTrue("expected legacy v1 unwrap success, got $unwrapped", unwrapped is OfflineKeyResult.Unwrapped)
        assertArrayEquals(originalVaultKey, (unwrapped as OfflineKeyResult.Unwrapped).vaultKey)

        // 旧版 v1 遇错误 baseUrl 返回 AUTH_TAG_MISMATCH
        val decWrong = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.DECRYPT_MODE, aesKey, GCMParameterSpec(128, iv))
        }
        val wrong = OfflineKeyWrap.finishUnwrap(decWrong, decWrong, "https://other.example.com", v1CtB64)
        assertTrue(wrong is OfflineKeyResult.Failure)
        assertEquals(OfflineWrapFailureKind.AUTH_TAG_MISMATCH, (wrong as OfflineKeyResult.Failure).kind)
    }

    @Test
    fun beginUnwrapRejectsMalformedOrWrongLengthWrapBeforeAnyKeystoreAccess() {
        val url = "https://vault.example.com"
        val cases = listOf(
            Triple(url, "!!!not-base64!!!", "AAAA"),
            Triple(url, "AAAA", "!!!"),
            // 合法 Base64URL 但长度不符合 12 字节 IV / 48 或 81 字节密文：在查 Keystore 之前判为永久坏封装（需清理）。
            Triple(url, "A".repeat(8), "A".repeat(64)),
            Triple(url, "A".repeat(12), "A".repeat(64)), // 9 字节 IV
            Triple(url, "A".repeat(16), "A".repeat(48)), // 36 字节密文
            Triple("", "A".repeat(16), "A".repeat(64)), // 空 baseUrl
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
