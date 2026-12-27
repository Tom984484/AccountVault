package com.muse.vault

import com.muse.vault.core.AuthFailureKind
import com.muse.vault.core.AuthFinishResult
import com.muse.vault.core.AuthPurpose
import com.muse.vault.core.KeystoreAuthPolicy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * [KeystoreAuthPolicy] 的纯 JVM 单测（NEW-M2 + Info: PURPOSE_DECRYPT 清理所依赖的策略层）。
 *
 * 覆盖：API 26-29 / API 30+ 的别名派生、旧别名清理判定、两个 AuthPurpose 的别名隔离、
 * 失败分类对应的删钥 / 可重试 / 提示文案，以及 [AuthFinishResult] 的成败类型区分。
 *
 * 测试边界：AndroidKeyStore 的实际密钥生成（KeyGenParameterSpec 约束）、API 26-29 升级到 API 30+
 * 后旧 base 别名的真实清理与 `_v2` 密钥重建、BiometricPrompt 的 CryptoObject 授权（尤其
 * DEVICE_CREDENTIAL 路径）、KeyPermanentlyInvalidatedException / UnrecoverableKeyException /
 * UserNotAuthenticatedException 等运行时异常无法在纯 JVM 上产生；这些路径需真机 instrumentation
 * 或手工回归（API 26-29 设备升级到 API 30+ 后分别用 PIN/图案/密码与强生物识别授权验证）。
 */
class KeystoreAuthPolicyTest {
    private val legacySdks = listOf(26, 27, 28, 29)
    private val modernSdks = listOf(30, 31, 33, 34, 35)
    private val expectedBaseAliases = mapOf(
        AuthPurpose.APP_UNLOCK to "av_auth_app_unlock_v1",
        AuthPurpose.WEB_APPROVAL to "av_auth_web_approval_v1",
    )

    @Test
    fun policyConstantsMatchTheApi30V2Scheme() {
        assertEquals("_v2", KeystoreAuthPolicy.API30_ALIAS_SUFFIX)
        assertEquals(30, KeystoreAuthPolicy.API30)
    }

    @Test
    fun aliasForKeepsBaseAliasOnApi26Through29() {
        assertEquals("av_auth_app_unlock_v1", KeystoreAuthPolicy.aliasFor("av_auth_app_unlock_v1", 26))
        assertEquals("av_auth_app_unlock_v1", KeystoreAuthPolicy.aliasFor("av_auth_app_unlock_v1", 27))
        assertEquals("av_auth_app_unlock_v1", KeystoreAuthPolicy.aliasFor("av_auth_app_unlock_v1", 28))
        assertEquals("av_auth_app_unlock_v1", KeystoreAuthPolicy.aliasFor("av_auth_app_unlock_v1", 29))
        for (sdkInt in legacySdks) {
            for (purpose in AuthPurpose.entries) {
                assertEquals(purpose.keyAlias, KeystoreAuthPolicy.aliasFor(purpose.keyAlias, sdkInt))
            }
        }
    }

    @Test
    fun aliasForUsesV2SuffixOnApi30AndAbove() {
        assertEquals("av_auth_app_unlock_v1_v2", KeystoreAuthPolicy.aliasFor("av_auth_app_unlock_v1", 30))
        assertEquals("av_auth_app_unlock_v1_v2", KeystoreAuthPolicy.aliasFor("av_auth_app_unlock_v1", 34))
        assertEquals("av_auth_app_unlock_v1_v2", KeystoreAuthPolicy.aliasFor("av_auth_app_unlock_v1", 35))
        for (sdkInt in modernSdks) {
            for (purpose in AuthPurpose.entries) {
                assertEquals(purpose.keyAlias + "_v2", KeystoreAuthPolicy.aliasFor(purpose.keyAlias, sdkInt))
            }
        }
    }

    @Test
    fun aliasBoundaryIsExactlyApi30() {
        val base = "av_auth_app_unlock_v1"
        assertNotEquals(KeystoreAuthPolicy.aliasFor(base, 29), KeystoreAuthPolicy.aliasFor(base, 30))
        assertEquals(KeystoreAuthPolicy.aliasFor(base, 26), KeystoreAuthPolicy.aliasFor(base, 29))
        assertEquals(KeystoreAuthPolicy.aliasFor(base, 30), KeystoreAuthPolicy.aliasFor(base, 35))
    }

    @Test
    fun shouldRemoveLegacyAliasOnlyOnApi30AndAbove() {
        for (sdkInt in legacySdks) {
            assertFalse(
                "SDK $sdkInt must keep the legacy base alias",
                KeystoreAuthPolicy.shouldRemoveLegacyAlias(sdkInt),
            )
        }
        for (sdkInt in modernSdks) {
            assertTrue(
                "SDK $sdkInt must clean the legacy base alias after switching to _v2",
                KeystoreAuthPolicy.shouldRemoveLegacyAlias(sdkInt),
            )
        }
        assertFalse(KeystoreAuthPolicy.shouldRemoveLegacyAlias(29))
        assertTrue(KeystoreAuthPolicy.shouldRemoveLegacyAlias(30))
    }

    @Test
    fun everyAuthPurposeKeepsItsExpectedLegacyBaseAlias() {
        assertEquals(2, AuthPurpose.entries.size)
        assertEquals(expectedBaseAliases.keys, AuthPurpose.entries.toSet())
        for ((purpose, expectedBase) in expectedBaseAliases) {
            assertEquals(expectedBase, purpose.keyAlias)
        }
    }

    @Test
    fun api30AliasesNeverCollideWithEachOtherOrWithLegacyAliases() {
        val legacyAliases = AuthPurpose.entries.map { KeystoreAuthPolicy.aliasFor(it.keyAlias, 29) }
        val modernAliases = AuthPurpose.entries.map { KeystoreAuthPolicy.aliasFor(it.keyAlias, 30) }
        assertEquals(2, legacyAliases.toSet().size)
        assertEquals(2, modernAliases.toSet().size)
        assertTrue(legacyAliases.intersect(modernAliases.toSet()).isEmpty())
        assertTrue(modernAliases.intersect(legacyAliases.toSet()).isEmpty())
        // API 30+ 别名由 base 追加 "_v2" 得到，必须与任何 base alias 都不同。
        for (modern in modernAliases) {
            assertFalse(modern in legacyAliases)
        }
    }

    @Test
    fun eachPurposeUsesADifferentEffectiveAliasOnApi26AndOnApi30() {
        for (purpose in AuthPurpose.entries) {
            assertNotEquals(
                "SDK 26 and SDK 30 must not share an effective alias for $purpose",
                KeystoreAuthPolicy.aliasFor(purpose.keyAlias, 26),
                KeystoreAuthPolicy.aliasFor(purpose.keyAlias, 30),
            )
        }
        val appUnlock26 = KeystoreAuthPolicy.aliasFor(AuthPurpose.APP_UNLOCK.keyAlias, 26)
        val webApproval26 = KeystoreAuthPolicy.aliasFor(AuthPurpose.WEB_APPROVAL.keyAlias, 26)
        val appUnlock30 = KeystoreAuthPolicy.aliasFor(AuthPurpose.APP_UNLOCK.keyAlias, 30)
        val webApproval30 = KeystoreAuthPolicy.aliasFor(AuthPurpose.WEB_APPROVAL.keyAlias, 30)
        assertNotEquals(appUnlock26, webApproval26)
        assertNotEquals(appUnlock30, webApproval30)
        assertNotEquals(appUnlock26, appUnlock30)
        assertNotEquals(webApproval26, webApproval30)
    }

    @Test
    fun enumContainsExactlyTheSixDocumentedFailureKinds() {
        assertEquals(
            setOf(
                AuthFailureKind.KEY_INVALIDATED,
                AuthFailureKind.KEY_UNRECOVERABLE,
                AuthFailureKind.USER_NOT_AUTHENTICATED,
                AuthFailureKind.CIPHER_MISMATCH,
                AuthFailureKind.CRYPTO_ERROR,
                AuthFailureKind.ALREADY_USED,
            ),
            AuthFailureKind.entries.toSet(),
        )
    }

    @Test
    fun onlyInvalidatedAndUnrecoverableRequireKeyDeletion() {
        val deletionRequired = AuthFailureKind.entries
            .filter { KeystoreAuthPolicy.isKeyDeletionRequired(it) }
            .toSet()
        assertEquals(
            setOf(AuthFailureKind.KEY_INVALIDATED, AuthFailureKind.KEY_UNRECOVERABLE),
            deletionRequired,
        )
        assertTrue(KeystoreAuthPolicy.isKeyDeletionRequired(AuthFailureKind.KEY_INVALIDATED))
        assertTrue(KeystoreAuthPolicy.isKeyDeletionRequired(AuthFailureKind.KEY_UNRECOVERABLE))
        assertFalse(KeystoreAuthPolicy.isKeyDeletionRequired(AuthFailureKind.USER_NOT_AUTHENTICATED))
        assertFalse(KeystoreAuthPolicy.isKeyDeletionRequired(AuthFailureKind.CIPHER_MISMATCH))
        assertFalse(KeystoreAuthPolicy.isKeyDeletionRequired(AuthFailureKind.CRYPTO_ERROR))
        assertFalse(KeystoreAuthPolicy.isKeyDeletionRequired(AuthFailureKind.ALREADY_USED))
    }

    @Test
    fun everyFailureKindExceptAlreadyUsedIsRetryable() {
        for (kind in AuthFailureKind.entries) {
            if (kind == AuthFailureKind.ALREADY_USED) {
                assertFalse("$kind must not be retryable", KeystoreAuthPolicy.isRetryable(kind))
            } else {
                assertTrue(
                    "$kind should be retryable by re-authenticating or rebuilding the key",
                    KeystoreAuthPolicy.isRetryable(kind),
                )
            }
        }
        assertTrue(KeystoreAuthPolicy.isRetryable(AuthFailureKind.KEY_INVALIDATED))
        assertTrue(KeystoreAuthPolicy.isRetryable(AuthFailureKind.KEY_UNRECOVERABLE))
        assertTrue(KeystoreAuthPolicy.isRetryable(AuthFailureKind.USER_NOT_AUTHENTICATED))
        assertTrue(KeystoreAuthPolicy.isRetryable(AuthFailureKind.CIPHER_MISMATCH))
        assertTrue(KeystoreAuthPolicy.isRetryable(AuthFailureKind.CRYPTO_ERROR))
        assertFalse(KeystoreAuthPolicy.isRetryable(AuthFailureKind.ALREADY_USED))
    }

    @Test
    fun everyFailureKindHasTheExpectedNonBlankChineseMessage() {
        assertEquals(
            "安全密钥已失效，已清除并将在下次验证时重建，请重试",
            KeystoreAuthPolicy.messageFor(AuthFailureKind.KEY_INVALIDATED),
        )
        assertEquals(
            "安全密钥已失效，已清除并将在下次验证时重建，请重试",
            KeystoreAuthPolicy.messageFor(AuthFailureKind.KEY_UNRECOVERABLE),
        )
        assertEquals(
            "本次系统认证未完成，请重试验证",
            KeystoreAuthPolicy.messageFor(AuthFailureKind.USER_NOT_AUTHENTICATED),
        )
        assertEquals(
            "身份验证结果校验失败，请重新验证",
            KeystoreAuthPolicy.messageFor(AuthFailureKind.CIPHER_MISMATCH),
        )
        assertEquals(
            "身份验证结果校验失败，请重新验证或改用管理员密码",
            KeystoreAuthPolicy.messageFor(AuthFailureKind.CRYPTO_ERROR),
        )
        assertEquals(
            "本次验证已失效，请重新发起验证",
            KeystoreAuthPolicy.messageFor(AuthFailureKind.ALREADY_USED),
        )
        for (kind in AuthFailureKind.entries) {
            val message = KeystoreAuthPolicy.messageFor(kind)
            assertTrue("message for $kind must not be blank", message.isNotBlank())
            assertTrue(
                "message for $kind must be user-facing Chinese text",
                message.any { it in '\u4e00'..'\u9fff' },
            )
        }
    }

    @Test
    fun failureCarriesKindRetryabilityAndMessageForEveryKind() {
        for (kind in AuthFailureKind.entries) {
            val failure = KeystoreAuthPolicy.failure(kind)
            assertEquals(kind, failure.kind)
            assertEquals(KeystoreAuthPolicy.isRetryable(kind), failure.retryable)
            assertEquals(KeystoreAuthPolicy.messageFor(kind), failure.message)
            assertTrue(failure.message.isNotBlank())
            assertEquals(
                AuthFinishResult.Failure(
                    kind,
                    KeystoreAuthPolicy.isRetryable(kind),
                    KeystoreAuthPolicy.messageFor(kind),
                ),
                failure,
            )
            val asResult: AuthFinishResult = failure
            assertFalse(asResult is AuthFinishResult.Success)
            assertTrue(asResult is AuthFinishResult.Failure)
        }
        assertFalse(KeystoreAuthPolicy.failure(AuthFailureKind.ALREADY_USED).retryable)
        assertTrue(KeystoreAuthPolicy.failure(AuthFailureKind.KEY_INVALIDATED).retryable)
        assertTrue(KeystoreAuthPolicy.failure(AuthFailureKind.USER_NOT_AUTHENTICATED).retryable)
        assertTrue(KeystoreAuthPolicy.failure(AuthFailureKind.CRYPTO_ERROR).retryable)
    }

    @Test
    fun onlySuccessRepresentsAPositiveAuthenticationOutcome() {
        val success: AuthFinishResult = AuthFinishResult.Success
        assertTrue(success is AuthFinishResult.Success)
        assertSame(AuthFinishResult.Success, success)
        assertFalse(success is AuthFinishResult.Failure)
        for (kind in AuthFailureKind.entries) {
            val failure: AuthFinishResult = KeystoreAuthPolicy.failure(kind)
            assertTrue(failure is AuthFinishResult.Failure)
            assertFalse(failure is AuthFinishResult.Success)
            assertFalse(success == failure)
        }
    }
}
