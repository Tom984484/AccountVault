package com.muse.vault

import com.muse.vault.core.ApiException
import com.muse.vault.core.SessionRevocationPolicy
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SessionRevocationPolicyTest {
    @Test
    fun bearerOrRefreshRevocationIs401WithoutInvalidPassword() {
        assertTrue(SessionRevocationPolicy.isRevocation(401, null))
        assertTrue(SessionRevocationPolicy.isRevocation(401, "invalid_token"))
        assertTrue(SessionRevocationPolicy.isRevocation(401, "token_revoked"))
        assertTrue(SessionRevocationPolicy.isRevocation(401, "session_expired"))
        assertTrue(SessionRevocationPolicy.isRevocation(ApiException("expired", 401, "invalid_token")))
        assertTrue(SessionRevocationPolicy.isRevocation(ApiException("expired", 401)))
    }

    @Test
    fun adminPasswordRejectionIsNeverTreatedAsVaultRevocation() {
        // /api/mobile/reauth 的 401 invalid_password 只表示管理员密码错误，绝不能擦除离线包。
        assertFalse(SessionRevocationPolicy.isRevocation(401, "invalid_password"))
        val e = ApiException("管理员密码验证失败", 401, "invalid_password")
        assertFalse(SessionRevocationPolicy.isRevocation(e))
        assertFalse(SessionRevocationPolicy.isRevocation(e as Throwable?))
    }

    @Test
    fun networkFailuresAndOtherStatusesNeverWipeOfflineCopy() {
        // status=0：无 HTTP 响应的网络错误/超时。
        assertFalse(SessionRevocationPolicy.isRevocation(0, null))
        assertFalse(SessionRevocationPolicy.isRevocation(ApiException("无法连接服务器", 0)))
        assertTrue(SessionRevocationPolicy.isNetworkFailure(0))
        assertFalse(SessionRevocationPolicy.isNetworkFailure(401))
        // 426 client_upgrade_required、403、429、409、5xx 都不是吊销。
        assertFalse(SessionRevocationPolicy.isRevocation(426, "client_upgrade_required"))
        assertFalse(SessionRevocationPolicy.isRevocation(403, "forbidden"))
        assertFalse(SessionRevocationPolicy.isRevocation(429, "rate_limited"))
        assertFalse(SessionRevocationPolicy.isRevocation(409, "version_conflict"))
        assertFalse(SessionRevocationPolicy.isRevocation(500, null))
        assertFalse(SessionRevocationPolicy.isRevocation(502, null))
        assertFalse(SessionRevocationPolicy.isRevocation(IllegalStateException("boom")))
    }
}
