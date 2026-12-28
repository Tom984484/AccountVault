package com.muse.vault

import com.muse.vault.core.ApiException
import com.muse.vault.core.AppJson
import com.muse.vault.core.MobileAuthApi
import com.muse.vault.core.RefreshFailurePolicy
import com.muse.vault.core.RefreshOutcome
import com.muse.vault.core.RefreshRequest
import com.muse.vault.core.SessionCredentialPolicy
import com.muse.vault.core.SessionOrigin
import com.muse.vault.core.SessionTag
import com.muse.vault.core.VaultApi
import com.muse.vault.core.ZkRecordWriteRequest
import com.muse.vault.core.createVaultCallFactory
import com.muse.vault.core.isBlindWriteRequest
import com.muse.vault.core.parseHttpException
import kotlinx.coroutines.runBlocking
import okhttp3.Authenticator
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import java.io.BufferedInputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import retrofit2.HttpException
import retrofit2.Retrofit
import retrofit2.converter.kotlinx.serialization.asConverterFactory

/**
 * AV-A02 / AV-A03 / AV-A06 的纯 JVM 策略测试：
 * origin+epoch+requestId 绑定、临时失败只改写同一请求、refresh 提交必须仍是同一会话、
 * 以及仅 refresh 401 为 Revoked（403/429/5xx/断网均 Transient，保留离线副本）。
 *
 * 真实 OkHttp Authenticator/SessionManager/SecureStore 的线程交错依赖 Android Keystore 存储，
 * 不在纯 JVM 伪装通过；实现上由 SessionManager.credentialLock 串行化，清单见报告残余风险。
 */
class SessionSecurityTest {
    private val a = "https://vault-a.example.com:443"
    private val b = "https://vault-b.example.com:443"

    @Test
    fun originsIncludeEffectivePortAndNormalizeHostAndDefaultSchemePorts() {
        assertEquals(a, SessionOrigin.requestOrigin("https://Vault-A.Example.com/api/zk/records?x=1".toHttpUrl()))
        assertEquals("https://vault-a.example.com:8443", SessionOrigin.requestOrigin("https://vault-a.example.com:8443/".toHttpUrl()))
        assertEquals("http://vault-a.example.com:80", SessionOrigin.requestOrigin("http://vault-a.example.com/path".toHttpUrl()))
        assertEquals(a, SessionOrigin.baseOrigin("https://vault-a.example.com/"))
        assertEquals(a, SessionOrigin.baseOrigin("https://VAULT-A.example.com"))
        assertEquals("", SessionOrigin.baseOrigin(""))
        assertEquals("", SessionOrigin.baseOrigin("not a url"))
    }

    @Test
    fun bearerIsAttachedOnlyToExactCurrentOrigin() {
        assertTrue(SessionCredentialPolicy.shouldAttach(a, a))
        assertFalse(SessionCredentialPolicy.shouldAttach(b, a)) // 切服务器后旧 origin 不注入
        assertFalse(SessionCredentialPolicy.shouldAttach("https://vault-a.example.com:8443", a))
        assertFalse(SessionCredentialPolicy.shouldAttach("http://vault-a.example.com:80", a))
        assertFalse(SessionCredentialPolicy.shouldAttach("https://vault-a.example.com.evil.test:443", a))
        assertFalse(SessionCredentialPolicy.shouldAttach(a, ""))
        assertFalse(SessionCredentialPolicy.shouldAttach("", ""))
    }

    @Test
    fun currentTagRequiresOriginEpochAndBothRequestAndStoredOriginsToMatch() {
        val tag = SessionTag(a, 7L)
        assertTrue(SessionCredentialPolicy.isCurrentTag(tag, a, a, 7L))
        assertFalse(SessionCredentialPolicy.isCurrentTag(null, a, a, 7L))
        assertFalse(SessionCredentialPolicy.isCurrentTag(tag, b, a, 7L)) // 请求实际 origin 不同
        assertFalse(SessionCredentialPolicy.isCurrentTag(tag, a, b, 7L)) // 已切服务器
        assertFalse(SessionCredentialPolicy.isCurrentTag(tag, a, "", 7L))
        assertFalse(SessionCredentialPolicy.isCurrentTag(tag, a, a, 8L)) // 已登出/新登录递增代际
        assertFalse(SessionCredentialPolicy.isCurrentTag(SessionTag(b, 7L), a, a, 7L))
        assertFalse(SessionCredentialPolicy.isCurrentTag(SessionTag(a, -1L), a, a, 7L))
        assertFalse(SessionCredentialPolicy.isCurrentTag(tag, a, a, 0L))
    }

    @Test
    fun differentTagRequestIdSameOriginAndEpochIsRejectedForStaleCallbacks() {
        // 同代际不同请求不是同一个 tag 值；requestId 只用于 transient 标记绑定，不改变当前性判定。
        val first = SessionTag(a, 7L, "req-1")
        val second = SessionTag(a, 7L, "req-2")
        assertNotEquals(first, second)
        assertTrue(SessionCredentialPolicy.isCurrentTag(first, a, a, 7L))
        assertTrue(SessionCredentialPolicy.isCurrentTag(second, a, a, 7L))
        assertTrue(SessionCredentialPolicy.isTransientFor(first, first.origin, first.epoch, first.requestId))
        assertFalse(SessionCredentialPolicy.isTransientFor(second, first.origin, first.epoch, first.requestId))
        assertFalse(SessionCredentialPolicy.isTransientFor(SessionTag(a, 8L, "req-1"), a, 7L, "req-1"))
        assertFalse(SessionCredentialPolicy.isTransientFor(SessionTag(b, 7L, "req-1"), a, 7L, "req-1"))
        assertFalse(SessionCredentialPolicy.isTransientFor(null, a, 7L, "req-1"))
        // 默认 requestId 保持旧构造调用兼容；两个独立构造的空 id 不能误认为不同请求。
        assertEquals(SessionTag(a, 7L), SessionTag(a, 7L, ""))
    }

    @Test
    fun rotatedTokenCanBeReusedOnlyWhenItDiffersFromFailedAuthorization() {
        assertFalse(SessionCredentialPolicy.canReuseCurrentToken(null, "new-access"))
        assertFalse(SessionCredentialPolicy.canReuseCurrentToken("Bearer old-access", "old-access"))
        assertFalse(SessionCredentialPolicy.canReuseCurrentToken("Bearer same", "same"))
        assertFalse(SessionCredentialPolicy.canReuseCurrentToken("Bearer something", ""))
        assertFalse(SessionCredentialPolicy.canReuseCurrentToken("Bearer something", "   "))
        assertTrue(SessionCredentialPolicy.canReuseCurrentToken("Bearer old-access", "new-access"))
        assertTrue(SessionCredentialPolicy.canReuseCurrentToken("Basic other", "new-access"))
    }

    @Test
    fun refreshCommitAllowedOnlyForSameNonEmptyOriginAndEpoch() {
        assertTrue(SessionCredentialPolicy.canCommitRefreshedTokens(a, 7L, a, 7L))
        assertFalse(SessionCredentialPolicy.canCommitRefreshedTokens(a, 7L, a, 8L)) // 刷新在途时已登出/新登录
        assertFalse(SessionCredentialPolicy.canCommitRefreshedTokens(a, 7L, b, 7L)) // 已切服务器
        assertFalse(SessionCredentialPolicy.canCommitRefreshedTokens(a, 7L, "", 7L))
        assertFalse(SessionCredentialPolicy.canCommitRefreshedTokens("", 0L, "", 0L))
        assertFalse(SessionCredentialPolicy.canCommitRefreshedTokens(b, 7L, a, 8L))
    }

    @Test
    fun onlyRefresh401IsRevokedWhile403AndTransientStatusesPreserveOfflineCopy() {
        assertTrue(RefreshFailurePolicy.isRevokedStatus(401))
        for (status in listOf(0, 400, 403, 404, 408, 409, 425, 426, 429, 500, 502, 503)) {
            assertFalse("status $status must not revoke", RefreshFailurePolicy.isRevokedStatus(status))
            val outcome = RefreshFailurePolicy.classifyStatus(status, "temporary-$status", "some_code", 17)
            assertTrue("status $status must be transient", outcome is RefreshOutcome.Transient)
            val error = (outcome as RefreshOutcome.Transient).error
            assertEquals(status, error.status)
            assertEquals("temporary-$status", error.message)
            assertEquals("some_code", error.code)
            assertEquals(17, error.retryAfterSeconds)
        }
        assertSame(RefreshOutcome.Revoked, RefreshFailurePolicy.classifyStatus(401, "revoked", "invalid_refresh"))
        // 404/405 不猜测为吊销；401 无论 code 都是 refresh 端点的明确拒绝（与 /reauth invalid_password 的请求策略分开）。
        assertTrue(RefreshFailurePolicy.classifyStatus(401, null, null) is RefreshOutcome.Revoked)
    }

    @Test
    fun transientClassificationDoesNotLeakNullMessageAndDefaultsAreReadable() {
        val outcome = RefreshFailurePolicy.classifyStatus(503, null, null, null)
        assertTrue(outcome is RefreshOutcome.Transient)
        val error = (outcome as RefreshOutcome.Transient).error
        assertEquals(503, error.status)
        assertTrue(error.message!!.isNotBlank())
        val explicit = RefreshFailurePolicy.classifyStatus(429, "slow down", "rate_limited", 9)
        assertEquals(429, (explicit as RefreshOutcome.Transient).error.status)
        assertEquals(9, explicit.error.retryAfterSeconds)
        // Success 是独立的显式类型，不会与 Transient 混淆。
        val ok: RefreshOutcome = RefreshOutcome.Success("access")
        assertEquals("access", (ok as RefreshOutcome.Success).accessToken)
        assertEquals(401, ApiException("revoked", 401, "invalid_refresh").status)
        // 403 业务异常本身也不会被旧吊销策略当成吊销。
        assertFalse(com.muse.vault.core.SessionRevocationPolicy.isRevocation(ApiException("forbidden", 403, "forbidden")))
    }

    @Test
    fun AV_B01_parsedHttpErrorKeepsItsOwnRequestTagForGuardedRevocation() {
        val tag = SessionTag(a, 7L, "req-http-401")
        val request = Request.Builder()
            .url("$a/api/zk/records")
            .tag(SessionTag::class.java, tag)
            .build()
        val wireResponse = Response.Builder()
            .request(request)
            .protocol(Protocol.HTTP_1_1)
            .code(401)
            .message("Unauthorized")
            .body("""{"error":"登录状态已失效","code":"invalid_token"}""".toResponseBody("application/json".toMediaType()))
            .build()
        val retrofitError = retrofit2.Response.error<Any>(wireResponse.body!!, wireResponse)
        val parsed = parseHttpException(HttpException(retrofitError))

        assertEquals(401, parsed.status)
        assertEquals("invalid_token", parsed.code)
        assertEquals("only the request that received this 401 can expire its own session epoch/tag", tag, parsed.sessionTag)
        // 无请求 tag 的错误（例如纯本地策略错误）不得凭空获得吊销凭据。
        assertEquals(null, ApiException("local", 401, "invalid_token").sessionTag)
    }

    @Test
    fun retrofitRefreshAttachesSessionTagUnderSessionTagClassKey() {
        val expectedTag = SessionTag(origin = a, epoch = 7L)
        var capturedRequest: Request? = null
        val client = OkHttpClient.Builder()
            .addInterceptor { chain ->
                capturedRequest = chain.request()
                Response.Builder()
                    .request(chain.request())
                    .protocol(Protocol.HTTP_1_1)
                    .code(200)
                    .message("OK")
                    .body(
                        """{"ok":true,"accessToken":"acc-new","refreshToken":"ref-new"}"""
                            .toResponseBody("application/json".toMediaType()),
                    )
                    .build()
            }
            .build()
        val api = Retrofit.Builder()
            .baseUrl("https://vault-a.example.com/")
            .client(client)
            .addConverterFactory(AppJson.asConverterFactory("application/json".toMediaType()))
            .build()
            .create(MobileAuthApi::class.java)

        val response = runBlocking {
            api.refresh(RefreshRequest("device-1234567890123456", "ref-old"), expectedTag)
        }
        assertEquals("acc-new", response.accessToken)
        assertEquals("ref-new", response.refreshToken)
        val req = capturedRequest!!
        // 回归核心：MobileAuthApi.refresh 的 @Tag 必须声明为 SessionTag?（不能是 Any?），
        // 否则 Retrofit 会以 Object.class 存 tag，导致 request.tag(SessionTag::class.java) 永远为 null、
        // 冷启动自动登录必报 409 session_changed。
        val attached = req.tag(SessionTag::class.java)
        assertEquals(expectedTag, attached)
        assertTrue(SessionCredentialPolicy.isCurrentTag(attached, SessionOrigin.requestOrigin(req.url), a, 7L))
        assertFalse(SessionCredentialPolicy.isCurrentTag(attached, SessionOrigin.requestOrigin(req.url), a, 8L))
        assertFalse(SessionCredentialPolicy.isCurrentTag(attached, SessionOrigin.requestOrigin(req.url), b, 7L))
    }

    @Test
    fun blindWriteRoutesToNoRetryClientAndRetriesAfter401Refresh() {
        val jsonBody = "{}".toRequestBody("application/json".toMediaType())
        val getReq = Request.Builder().url("$a/api/zk/records").get().build()
        val postReq = Request.Builder().url("$a/api/zk/records").post(jsonBody).build()
        val putRecordReq = Request.Builder().url("$a/api/zk/records/11111111-1111-4111-8111-111111111111").put(jsonBody).build()
        val putTagsReq = Request.Builder().url("$a/api/zk/tags").put(jsonBody).build()
        val deleteReq = Request.Builder().url("$a/api/zk/records/11111111-1111-4111-8111-111111111111?version=1").delete().build()
        assertFalse(isBlindWriteRequest(getReq))
        assertTrue(isBlindWriteRequest(postReq))
        assertTrue(isBlindWriteRequest(putRecordReq))
        assertTrue(isBlindWriteRequest(putTagsReq))
        assertTrue(isBlindWriteRequest(deleteReq))

        val seenAuthHeaders = ArrayList<String?>()
        val seenBodies = ArrayList<String>()
        val server = ServerSocket(0, 10, InetAddress.getLoopbackAddress())
        val serverThread = thread(isDaemon = true) {
            server.use { srv ->
                repeat(2) { step ->
                    srv.accept().use { socket ->
                        val input = BufferedInputStream(socket.getInputStream())
                        val headerBuf = StringBuilder()
                        while (true) {
                            val b = input.read()
                            if (b < 0) break
                            headerBuf.append(b.toChar())
                            val len = headerBuf.length
                            if (len >= 4 && headerBuf.substring(len - 4) == "\r\n\r\n") break
                        }
                        val headerLines = headerBuf.toString().split("\r\n")
                        var authHeader: String? = null
                        var contentLength = 0
                        for (line in headerLines.drop(1)) {
                            val idx = line.indexOf(':')
                            if (idx <= 0) continue
                            val name = line.substring(0, idx).trim()
                            val value = line.substring(idx + 1).trim()
                            if (name.equals("Authorization", ignoreCase = true)) authHeader = value
                            if (name.equals("Content-Length", ignoreCase = true)) contentLength = value.toIntOrNull() ?: 0
                        }
                        val bodyBytes = ByteArray(contentLength)
                        var readTotal = 0
                        while (readTotal < contentLength) {
                            val n = input.read(bodyBytes, readTotal, contentLength - readTotal)
                            if (n <= 0) break
                            readTotal += n
                        }
                        synchronized(seenAuthHeaders) {
                            seenAuthHeaders.add(authHeader)
                            seenBodies.add(String(bodyBytes, Charsets.UTF_8))
                        }
                        val (statusLine, respBody) = if (step == 0) {
                            "HTTP/1.1 401 Unauthorized" to """{"error":"token expired","code":"invalid_token"}"""
                        } else {
                            "HTTP/1.1 201 Created" to """{"ok":true,"record":{"id":"11111111-1111-4111-8111-111111111111","version":1,"createdAt":100,"updatedAt":100}}"""
                        }
                        val payload = respBody.toByteArray(Charsets.UTF_8)
                        val rawResp = "$statusLine\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: ${payload.size}\r\n\r\n"
                        socket.getOutputStream().write(rawResp.toByteArray(Charsets.US_ASCII))
                        socket.getOutputStream().write(payload)
                        socket.getOutputStream().flush()
                    }
                }
            }
        }

        val authCount = AtomicInteger(0)
        val readClient = OkHttpClient.Builder()
            .retryOnConnectionFailure(true)
            .addInterceptor { chain ->
                val req = chain.request().newBuilder().header("Authorization", "Bearer expired-token").build()
                chain.proceed(req)
            }
            .authenticator(
                Authenticator { _, response ->
                    authCount.incrementAndGet()
                    response.request.newBuilder().header("Authorization", "Bearer fresh-token").build()
                },
            )
            .build()
        val blindWriteClient = readClient.newBuilder()
            .retryOnConnectionFailure(false)
            .build()
        assertFalse(blindWriteClient.retryOnConnectionFailure)
        assertTrue(readClient.retryOnConnectionFailure)

        val api = Retrofit.Builder()
            .baseUrl("http://127.0.0.1:${server.localPort}/")
            .callFactory(createVaultCallFactory(readClient, blindWriteClient))
            .addConverterFactory(AppJson.asConverterFactory("application/json".toMediaType()))
            .build()
            .create(VaultApi::class.java)

        val resp = runBlocking {
            api.createZkRecord(ZkRecordWriteRequest("11111111-1111-4111-8111-111111111111", "v3.aaaa.bbbb"))
        }
        serverThread.join(5_000)

        assertTrue(resp.ok)
        assertEquals(1, resp.record.version)
        assertEquals(1, authCount.get())
        assertEquals(listOf("Bearer expired-token", "Bearer fresh-token"), seenAuthHeaders)
        assertEquals(2, seenBodies.size)
        assertEquals(seenBodies[0], seenBodies[1])
        assertTrue(seenBodies[1].contains("v3.aaaa.bbbb"))
    }
}
