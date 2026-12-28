package com.muse.vault.core

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import okhttp3.Authenticator
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.Interceptor
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.Response
import okhttp3.Route
import okio.BufferedSink
import retrofit2.HttpException
import retrofit2.Retrofit
import retrofit2.converter.kotlinx.serialization.asConverterFactory
import java.io.IOException
import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import java.util.UUID

/** 全应用唯一 JSON 配置：宽容服务端新增字段，编码时保留显式默认值。 */
val AppJson: Json = Json {
    ignoreUnknownKeys = true
    explicitNulls = false
    encodeDefaults = true
    isLenient = false
}

class ApiException(
    message: String,
    val status: Int = 0,
    val code: String? = null,
    val retryAfterSeconds: Int? = null,
    val currentVersion: Int? = null,
    val tagsCiphertext: String? = null,
    /** 产生该 HTTP 错误的请求尝试；用于把真正的 401 吊销绑定到对应 origin+epoch（AV-B01 相邻竞态）。 */
    val sessionTag: SessionTag? = null,
) : RuntimeException(message)

/**
 * 在 OkHttp 拦截器层抛出、携带结构化 ApiException 的 IOException：
 * OkHttp 会把应用拦截器抛出的非 IOException 包装成 "canceled due to"，因此这里用 IOException 子类
 * 保留原始临时错误状态（0/429/5xx 或 session_changed 409），由 apiCall 还原。
 */
class TransportApiException(val api: ApiException) : IOException(api.message)

sealed interface SessionEvent {
    data object Expired : SessionEvent
}

class SessionManager(private val store: SecureStore) {
    private val _events = MutableSharedFlow<SessionEvent>(extraBufferCapacity = 4)
    val events: SharedFlow<SessionEvent> = _events.asSharedFlow()

    private val epoch = AtomicLong(0L)
    private val canceller = AtomicReference<(() -> Unit)?>(null)

    /**
     * 保护“凭据 + 代际 + 服务器 origin”的原子快照/提交（AV-A02）：
     * AuthInterceptor 注入 Bearer、refresh 结果写回 SecureStore、新登录保存并递增代际、expire 清除凭证
     * 都在这同一把锁内完成，避免旧 refresh 在新登录/登出后写回令牌，也避免把新服务器 token 附到旧 origin。
     */
    private val credentialLock = Any()

    /** AV-B01：每个 requestId 独立保存；仅 bumpEpochAndCancel 整体清空，绝不读取/清除其他请求的标记。 */
    private val transientFailures = TransientFailureRegistry()

    /** 在凭据锁内执行极短的读取/校验/提交；不得在锁内做网络 IO。 */
    fun <T> withCredentialLock(block: () -> T): T = synchronized(credentialLock) { block() }

    /** 当前凭据代际；logout、切换服务器、远端吊销、安全存储重建都会递增，旧请求随之作废。 */
    val currentEpoch: Long get() = epoch.get()

    /** NetworkHub 注册：取消所有在途 OkHttp 调用（登录、刷新、旧服务器请求等共享同一 Dispatcher）。 */
    fun installCallCanceller(hook: () -> Unit) {
        canceller.set(hook)
    }

    /** 本地 logout/切换服务器/强制重登：先递增代际并取消在途调用，再清理外部凭证。 */
    fun bumpEpochAndCancel() {
        synchronized(credentialLock) {
            epoch.incrementAndGet()
            transientFailures.clear()
            runCatching { canceller.get()?.invoke() }
        }
    }

    /**
     * 记录一次“刷新临时失败”：只写入仍属于当前 origin+epoch 的请求槽位，供同一请求的
     * SessionFailureInterceptor 改写原始 401。旧代际/旧 origin 的迟到失败不得写入。
     */
    fun noteTransientFailure(tag: SessionTag, error: ApiException) {
        synchronized(credentialLock) {
            transientFailures.note(tag, error, SessionOrigin.baseOrigin(store.baseUrl), epoch.get())
        }
    }

    /**
     * AV-B01：在凭据锁内原子完成“校验 tag 仍是当前会话 + 只消费该 tag 自己的标记”。
     * 不再把当前性检查与消费分成两次加锁，因此 logout/新登录/切换服务器不可能插在中间。
     */
    fun consumeTransientFailure(tag: SessionTag?, requestOrigin: String): TransientFailureDecision =
        synchronized(credentialLock) {
            transientFailures.consume(tag, requestOrigin, SessionOrigin.baseOrigin(store.baseUrl), epoch.get())
        }

    /** 仅当该 tag 仍是当前会话时吊销；过期/缺失 tag 的迟到 401 不得清除已建立的新会话。 */
    fun isCurrentSession(tag: SessionTag?): Boolean = synchronized(credentialLock) {
        SessionCredentialPolicy.isCurrentTag(tag, tag?.origin.orEmpty(), SessionOrigin.baseOrigin(store.baseUrl), epoch.get())
    }

    fun expire() {
        synchronized(credentialLock) {
            bumpEpochAndCancel()
            runCatching { store.clearCredentials() }
        }
        _events.tryEmit(SessionEvent.Expired)
    }

    /**
     * 仅当 [tag] 仍是当前 origin + 当前代际时才吊销并清除凭证。旧服务器/旧代际的迟到 refresh 401
     * 绝不能擦掉已经建立的新会话；返回 false 表示“已过期，不应影响当前会话”。
     */
    fun expireIfCurrent(tag: SessionTag?): Boolean {
        val expired = synchronized(credentialLock) {
            val currentOrigin = SessionOrigin.baseOrigin(store.baseUrl)
            if (tag == null || tag.epoch != epoch.get() || currentOrigin.isEmpty() || tag.origin != currentOrigin) {
                false
            } else {
                bumpEpochAndCancel()
                runCatching { store.clearCredentials() }
                true
            }
        }
        if (expired) _events.tryEmit(SessionEvent.Expired)
        return expired
    }

    /**
     * 新登录/扫码绑定成功：在凭据锁内一次性保存整组新凭据并递增代际/取消旧调用。
     * 旧代际的 refresh 即使刚收到响应也无法在之后提交，旧请求也不会拿到新 token。
     */
    fun saveNewSessionAndActivate(baseUrl: String, deviceId: String, deviceName: String, tokens: TokenResponse): Boolean =
        synchronized(credentialLock) {
            val saved = store.saveSession(baseUrl, deviceId, deviceName, tokens)
            if (saved) bumpEpochAndCancel()
            saved
        }
}

/**
 * 服务器地址规范化与公网主机校验：
 * - 无协议时自动补 https://；统一去掉末尾 /
 * - 显式 http:// 一律拦截
 * - 只接受 Worker 根地址（无账号、查询串、片段、子路径）
 * - 只允许公网 HTTPS 主机：回环、私有、链路本地、CGNAT、组播、文档/保留网段与保留域名一律拒绝
 */
object ServerAddress {
    /** 只在本地/内网解析或保留给文档示例的域名后缀，不能作为公网服务器。 */
    private val LOCAL_SUFFIXES = listOf(
        "localhost", "localdomain", "local", "internal", "intranet", "lan",
        "home", "home.arpa", "corp", "private", "test", "invalid", "example", "onion",
    )

    /** 常见「任意子域解析到指定 IP」的公共通配域名，容易被用来把公网主机名指向回环/内网。 */
    private val REBINDING_SUFFIXES = listOf(
        "nip.io", "sslip.io", "xip.io", "localtest.me", "lvh.me", "vcap.me", "loca.lt", "1u.ms",
    )

    fun normalize(raw: String): String {
        val input = raw.trim()
        require(input.isNotEmpty()) { "请输入服务器地址" }
        require(!input.any { it.isWhitespace() }) { "服务器地址不能包含空白字符" }
        require(!input.startsWith("http://", ignoreCase = true)) { "仅支持 HTTPS，已拦截 http:// 明文连接" }
        val candidate = if ("://" in input) input else "https://$input"
        val url = candidate.toHttpUrlOrNull() ?: throw IllegalArgumentException("服务器地址格式无效")
        require(url.scheme == "https") { "仅支持 HTTPS 服务器地址" }
        require(url.host.isNotBlank()) { "服务器地址缺少主机名" }
        require(url.username.isEmpty() && url.password.isEmpty()) { "服务器地址不能包含用户名或密码" }
        require(url.query == null && url.fragment == null) { "服务器地址不能包含查询参数或片段" }
        require(url.encodedPath == "/" || url.encodedPath.isEmpty()) { "只填写 Worker 根地址，不要包含路径" }
        require(!isNonPublicHost(url.host)) {
            "仅支持公网 HTTPS 服务器地址；已拦截本机回环、私有网络或保留地址"
        }
        return url.newBuilder()
            .encodedPath("/")
            .query(null)
            .fragment(null)
            .build()
            .toString()
            .trimEnd('/')
    }

    /**
     * 判断主机是否为不可作为公网服务器的字面量地址或保留域名（返回 true 表示应拒绝）。
     *
     * 只分析传入的主机字符串，不发起 DNS 解析；调用方应传入已由 OkHttp 规范化过的 [okhttp3.HttpUrl.host]。
     * IPv4 拒绝：0.0.0.0/8、10.0.0.0/8、100.64.0.0/10、127.0.0.0/8、169.254.0.0/16、172.16.0.0/12、
     * 192.0.0.0/24、192.0.2.0/24、192.88.99.0/24、192.168.0.0/16、198.18.0.0/15、198.51.100.0/24、
     * 203.0.113.0/24、224.0.0.0/4 与 240.0.0.0/4。
     * IPv6 拒绝：::/128、::1/128、IPv4-compatible / IPv4-mapped / NAT64 中内嵌的非公网 IPv4、
     * 100::/64、2001::/32、2001:2::/48、2001:db8::/32、2002::/16 中内嵌的非公网 IPv4、
     * fc00::/7、fe80::/10、fec0::/10、ff00::/8，以及 2000::/3 之外的所有地址。
     * 域名拒绝：不含点的单标签主机、本地/保留后缀与常见 DNS 重绑定通配域名。
     */
    fun isNonPublicHost(rawHost: String): Boolean {
        val host = rawHost.trim().trim('[', ']').trimEnd('.').lowercase()
        if (host.isEmpty()) return true
        parseIpv4(host)?.let { return isNonPublicIpv4(it) }
        if (host.contains(':')) return isNonPublicIpv6(host)
        if (!host.contains('.')) return true
        val lastLabel = host.substringAfterLast('.')
        // 公网 DNS 不存在全数字或 0x 开头的顶级标签；这类输入是 IP 简写形式，直接拒绝。
        if (lastLabel.all { it in '0'..'9' } || lastLabel.startsWith("0x")) return true
        if (LOCAL_SUFFIXES.any { host == it || host.endsWith(".$it") }) return true
        if (REBINDING_SUFFIXES.any { host == it || host.endsWith(".$it") }) return true
        return false
    }

    private fun parseIpv4(host: String): IntArray? {
        val parts = host.split('.')
        if (parts.size != 4) return null
        val octets = IntArray(4)
        for (index in parts.indices) {
            val part = parts[index]
            if (part.isEmpty() || part.length > 3 || part.any { it !in '0'..'9' }) return null
            // 前导零不是规范十进制写法，可能是八进制或简写 IP；交由后续「数字结尾标签」规则直接拒绝。
            if (part.length > 1 && part[0] == '0') return null
            val value = part.toIntOrNull() ?: return null
            if (value !in 0..255) return null
            octets[index] = value
        }
        return octets
    }

    private fun isNonPublicIpv4(octets: IntArray): Boolean {
        val a = octets[0]
        val b = octets[1]
        val c = octets[2]
        return a == 0 ||
            a == 10 ||
            (a == 100 && b in 64..127) ||
            a == 127 ||
            (a == 169 && b == 254) ||
            (a == 172 && b in 16..31) ||
            (a == 192 && b == 0 && c == 0) ||
            (a == 192 && b == 0 && c == 2) ||
            (a == 192 && b == 88 && c == 99) ||
            (a == 192 && b == 168) ||
            (a == 198 && (b == 18 || b == 19)) ||
            (a == 198 && b == 51 && c == 100) ||
            (a == 203 && b == 0 && c == 113) ||
            a >= 224
    }

    private fun isNonPublicIpv6(host: String): Boolean {
        val bytes = try {
            InetAddress.getByName(host).address
        } catch (e: Exception) {
            return true
        }
        if (bytes.size == 4) return isNonPublicIpv4(IntArray(4) { bytes[it].toInt() and 0xFF })
        if (bytes.size != 16) return true
        val u = IntArray(16) { bytes[it].toInt() and 0xFF }
        // ::/96：未指定地址、回环地址与已弃用的 IPv4-compatible 地址。
        if ((0..11).all { u[it] == 0 }) {
            if ((12..15).all { u[it] == 0 }) return true
            if ((12..14).all { u[it] == 0 } && u[15] == 1) return true
            return isNonPublicIpv4(IntArray(4) { u[12 + it] })
        }
        // ::ffff:a.b.c.d IPv4-mapped。
        if ((0..9).all { u[it] == 0 } && u[10] == 0xFF && u[11] == 0xFF) {
            return isNonPublicIpv4(IntArray(4) { u[12 + it] })
        }
        // 64:ff9b::/96：NAT64 知名前缀，按内嵌 IPv4 判断。
        if (u[0] == 0x00 && u[1] == 0x64 && u[2] == 0xFF && u[3] == 0x9B && (4..11).all { u[it] == 0 }) {
            return isNonPublicIpv4(IntArray(4) { u[12 + it] })
        }
        // 100::/64：discard-only。
        if (u[0] == 0x01 && u[1] == 0x00 && (2..7).all { u[it] == 0 }) return true
        // 2001:db8::/32：文档地址。
        if (u[0] == 0x20 && u[1] == 0x01 && u[2] == 0x0D && u[3] == 0xB8) return true
        // 2001::/32：Teredo。
        if (u[0] == 0x20 && u[1] == 0x01 && u[2] == 0x00 && u[3] == 0x00) return true
        // 2001:2::/48：性能测试地址。
        if (u[0] == 0x20 && u[1] == 0x01 && u[2] == 0x00 && u[3] == 0x02 && u[4] == 0 && u[5] == 0) return true
        // 2002::/16：6to4，内嵌 IPv4 在字节 2..5。
        if (u[0] == 0x20 && u[1] == 0x02) return isNonPublicIpv4(IntArray(4) { u[2 + it] })
        // fc00::/7：唯一本地地址（ULA）。
        if ((u[0] and 0xFE) == 0xFC) return true
        // fe80::/10：链路本地；fec0::/10：已弃用的站点本地。
        if (u[0] == 0xFE && (u[1] and 0xC0) == 0x80) return true
        if (u[0] == 0xFE && (u[1] and 0xC0) == 0xC0) return true
        // ff00::/8：组播。
        if (u[0] == 0xFF) return true
        // 只有全球单播 2000::/3 的其余部分可以作为公网服务器。
        return (u[0] and 0xE0) != 0x20
    }
}

fun parseHttpException(exception: HttpException): ApiException {
    val status = exception.code()
    // 限长读取错误体，避免异常响应耗尽内存（响应体只用于提取 error/code/retryAfter）。
    val raw = readBoundedErrorBody(exception.response()?.errorBody())
    val parsed = raw?.takeIf { it.isNotBlank() }?.let {
        runCatching { AppJson.decodeFromString<ErrorDto>(it) }.getOrNull()
    }
    val retryAfter = parsed?.retryAfterSeconds
        ?: exception.response()?.headers()?.get("Retry-After")?.trim()?.toIntOrNull()
    val message = when {
        status in 300..399 -> "服务器返回了重定向（HTTP $status），已出于安全原因拒绝跟随；请检查服务器地址"
        parsed != null && parsed.error.isNotBlank() -> parsed.error
        else -> "请求失败（HTTP $status）"
    }
    return ApiException(
        message = message,
        status = status,
        code = parsed?.code,
        retryAfterSeconds = if (status == 429) retryAfter?.coerceAtLeast(1) else null,
        currentVersion = parsed?.currentVersion,
        tagsCiphertext = parsed?.tagsCiphertext,
        sessionTag = exception.response()?.raw()?.request?.tag(SessionTag::class.java),
    )
}

/** 只读取错误体前 [limit] 字节用于解析 error/code；不消费原始 body、不读取超过上限的内容。 */
private fun readBoundedErrorBody(body: okhttp3.ResponseBody?, limit: Long = 8_192L): String? {
    if (body == null) return null
    return runCatching {
        val source = body.source()
        source.request(limit)
        val available = source.buffer.size
        val count = minOf(limit, available)
        if (count <= 0L) null else source.buffer.clone().readUtf8(count)
    }.getOrNull()
}

suspend fun <T> apiCall(block: suspend () -> T): T {
    return try {
        block()
    } catch (e: CancellationException) {
        throw e
    } catch (e: TransportApiException) {
        throw e.api
    } catch (e: ApiException) {
        throw e
    } catch (e: HttpException) {
        throw parseHttpException(e)
    } catch (e: IOException) {
        throw ApiException("无法连接服务器，请检查网络和服务器地址", 0)
    } catch (e: SerializationException) {
        throw ApiException("服务器响应格式异常", 0)
    }
}

class TokenRefresher(
    private val store: SecureStore,
    private val session: SessionManager,
    private val authApiProvider: (String) -> MobileAuthApi,
) {
    private val lock = Any()

    /**
     * App 启动时的静默刷新：失败时把具体原因抛给 ViewModel，由界面决定是否清除会话。
     */
    fun refreshForStartup(): TokenResponse {
        synchronized(lock) {
            val tag = session.withCredentialLock {
                val origin = SessionOrigin.baseOrigin(store.baseUrl)
                if (origin.isEmpty()) throw ApiException("没有可用的服务器地址", 401)
                SessionTag(origin = origin, epoch = session.currentEpoch)
            }
            return try {
                performRefresh(tag.origin, tag.epoch)
            } catch (e: HttpException) {
                val api = parseHttpException(e)
                if (RefreshFailurePolicy.isRevokedStatus(api.status)) {
                    // 仅当仍是发起刷新的那个会话才吊销；切换服务器/重新登录后的旧 401 不得擦新会话。
                    if (!session.expireIfCurrent(tag)) throw sessionChangedError()
                    throw ApiException(api.message ?: "登录状态已失效", 401, api.code, api.retryAfterSeconds)
                }
                // 403/429/5xx/断网等不是吊销：保留离线包，原状态抛给界面按临时失败处理。
                throw api
            } catch (e: TransportApiException) {
                throw e.api
            } catch (e: ApiException) {
                if (RefreshFailurePolicy.isRevokedStatus(e.status)) {
                    if (!session.expireIfCurrent(tag)) throw sessionChangedError()
                    throw ApiException(e.message ?: "登录状态已失效", 401, e.code, e.retryAfterSeconds)
                }
                throw e
            } catch (e: IOException) {
                throw ApiException("网络连接失败，请稍后重试", 0)
            } catch (e: Exception) {
                throw ApiException("刷新登录状态失败，请重试", 0)
            }
        }
    }

    /**
     * OkHttp Authenticator 回调：拿到 401 后刷新一次并返回新的 Access Token。
     * 只有 refresh 端点明确 401 才清除本地凭证；403/429/5xx/断网仅返回 Transient，保留离线副本。
     */
    fun refreshAfterUnauthorized(tag: SessionTag, failedAuthorization: String?): RefreshOutcome {
        synchronized(lock) {
            // 在凭据锁内校验 tag 并读取当前 token：与登录提交/登出/expire 严格串行，绝不把新会话 token 给旧请求。
            val immediate: RefreshOutcome? = session.withCredentialLock {
                val currentOrigin = SessionOrigin.baseOrigin(store.baseUrl)
                when {
                    !SessionCredentialPolicy.isCurrentTag(tag, tag.origin, currentOrigin, session.currentEpoch) ->
                        RefreshOutcome.Transient(sessionChangedError())
                    SessionCredentialPolicy.canReuseCurrentToken(failedAuthorization, store.accessToken) ->
                        RefreshOutcome.Success(store.accessToken)
                    else -> null
                }
            }
            if (immediate != null) {
                // 旧服务器/旧代际请求：绝不刷新、绝不复用当前 token。
                return immediate
            }
            return try {
                val token = performRefresh(tag.origin, tag.epoch).accessToken
                if (token.isBlank()) return RefreshOutcome.Transient(ApiException("服务器返回了空的令牌", 0))
                RefreshOutcome.Success(token)
            } catch (e: HttpException) {
                classifyRefreshFailure(tag, parseHttpException(e))
            } catch (e: TransportApiException) {
                classifyRefreshFailure(tag, e.api)
            } catch (e: ApiException) {
                classifyRefreshFailure(tag, e)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                RefreshOutcome.Transient(ApiException("刷新登录状态暂时失败，请稍后重试", 0))
            }
        }
    }

    private fun classifyRefreshFailure(tag: SessionTag, error: ApiException): RefreshOutcome {
        if (RefreshFailurePolicy.isRevokedStatus(error.status)) {
            // 只有 refresh 端点明确 401 拒绝才清理会话/吊销离线副本；且必须仍是同一 origin+epoch。
            return if (session.expireIfCurrent(tag)) {
                RefreshOutcome.Revoked
            } else {
                RefreshOutcome.Transient(sessionChangedError())
            }
        }
        return RefreshOutcome.Transient(error)
    }

    private fun performRefresh(origin: String, epoch: Long): TokenResponse {
        // 同一凭据锁内读取 baseUrl/deviceId/refreshToken，保证来自同一会话代际。
        val (baseUrl, deviceId, refreshToken) = session.withCredentialLock {
            val baseUrl = store.baseUrl
            if (origin.isEmpty() || epoch != session.currentEpoch || SessionOrigin.baseOrigin(baseUrl) != origin) {
                throw sessionChangedError()
            }
            val deviceId = store.deviceId
            val refreshToken = store.refreshToken
            if (baseUrl.isBlank() || deviceId.isBlank() || refreshToken.isBlank()) {
                throw ApiException("没有可用的登录凭证", 401)
            }
            Triple(baseUrl, deviceId, refreshToken)
        }
        val tag = SessionTag(origin = origin, epoch = epoch)
        val response = runBlocking {
            authApiProvider(baseUrl).refresh(RefreshRequest(deviceId, refreshToken), tag)
        }
        if (response.accessToken.isBlank() || response.refreshToken.isBlank()) {
            throw ApiException("服务器返回了空的令牌", 0)
        }
        // 刷新在途期间可能发生 logout / 切换服务器 / 新登录：提交与代际校验在同一凭据锁内原子完成。
        // 旧 refresh 响应绝不写回新会话；saveTokens 同步落盘并返回是否成功，失败时 SecureStore 也已尽力清除本地凭证。
        val commit = session.withCredentialLock {
            when {
                !SessionCredentialPolicy.canCommitRefreshedTokens(
                    origin, epoch, SessionOrigin.baseOrigin(store.baseUrl), session.currentEpoch,
                ) -> RefreshCommitResult.STALE_SESSION
                store.saveTokens(response) -> RefreshCommitResult.SAVED
                else -> RefreshCommitResult.WRITE_FAILED
            }
        }
        when (commit) {
            RefreshCommitResult.SAVED -> return response
            RefreshCommitResult.STALE_SESSION -> throw sessionChangedError()
            // 旧 refreshToken 已在服务端轮换：必须让上层重新登录，不能继续返回新 Access Token 或保留旧令牌。
            RefreshCommitResult.WRITE_FAILED -> throw ApiException("本机登录凭证更新失败，请重新登录", 401)
        }
    }

    private fun sessionChangedError(): ApiException =
        ApiException("登录会话已切换，已丢弃旧的令牌刷新结果", 409, "session_changed")
}

class AuthInterceptor(private val store: SecureStore, private val session: SessionManager) : Interceptor {
    override fun intercept(chain: Interceptor.Chain): Response {
        val original = chain.request()
        if (original.header("Authorization") != null) {
            return chain.proceed(original)
        }
        val requestOrigin = SessionOrigin.requestOrigin(original.url)
        // 在凭据锁内同时确定 origin、代际与 Bearer：新登录不可能在这三者之间插入，旧 origin 绝不拿到新 token。
        val (tag, token) = session.withCredentialLock {
            val currentOrigin = SessionOrigin.baseOrigin(store.baseUrl)
            if (!SessionCredentialPolicy.shouldAttach(requestOrigin, currentOrigin)) {
                SessionTag(origin = requestOrigin, epoch = -1L, requestId = UUID.randomUUID().toString()) to null
            } else {
                SessionTag(origin = currentOrigin, epoch = session.currentEpoch, requestId = UUID.randomUUID().toString()) to
                    store.accessToken.takeIf { it.isNotBlank() }
            }
        }
        if (token == null) {
            // 不同 origin 绝不注入当前凭证；打上无效代际标记，使任何迟到 401 也不会被当作当前会话吊销。
            val marked = original.newBuilder().tag(SessionTag::class.java, tag).build()
            return chain.proceed(marked)
        }
        val tagged = original.newBuilder()
            .tag(SessionTag::class.java, tag)
            .build()
        return chain.proceed(tagged.newBuilder().header("Authorization", "Bearer $token").build())
    }
}

class TokenAuthenticator(
    private val refresher: TokenRefresher,
    private val store: SecureStore,
    private val session: SessionManager,
) : Authenticator {
    override fun authenticate(route: Route?, response: Response): Request? {
        val request = response.request
        if (request.header("Authorization") == null) {
            response.close()
            return null
        }
        val tag = request.tag(SessionTag::class.java)
        val requestOrigin = SessionOrigin.requestOrigin(request.url)
        // 认证器可能同时在 OkHttp 线程上运行：与凭据提交/代际切换共用同一把锁，判定只基于一致的快照。
        val current = session.withCredentialLock {
            SessionCredentialPolicy.isCurrentTag(tag, requestOrigin, SessionOrigin.baseOrigin(store.baseUrl), session.currentEpoch)
        }
        if (!current || tag == null) {
            // 旧服务器/旧会话代际的 401：不刷新、不复用、不重放当前 token。
            response.close()
            return null
        }
        if (isAdminPasswordRejection(request, response)) {
            // 不关闭 response：交给 Retrofit 读取错误体（error/code），让界面显示“管理员密码错误”。
            return null
        }
        if (responseCount(response) >= 2) {
            response.close()
            return null
        }
        val failedAuthorization = request.header("Authorization")
        return when (val outcome = refresher.refreshAfterUnauthorized(tag, failedAuthorization)) {
            is RefreshOutcome.Success -> {
                response.close()
                request.newBuilder().header("Authorization", "Bearer ${outcome.accessToken}").build()
            }
            RefreshOutcome.Revoked -> {
                // TokenRefresher 已调用 session.expire()（递增代际、取消在途、清凭证并广播 Expired）。
                response.close()
                null
            }
            is RefreshOutcome.Transient -> {
                // 断网/超时/429/5xx：写入此请求的独立槽位（旧代际 tag 会被拒绝），外层据 tag 改写原始 401。
                session.noteTransientFailure(tag, outcome.error)
                response.close()
                null
            }
        }
    }

    private fun responseCount(response: Response): Int {
        var count = 1
        var prior = response.priorResponse
        while (prior != null) {
            count += 1
            prior = prior.priorResponse
        }
        return count
    }

    /**
     * 二次验密接口用 401 + code=invalid_password 表示管理员密码错误，这并不代表 Bearer 失效。
     * 不能因此轮换令牌或重放请求；直接把 401 交给调用方展示错误。其他 401（invalid_token 等）
     * 仍由本 Authenticator 刷新一次 Access Token 后重试。
     */
    private fun isAdminPasswordRejection(request: Request, response: Response): Boolean {
        if (!request.url.encodedPath.endsWith("/api/mobile/reauth")) return false
        val raw = runCatching { response.peekBody(4_096).string() }.getOrNull() ?: return false
        val dto = runCatching { AppJson.decodeFromString<ErrorDto>(raw) }.getOrNull() ?: return false
        return dto.code == "invalid_password"
    }
}

/**
 * 业务调用最外层的 401 解释器：
 * - 当前会话/代际的请求若刷新只是临时失败（断网/超时/429/5xx），把 OkHttp 交回给 Retrofit 的原始 401
 *   改写为携带原临时错误状态的可重试 ApiException（绝不会被 SessionRevocationPolicy 误判为吊销而擦离线包）；
 * - 旧代际/旧 origin 的迟到 401 同样改写为非 401（session_changed），不会影响新会话；
 * - 当前会话真实的 401（管理员密码 invalid_password、刷新后被吊销由 SessionManager 广播等）保持原样。
 */
class SessionFailureInterceptor(private val store: SecureStore, private val session: SessionManager) : Interceptor {
    override fun intercept(chain: Interceptor.Chain): Response {
        val request = chain.request()
        val response = chain.proceed(request)
        if (response.code != 401) return response
        val tag = request.tag(SessionTag::class.java)
        val requestOrigin = SessionOrigin.requestOrigin(request.url)
        // 当前性校验与标记消费是一个原子决策：只取本请求自己的标记，绝不全局清空。
        return when (val decision = session.consumeTransientFailure(tag, requestOrigin)) {
            TransientFailureDecision.SessionChanged -> {
                response.close()
                throw TransportApiException(ApiException("登录会话已切换或已退出，请重新登录后重试", 409, "session_changed"))
            }
            is TransientFailureDecision.Transient -> {
                val transient = decision.error
                response.close()
                throw TransportApiException(
                    ApiException(
                        transient.message ?: "刷新登录状态暂时失败，请稍后重试",
                        transient.status,
                        transient.code,
                        transient.retryAfterSeconds,
                    ),
                )
            }
            // 本请求没有临时失败标记：管理员密码错误、刷新后重试仍 401 等保持原语义。
            TransientFailureDecision.NotTransient -> response
        }
    }
}

/** 刷新专用客户端：发出 refresh 前再次校验 origin/epoch，旧会话的刷新请求不允许离开发送。 */
class RefreshSessionInterceptor(private val store: SecureStore, private val session: SessionManager) : Interceptor {
    override fun intercept(chain: Interceptor.Chain): Response {
        val request = chain.request()
        val tag = request.tag(SessionTag::class.java) ?: (request.tag() as? SessionTag)
        val requestOrigin = SessionOrigin.requestOrigin(request.url)
        val current = session.withCredentialLock {
            SessionCredentialPolicy.isCurrentTag(tag, requestOrigin, SessionOrigin.baseOrigin(store.baseUrl), session.currentEpoch)
        }
        if (!current) {
            throw TransportApiException(ApiException("登录会话已切换，已取消旧的令牌刷新", 409, "session_changed"))
        }
        return chain.proceed(request)
    }
}

/**
 * R-M1：零知识盲存储写请求（POST/PUT /api/zk/records、PUT /api/zk/tags、DELETE 记录）禁止 OkHttp 透明重放。
 *
 * OkHttp 的 retryOnConnectionFailure 会在“请求已写出但响应丢失”时对另一 route 重放同一请求体：
 * - create 会被重复 POST（第二次可能 409 record_exists），或产生重复记录；
 * - 带旧 version 的 detach PUT 第一次已被服务端提交，重放却返回 409，看起来像“确定冲突未应用”。
 * 这里在应用层拦截器把盲写请求体包成 one-shot，从传输层避免自动重放；认证 401 后的显式刷新重试不受影响。
 * 即使仍有重放（旧客户端/代理），引擎也把所有 409 等无法确证未应用的失败按不确定处理，绝不自动删除新副本。
 */
private class BlindWriteNoReplayInterceptor : Interceptor {
    override fun intercept(chain: Interceptor.Chain): Response {
        val request = chain.request()
        val method = request.method
        val path = request.url.encodedPath
        val isBlindWrite = (method == "POST" || method == "PUT" || method == "DELETE") &&
            (path.contains("/api/zk/records") || path.endsWith("/api/zk/tags"))
        val body = request.body
        if (!isBlindWrite || body == null || body.isOneShot()) return chain.proceed(request)
        val oneShot = object : RequestBody() {
            override fun contentType() = body.contentType()
            override fun contentLength() = body.contentLength()
            override fun writeTo(sink: BufferedSink) {
                body.writeTo(sink)
            }
            override fun isOneShot(): Boolean = true
        }
        return chain.proceed(request.newBuilder().method(method, oneShot).build())
    }
}

class NetworkHub(
    private val store: SecureStore,
    private val session: SessionManager,
) {
    private val plainClient: OkHttpClient = OkHttpClient.Builder()
        // A1/M-2：系统解析后要求所有 IPv4/IPv6 结果均为公网且非空；IP 字面量仍由系统直接返回（仅公网可通过）。
        .dns(PublicOnlyDns())
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(30, TimeUnit.SECONDS)
        .writeTimeout(30, TimeUnit.SECONDS)
        .callTimeout(45, TimeUnit.SECONDS)
        .retryOnConnectionFailure(true)
        // 认证与业务客户端都从这个 builder 派生：一律不跟随重定向，避免登录、刷新、导出等
        // 带密码或 Refresh Token 的 POST 被 307/308 转发到其他主机。非 2xx 由 Retrofit 抛错并转成可读提示。
        .followRedirects(false)
        .followSslRedirects(false)
        .build()

    private val authApis = ConcurrentHashMap<String, MobileAuthApi>()
    private val vaultApis = ConcurrentHashMap<String, VaultApi>()

    private val refreshClient: OkHttpClient = plainClient.newBuilder()
        .callTimeout(15, TimeUnit.SECONDS)
        .addInterceptor(RefreshSessionInterceptor(store, session))
        .build()
    private val refreshApis = ConcurrentHashMap<String, MobileAuthApi>()

    private val refresher = TokenRefresher(store, session) { baseUrl ->
        refreshApis.getOrPut(baseUrl) {
            retrofit(baseUrl, refreshClient).create(MobileAuthApi::class.java)
        }
    }

    init {
        // logout/切换服务器/吊销递增代际时取消所有在途调用（各派生 client 共享 plainClient 的 Dispatcher）。
        session.installCallCanceller { plainClient.dispatcher.cancelAll() }
    }

    /**
     * ZkVaultEngine.zkCall 的 401 吊销回调：仅当产生该错误的请求 tag 仍是当前 origin+epoch 才清除凭证并广播。
     * 返回 false 表示旧会话的迟到 401，调用方必须把它映射为 session_changed，而不得擦除新会话。
     */
    fun expireSession(error: ApiException): Boolean = session.expireIfCurrent(error.sessionTag)

    fun authApi(baseUrl: String): MobileAuthApi {
        return authApis.getOrPut(baseUrl) {
            retrofit(baseUrl, plainClient).create(MobileAuthApi::class.java)
        }
    }

    fun vaultApi(baseUrl: String): VaultApi {
        return vaultApis.getOrPut(baseUrl) {
            val client = plainClient.newBuilder()
                .addInterceptor(BlindWriteNoReplayInterceptor())
                .addInterceptor(AuthInterceptor(store, session))
                .addInterceptor(SessionFailureInterceptor(store, session))
                .authenticator(TokenAuthenticator(refresher, store, session))
                .build()
            retrofit(baseUrl, client).create(VaultApi::class.java)
        }
    }

    fun forceRefreshForStartup(): TokenResponse = refresher.refreshForStartup()

    private fun retrofit(baseUrl: String, client: OkHttpClient): Retrofit {
        val base = if (baseUrl.endsWith("/")) baseUrl else "$baseUrl/"
        return Retrofit.Builder()
            .baseUrl(base)
            .client(client)
            .addConverterFactory(AppJson.asConverterFactory("application/json".toMediaType()))
            .build()
    }
}
