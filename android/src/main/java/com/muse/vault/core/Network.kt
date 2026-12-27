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
import okhttp3.Response
import okhttp3.Route
import retrofit2.HttpException
import retrofit2.Retrofit
import retrofit2.converter.kotlinx.serialization.asConverterFactory
import java.io.IOException
import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

/** 全应用唯一 JSON 配置：宽容服务端新增字段，编码时保留显式默认值。 */
val AppJson: Json = Json {
    ignoreUnknownKeys = true
    explicitNulls = false
    encodeDefaults = true
    isLenient = true
}

/**
 * 统一业务异常：message 可直接展示给用户；
 * status 为 HTTP 状态码（0 表示网络或响应解析错误）；code 为服务端返回的错误码。
 */
class ApiException(
    message: String,
    val status: Int = 0,
    val code: String? = null,
    val retryAfterSeconds: Int? = null,
) : IOException(message)

sealed interface SessionEvent {
    data object Expired : SessionEvent
}

/** 会话失效处理：清除本地凭证并广播 [SessionEvent.Expired]，由 ViewModel 回到登录页。 */
class SessionManager(private val store: SecureStore) {
    private val _events = MutableSharedFlow<SessionEvent>(extraBufferCapacity = 4)
    val events: SharedFlow<SessionEvent> = _events.asSharedFlow()

    fun expire() {
        store.clearCredentials()
        _events.tryEmit(SessionEvent.Expired)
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

/** 把 Retrofit 的 HTTP 错误响应解析成 [ApiException]；响应体不是 JSON 时退回通用提示。 */
fun parseHttpException(exception: HttpException): ApiException {
    val status = exception.code()
    val raw = exception.response()?.errorBody()?.string()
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
    )
}

/**
 * 执行一次 Retrofit 调用，并把异常统一转换为 [ApiException]：
 * - [CancellationException] 原样抛出，避免取消协程被当成业务错误；
 * - HTTP 错误解析为服务端错误信息；IO 异常与序列化异常分别给出网络/格式提示。
 */
suspend fun <T> apiCall(block: suspend () -> T): T {
    return try {
        block()
    } catch (e: CancellationException) {
        throw e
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

/**
 * Access Token 刷新器：所有刷新通过 [lock] 串行化，避免同一 Refresh Token 被并发使用。
 * [refreshForStartup] 把具体失败抛给调用方；[refreshAfterUnauthorized] 只在 401/403 时清除凭证。
 */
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
            return try {
                performRefresh()
            } catch (e: HttpException) {
                throw parseHttpException(e)
            } catch (e: ApiException) {
                throw e
            } catch (e: IOException) {
                throw ApiException("网络连接失败，请稍后重试", 0)
            } catch (e: Exception) {
                throw ApiException("刷新登录状态失败，请重新登录", 0)
            }
        }
    }

    /**
     * OkHttp Authenticator 回调：拿到 401 后刷新一次并返回新的 Access Token。
     * 只有 401/403 才清除本地凭证；临时断网保留 Refresh Token，等待下次重试。
     */
    fun refreshAfterUnauthorized(failedAuthorization: String?): String? {
        synchronized(lock) {
            val current = store.accessToken
            if (failedAuthorization != null && current.isNotBlank() &&
                "Bearer $current" != failedAuthorization
            ) {
                return current
            }
            return try {
                performRefresh().accessToken
            } catch (e: HttpException) {
                if (e.code() == 401 || e.code() == 403) session.expire()
                null
            } catch (e: ApiException) {
                if (e.status == 401 || e.status == 403) session.expire()
                null
            } catch (e: Exception) {
                null
            }
        }
    }

    private fun performRefresh(): TokenResponse {
        val baseUrl = store.baseUrl
        val deviceId = store.deviceId
        val refreshToken = store.refreshToken
        if (baseUrl.isBlank() || deviceId.isBlank() || refreshToken.isBlank()) {
            throw ApiException("没有可用的登录凭证", 401)
        }
        val response = runBlocking {
            authApiProvider(baseUrl).refresh(RefreshRequest(deviceId, refreshToken))
        }
        if (response.accessToken.isBlank() || response.refreshToken.isBlank()) {
            throw ApiException("服务器返回了空的令牌", 0)
        }
        // saveTokens 同步落盘并返回是否成功；失败时旧 refreshToken 已在服务端轮换，SecureStore 也已尽力清除本地凭证。
        // 这里必须抛错让上层回到登录页，不能继续返回新 Access Token 或保留旧令牌。
        if (!store.saveTokens(response)) {
            throw ApiException("本机登录凭证更新失败，请重新登录", 401)
        }
        return response
    }
}

/** 为业务请求附加当前 Access Token；请求已带 Authorization 时不覆盖。 */
class AuthInterceptor(private val store: SecureStore) : Interceptor {
    override fun intercept(chain: Interceptor.Chain): Response {
        val original = chain.request()
        if (original.header("Authorization") != null) {
            return chain.proceed(original)
        }
        val token = store.accessToken
        if (token.isBlank()) return chain.proceed(original)
        return chain.proceed(
            original.newBuilder()
                .header("Authorization", "Bearer $token")
                .build()
        )
    }
}

/**
 * OkHttp 401 回调：带 Authorization 的请求最多重试一次（responseCount < 2），
 * 刷新得到新 Token 后重放原请求；刷新失败返回 null，由调用方按错误处理。
 * 二次验密接口返回 401 + code=invalid_password 表示管理员密码错误，不触发令牌刷新或请求重放。
 */
class TokenAuthenticator(
    private val refresher: TokenRefresher,
) : Authenticator {
    override fun authenticate(route: Route?, response: Response): Request? {
        val request = response.request
        if (request.header("Authorization") == null) {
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
        val newToken = refresher.refreshAfterUnauthorized(failedAuthorization)
        response.close()
        if (newToken.isNullOrBlank()) return null
        return request.newBuilder()
            .header("Authorization", "Bearer $newToken")
            .build()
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
 * 按 baseUrl 缓存两套 Retrofit 实例：
 * - [authApi]：无认证拦截器的普通客户端，用于登录/刷新/配对兑换；
 * - [vaultApi]：附加 [AuthInterceptor] 与 [TokenAuthenticator] 的业务客户端。
 */
class NetworkHub(
    private val store: SecureStore,
    session: SessionManager,
) {
    private val plainClient: OkHttpClient = OkHttpClient.Builder()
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

    private val refresher = TokenRefresher(store, session) { baseUrl -> authApi(baseUrl) }

    fun authApi(baseUrl: String): MobileAuthApi {
        return authApis.getOrPut(baseUrl) {
            retrofit(baseUrl, plainClient).create(MobileAuthApi::class.java)
        }
    }

    fun vaultApi(baseUrl: String): VaultApi {
        return vaultApis.getOrPut(baseUrl) {
            val client = plainClient.newBuilder()
                .addInterceptor(AuthInterceptor(store))
                .authenticator(TokenAuthenticator(refresher))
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
