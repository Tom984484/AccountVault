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
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

/** 全应用唯一 JSON 配置：宽容服务端新增字段，编码时保留显式默认值。 */
val AppJson: Json = Json {
    ignoreUnknownKeys = true
    explicitNulls = false
    encodeDefaults = true
    isLenient = true
}

class ApiException(
    message: String,
    val status: Int = 0,
    val code: String? = null,
) : IOException(message)

sealed interface SessionEvent {
    data object Expired : SessionEvent
}

class SessionManager(private val store: SecureStore) {
    private val _events = MutableSharedFlow<SessionEvent>(extraBufferCapacity = 4)
    val events: SharedFlow<SessionEvent> = _events.asSharedFlow()

    fun expire() {
        store.clearCredentials()
        _events.tryEmit(SessionEvent.Expired)
    }
}

/**
 * 服务器地址规范化：
 * - 无协议时自动补 https://；统一去掉末尾 /
 * - 显式 http:// 一律拦截
 * - 只接受 Worker 根地址（无账号、查询串、片段、子路径）
 */
object ServerAddress {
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
        return url.newBuilder()
            .encodedPath("/")
            .query(null)
            .fragment(null)
            .build()
            .toString()
            .trimEnd('/')
    }
}

fun parseHttpException(exception: HttpException): ApiException {
    val raw = exception.response()?.errorBody()?.string()
    val parsed = raw?.takeIf { it.isNotBlank() }?.let {
        runCatching { AppJson.decodeFromString<ErrorDto>(it) }.getOrNull()
    }
    return ApiException(
        message = parsed?.error?.takeIf { it.isNotBlank() } ?: "请求失败（HTTP ${exception.code()}）",
        status = exception.code(),
        code = parsed?.code,
    )
}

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
        store.saveTokens(response)
        return response
    }
}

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

class TokenAuthenticator(
    private val refresher: TokenRefresher,
) : Authenticator {
    override fun authenticate(route: Route?, response: Response): Request? {
        val request = response.request
        if (request.header("Authorization") == null) {
            response.close()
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
}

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
