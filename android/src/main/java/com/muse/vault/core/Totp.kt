package com.muse.vault.core

import java.net.URI
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.util.Locale
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.math.ceil
import kotlin.math.floor

/** 规范化后的 TOTP 配置：secret 为去掉空白/连字符并转大写的 Base32；period 单位秒。 */
data class TotpConfig(
    val secret: String,
    val algorithm: String = "SHA1",
    val digits: Int = 6,
    val period: Int = 30,
    val labelAccount: String = "",
)

/** TOTP 输入解析结果：Valid 携带规范化配置；Invalid 的 message 可直接展示给用户。 */
sealed interface TotpParseOutcome {
    data class Valid(val config: TotpConfig, val isOtpAuth: Boolean) : TotpParseOutcome
    data class Invalid(val message: String) : TotpParseOutcome
}

/**
 * 纯 Kotlin RFC 6238 实现：用于编辑弹窗内的本地实时预览与单元测试。
 * 正式列表展示仍以服务端 /api/totp 的权威时钟结果为准，避免手机时钟不准。
 */
object TotpMath {
    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    private val VALID_DIGITS = setOf(6, 8)

    fun normalizeAlgorithm(raw: String?): String? {
        if (raw.isNullOrBlank()) return "SHA1"
        val normalized = raw.trim().uppercase(Locale.US).replace("-", "")
        return when (normalized) {
            "SHA1" -> "SHA1"
            "SHA256" -> "SHA256"
            "SHA512" -> "SHA512"
            else -> null
        }
    }

    fun decodeBase32(raw: String): ByteArray? {
        val clean = raw.replace(Regex("[\\s-]"), "").trimEnd('=').uppercase(Locale.US)
        if (clean.isEmpty() || clean.any { it !in ALPHABET }) return null
        var bits = 0
        var value = 0L
        val out = ArrayList<Byte>(clean.length * 5 / 8)
        for (ch in clean) {
            value = (value shl 5) or ALPHABET.indexOf(ch).toLong()
            bits += 5
            if (bits >= 8) {
                out.add(((value shr (bits - 8)) and 0xFFL).toByte())
                bits -= 8
                value = if (bits == 0) 0L else value and ((1L shl bits) - 1L)
            }
        }
        return out.toByteArray()
    }

    fun parse(
        rawInput: String,
        defaultAlgorithm: String = "SHA1",
        defaultDigits: Int = 6,
        defaultPeriod: Int = 30,
    ): TotpParseOutcome {
        val input = rawInput.trim()
        if (input.isEmpty()) return TotpParseOutcome.Invalid("请输入 2FA 种子或 otpauth:// 链接")
        if (input.length > 1024) return TotpParseOutcome.Invalid("2FA 种子或链接长度超出限制")

        var secret = input
        var algorithm = defaultAlgorithm
        var digits = defaultDigits
        var period = defaultPeriod
        var labelAccount = ""
        val isOtpAuth = input.startsWith("otpauth://", ignoreCase = true)

        if (isOtpAuth) {
            val uri = runCatching { URI(input) }.getOrNull()
                ?: return TotpParseOutcome.Invalid("otpauth:// 链接格式无效")
            if (!uri.host.equals("totp", ignoreCase = true)) {
                return TotpParseOutcome.Invalid("仅支持 otpauth://totp/ 类型的动态令牌")
            }
            val params = parseQuery(uri.rawQuery)
            secret = params["secret"]?.trim().orEmpty()
            if (secret.isEmpty()) return TotpParseOutcome.Invalid("otpauth:// 链接中缺少 secret 参数")
            params["algorithm"]?.let { algorithm = it }
            params["digits"]?.let {
                digits = it.toIntOrNull() ?: -1
            }
            params["period"]?.let {
                period = it.toIntOrNull() ?: -1
            }
            val rawPath = runCatching {
                URLDecoder.decode((uri.rawPath ?: "").trimStart('/'), StandardCharsets.UTF_8.name())
            }.getOrDefault("")
            val label = rawPath.substringAfter(':', rawPath).trim()
            labelAccount = label
        }

        val normalizedAlgo = normalizeAlgorithm(algorithm)
            ?: return TotpParseOutcome.Invalid("TOTP 算法仅支持 SHA1、SHA256 或 SHA512")
        if (digits !in VALID_DIGITS) {
            return TotpParseOutcome.Invalid("TOTP 验证码位数仅支持 6 位或 8 位")
        }
        if (period !in 15..300) {
            return TotpParseOutcome.Invalid("TOTP 刷新周期须为 15 至 300 秒之间的整数")
        }

        val cleaned = secret.replace(Regex("[\\s-]"), "").trimEnd('=').uppercase(Locale.US)
        if (cleaned.length !in 8..256 || cleaned.any { it !in ALPHABET }) {
            return TotpParseOutcome.Invalid("2FA 种子格式不正确：须为至少 8 位合法 Base32 字符（A-Z、2-7）")
        }
        val decoded = decodeBase32(cleaned)
        if (decoded == null || decoded.size < 5) {
            return TotpParseOutcome.Invalid("2FA 种子解码失败，请检查内容是否完整")
        }
        return TotpParseOutcome.Valid(
            TotpConfig(cleaned, normalizedAlgo, digits, period, labelAccount),
            isOtpAuth,
        )
    }

    fun generate(config: TotpConfig, epochSeconds: Long): String {
        val keyBytes = decodeBase32(config.secret)
            ?: throw IllegalArgumentException("无效的 Base32 密钥")
        if (keyBytes.size < 5) throw IllegalArgumentException("2FA 种子长度不足")
        val macAlgorithm = when (config.algorithm.uppercase(Locale.US).replace("-", "")) {
            "SHA1" -> "HmacSHA1"
            "SHA256" -> "HmacSHA256"
            "SHA512" -> "HmacSHA512"
            else -> throw IllegalArgumentException("不支持的 TOTP 算法")
        }
        val counter = epochSeconds / config.period
        val counterBytes = ByteArray(8)
        var temp = counter
        for (i in 7 downTo 0) {
            counterBytes[i] = (temp and 0xFF).toByte()
            temp = temp shr 8
        }
        val mac = Mac.getInstance(macAlgorithm)
        mac.init(SecretKeySpec(keyBytes, macAlgorithm))
        val hmac = mac.doFinal(counterBytes)
        val offset = hmac[hmac.size - 1].toInt() and 0x0F
        val binary = ((hmac[offset].toInt() and 0x7F) shl 24) or
            ((hmac[offset + 1].toInt() and 0xFF) shl 16) or
            ((hmac[offset + 2].toInt() and 0xFF) shl 8) or
            (hmac[offset + 3].toInt() and 0xFF)
        var mod = 1L
        repeat(config.digits) { mod *= 10L }
        return (binary.toLong() % mod).toString().padStart(config.digits, '0')
    }

    fun formatParams(algorithm: String, digits: Int, period: Int): String =
        "${algorithm.uppercase(Locale.US)} · $digits 位 · $period 秒"

    private fun parseQuery(rawQuery: String?): Map<String, String> {
        if (rawQuery.isNullOrBlank()) return emptyMap()
        val out = LinkedHashMap<String, String>()
        for (part in rawQuery.split('&')) {
            if (part.isEmpty()) continue
            val idx = part.indexOf('=')
            val key = if (idx >= 0) part.substring(0, idx) else part
            val value = if (idx >= 0) part.substring(idx + 1) else ""
            val decodedKey = runCatching {
                URLDecoder.decode(key, StandardCharsets.UTF_8.name())
            }.getOrDefault(key)
            val decodedValue = runCatching {
                URLDecoder.decode(value, StandardCharsets.UTF_8.name())
            }.getOrDefault(value)
            out[decodedKey.lowercase(Locale.US)] = decodedValue
        }
        return out
    }
}

/**
 * 由服务端 serverNow 与本地 elapsedRealtime 建立校准时钟，之后不依赖手机墙上时钟。
 * 返回 null 表示预取窗口已耗尽，界面应显示加载占位并由 ViewModel 触发下一批预取。
 */
fun LiveTotp.resolve(nowElapsedMs: Long): TotpDisplay? {
    if (period <= 0 || codes.isEmpty()) return null
    val calibratedServerMs = serverNowMs + (nowElapsedMs - baseElapsedMs)
    val periodMs = period * 1000.0
    val currentWindow = floor(calibratedServerMs / periodMs).toLong()
    val index = (currentWindow - window).toInt()
    if (index !in codes.indices) return null
    val elapsedInWindow = ((calibratedServerMs % periodMs) + periodMs) % periodMs
    val remaining = ceil((periodMs - elapsedInWindow) / 1000.0).toInt().coerceIn(1, period)
    return TotpDisplay(
        code = codes[index],
        remainingSeconds = remaining,
        period = period,
        digits = digits,
    )
}
