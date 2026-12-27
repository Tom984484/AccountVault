package com.muse.vault.core.zk

import com.muse.vault.core.TotpMath
import com.muse.vault.core.TotpParseOutcome
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.encodeToString

/* ==================== v3 业务明文模型 ==================== */

/**
 * 账号记录的逻辑明文。字段顺序即规范 JSON 输出顺序：
 * account,email,password,totp_secret,totp_algorithm,totp_digits,totp_period,tags,created_at,updated_at。
 * 服务端只保存该 JSON 的 AES-256-GCM 密文，本模型只存在于内存。
 */
@Serializable
data class ZkRecordPlain(
    val account: String = "",
    val email: String = "",
    val password: String = "",
    @SerialName("totp_secret") val totpSecret: String = "",
    @SerialName("totp_algorithm") val totpAlgorithm: String = "SHA1",
    @SerialName("totp_digits") val totpDigits: Int = 6,
    @SerialName("totp_period") val totpPeriod: Int = 30,
    val tags: List<String> = emptyList(),
    @SerialName("created_at") val createdAt: Long = 0,
    @SerialName("updated_at") val updatedAt: Long = 0,
)

@Serializable
data class ZkTagsPlain(val tags: List<String> = emptyList())

/** 纯 JVM 的 v3 字段编解码：记录 AAD 绑定 recordId，标签 AAD 固定。 */
object ZkCodec {
    private val json get() = ZkCrypto.json

    fun encodeRecordPlain(plain: ZkRecordPlain): ByteArray =
        json.encodeToString(ZkRecordPlain.serializer(), plain).toByteArray(Charsets.UTF_8)

    fun decodeRecordPlain(bytes: ByteArray): ZkRecordPlain {
        val text = strictUtf8(bytes) ?: throw ZkCryptoException("账号明文不是合法 UTF-8")
        return try {
            json.decodeFromString(ZkRecordPlain.serializer(), text)
        } catch (e: SerializationException) {
            throw ZkCryptoException("账号明文 JSON 无法解析")
        } catch (e: IllegalArgumentException) {
            throw ZkCryptoException("账号明文 JSON 无法解析")
        }
    }

    fun encodeTags(tags: List<String>): ByteArray =
        json.encodeToString(ZkTagsPlain.serializer(), ZkTagsPlain(tags)).toByteArray(Charsets.UTF_8)

    fun decodeTags(bytes: ByteArray): List<String> {
        val text = strictUtf8(bytes) ?: throw ZkCryptoException("标签明文不是合法 UTF-8")
        return try {
            json.decodeFromString(ZkTagsPlain.serializer(), text).tags
        } catch (e: SerializationException) {
            throw ZkCryptoException("标签明文 JSON 无法解析")
        } catch (e: IllegalArgumentException) {
            throw ZkCryptoException("标签明文 JSON 无法解析")
        }
    }

    fun encryptRecord(vaultKey: ByteArray, recordId: String, plain: ZkRecordPlain, iv: ByteArray = ZkCrypto.randomBytes(12)): String =
        ZkCrypto.encryptField(vaultKey, ZkCrypto.recordAad(recordId), encodeRecordPlain(plain), iv)

    fun decryptRecord(vaultKey: ByteArray, recordId: String, ciphertext: String): ZkRecordPlain =
        decodeRecordPlain(ZkCrypto.decryptField(vaultKey, ZkCrypto.recordAad(recordId), ciphertext))

    fun encryptTags(vaultKey: ByteArray, tags: List<String>, iv: ByteArray = ZkCrypto.randomBytes(12)): String =
        ZkCrypto.encryptField(vaultKey, ZkCrypto.tagsAad, encodeTags(tags), iv)

    fun decryptTags(vaultKey: ByteArray, ciphertext: String): List<String> =
        decodeTags(ZkCrypto.decryptField(vaultKey, ZkCrypto.tagsAad, ciphertext))

    /** 严格 UTF-8 解码：非法字节返回 null，绝不替换成 U+FFFD。 */
    fun strictUtf8(bytes: ByteArray): String? = try {
        Charsets.UTF_8.newDecoder()
            .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
            .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
            .decode(java.nio.ByteBuffer.wrap(bytes))
            .toString()
    } catch (_: java.nio.charset.CharacterCodingException) {
        null
    }
}

/* ==================== v3 文本导入导出（与 v2 相同的 ---- 格式，仅本机处理） ==================== */

/**
 * 与 v2 服务端保持一致的文本格式：
 * 两列 `账号----密码`、三列 `账号----密码----2fa`、四列 `账号----邮箱----密码----2fa`。
 * v3 下只在客户端解密/加密后使用，不再调用旧 /api/accounts/batch-import 或 text-export。
 */
object ZkTextCodec {
    private val EMAIL_REGEX = Regex("^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$")
    private val UNSAFE_REGEX = Regex("----|[\\r\\n]")
    const val UNTAGGED = "__UNTAGGED__"
    const val MAX_LINES = 500
    const val MAX_ACCOUNT_LEN = 128
    const val MAX_EMAIL_LEN = 254
    const val MAX_PASSWORD_LEN = 512

    data class ParseOutcome(val items: List<ZkRecordPlain>, val errors: List<String>)
    data class ExportOutcome(val text: String, val count: Int, val dedupedCount: Int, val unsafeCount: Int)

    fun inGroup(tags: List<String>, targetTag: String): Boolean =
        if (targetTag == UNTAGGED) tags.isEmpty() else tags.any { it.equals(targetTag, ignoreCase = true) }

    fun emailKey(account: String, email: String): String =
        email.trim().lowercase().ifEmpty { account.trim().lowercase() }

    fun targetTags(targetTag: String): List<String> =
        if (targetTag == UNTAGGED) emptyList() else listOf(targetTag)

    fun parse(text: String, targetTag: String): ParseOutcome {
        val lines = text.split(Regex("\\r?\\n")).map { it.trim() }.filter { it.isNotEmpty() }
        if (lines.isEmpty()) return ParseOutcome(emptyList(), listOf("未检测到有效数据行"))
        if (lines.size > MAX_LINES) return ParseOutcome(emptyList(), listOf("单次最多导入 $MAX_LINES 条记录"))
        val tags = targetTags(targetTag)
        val items = ArrayList<ZkRecordPlain>()
        val errors = ArrayList<String>()
        for ((index, line) in lines.withIndex()) {
            val lineNo = index + 1
            val parts = line.split("----")
            val account: String
            val email: String
            val password: String
            val totpRaw: String
            when (parts.size) {
                2 -> {
                    account = parts[0].trim(); email = if (EMAIL_REGEX.matches(account)) account else ""
                    password = parts[1]; totpRaw = ""
                }
                3 -> {
                    account = parts[0].trim(); email = if (EMAIL_REGEX.matches(account)) account else ""
                    password = parts[1]; totpRaw = parts[2].trim()
                }
                4 -> {
                    account = parts[0].trim(); email = parts[1].trim(); password = parts[2]; totpRaw = parts[3].trim()
                }
                else -> {
                    errors.add("第 $lineNo 行格式不正确，支持「账号----密码----2fa」、「账号----密码----」或「账号----密码」")
                    continue
                }
            }
            val validation = validateForText(account, email, password)
            if (validation != null) {
                errors.add("第 $lineNo 行校验失败：$validation")
                continue
            }
            var totpSecret = ""
            var algorithm = "SHA1"
            var digits = 6
            var period = 30
            if (totpRaw.isNotEmpty()) {
                when (val parsed = TotpMath.parse(totpRaw)) {
                    is TotpParseOutcome.Invalid -> {
                        errors.add("第 $lineNo 行校验失败：${parsed.message}")
                        continue
                    }
                    is TotpParseOutcome.Valid -> {
                        totpSecret = parsed.config.secret
                        algorithm = parsed.config.algorithm
                        digits = parsed.config.digits
                        period = parsed.config.period
                    }
                }
            }
            items.add(
                ZkRecordPlain(
                    account = account, email = email, password = password,
                    totpSecret = totpSecret, totpAlgorithm = algorithm, totpDigits = digits, totpPeriod = period,
                    tags = tags,
                )
            )
        }
        return ParseOutcome(items, errors)
    }

    private fun validateForText(account: String, email: String, password: String): String? {
        if (account.length > MAX_ACCOUNT_LEN) return "账号长度不能超过 $MAX_ACCOUNT_LEN 个字符"
        if (email.length > MAX_EMAIL_LEN) return "邮箱长度不能超过 $MAX_EMAIL_LEN 个字符"
        if (account.isBlank() && email.isBlank()) return "账号和邮箱至少填写一项"
        if (email.isNotBlank() && !EMAIL_REGEX.matches(email)) return "邮箱格式不正确"
        if (password.isEmpty()) return "请输入账号密码"
        if (password.length > MAX_PASSWORD_LEN) return "密码长度不能超过 $MAX_PASSWORD_LEN 个字符"
        if (UNSAFE_REGEX.containsMatchIn(account) || UNSAFE_REGEX.containsMatchIn(email) || UNSAFE_REGEX.containsMatchIn(password)) {
            return "字段不能包含 ---- 或换行符"
        }
        return null
    }

    /**
     * 与 v2 导入相同的合并规则：密码永远取新行；用邮箱当账号写法时不覆盖原账号名；
     * 新行没写种子保留原种子及参数；新行没写邮箱保留原邮箱。
     */
    fun mergeImported(existing: ZkRecordPlain?, incoming: ZkRecordPlain, tags: List<String>): ZkRecordPlain {
        val hasNewTotp = incoming.totpSecret.isNotEmpty()
        val hasOldTotp = existing?.totpSecret?.isNotEmpty() == true
        val useNewTotp = hasNewTotp || !hasOldTotp
        return incoming.copy(
            account = if (existing != null && existing.account.isNotEmpty() && (incoming.account.isEmpty() || incoming.account == incoming.email)) existing.account else incoming.account,
            email = incoming.email.ifEmpty { existing?.email.orEmpty() },
            totpSecret = if (useNewTotp) incoming.totpSecret else existing?.totpSecret.orEmpty(),
            totpAlgorithm = if (useNewTotp) incoming.totpAlgorithm else existing?.totpAlgorithm ?: incoming.totpAlgorithm,
            totpDigits = if (useNewTotp) incoming.totpDigits else existing?.totpDigits ?: incoming.totpDigits,
            totpPeriod = if (useNewTotp) incoming.totpPeriod else existing?.totpPeriod ?: incoming.totpPeriod,
            tags = tags,
        )
    }

    /** [items] 为已按分组过滤后的（明文, updated_at）列表；输出规则与 v2 服务端导出一致。 */
    fun export(items: List<Pair<ZkRecordPlain, Long>>): ExportOutcome {
        val seen = HashSet<String>()
        val lines = ArrayList<String>()
        var deduped = 0
        var unsafe = 0
        for ((plain, _) in items.sortedByDescending { it.second }) {
            val acc = plain.account.ifEmpty { plain.email }
            val pwd = plain.password
            val totp = plain.totpSecret
            if (UNSAFE_REGEX.containsMatchIn(acc) || UNSAFE_REGEX.containsMatchIn(pwd) || UNSAFE_REGEX.containsMatchIn(totp)) {
                unsafe++
                continue
            }
            val key = emailKey(plain.account, plain.email)
            if (key.isNotEmpty() && !seen.add(key)) {
                deduped++
                continue
            }
            lines.add(if (totp.isNotEmpty()) "$acc----$pwd----$totp" else "$acc----$pwd")
        }
        return ExportOutcome(lines.joinToString("\n"), lines.size, deduped, unsafe)
    }
}

/* ==================== v3 加密 JSON 备份信封（docs/ZK_PROTOCOL.md §5） ==================== */

@Serializable
data class ZkBackupCipher(
    val alg: String = "AES-256-GCM",
    val iv: String,
    val ciphertext: String,
)

@Serializable
data class ZkBackupEnvelope(
    val format: String = FORMAT,
    val version: Int = 1,
    val kdf: ZkKdfParams,
    val cipher: ZkBackupCipher,
    val createdAt: Long = 0,
) {
    companion object {
        const val FORMAT = "accountvault-v3-backup"
        const val VERSION = 1
    }
}

@Serializable
data class ZkBackupRecord(
    val id: String? = null,
    val account: String = "",
    val email: String = "",
    val password: String = "",
    @SerialName("totp_secret") val totpSecret: String = "",
    @SerialName("totp_algorithm") val totpAlgorithm: String = "SHA1",
    @SerialName("totp_digits") val totpDigits: Int = 6,
    @SerialName("totp_period") val totpPeriod: Int = 30,
    val tags: List<String> = emptyList(),
    @SerialName("created_at") val createdAt: Long = 0,
    @SerialName("updated_at") val updatedAt: Long = 0,
) {
    fun toPlain(): ZkRecordPlain = ZkRecordPlain(
        account = account, email = email, password = password, totpSecret = totpSecret,
        totpAlgorithm = totpAlgorithm, totpDigits = totpDigits, totpPeriod = totpPeriod,
        tags = tags, createdAt = createdAt, updatedAt = updatedAt,
    )
}

@Serializable
data class ZkBackupPayload(
    val format: String = FORMAT,
    val version: Int = 1,
    val exportedAt: Long = 0,
    val tags: List<String> = emptyList(),
    val records: List<ZkBackupRecord> = emptyList(),
) {
    companion object {
        const val FORMAT = "accountvault-v3-backup-payload"
        const val VERSION = 1
    }
}

/**
 * 备份口令（不是用户密钥、也不是服务器管理员密码）经 NFKC → PBKDF2 → HKDF 派生备份密钥。
 * 信封字段顺序：format,version,kdf(name,iterations,salt),cipher(alg,iv,ciphertext),createdAt。
 */
object ZkBackupCodec {
    private val json get() = ZkCrypto.json
    private val backupInfo = "accountvault-v3:backup-key".toByteArray(Charsets.UTF_8)
    private val backupAad = "accountvault-v3:backup|1".toByteArray(Charsets.UTF_8)

    fun seal(
        backupPassphrase: String,
        exportedAt: Long,
        tags: List<String>,
        records: List<Pair<String?, ZkRecordPlain>>,
        salt: ByteArray = ZkCrypto.randomBytes(32),
        iv: ByteArray = ZkCrypto.randomBytes(12),
    ): String {
        require(salt.size == 32) { "备份 salt 必须为 32 字节" }
        require(iv.size == 12) { "备份 IV 必须为 12 字节" }
        val payload = ZkBackupPayload(
            exportedAt = exportedAt,
            tags = tags,
            records = records.map { (id, plain) ->
                ZkBackupRecord(
                    id = id, account = plain.account, email = plain.email, password = plain.password,
                    totpSecret = plain.totpSecret, totpAlgorithm = plain.totpAlgorithm,
                    totpDigits = plain.totpDigits, totpPeriod = plain.totpPeriod, tags = plain.tags,
                    createdAt = plain.createdAt, updatedAt = plain.updatedAt,
                )
            },
        )
        val plaintext = json.encodeToString(ZkBackupPayload.serializer(), payload).toByteArray(Charsets.UTF_8)
        return sealRaw(backupPassphrase, plaintext, exportedAt, salt, iv, payload.records.size)
    }

    /** 低层封装：给定已验证的 payload JSON 字节用备份口令加密；供测试固定向量与上层复用。 */
    fun sealRaw(
        backupPassphrase: String,
        payloadJsonUtf8: ByteArray,
        exportedAt: Long,
        salt: ByteArray = ZkCrypto.randomBytes(32),
        iv: ByteArray = ZkCrypto.randomBytes(12),
        recordCount: Int = -1,
    ): String {
        val master = ZkCrypto.pbkdf2(backupPassphrase, salt, ZkCrypto.KDF_ITERATIONS)
        val key: ByteArray
        try {
            key = ZkCrypto.hkdfSha256(master, salt, backupInfo, 32)
            try {
                val ciphertext = rawGcmEncrypt(key, iv, backupAad, payloadJsonUtf8)
                val envelope = ZkBackupEnvelope(
                    kdf = ZkKdfParams(salt = ZkBase64Url.encode(salt)),
                    cipher = ZkBackupCipher(
                        iv = ZkBase64Url.encode(iv),
                        ciphertext = ZkBase64Url.encode(ciphertext),
                    ),
                    createdAt = exportedAt,
                )
                return json.encodeToString(ZkBackupEnvelope.serializer(), envelope)
            } finally {
                key.fill(0)
            }
        } finally {
            master.fill(0)
        }
    }

    /** 外层结构校验（不派生密钥）：备份口令 UI 可在输错前先快速校验文件格式。 */
    fun parseEnvelope(backupJson: String): ZkBackupEnvelope {
        val envelope = try {
            json.decodeFromString(ZkBackupEnvelope.serializer(), backupJson)
        } catch (e: Exception) {
            throw ZkCryptoException("备份文件不是有效的 v3 加密备份（JSON 格式错误）")
        }
        if (envelope.format != ZkBackupEnvelope.FORMAT || envelope.version != ZkBackupEnvelope.VERSION) {
            throw ZkCryptoException("备份文件格式或版本不受支持")
        }
        if (envelope.kdf.name != "PBKDF2-HMAC-SHA256" || envelope.kdf.iterations != ZkCrypto.KDF_ITERATIONS) {
            throw ZkCryptoException("备份文件的 KDF 参数不受支持")
        }
        if (envelope.cipher.alg != "AES-256-GCM") throw ZkCryptoException("备份文件的加密算法不受支持")
        val salt = runCatching { ZkBase64Url.decode(envelope.kdf.salt) }.getOrNull()
        val iv = runCatching { ZkBase64Url.decode(envelope.cipher.iv) }.getOrNull()
        val ct = runCatching { ZkBase64Url.decode(envelope.cipher.ciphertext) }.getOrNull()
        if (salt == null || salt.size != 32) throw ZkCryptoException("备份 salt 无效")
        if (iv == null || iv.size != 12) throw ZkCryptoException("备份 IV 无效")
        if (ct == null || ct.size < 16) throw ZkCryptoException("备份密文无效")
        return envelope
    }

    /** 解密并校验 payload；口令错误或密文被篡改抛 ZkCryptoException(WRONG_KEY)。 */
    fun open(backupPassphrase: String, backupJson: String): ZkBackupPayload {
        val envelope = parseEnvelope(backupJson)
        val salt = ZkBase64Url.decode(envelope.kdf.salt)
        val iv = ZkBase64Url.decode(envelope.cipher.iv)
        val ct = ZkBase64Url.decode(envelope.cipher.ciphertext)
        val master = ZkCrypto.pbkdf2(backupPassphrase, salt, ZkCrypto.KDF_ITERATIONS)
        val key: ByteArray
        val plaintext: ByteArray
        try {
            key = ZkCrypto.hkdfSha256(master, salt, backupInfo, 32)
            try {
                plaintext = try {
                    rawGcmDecrypt(key, iv, backupAad, ct)
                } catch (e: Exception) {
                    throw ZkCryptoException("备份口令不正确，或备份文件已被篡改", ZkCryptoException.Kind.WRONG_KEY)
                }
            } finally {
                key.fill(0)
            }
        } finally {
            master.fill(0)
        }
        val payload = try {
            val text = ZkCodec.strictUtf8(plaintext) ?: throw ZkCryptoException("备份明文不是合法 UTF-8")
            json.decodeFromString(ZkBackupPayload.serializer(), text)
        } catch (e: ZkCryptoException) {
            throw e
        } catch (e: Exception) {
            throw ZkCryptoException("备份内容结构无效")
        } finally {
            plaintext.fill(0)
        }
        if (payload.format != ZkBackupPayload.FORMAT || payload.version != ZkBackupPayload.VERSION) {
            throw ZkCryptoException("备份内容格式或版本不受支持")
        }
        return payload
    }

    private fun rawGcmEncrypt(key: ByteArray, iv: ByteArray, aad: ByteArray, plaintext: ByteArray): ByteArray {
        val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            javax.crypto.Cipher.ENCRYPT_MODE,
            javax.crypto.spec.SecretKeySpec(key, "AES"),
            javax.crypto.spec.GCMParameterSpec(128, iv),
        )
        cipher.updateAAD(aad)
        return cipher.doFinal(plaintext)
    }

    private fun rawGcmDecrypt(key: ByteArray, iv: ByteArray, aad: ByteArray, ciphertext: ByteArray): ByteArray {
        val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            javax.crypto.Cipher.DECRYPT_MODE,
            javax.crypto.spec.SecretKeySpec(key, "AES"),
            javax.crypto.spec.GCMParameterSpec(128, iv),
        )
        cipher.updateAAD(aad)
        return cipher.doFinal(ciphertext)
    }
}
