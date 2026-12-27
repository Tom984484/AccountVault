package com.muse.vault.core.zk

import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECFieldFp
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.text.Normalizer
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/**
 * v3 零知识协议在纯 JVM 侧的密码学异常。
 *
 * - [Kind.INVALID]：输入格式、长度、算法参数或点编码不符合协议；
 * - [Kind.INTEGRITY]：业务字段密文（`v3.`）GCM 认证失败（密文、IV 或 AAD 被改动）；
 * - [Kind.WRONG_KEY]：密钥包 verifier 不匹配、密钥包装解密失败，或二维码封装解封失败。
 *
 * 异常消息不包含用户密钥、口令、KDF 输出或任何明文。
 */
class ZkCryptoException(message: String, val kind: Kind = Kind.INVALID) : Exception(message) {
    enum class Kind { INVALID, INTEGRITY, WRONG_KEY }
}

/** `zk_key_bundle.kdf` 的规范结构；字段顺序即序列化顺序。 */
@Serializable
data class ZkKdfParams(
    val name: String = "PBKDF2-HMAC-SHA256",
    val iterations: Int = 600000,
    val salt: String,
)

/** `zk_key_bundle.keyWrap` 的规范结构；`ciphertext` 为 ciphertext || 16-byte tag。 */
@Serializable
data class ZkKeyWrap(
    val alg: String = "AES-256-GCM",
    val iv: String,
    val ciphertext: String,
)

/** 服务端保存的 v3 密钥包；字段声明顺序就是规范 JSON 的字段顺序。 */
@Serializable
data class ZkKeyBundle(
    val version: Int = 3,
    val kdf: ZkKdfParams,
    val keyWrap: ZkKeyWrap,
    val verifier: String,
    /** base64url(SHA-256(UTF8("accountvault-v3:vault-key-check|") || rawVaultKey))；用于解包后/QR 解封后确认 VaultKey 正确。 */
    val keyCheck: String,
)

/**
 * 严格的无填充 Base64URL（RFC 4648 §5）编解码。
 *
 * 编码固定使用 `java.util.Base64.getUrlEncoder().withoutPadding()`。
 * 解码只接受 `A-Z a-z 0-9 - _`，拒绝 `=`、空白、其它字符、`length % 4 == 1`
 * 以及尾部填充位非零的非规范编码（避免同一字节串出现多种文本表示）。
 * 非法输入统一抛 [ZkCryptoException]，kind 为 [ZkCryptoException.Kind.INVALID]。
 */
object ZkBase64Url {
    private val encoder = java.util.Base64.getUrlEncoder().withoutPadding()
    private val decoder = java.util.Base64.getUrlDecoder()

    fun encode(bytes: ByteArray): String = encoder.encodeToString(bytes)

    fun decode(text: String): ByteArray {
        if (text.length % 4 == 1 || !isBase64UrlText(text)) {
            throw ZkCryptoException("Invalid Base64URL text")
        }
        val decoded = try {
            decoder.decode(text)
        } catch (e: IllegalArgumentException) {
            throw ZkCryptoException("Invalid Base64URL text")
        }
        // JDK 解码器接受非零尾部填充位；重新编码比对，只接受唯一规范表示。
        if (encoder.encodeToString(decoded) != text) {
            throw ZkCryptoException("Invalid Base64URL text")
        }
        return decoded
    }

    private fun isBase64UrlText(text: String): Boolean {
        for (c in text) {
            val ok = c in 'A'..'Z' || c in 'a'..'z' || c in '0'..'9' || c == '-' || c == '_'
            if (!ok) return false
        }
        return true
    }
}

/**
 * AccountVault v3 零知识协议的纯 Kotlin/JVM 密码学核心。
 *
 * 只依赖 `java.*`、`javax.crypto.*`、`java.security.*` 与 kotlinx.serialization；
 * 不使用 Android Keystore、`android.util.Base64`、`java.nio.file` 或任何第三方密码库。
 * 所有算法均为 Android API 26+（Conscrypt/AndroidOpenSSL）与桌面 JDK 支持的算法。
 *
 * 敏感中间量（PBKDF2 master、KEK、authDerived、HKDF PRK/T 块、ECDH 共享秘密、二维码 wrapKey）
 * 在各自作用域结束时尽力用 [wipe] 清零。JCA 的 `PrivateKey`/`KeyPair` 对象本身没有可靠清零接口，
 * 调用方持有的私钥对象只能由调用方在生命周期结束时丢弃。
 */
@OptIn(ExperimentalSerializationApi::class)
object ZkCrypto {
    const val KDF_ITERATIONS = 600000
    const val VAULT_KEY_BYTES = 32

    /**
     * 密钥包规范 JSON 使用的严格配置（紧凑、包含默认值、忽略未知字段、不宽松解析）。
     * 另在 [parseKeyBundle]/[openQrSealedKey] 中拒绝把整数写成带引号字符串（kotlinx 1.9 的
     * 数值解码会接受 `"3"`，协议要求 JSON number）。
     */
    val json: Json = Json {
        ignoreUnknownKeys = true
        explicitNulls = false
        encodeDefaults = true
        isLenient = false
    }

    /** JCA 的算法名；协议 JSON 中展示的 KDF 名称见 [KDF_NAME]。 */
    private const val PBKDF2_JCA_ALGORITHM = "PBKDF2WithHmacSHA256"
    private const val KDF_NAME = "PBKDF2-HMAC-SHA256"
    private const val AES_GCM = "AES/GCM/NoPadding"
    private const val KEY_WRAP_ALG = "AES-256-GCM"
    private const val HMAC_SHA256 = "HmacSHA256"
    private const val GCM_TAG_BITS = 128
    private const val GCM_TAG_BYTES = 16
    private const val GCM_IV_BYTES = 12
    private const val SALT_BYTES = 32
    private const val VERIFIER_BYTES = 32
    private const val KEY_CHECK_BYTES = 32
    private const val KEY_CHECK_PREFIX = "accountvault-v3:vault-key-check|"
    private const val KEY_WRAP_CIPHERTEXT_BYTES = VAULT_KEY_BYTES + GCM_TAG_BYTES
    private const val FIELD_PREFIX = "v3."
    private const val P256_UNCOMPRESSED_BYTES = 65
    private const val QR_SEALED_VERSION = 1
    private const val QR_SEALED_CIPHERTEXT_BYTES = VAULT_KEY_BYTES + GCM_TAG_BYTES

    private val utf8 = Charsets.UTF_8
    private val KEK_INFO: ByteArray = "accountvault-v3:kek".toByteArray(utf8)
    private val AUTH_INFO: ByteArray = "accountvault-v3:auth".toByteArray(utf8)
    private val QR_SALT: ByteArray = "accountvault-v3-qr-salt".toByteArray(utf8)
    private val QR_INFO: ByteArray = "accountvault-v3-qr-wrap".toByteArray(utf8)
    private val QR_AAD_PREFIX = "accountvault-v3:qr-wrap|"
    private val RECORD_AAD_PREFIX = "accountvault:v3|muse_accounts:account|"
    private val TAGS_AAD_TEXT = "accountvault:v3|vault_meta:tags|zk_tags"

    private val secureRandom = SecureRandom()

    // ---------------------------------------------------------------------------------------------
    // 密钥包序列化与参数校验
    // ---------------------------------------------------------------------------------------------

    /** 输出规范紧凑 JSON，字段顺序固定为 version,kdf(name,iterations,salt),keyWrap(alg,iv,ciphertext),verifier。 */
    fun encodeKeyBundle(bundle: ZkKeyBundle): String =
        json.encodeToString(ZkKeyBundle.serializer(), bundle)

    /**
     * 按密钥包 schema 解析 JSON。未知字段被忽略（与 [json] 配置一致），缺失必需字段、类型错误、
     * 畸形 JSON 等统一抛 [ZkCryptoException]（INVALID）。密码学结构合法性由 [unlockKeyBundle] 校验。
     */
    fun parseKeyBundle(raw: String): ZkKeyBundle {
        val tree = try {
            json.parseToJsonElement(raw)
        } catch (e: SerializationException) {
            throw ZkCryptoException("Invalid key bundle JSON")
        } catch (e: IllegalArgumentException) {
            throw ZkCryptoException("Invalid key bundle JSON")
        }
        if (tree is JsonObject) {
            val quotedInteger = isQuotedJsonPrimitive(tree["version"]) ||
                isQuotedJsonPrimitive((tree["kdf"] as? JsonObject)?.get("iterations"))
            if (quotedInteger) throw ZkCryptoException("Invalid key bundle JSON")
        }
        return try {
            json.decodeFromString(ZkKeyBundle.serializer(), raw)
        } catch (e: SerializationException) {
            throw ZkCryptoException("Invalid key bundle JSON")
        } catch (e: IllegalArgumentException) {
            throw ZkCryptoException("Invalid key bundle JSON")
        }
    }

    /** 用户密钥只做 Unicode NFKC 规范化；不裁剪、不改大小写、不额外加盐。 */
    fun normalizeUserKey(raw: String): String = Normalizer.normalize(raw, Normalizer.Form.NFKC)

    /**
     * PBKDF2-HMAC-SHA256：密码为 NFKC(userKey) 的 UTF-8 字节，dkLen 固定 32 字节（256 bit）。
     * [iterations] 必须为正数；协议密钥包固定使用 [KDF_ITERATIONS]。
     */
    fun pbkdf2(userKey: String, salt: ByteArray, iterations: Int = KDF_ITERATIONS): ByteArray {
        if (iterations <= 0) throw ZkCryptoException("PBKDF2 iterations must be positive")
        val password = normalizeUserKey(userKey).toCharArray()
        val spec: PBEKeySpec = try {
            PBEKeySpec(password, salt, iterations, VAULT_KEY_BYTES * 8)
        } catch (e: IllegalArgumentException) {
            password.fill('\u0000')
            throw ZkCryptoException("Invalid PBKDF2 parameters")
        }
        try {
            val factory = try {
                SecretKeyFactory.getInstance(PBKDF2_JCA_ALGORITHM)
            } catch (e: GeneralSecurityException) {
                throw ZkCryptoException("PBKDF2-HMAC-SHA256 is unavailable")
            }
            val key = try {
                factory.generateSecret(spec)
            } catch (e: GeneralSecurityException) {
                throw ZkCryptoException("PBKDF2 derivation failed")
            }
            val derived = key.encoded
            if (derived == null || derived.size != VAULT_KEY_BYTES) {
                wipe(derived)
                throw ZkCryptoException("PBKDF2 returned an unexpected key length")
            }
            return derived
        } finally {
            spec.clearPassword()
            password.fill('\u0000')
        }
    }

    /**
     * 自实现 RFC 5869 HKDF-SHA256（Extract + Expand）。
     *
     * - salt 为空时按 RFC 使用 32 字节全零 salt；
     * - `T(i) = HMAC(PRK, T(i-1) || info || i)`，i 从 1 开始单字节计数；
     * - [length] 允许 0..255*32（含两端），其它值抛 [ZkCryptoException]（INVALID）。
     *
     * PRK 与每个 T 块在用完后清零；不会修改调用方传入的数组。
     */
    fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int = 32): ByteArray {
        if (length < 0 || length > 255 * 32) {
            throw ZkCryptoException("HKDF output length out of range")
        }
        val effectiveSalt = if (salt.isEmpty()) ByteArray(32) else salt
        var prk: ByteArray? = null
        var previous: ByteArray? = null
        try {
            val extract = try {
                Mac.getInstance(HMAC_SHA256)
            } catch (e: GeneralSecurityException) {
                throw ZkCryptoException("HmacSHA256 is unavailable")
            }
            extract.init(SecretKeySpec(effectiveSalt, HMAC_SHA256))
            val extracted = extract.doFinal(ikm)
            prk = extracted
            if (length == 0) return ByteArray(0)

            val expand = Mac.getInstance(HMAC_SHA256)
            expand.init(SecretKeySpec(extracted, HMAC_SHA256))
            val output = ByteArray(length)
            var offset = 0
            var counter = 1
            while (offset < length) {
                previous?.let { expand.update(it) }
                expand.update(info)
                expand.update(counter.toByte())
                val block = expand.doFinal()
                val take = minOf(block.size, length - offset)
                System.arraycopy(block, 0, output, offset, take)
                offset += take
                previous?.let { wipe(it) }
                previous = block
                counter++
            }
            return output
        } catch (e: GeneralSecurityException) {
            throw ZkCryptoException("HKDF-SHA256 failed")
        } finally {
            wipe(prk)
            wipe(previous)
            if (effectiveSalt !== salt) wipe(effectiveSalt)
        }
    }

    /** KEK = HKDF-SHA256(ikm=master, salt=bundle salt, info=UTF8("accountvault-v3:kek"), L=32)。 */
    fun deriveKek(master: ByteArray, salt: ByteArray): ByteArray {
        requireMasterAndSalt(master, salt)
        return hkdfSha256(master, salt, KEK_INFO, VAULT_KEY_BYTES)
    }

    /** authDerived = HKDF-SHA256(ikm=master, salt=bundle salt, info=UTF8("accountvault-v3:auth"), L=32)。 */
    fun deriveAuth(master: ByteArray, salt: ByteArray): ByteArray {
        requireMasterAndSalt(master, salt)
        return hkdfSha256(master, salt, AUTH_INFO, VAULT_KEY_BYTES)
    }

    /** keyCheck = SHA-256(UTF8("accountvault-v3:vault-key-check|") || rawVaultKey)；结果由调用方清零。 */
    fun computeKeyCheck(vaultKey: ByteArray): ByteArray {
        requireBytes(vaultKey, VAULT_KEY_BYTES, "VaultKey")
        val digest = MessageDigest.getInstance("SHA-256")
        digest.update(KEY_CHECK_PREFIX.toByteArray(utf8))
        digest.update(vaultKey)
        return digest.digest()
    }

    /**
     * 常量时间校验 VaultKey 是否与密钥包 keyCheck 匹配（QR 解封 / 硬件解封后采用前必须调用）。
     * keyCheck 字段格式/长度非法抛 INVALID；不匹配返回 false，不抛异常。
     */
    fun verifyVaultKeyCheck(bundle: ZkKeyBundle, vaultKey: ByteArray): Boolean {
        if (vaultKey.size != VAULT_KEY_BYTES) return false
        val expected = decodeExact(bundle.keyCheck, KEY_CHECK_BYTES, "Key bundle keyCheck")
        val actual = computeKeyCheck(vaultKey)
        return try {
            MessageDigest.isEqual(expected, actual)
        } finally {
            wipe(expected, actual)
        }
    }

    /** `UTF8("accountvault-v3:key-bundle|" + iterations + "|" + saltB64)`。 */
    fun keyBundleAad(iterations: Int, saltB64: String): ByteArray =
        "accountvault-v3:key-bundle|$iterations|$saltB64".toByteArray(utf8)

    /**
     * 随机生成 VaultKey 并用 KEK 包装成规范密钥包。
     *
     * [vaultKey] 必须为 32 字节，[salt] 必须为 32 字节，[wrapIv] 必须为 12 字节，[iterations] 必须为正数；
     * 否则抛 [ZkCryptoException]（INVALID）。协议生产路径使用默认 600000 次迭代；
     * [unlockKeyBundle] 只接受迭代次数等于 [KDF_ITERATIONS] 的规范密钥包。
     */
    fun createKeyBundle(
        vaultKey: ByteArray,
        userKey: String,
        salt: ByteArray = randomBytes(32),
        iterations: Int = KDF_ITERATIONS,
        wrapIv: ByteArray = randomBytes(12),
    ): ZkKeyBundle {
        requireBytes(vaultKey, VAULT_KEY_BYTES, "VaultKey")
        requireBytes(salt, SALT_BYTES, "Key bundle salt")
        requireBytes(wrapIv, GCM_IV_BYTES, "Key wrap IV")
        if (iterations <= 0) throw ZkCryptoException("PBKDF2 iterations must be positive")

        val saltB64 = ZkBase64Url.encode(salt)
        val master = pbkdf2(userKey, salt, iterations)
        try {
            val kek = deriveKek(master, salt)
            val wrapped = try {
                val aad = keyBundleAad(iterations, saltB64)
                try {
                    aesGcmEncrypt(kek, wrapIv, aad, vaultKey)
                } finally {
                    wipe(aad)
                }
            } finally {
                wipe(kek)
            }
            val authDerived = deriveAuth(master, salt)
            val verifier = try {
                ZkBase64Url.encode(authDerived)
            } finally {
                wipe(authDerived)
            }
            val keyCheckRaw = computeKeyCheck(vaultKey)
            val keyCheck = try {
                ZkBase64Url.encode(keyCheckRaw)
            } finally {
                wipe(keyCheckRaw)
            }
            return ZkKeyBundle(
                version = 3,
                kdf = ZkKdfParams(name = KDF_NAME, iterations = iterations, salt = saltB64),
                keyWrap = ZkKeyWrap(
                    alg = KEY_WRAP_ALG,
                    iv = ZkBase64Url.encode(wrapIv),
                    ciphertext = ZkBase64Url.encode(wrapped),
                ),
                verifier = verifier,
                keyCheck = keyCheck,
            )
        } finally {
            wipe(master)
        }
    }

    /**
     * 严格校验密钥包结构后用用户密钥解包 VaultKey（32 字节）。
     *
     * 结构、算法名、迭代次数、各字段 Base64URL 与长度不合法 → [ZkCryptoException]（INVALID）；
     * verifier 常量时间比对不匹配 → WRONG_KEY；KEK 解包 GCM 认证失败 → WRONG_KEY。
     * 返回的 32 字节 VaultKey 归调用方所有；PBKDF2/KEK/authDerived 临时缓冲区在此清零。
     */
    fun unlockKeyBundle(bundle: ZkKeyBundle, userKey: String): ByteArray {
        if (bundle.version != 3) throw ZkCryptoException("Unsupported key bundle version")
        if (bundle.kdf.name != KDF_NAME) throw ZkCryptoException("Unsupported key derivation function")
        if (bundle.kdf.iterations != KDF_ITERATIONS) throw ZkCryptoException("Unsupported PBKDF2 iteration count")
        if (bundle.keyWrap.alg != KEY_WRAP_ALG) throw ZkCryptoException("Unsupported key wrap algorithm")

        val salt = decodeExact(bundle.kdf.salt, SALT_BYTES, "Key bundle salt")
        val iv = decodeExact(bundle.keyWrap.iv, GCM_IV_BYTES, "Key wrap IV")
        val ciphertext = decodeExact(bundle.keyWrap.ciphertext, KEY_WRAP_CIPHERTEXT_BYTES, "Key wrap ciphertext")
        val verifier = decodeExact(bundle.verifier, VERIFIER_BYTES, "Key bundle verifier")
        val keyCheck = decodeExact(bundle.keyCheck, KEY_CHECK_BYTES, "Key bundle keyCheck")

        val master = pbkdf2(userKey, salt, bundle.kdf.iterations)
        try {
            val expectedAuth = deriveAuth(master, salt)
            val verifierMatches = try {
                // MessageDigest.isEqual 对等长数组做常量时间比较，不因首个不同字节提前返回。
                MessageDigest.isEqual(expectedAuth, verifier)
            } finally {
                wipe(expectedAuth)
            }
            if (!verifierMatches) {
                throw ZkCryptoException("User key verification failed", ZkCryptoException.Kind.WRONG_KEY)
            }

            val kek = deriveKek(master, salt)
            val vaultKey = try {
                val aad = keyBundleAad(bundle.kdf.iterations, bundle.kdf.salt)
                try {
                    aesGcmDecrypt(
                        key = kek,
                        iv = iv,
                        aad = aad,
                        ciphertext = ciphertext,
                        failureKind = ZkCryptoException.Kind.WRONG_KEY,
                    )
                } finally {
                    wipe(aad)
                }
            } catch (e: ZkCryptoException) {
                if (e.kind == ZkCryptoException.Kind.WRONG_KEY) throw e
                throw ZkCryptoException("Key unwrap failed", ZkCryptoException.Kind.WRONG_KEY)
            } finally {
                wipe(kek)
            }
            if (vaultKey.size != VAULT_KEY_BYTES) {
                wipe(vaultKey)
                throw ZkCryptoException("Unwrapped VaultKey has an invalid length")
            }
            val actualCheck = computeKeyCheck(vaultKey)
            val keyCheckMatches = try {
                MessageDigest.isEqual(keyCheck, actualCheck)
            } finally {
                wipe(actualCheck)
                wipe(keyCheck)
            }
            if (!keyCheckMatches) {
                wipe(vaultKey)
                throw ZkCryptoException("VaultKey keyCheck mismatch", ZkCryptoException.Kind.WRONG_KEY)
            }
            return vaultKey
        } finally {
            wipe(master)
        }
    }

    // ---------------------------------------------------------------------------------------------
    // 业务字段 AES-256-GCM
    // ---------------------------------------------------------------------------------------------

    /** 账号记录 AAD：`UTF8("accountvault:v3|muse_accounts:account|" + recordId)`。 */
    fun recordAad(recordId: String): ByteArray = (RECORD_AAD_PREFIX + recordId).toByteArray(utf8)

    /** 自定义标签密文 AAD：`UTF8("accountvault:v3|vault_meta:tags|zk_tags")`。每次访问返回新数组。 */
    val tagsAad: ByteArray
        get() = TAGS_AAD_TEXT.toByteArray(utf8)

    /**
     * AES-256-GCM 加密业务字段，返回 `"v3." + base64url(iv) + "." + base64url(ciphertext || tag)`。
     *
     * [key] 必须为 32 字节，[iv] 必须为 12 字节；默认每次调用生成新的随机 IV。
     * [plaintext] 可为空字节数组（此时密文段为 16 字节认证标签）。
     */
    fun encryptField(
        key: ByteArray,
        aad: ByteArray,
        plaintext: ByteArray,
        iv: ByteArray = randomBytes(12),
    ): String {
        requireBytes(key, VAULT_KEY_BYTES, "Encryption key")
        requireBytes(iv, GCM_IV_BYTES, "Field IV")
        val ciphertext = aesGcmEncrypt(key, iv, aad, plaintext)
        return FIELD_PREFIX + ZkBase64Url.encode(iv) + "." + ZkBase64Url.encode(ciphertext)
    }

    /**
     * 解密 `v3.` 业务字段密文。
     *
     * 前缀、`.` 分段、Base64URL、IV 12 字节、密文（含标签）至少 16 字节、密钥 32 字节，
     * 任一不满足 → [ZkCryptoException]（INVALID）；GCM 认证失败（密文/标签/IV/AAD/密钥不匹配）
     * → [ZkCryptoException]（INTEGRITY）。成功时返回明文，空明文返回空 ByteArray。
     */
    fun decryptField(key: ByteArray, aad: ByteArray, encoded: String): ByteArray {
        requireBytes(key, VAULT_KEY_BYTES, "Decryption key")
        val parts = encoded.split('.', limit = 4)
        if (parts.size != 3 || parts[0] != "v3") {
            throw ZkCryptoException("Invalid v3 field ciphertext format")
        }
        val iv = ZkBase64Url.decode(parts[1])
        val ciphertext = ZkBase64Url.decode(parts[2])
        try {
            if (iv.size != GCM_IV_BYTES) throw ZkCryptoException("Invalid field IV length")
            if (ciphertext.size < GCM_TAG_BYTES) throw ZkCryptoException("Invalid field ciphertext length")
            return aesGcmDecrypt(
                key = key,
                iv = iv,
                aad = aad,
                ciphertext = ciphertext,
                failureKind = ZkCryptoException.Kind.INTEGRITY,
            )
        } finally {
            wipe(iv)
            wipe(ciphertext)
        }
    }

    /** 返回 [n] 字节密码学安全随机数（[SecureRandom]）；[n] 为负数时抛 INVALID。 */
    fun randomBytes(n: Int): ByteArray {
        if (n < 0) throw ZkCryptoException("Random byte count must not be negative")
        return ByteArray(n).also { secureRandom.nextBytes(it) }
    }

    /** 常量时间字节比较，委托给 `MessageDigest.isEqual`。 */
    fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean = MessageDigest.isEqual(a, b)

    /** 尽力把传入数组全部填零；null 元素忽略。 */
    fun wipe(vararg arrays: ByteArray?) {
        for (array in arrays) array?.fill(0)
    }

    // ---------------------------------------------------------------------------------------------
    // 扫码审批：临时 P-256 ECDH + HKDF-SHA256 + AES-256-GCM
    // ---------------------------------------------------------------------------------------------

    /** 生成一次性 P-256（secp256r1）密钥对。 */
    fun newEphemeralP256(): KeyPair {
        try {
            val generator = KeyPairGenerator.getInstance("EC")
            generator.initialize(ECGenParameterSpec("secp256r1"), secureRandom)
            val pair = generator.generateKeyPair()
            if (pair.public !is ECPublicKey || pair.private !is ECPrivateKey) {
                throw ZkCryptoException("P-256 key generation returned an unexpected key type")
            }
            return pair
        } catch (e: GeneralSecurityException) {
            throw ZkCryptoException("P-256 key generation is unavailable")
        }
    }

    /**
     * 把 P-256 公钥编码为 65 字节未压缩点 `0x04 || X(32) || Y(32)`。
     * 只接受参数与 P-256 完全一致且位于曲线上的仿射点；否则抛 INVALID。
     */
    fun p256PublicKeyUncompressed(pub: ECPublicKey): ByteArray {
        if (!isP256Params(pub.params)) throw ZkCryptoException("Public key is not on P-256")
        val w: ECPoint? = pub.w
        val x: BigInteger? = w?.affineX
        val y: BigInteger? = w?.affineY
        if (w == null || x == null || y == null) throw ZkCryptoException("P-256 public key is the point at infinity")
        requirePointOnP256(x, y)
        val out = ByteArray(P256_UNCOMPRESSED_BYTES)
        out[0] = 0x04
        writeUnsignedFixed(x, out, 1)
        writeUnsignedFixed(y, out, P256_UNCOMPRESSED_BYTES - VAULT_KEY_BYTES)
        return out
    }

    /**
     * 解析并校验 65 字节未压缩 P-256 公钥。
     *
     * 严格要求长度 65、首字节 0x04；用 `ECFieldFp` 的素数 p 检查 `0 <= x,y < p` 且
     * `y^2 == x^3 + a*x + b (mod p)`，再交给 `KeyFactory("EC")` + `ECPublicKeySpec` 构造对象。
     * 任意一项失败（压缩点、截断、越界、不在曲线上等）→ [ZkCryptoException]（INVALID）。
     */
    fun decodeP256PublicKey(uncompressed: ByteArray): ECPublicKey {
        if (uncompressed.size != P256_UNCOMPRESSED_BYTES || uncompressed[0] != 0x04.toByte()) {
            throw ZkCryptoException("P-256 public key must be a 65-byte uncompressed point")
        }
        val x = BigInteger(1, uncompressed.copyOfRange(1, 33))
        val y = BigInteger(1, uncompressed.copyOfRange(33, 65))
        requirePointOnP256(x, y)
        try {
            val factory = KeyFactory.getInstance("EC")
            val parsed = factory.generatePublic(ECPublicKeySpec(ECPoint(x, y), p256Params)) as? ECPublicKey
                ?: throw ZkCryptoException("Unsupported P-256 public key")
            // 确认 provider 接受并保留了完全相同的仿射坐标。
            if (!constantTimeEquals(p256PublicKeyUncompressed(parsed), uncompressed)) {
                throw ZkCryptoException("Invalid P-256 public key")
            }
            return parsed
        } catch (e: GeneralSecurityException) {
            throw ZkCryptoException("Invalid P-256 public key")
        } catch (e: IllegalArgumentException) {
            throw ZkCryptoException("Invalid P-256 public key")
        }
    }

    /**
     * 用 Web 临时 P-256 公钥封装 VaultKey，返回 `zk_sealed_key` 紧凑 JSON 字符串：
     * `{"v":1,"epk":"<b64url(Android临时公钥未压缩点)>","iv":"...","ciphertext":"..."}`。
     *
     * ECDH 共享秘密为 P-256 的 32 字节 X 坐标 Z；wrapKey = HKDF-SHA256(ikm=Z,
     * salt=UTF8("accountvault-v3-qr-salt"), info=UTF8("accountvault-v3-qr-wrap"), L=32)；
     * AAD = UTF8("accountvault-v3:qr-wrap|" + qrToken)；AES-256-GCM 随机 12 字节 IV，密文 48 字节。
     * 共享秘密、wrapKey、AAD 临时缓冲区用后清零。
     */
    fun encryptQrVaultKey(
        vaultKey: ByteArray,
        qrToken: String,
        webPublicKey: ByteArray,
        ephemeral: KeyPair = newEphemeralP256(),
        iv: ByteArray = randomBytes(12),
    ): String {
        requireBytes(vaultKey, VAULT_KEY_BYTES, "VaultKey")
        requireBytes(iv, GCM_IV_BYTES, "QR wrap IV")
        val webPublic = decodeP256PublicKey(webPublicKey)
        val ephemeralPublic = ephemeral.public as? ECPublicKey
            ?: throw ZkCryptoException("Ephemeral key is not a P-256 public key")
        requireP256PrivateKey(ephemeral.private)
        val epk = p256PublicKeyUncompressed(ephemeralPublic)

        val sharedSecret = ecdhSharedSecret(ephemeral.private, webPublic)
        val wrapKey = try {
            hkdfSha256(sharedSecret, QR_SALT, QR_INFO, VAULT_KEY_BYTES)
        } finally {
            wipe(sharedSecret)
        }
        val aad = qrWrapAad(qrToken)
        val ciphertext = try {
            try {
                aesGcmEncrypt(wrapKey, iv, aad, vaultKey)
            } finally {
                wipe(wrapKey)
            }
        } finally {
            wipe(aad)
        }

        val sealed = "{\"v\":$QR_SEALED_VERSION,\"epk\":\"" + ZkBase64Url.encode(epk) +
            "\",\"iv\":\"" + ZkBase64Url.encode(iv) +
            "\",\"ciphertext\":\"" + ZkBase64Url.encode(ciphertext) + "\"}"
        wipe(ciphertext)
        return sealed
    }

    /**
     * 测试/跨端向量验证用：以 Web 临时私钥执行同一 ECDH/HKDF/AAD，解出并返回 32 字节 VaultKey。
     *
     * 校验 `v == 1`、epk 为 65 字节未压缩且位于 P-256 曲线、iv 12 字节、ciphertext 48 字节；
     * JSON 畸形、字段缺失/类型错误或字段长度/编码非法 → INVALID；GCM 解封失败（qrToken 不匹配、
     * 私钥不匹配、密文/IV 被篡改）→ WRONG_KEY。Web 私钥对象归调用方所有，本方法不销毁它；
     * 共享秘密、wrapKey、AAD 临时缓冲区用后清零。
     */
    fun openQrSealedKey(sealedJson: String, webPrivateKey: PrivateKey, qrToken: String): ByteArray {
        val tree = try {
            json.parseToJsonElement(sealedJson)
        } catch (e: SerializationException) {
            throw ZkCryptoException("Invalid zk_sealed_key JSON")
        } catch (e: IllegalArgumentException) {
            throw ZkCryptoException("Invalid zk_sealed_key JSON")
        }
        if (tree is JsonObject && isQuotedJsonPrimitive(tree["v"])) {
            throw ZkCryptoException("Invalid zk_sealed_key JSON")
        }
        val sealed = try {
            json.decodeFromString(QrSealedKey.serializer(), sealedJson)
        } catch (e: SerializationException) {
            throw ZkCryptoException("Invalid zk_sealed_key JSON")
        } catch (e: IllegalArgumentException) {
            throw ZkCryptoException("Invalid zk_sealed_key JSON")
        }
        if (sealed.v != QR_SEALED_VERSION) throw ZkCryptoException("Unsupported zk_sealed_key version")
        val epkBytes = ZkBase64Url.decode(sealed.epk)
        val androidPublic = decodeP256PublicKey(epkBytes)
        val iv = decodeExact(sealed.iv, GCM_IV_BYTES, "QR wrap IV")
        val ciphertext = decodeExact(sealed.ciphertext, QR_SEALED_CIPHERTEXT_BYTES, "QR sealed ciphertext")
        requireP256PrivateKey(webPrivateKey)

        val sharedSecret = ecdhSharedSecret(webPrivateKey, androidPublic)
        val wrapKey = try {
            hkdfSha256(sharedSecret, QR_SALT, QR_INFO, VAULT_KEY_BYTES)
        } finally {
            wipe(sharedSecret)
        }
        val aad = qrWrapAad(qrToken)
        val vaultKey = try {
            try {
                aesGcmDecrypt(
                    key = wrapKey,
                    iv = iv,
                    aad = aad,
                    ciphertext = ciphertext,
                    failureKind = ZkCryptoException.Kind.WRONG_KEY,
                )
            } finally {
                wipe(wrapKey)
            }
        } catch (e: ZkCryptoException) {
            if (e.kind == ZkCryptoException.Kind.WRONG_KEY) throw e
            throw ZkCryptoException("QR key unseal failed", ZkCryptoException.Kind.WRONG_KEY)
        } finally {
            wipe(aad)
            wipe(iv)
            wipe(ciphertext)
        }
        if (vaultKey.size != VAULT_KEY_BYTES) {
            wipe(vaultKey)
            throw ZkCryptoException("Unsealed VaultKey has an invalid length")
        }
        return vaultKey
    }

    /**
     * 安全使用入口：在 [openQrSealedKey] 解出 VaultKey 后，必须用密钥包 keyCheck 再做常量时间校验，
     * 确认它是该保险箱真实的 VaultKey（防止空库/恶意二维码注入任意 32 字节）。不匹配时清零并抛 WRONG_KEY。
     * 只依赖 tags/records 能否解密不足以在空库场景下证明密钥正确，因此 keyCheck 是必需的。
     */
    fun openQrSealedKeyChecked(
        sealedJson: String,
        webPrivateKey: PrivateKey,
        qrToken: String,
        bundle: ZkKeyBundle,
    ): ByteArray {
        val vaultKey = openQrSealedKey(sealedJson, webPrivateKey, qrToken)
        val ok = try {
            verifyVaultKeyCheck(bundle, vaultKey)
        } catch (e: ZkCryptoException) {
            wipe(vaultKey)
            throw e
        }
        if (!ok) {
            wipe(vaultKey)
            throw ZkCryptoException("QR sealed VaultKey failed keyCheck verification", ZkCryptoException.Kind.WRONG_KEY)
        }
        return vaultKey
    }

    // ---------------------------------------------------------------------------------------------
    // 内部实现
    // ---------------------------------------------------------------------------------------------

    /** `zk_sealed_key` 反序列化专用 schema；字段无默认值，缺失一律视为格式错误。 */
    @Serializable
    private data class QrSealedKey(
        val v: Int,
        val epk: String,
        val iv: String,
        val ciphertext: String,
    )

    private fun qrWrapAad(qrToken: String): ByteArray = (QR_AAD_PREFIX + qrToken).toByteArray(utf8)

    private fun isQuotedJsonPrimitive(element: JsonElement?): Boolean =
        element is JsonPrimitive && element.isString

    private fun requireMasterAndSalt(master: ByteArray, salt: ByteArray) {
        requireBytes(master, VAULT_KEY_BYTES, "KDF master")
        requireBytes(salt, SALT_BYTES, "KDF salt")
    }

    private fun requireBytes(value: ByteArray, expected: Int, what: String) {
        if (value.size != expected) throw ZkCryptoException("$what must be $expected bytes")
    }

    private fun decodeExact(text: String, expectedBytes: Int, what: String): ByteArray {
        val decoded = try {
            ZkBase64Url.decode(text)
        } catch (e: ZkCryptoException) {
            throw ZkCryptoException("Invalid $what encoding")
        }
        if (decoded.size != expectedBytes) {
            wipe(decoded)
            throw ZkCryptoException("Invalid $what length")
        }
        return decoded
    }

    private fun aesGcmEncrypt(key: ByteArray, iv: ByteArray, aad: ByteArray, plaintext: ByteArray): ByteArray {
        requireBytes(key, VAULT_KEY_BYTES, "AES-256 key")
        requireBytes(iv, GCM_IV_BYTES, "GCM IV")
        val cipher = try {
            Cipher.getInstance(AES_GCM)
        } catch (e: GeneralSecurityException) {
            throw ZkCryptoException("AES-GCM is unavailable")
        }
        try {
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
            if (aad.isNotEmpty()) cipher.updateAAD(aad)
            return cipher.doFinal(plaintext)
        } catch (e: GeneralSecurityException) {
            throw ZkCryptoException("AES-GCM encryption failed")
        }
    }

    /**
     * 内部 AES-256-GCM 解密。结构参数错误为 INVALID；`doFinal` 认证失败按调用场景映射为
     * [failureKind]（业务字段为 INTEGRITY，密钥包装/二维码封装为 WRONG_KEY）。
     */
    private fun aesGcmDecrypt(
        key: ByteArray,
        iv: ByteArray,
        aad: ByteArray,
        ciphertext: ByteArray,
        failureKind: ZkCryptoException.Kind,
    ): ByteArray {
        requireBytes(key, VAULT_KEY_BYTES, "AES-256 key")
        requireBytes(iv, GCM_IV_BYTES, "GCM IV")
        if (ciphertext.size < GCM_TAG_BYTES) throw ZkCryptoException("GCM ciphertext is too short")
        val cipher = try {
            Cipher.getInstance(AES_GCM)
        } catch (e: GeneralSecurityException) {
            throw ZkCryptoException("AES-GCM is unavailable")
        }
        try {
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
            if (aad.isNotEmpty()) cipher.updateAAD(aad)
            return cipher.doFinal(ciphertext)
        } catch (e: GeneralSecurityException) {
            throw ZkCryptoException("AES-GCM authentication failed", failureKind)
        }
    }

    // ---- P-256（NIST P-256 / secp256r1 / prime256v1）----

    private val P256_P = BigInteger("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16)
    private val P256_A = BigInteger("ffffffff00000001000000000000000000000000fffffffffffffffffffffffc", 16)
    private val P256_B = BigInteger("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16)
    private val P256_N = BigInteger("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)
    private val P256_GX = BigInteger("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296", 16)
    private val P256_GY = BigInteger("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5", 16)

    /** 从 JCA provider 读取命名曲线 secp256r1 的参数，并逐项确认等于 NIST P-256 常量。 */
    private val p256Params: ECParameterSpec by lazy(LazyThreadSafetyMode.SYNCHRONIZED) {
        val spec = try {
            val parameters = AlgorithmParameters.getInstance("EC")
            parameters.init(ECGenParameterSpec("secp256r1"))
            parameters.getParameterSpec(ECParameterSpec::class.java)
        } catch (e: GeneralSecurityException) {
            throw ZkCryptoException("P-256 parameters are unavailable")
        }
        if (spec == null || !isP256Params(spec)) {
            throw ZkCryptoException("Provider returned unexpected P-256 parameters")
        }
        spec
    }

    private fun isP256Params(params: ECParameterSpec?): Boolean {
        if (params == null) return false
        val curve = params.curve
        val field = curve.field as? ECFieldFp ?: return false
        val p = field.p
        if (p != P256_P) return false
        // 某些 provider 可能把 a 表示为 -3；按模 p 比较等价曲线系数。
        return curve.a.mod(p) == P256_A &&
            curve.b.mod(p) == P256_B &&
            params.generator.affineX == P256_GX &&
            params.generator.affineY == P256_GY &&
            params.order == P256_N &&
            params.cofactor == 1
    }

    /** 显式按短 Weierstrass 曲线方程验证仿射点确实在 P-256 上。 */
    private fun requirePointOnP256(x: BigInteger, y: BigInteger) {
        val curve = p256Params.curve
        val field = curve.field as? ECFieldFp
            ?: throw ZkCryptoException("P-256 field is not prime")
        val p = field.p
        if (x.signum() < 0 || y.signum() < 0 || x >= p || y >= p) {
            throw ZkCryptoException("P-256 public key coordinate is out of range")
        }
        // y^2 == x^3 + a*x + b (mod p)
        val left = y.multiply(y).mod(p)
        val x2 = x.multiply(x).mod(p)
        val x3 = x2.multiply(x).mod(p)
        val right = x3.add(curve.a.multiply(x)).add(curve.b).mod(p)
        if (left != right) throw ZkCryptoException("P-256 public key is not on the curve")
    }

    private fun writeUnsignedFixed(value: BigInteger, destination: ByteArray, offset: Int) {
        if (value.signum() < 0) throw ZkCryptoException("Negative P-256 coordinate")
        val raw = value.toByteArray()
        val sourceOffset = if (raw.size == VAULT_KEY_BYTES + 1 && raw[0] == 0.toByte()) 1 else 0
        val length = raw.size - sourceOffset
        if (length < 0 || length > VAULT_KEY_BYTES) {
            throw ZkCryptoException("P-256 coordinate is too large")
        }
        System.arraycopy(raw, sourceOffset, destination, offset + (VAULT_KEY_BYTES - length), length)
    }

    private fun requireP256PrivateKey(key: PrivateKey) {
        if (key !is ECPrivateKey) throw ZkCryptoException("Private key is not an EC private key")
        if (!isP256Params(key.params)) throw ZkCryptoException("Private key is not on P-256")
        val s: BigInteger? = key.s
        if (s == null || s.signum() <= 0 || s >= P256_N) {
            throw ZkCryptoException("P-256 private scalar is out of range")
        }
    }

    /**
     * JCA ECDH（P-256），返回 32 字节大端 X 坐标。调用方负责在用完后 wipe 返回值。
     * 任一方密钥类型/曲线不合法或 provider 拒绝时抛 INVALID。
     */
    private fun ecdhSharedSecret(privateKey: PrivateKey, publicKey: PublicKey): ByteArray {
        val secret = try {
            val agreement = KeyAgreement.getInstance("ECDH")
            agreement.init(privateKey)
            agreement.doPhase(publicKey, true)
            agreement.generateSecret()
        } catch (e: GeneralSecurityException) {
            throw ZkCryptoException("ECDH key agreement failed")
        } catch (e: IllegalArgumentException) {
            throw ZkCryptoException("ECDH key agreement failed")
        }
        var allZero = true
        for (b in secret) {
            if (b != 0.toByte()) {
                allZero = false
                break
            }
        }
        if (secret.size != VAULT_KEY_BYTES || allZero) {
            wipe(secret)
            throw ZkCryptoException("ECDH returned an unexpected shared secret")
        }
        return secret
    }
}
