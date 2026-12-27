package com.muse.vault.zk

import com.muse.vault.core.zk.ZkBase64Url
import com.muse.vault.core.zk.ZkCrypto
import com.muse.vault.core.zk.ZkCryptoException
import com.muse.vault.core.zk.ZkKeyBundle
import com.muse.vault.core.zk.ZkKeyWrap
import com.muse.vault.core.zk.ZkKdfParams
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPrivateKeySpec

/**
 * ZkCrypto 的纯 JVM 单元测试（JUnit4，无需 Android 设备/Robolectric）。
 *
 * 固定向量与独立的 Python cryptography 51.0.1 参考实现逐字节交叉验证：
 * - 密钥包 / 账号记录 / 标签密文：直接采用 `docs/ZK_TEST_VECTORS.json` v1 的跨端共享向量
 *   （PBKDF2-HMAC-SHA256 + HKDF-SHA256 + AES-256-GCM；明文含中文、转义引号与反斜杠）；
 * - 扫码 `zk_sealed_key`：由同一 Python 参考实现用固定 P-256 标量生成
 *   （ECDH 共享秘密 + HKDF wrapKey + AES-256-GCM 信封）。
 *
 * 固定向量只使用测试占位数据，不包含任何真实用户密钥、口令或账号密文。
 * 600000 次 PBKDF2 在本机约 0.7 秒/次，因此只做必要的慢派生：固定密钥包创建 1 次、正确解包 1 次，
 * 以及错误密钥、篡改 verifier、篡改 wrap 各 1 次（共 5 次）；不循环多个 600000 次迭代向量。
 * NFKC 等价性用 4096 次迭代验证（规范化行为与迭代次数无关）。
 */
class ZkCryptoTest {

    // ---------------------------------------------------------------------------------------------
    // 1. Base64URL
    // ---------------------------------------------------------------------------------------------

    @Test
    fun base64Url_isUnpaddedUrlSafeAndRoundTripsAllByteValues() {
        assertEquals("", ZkBase64Url.encode(ByteArray(0)))
        assertEquals("AA", ZkBase64Url.encode(byteArrayOf(0)))
        assertEquals("aGVsbG8", ZkBase64Url.encode("hello".toByteArray(Charsets.UTF_8)))
        assertEquals("-_8", ZkBase64Url.encode(byteArrayOf(0xfb.toByte(), 0xff.toByte())))
        assertEquals("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", ZkBase64Url.encode(ByteArray(32) { it.toByte() }))

        val allBytes = ByteArray(256) { it.toByte() }
        val allEncoded = ZkBase64Url.encode(allBytes)
        assertFalse(allEncoded.contains('='))
        assertTrue(allEncoded.contains('-'))
        assertTrue(allEncoded.contains('_'))
        assertFalse(allEncoded.contains('+'))
        assertFalse(allEncoded.contains('/'))
        assertArrayEquals(allBytes, ZkBase64Url.decode(allEncoded))

        for (size in 0..66) {
            val data = ByteArray(size) { i -> (i * 37 + size * 11 + 5).toByte() }
            val encoded = ZkBase64Url.encode(data)
            assertFalse("encode must not emit padding", encoded.contains('='))
            assertTrue("encode must be unpadded", encoded.length % 4 != 1)
            assertTrue(
                "encode must use only the URL-safe alphabet",
                encoded.all { it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '_' },
            )
            assertArrayEquals(data, ZkBase64Url.decode(encoded))
        }
        // 空字节数组是合法的最短编码。
        assertArrayEquals(ByteArray(0), ZkBase64Url.decode(""))
    }

    @Test
    fun base64Url_rejectsPaddingWhitespaceIllegalCharactersBadLengthAndNonCanonicalTailBits() {
        val rejected = listOf(
            "=",
            "AA==",
            "AAA=",
            "aGVsbG8=",
            "aGVsbG8=\n",
            "a GVsbG8",
            " aGVsbG8",
            "aGVsbG8 ",
            "aGVsbG8\t",
            "aGVsbG8\u0000",
            "aGVsbG8\n",
            "aGVsbG8\r\n",
            "aGVsbG8+",
            "aGVsbG8/",
            "+w",
            "/w",
            "a*b",
            "a.b",
            "a,b",
            "AA%A",
            "中",
            "ＡＡ",
            "A",       // length % 4 == 1
            "AAAAA",   // length % 4 == 1
            "AB",      // 规范编码应为 "AA"；"AB" 的尾部填充位非零
            "AAB",     // 尾部填充位非零
        )
        for ((index, text) in rejected.withIndex()) {
            try {
                assertZk(ZkCryptoException.Kind.INVALID) { ZkBase64Url.decode(text) }
            } catch (e: AssertionError) {
                throw AssertionError("rejected Base64URL case #$index unexpectedly accepted: ${text.replace("\n", "\\n").replace("\r", "\\r")}", e)
            }
        }
        // 正常的两字符与三字符无填充编码仍可解码。
        assertArrayEquals(byteArrayOf(0), ZkBase64Url.decode("AA"))
        assertArrayEquals(byteArrayOf(0, 0), ZkBase64Url.decode("AAA"))
        assertArrayEquals(byteArrayOf(1), ZkBase64Url.decode("AQ"))
    }

    // ---------------------------------------------------------------------------------------------
    // 2. HKDF-SHA256
    // ---------------------------------------------------------------------------------------------

    @Test
    fun hkdfSha256_matchesRfc5869TestCase1AndEmptySaltTestCase3() {
        // RFC 5869 Appendix A.1 (SHA-256).
        val ikm = ByteArray(22) { 0x0b }
        val salt = hexToBytes("000102030405060708090a0b0c")
        val info = hexToBytes("f0f1f2f3f4f5f6f7f8f9")
        val expected = hexToBytes(
            "3cb25f25faacd57a90434f64d0362f2a" +
                "2d2d0a90cf1a5a4c5db02d56ecc4c5bf" +
                "34007208d5b887185865",
        )
        assertEquals(42, expected.size)
        assertArrayEquals(expected, ZkCrypto.hkdfSha256(ikm, salt, info, 42))
        // 默认 L=32：取同一 RFC 向量的前 32 字节。
        assertArrayEquals(expected.copyOf(32), ZkCrypto.hkdfSha256(ikm, salt, info))

        // RFC 5869 Appendix A.3 (SHA-256)：salt 与 info 为空；空 salt 必须等价于 32 字节零 salt。
        val expectedEmpty = hexToBytes(
            "8da4e775a563c18f715f802a063c5a31" +
                "b8a11f5c5ee1879ec3454e5f3c738d2d" +
                "9d201395faa4b61a96c8",
        )
        assertArrayEquals(expectedEmpty, ZkCrypto.hkdfSha256(ikm, ByteArray(0), ByteArray(0), 42))
        assertArrayEquals(expectedEmpty, ZkCrypto.hkdfSha256(ikm, ByteArray(32), ByteArray(0), 42))
    }

    @Test
    fun hkdfSha256_checksLengthBoundsAndDoesNotMutateInputs() {
        val ikm = ByteArray(22) { 0x0b }
        val salt = hexToBytes("000102030405060708090a0b0c")
        val info = hexToBytes("f0f1f2f3f4f5f6f7f8f9")
        val ikmBefore = ikm.copyOf()
        val saltBefore = salt.copyOf()
        val infoBefore = info.copyOf()

        assertArrayEquals(ByteArray(0), ZkCrypto.hkdfSha256(ikm, salt, info, 0))
        assertEquals(1, ZkCrypto.hkdfSha256(ikm, salt, info, 1).size)
        assertEquals(32, ZkCrypto.hkdfSha256(ikm, salt, info, 32).size)
        assertEquals(33, ZkCrypto.hkdfSha256(ikm, salt, info, 33).size)
        val maxLength = 255 * 32
        assertEquals(maxLength, ZkCrypto.hkdfSha256(ikm, salt, info, maxLength).size)

        assertZk(ZkCryptoException.Kind.INVALID) { ZkCrypto.hkdfSha256(ikm, salt, info, -1) }
        assertZk(ZkCryptoException.Kind.INVALID) { ZkCrypto.hkdfSha256(ikm, salt, info, maxLength + 1) }
        assertZk(ZkCryptoException.Kind.INVALID) { ZkCrypto.hkdfSha256(ikm, salt, info, Int.MAX_VALUE) }

        // 输入数组不得被 HKDF 或内部 wipe 修改。
        assertArrayEquals(ikmBefore, ikm)
        assertArrayEquals(saltBefore, salt)
        assertArrayEquals(infoBefore, info)
    }

    // ---------------------------------------------------------------------------------------------
    // 3. PBKDF2 / NFKC / 密钥包
    // ---------------------------------------------------------------------------------------------

    @Test
    fun pbkdf2_matchesKnownHmacSha256Vectors() {
        val salt = "salt".toByteArray(Charsets.UTF_8)
        assertArrayEquals(
            hexToBytes("120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"),
            ZkCrypto.pbkdf2("password", salt, 1),
        )
        assertArrayEquals(
            hexToBytes("ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"),
            ZkCrypto.pbkdf2("password", salt, 2),
        )
        assertArrayEquals(
            hexToBytes("c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"),
            ZkCrypto.pbkdf2("password", salt, 4096),
        )
        // UTF-8 密码同样受支持，长度固定 32 字节。
        assertEquals(32, ZkCrypto.pbkdf2("密码-密码", ByteArray(32) { it.toByte() }, 1).size)
        assertZk(ZkCryptoException.Kind.INVALID) { ZkCrypto.pbkdf2("password", salt, 0) }
        assertZk(ZkCryptoException.Kind.INVALID) { ZkCrypto.pbkdf2("password", salt, -1) }
    }

    @Test
    fun pbkdf2_appliesUnicodeNfkcNormalizationBeforeUtf8Encoding() {
        assertEquals("password", ZkCrypto.normalizeUserKey("ｐａｓｓｗｏｒｄ"))
        assertEquals("password", ZkCrypto.normalizeUserKey("password"))
        assertEquals("fi", ZkCrypto.normalizeUserKey("ﬁ"))
        assertEquals("é", ZkCrypto.normalizeUserKey("e\u0301"))
        // NFKC 不裁剪首尾空白、不改大小写。
        assertEquals(" Password ", ZkCrypto.normalizeUserKey(" Password "))

        val salt = hexToBytes(FIXED_SALT_HEX)
        // 用 4096 次迭代验证等价性，避免为规范化再增加两次 600000 次慢派生。
        val iterations = 4096
        val ascii = ZkCrypto.pbkdf2("password", salt, iterations)
        val fullwidth = ZkCrypto.pbkdf2("ｐａｓｓｗｏｒｄ", salt, iterations)
        assertArrayEquals(ascii, fullwidth)
        assertArrayEquals(
            hexToBytes("c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"),
            ZkCrypto.pbkdf2("password", "salt".toByteArray(Charsets.UTF_8), iterations),
        )
    }

    /**
     * 跨端固定密钥包向量（docs/ZK_TEST_VECTORS.json v1；Python cryptography 51.0.1 独立复算一致）。
     *
     * userKey    = "Correct-Horse-Battery-账号保险箱-Staple-2026"
     * salt       = 101112...2f (32 bytes)
     * VaultKey   = 808182...9f (32 bytes)
     * wrapIv     = 303132...3b (12 bytes)
     * master     = 928fca38b00bc5e5bd14933de23b34d1916d7b2c79e0ed9f61cae1d990945ae0
     * KEK        = a4943198727cc9e437c2cc2746c7e45517bc33643f961689e320cfd415e76906
     * authDerived= c98535465036cc9103271ad44a4491ef16cf5f738e2de9c25f32f179397a34f7
     */
    @Test
    fun keyBundle_fixedVector_createUnlockAndReferenceBundleMatch() {
        val vaultKey = hexToBytes(FIXED_VAULT_KEY_HEX)
        val salt = hexToBytes(FIXED_SALT_HEX)
        val wrapIv = hexToBytes(FIXED_WRAP_IV_HEX)

        val created = ZkCrypto.createKeyBundle(
            vaultKey = vaultKey,
            userKey = FIXED_USER_KEY,
            salt = salt,
            iterations = 600000,
            wrapIv = wrapIv,
        )
        // 固定输入必须生成与共享测试向量逐字节相同的规范 JSON。
        assertEquals(FIXED_BUNDLE_JSON, ZkCrypto.encodeKeyBundle(created))
        assertEquals(FIXED_VERIFIER_B64, created.verifier)
        assertEquals(FIXED_KEY_CHECK_B64, created.keyCheck)
        assertEquals(FIXED_WRAP_CIPHERTEXT_B64, created.keyWrap.ciphertext)
        assertEquals(FIXED_KEY_CHECK_HEX, bytesToHex(ZkCrypto.computeKeyCheck(vaultKey)))
        assertTrue(ZkCrypto.verifyVaultKeyCheck(created, vaultKey))
        assertFalse(ZkCrypto.verifyVaultKeyCheck(created, ByteArray(32)))

        // 硬编码的跨端常量必须与 createKeyBundle 的结果完全相等，再用创建的 bundle 解包出固定 VaultKey。
        val fromConstant = ZkCrypto.parseKeyBundle(FIXED_BUNDLE_JSON)
        assertEquals(created, fromConstant)
        assertArrayEquals(vaultKey, ZkCrypto.unlockKeyBundle(created, FIXED_USER_KEY))

        // 解密结果不改变调用方传入的 VaultKey。
        assertArrayEquals(hexToBytes(FIXED_VAULT_KEY_HEX), vaultKey)
    }

    @Test
    fun unlockKeyBundle_rejectsWrongUserKeyAsWrongKey() {
        val bundle = ZkCrypto.parseKeyBundle(FIXED_BUNDLE_JSON)
        val error = assertZk(ZkCryptoException.Kind.WRONG_KEY) {
            ZkCrypto.unlockKeyBundle(bundle, "Wrong-Horse-Battery-Staple-v3")
        }
        assertFalse(error.message.orEmpty().contains(FIXED_USER_KEY))
    }

    @Test
    fun unlockKeyBundle_rejectsTamperedVerifierAsWrongKey() {
        val bundle = ZkCrypto.parseKeyBundle(FIXED_BUNDLE_JSON)
        val verifier = ZkBase64Url.decode(bundle.verifier)
        assertEquals(32, verifier.size)
        verifier[0] = (verifier[0].toInt() xor 0x01).toByte()
        val tampered = bundle.copy(verifier = ZkBase64Url.encode(verifier))
        assertZk(ZkCryptoException.Kind.WRONG_KEY) { ZkCrypto.unlockKeyBundle(tampered, FIXED_USER_KEY) }
    }

    @Test
    fun unlockKeyBundle_rejectsTamperedKeyCheckAsWrongKey() {
        val bundle = ZkCrypto.parseKeyBundle(FIXED_BUNDLE_JSON)
        val check = ZkBase64Url.decode(bundle.keyCheck)
        assertEquals(32, check.size)
        check[0] = (check[0].toInt() xor 0x01).toByte()
        val tampered = bundle.copy(keyCheck = ZkBase64Url.encode(check))
        assertZk(ZkCryptoException.Kind.WRONG_KEY) { ZkCrypto.unlockKeyBundle(tampered, FIXED_USER_KEY) }
    }

    @Test
    fun unlockKeyBundle_rejectsTamperedWrapCiphertextAsWrongKey() {
        val bundle = ZkCrypto.parseKeyBundle(FIXED_BUNDLE_JSON)
        val ciphertext = ZkBase64Url.decode(bundle.keyWrap.ciphertext)
        assertEquals(48, ciphertext.size)
        ciphertext[ciphertext.size - 1] = (ciphertext[ciphertext.size - 1].toInt() xor 0x01).toByte()
        val tampered = bundle.copy(keyWrap = bundle.keyWrap.copy(ciphertext = ZkBase64Url.encode(ciphertext)))
        assertZk(ZkCryptoException.Kind.WRONG_KEY) { ZkCrypto.unlockKeyBundle(tampered, FIXED_USER_KEY) }
    }

    @Test
    fun unlockKeyBundle_rejectsMalformedStructuresAsInvalidWithoutRunningKdf() {
        val valid = ZkCrypto.parseKeyBundle(FIXED_BUNDLE_JSON)
        val salt31 = ZkBase64Url.encode(ByteArray(31))
        val salt33 = ZkBase64Url.encode(ByteArray(33))
        val iv11 = ZkBase64Url.encode(ByteArray(11))
        val iv13 = ZkBase64Url.encode(ByteArray(13))
        val ct47 = ZkBase64Url.encode(ByteArray(47))
        val ct49 = ZkBase64Url.encode(ByteArray(49))
        val verifier31 = ZkBase64Url.encode(ByteArray(31))
        val verifier33 = ZkBase64Url.encode(ByteArray(33))
        val keyCheck31 = ZkBase64Url.encode(ByteArray(31))
        val keyCheck33 = ZkBase64Url.encode(ByteArray(33))

        val invalidBundles = listOf(
            valid.copy(version = 2),
            valid.copy(version = 4),
            valid.copy(version = 0),
            valid.copy(kdf = valid.kdf.copy(name = "pbkdf2-hmac-sha256")),
            valid.copy(kdf = valid.kdf.copy(name = "PBKDF2-HMAC-SHA512")),
            valid.copy(kdf = valid.kdf.copy(iterations = 599999)),
            valid.copy(kdf = valid.kdf.copy(iterations = 600001)),
            valid.copy(kdf = valid.kdf.copy(iterations = 1)),
            valid.copy(kdf = valid.kdf.copy(salt = "")),
            valid.copy(kdf = valid.kdf.copy(salt = salt31)),
            valid.copy(kdf = valid.kdf.copy(salt = salt33)),
            // 正确的 salt 字节串，但末尾是非规范尾部填充位（'9' 代替 '8'）。
            valid.copy(kdf = valid.kdf.copy(salt = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh9")),
            valid.copy(kdf = valid.kdf.copy(salt = valid.kdf.salt + "=")),
            valid.copy(keyWrap = valid.keyWrap.copy(alg = "AES-128-GCM")),
            valid.copy(keyWrap = valid.keyWrap.copy(alg = "AES-256-CBC")),
            valid.copy(keyWrap = valid.keyWrap.copy(iv = "")),
            valid.copy(keyWrap = valid.keyWrap.copy(iv = iv11)),
            valid.copy(keyWrap = valid.keyWrap.copy(iv = iv13)),
            valid.copy(keyWrap = valid.keyWrap.copy(iv = valid.keyWrap.iv + "=")),
            valid.copy(keyWrap = valid.keyWrap.copy(ciphertext = ct47)),
            valid.copy(keyWrap = valid.keyWrap.copy(ciphertext = ct49)),
            valid.copy(keyWrap = valid.keyWrap.copy(ciphertext = ZkBase64Url.encode(ByteArray(32)))),
            valid.copy(keyWrap = valid.keyWrap.copy(ciphertext = valid.keyWrap.ciphertext + "=")),
            valid.copy(verifier = ""),
            valid.copy(verifier = verifier31),
            valid.copy(verifier = verifier33),
            valid.copy(verifier = "not+valid/url=="),
            valid.copy(verifier = valid.verifier + "="),
            valid.copy(keyCheck = ""),
            valid.copy(keyCheck = keyCheck31),
            valid.copy(keyCheck = keyCheck33),
            valid.copy(keyCheck = "not+valid/url=="),
            valid.copy(keyCheck = valid.keyCheck + "="),
        )
        for ((index, bundle) in invalidBundles.withIndex()) {
            val error = assertThrows(ZkCryptoException::class.java) {
                ZkCrypto.unlockKeyBundle(bundle, FIXED_USER_KEY)
            }
            assertEquals(
                "case #$index should fail structural validation",
                ZkCryptoException.Kind.INVALID,
                error.kind,
            )
        }
    }

    @Test
    fun createKeyBundle_validatesVaultKeySaltIvAndIterationCounts() {
        val goodKey = ByteArray(32) { 0x5a }
        for (badSize in listOf(0, 1, 15, 16, 24, 31, 33, 48, 64)) {
            assertZk(ZkCryptoException.Kind.INVALID) {
                ZkCrypto.createKeyBundle(ByteArray(badSize), FIXED_USER_KEY)
            }
        }
        assertZk(ZkCryptoException.Kind.INVALID) {
            ZkCrypto.createKeyBundle(goodKey, FIXED_USER_KEY, salt = ByteArray(31))
        }
        assertZk(ZkCryptoException.Kind.INVALID) {
            ZkCrypto.createKeyBundle(goodKey, FIXED_USER_KEY, salt = ByteArray(33))
        }
        assertZk(ZkCryptoException.Kind.INVALID) {
            ZkCrypto.createKeyBundle(goodKey, FIXED_USER_KEY, wrapIv = ByteArray(11))
        }
        assertZk(ZkCryptoException.Kind.INVALID) {
            ZkCrypto.createKeyBundle(goodKey, FIXED_USER_KEY, wrapIv = ByteArray(13))
        }
        assertZk(ZkCryptoException.Kind.INVALID) {
            ZkCrypto.createKeyBundle(goodKey, FIXED_USER_KEY, iterations = 0)
        }
        assertZk(ZkCryptoException.Kind.INVALID) {
            ZkCrypto.createKeyBundle(goodKey, FIXED_USER_KEY, iterations = -1)
        }
    }

    @Test
    fun keyBundle_jsonSerializationIsCanonicalAndParsingIsStrict() {
        val parsed = ZkCrypto.parseKeyBundle(FIXED_BUNDLE_JSON)
        assertEquals(FIXED_BUNDLE_JSON, ZkCrypto.encodeKeyBundle(parsed))

        // 字段顺序：version,kdf(name,iterations,salt),keyWrap(alg,iv,ciphertext),verifier。
        assertTrue(
            FIXED_BUNDLE_JSON.startsWith(
                """{"version":3,"kdf":{"name":"PBKDF2-HMAC-SHA256","iterations":600000,"salt":"EBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8"},"keyWrap":{"alg":"AES-256-GCM","iv":"MDEyMzQ1Njc4OTo7","ciphertext":"""",
            ),
        )
        assertTrue(FIXED_BUNDLE_JSON.endsWith(""""verifier":"yYU1RlA2zJEDJxrUSkSR7xbPX3OOLenCXzLxeTl6NPc","keyCheck":"$FIXED_KEY_CHECK_B64"}"""))
        assertFalse(FIXED_BUNDLE_JSON.contains(' '))
        assertFalse(FIXED_BUNDLE_JSON.contains('\n'))

        // ignoreUnknownKeys=true：顶层与嵌套未知字段均被忽略，重新编码时丢弃且保持规范顺序。
        val withUnknown = FIXED_BUNDLE_JSON.dropLast(1) +
            ""","ignored":{"nested":[1,2,3]},"extra":"x","kdf_extra":true}"""
        val withUnknownNested = FIXED_BUNDLE_JSON.replace(
            "\"iterations\":600000",
            "\"iterations\":600000,\"unknownNested\":\"ignored\"",
        )
        assertEquals(FIXED_BUNDLE_JSON, ZkCrypto.encodeKeyBundle(ZkCrypto.parseKeyBundle(withUnknown)))
        assertEquals(FIXED_BUNDLE_JSON, ZkCrypto.encodeKeyBundle(ZkCrypto.parseKeyBundle(withUnknownNested)))

        // encodeDefaults=true：构造时省略的默认值也必须输出。
        val minimal = ZkKeyBundle(
            kdf = ZkKdfParams(salt = "AQ"),
            keyWrap = ZkKeyWrap(iv = "Ag", ciphertext = "Aw"),
            verifier = "BA",
            keyCheck = "BA",
        )
        assertEquals(
            """{"version":3,"kdf":{"name":"PBKDF2-HMAC-SHA256","iterations":600000,"salt":"AQ"},"keyWrap":{"alg":"AES-256-GCM","iv":"Ag","ciphertext":"Aw"},"verifier":"BA","keyCheck":"BA"}""",
            ZkCrypto.encodeKeyBundle(minimal),
        )

        val malformed = listOf(
            "",
            "not json",
            "null",
            "[]",
            "\"a string\"",
            "{",
            """{"version":3,"kdf":{}}""",
            """{"version":3,"kdf":{"name":"PBKDF2-HMAC-SHA256","iterations":600000,"salt":"AQ"},"keyWrap":{"alg":"AES-256-GCM","iv":"Ag","ciphertext":"Aw"}}""",
            """{"version":3,"kdf":{"name":"PBKDF2-HMAC-SHA256","iterations":600000,"salt":null},"keyWrap":{"alg":"AES-256-GCM","iv":"Ag","ciphertext":"Aw"},"verifier":"BA"}""",
            """{"version":3,"kdf":{"name":"PBKDF2-HMAC-SHA256","iterations":600000,"salt":"AQ"},"keyWrap":{"alg":"AES-256-GCM","iv":"Ag","ciphertext":"Aw"},"verifier":"BA"} trailing""",
            // 协议要求整数是 JSON number；不接受带引号数值（kotlinx 的默认数值解码较宽松，已显式拦截）。
            """{"version":"3","kdf":{"name":"PBKDF2-HMAC-SHA256","iterations":600000,"salt":"AQ"},"keyWrap":{"alg":"AES-256-GCM","iv":"Ag","ciphertext":"Aw"},"verifier":"BA"}""",
            """{"version":3,"kdf":{"name":"PBKDF2-HMAC-SHA256","iterations":"600000","salt":"AQ"},"keyWrap":{"alg":"AES-256-GCM","iv":"Ag","ciphertext":"Aw"},"verifier":"BA"}""",
            // isLenient=false：不带引号的键必须被拒绝。
            """{version:3,"kdf":{"name":"PBKDF2-HMAC-SHA256","iterations":600000,"salt":"AQ"},"keyWrap":{"alg":"AES-256-GCM","iv":"Ag","ciphertext":"Aw"},"verifier":"BA"}""",
        )
        for ((index, raw) in malformed.withIndex()) {
            try {
                assertZk(ZkCryptoException.Kind.INVALID) { ZkCrypto.parseKeyBundle(raw) }
            } catch (e: AssertionError) {
                throw AssertionError("malformed key bundle case #$index unexpectedly accepted: $raw", e)
            }
        }
    }

    // ---------------------------------------------------------------------------------------------
    // 4. 业务字段密文
    // ---------------------------------------------------------------------------------------------

    @Test
    fun aadHelpers_matchProtocolStringsExactly() {
        assertArrayEquals(
            "accountvault:v3|muse_accounts:account|rec-1".toByteArray(Charsets.UTF_8),
            ZkCrypto.recordAad("rec-1"),
        )
        assertArrayEquals(
            "accountvault:v3|muse_accounts:account|".toByteArray(Charsets.UTF_8),
            ZkCrypto.recordAad(""),
        )
        assertArrayEquals(
            "accountvault:v3|vault_meta:tags|zk_tags".toByteArray(Charsets.UTF_8),
            ZkCrypto.tagsAad,
        )
        // tagsAad 每次返回独立副本，调用方修改不会污染后续 AAD。
        val first = ZkCrypto.tagsAad
        first[0] = 0
        assertArrayEquals("accountvault:v3|vault_meta:tags|zk_tags".toByteArray(Charsets.UTF_8), ZkCrypto.tagsAad)
    }

    @Test
    fun encryptField_fixedVectorIsDeterministicAndDecryptsToFixedPlaintext() {
        val vaultKey = hexToBytes(FIXED_VAULT_KEY_HEX)
        val plaintext = FIXED_RECORD_PLAIN.toByteArray(Charsets.UTF_8)
        assertEquals(FIXED_RECORD_PLAIN_SHA256, sha256Hex(plaintext))
        val aad = ZkCrypto.recordAad(FIXED_RECORD_ID)
        val iv = hexToBytes(FIXED_RECORD_IV_HEX)

        val encoded = ZkCrypto.encryptField(vaultKey, aad, plaintext, iv)
        assertEquals(FIXED_RECORD_B64, encoded)
        // 固定明文 + 固定 IV + 固定 VaultKey：同一向量重算必须逐字符相等。
        assertEquals(FIXED_RECORD_B64, ZkCrypto.encryptField(vaultKey, aad, plaintext, hexToBytes(FIXED_RECORD_IV_HEX)))

        val parts = encoded.split('.')
        assertEquals(3, parts.size)
        assertEquals("v3", parts[0])
        assertEquals("UFFSU1RVVldYWVpb", ZkBase64Url.encode(ZkBase64Url.decode(parts[1])))
        assertArrayEquals(iv, ZkBase64Url.decode(parts[1]))
        val ciphertext = ZkBase64Url.decode(parts[2])
        assertEquals(plaintext.size + 16, ciphertext.size)
        assertArrayEquals(plaintext, ZkCrypto.decryptField(vaultKey, aad, FIXED_RECORD_B64))

        // 标签列表向量：共享 tagsAad 与中文 UTF-8 明文。
        val tagsPlaintext = FIXED_TAGS_PLAIN.toByteArray(Charsets.UTF_8)
        assertEquals(FIXED_TAGS_PLAIN_SHA256, sha256Hex(tagsPlaintext))
        val tagsIv = hexToBytes(FIXED_TAGS_IV_HEX)
        assertEquals(
            FIXED_TAGS_B64,
            ZkCrypto.encryptField(vaultKey, ZkCrypto.tagsAad, tagsPlaintext, tagsIv),
        )
        assertArrayEquals(tagsPlaintext, ZkCrypto.decryptField(vaultKey, ZkCrypto.tagsAad, FIXED_TAGS_B64))

        // 空明文：仅输出 16 字节 GCM 标签，仍带 v3. 前缀并允许解密回空数组。
        val emptyVector = ZkCrypto.encryptField(
            vaultKey,
            aad,
            ByteArray(0),
            hexToBytes(FIXED_EMPTY_IV_HEX),
        )
        assertEquals(FIXED_EMPTY_B64, emptyVector)
        assertEquals(16, ZkBase64Url.decode(emptyVector.split('.')[2]).size)
        assertArrayEquals(ByteArray(0), ZkCrypto.decryptField(vaultKey, aad, FIXED_EMPTY_B64))
    }

    @Test
    fun encryptField_usesFreshRandomIvsAndSupportsEmptyPlaintext() {
        val vaultKey = ZkCrypto.randomBytes(32)
        val aad = ZkCrypto.recordAad("rec-random-iv")
        val plaintext = "hello 向量 🔐".toByteArray(Charsets.UTF_8)

        val first = ZkCrypto.encryptField(vaultKey, aad, plaintext)
        val second = ZkCrypto.encryptField(vaultKey, aad, plaintext)
        assertNotEquals(first, second)
        val firstParts = first.split('.')
        val secondParts = second.split('.')
        assertEquals(3, firstParts.size)
        assertEquals(12, ZkBase64Url.decode(firstParts[1]).size)
        assertEquals(12, ZkBase64Url.decode(secondParts[1]).size)
        assertFalse(firstParts[1] == secondParts[1])
        assertFalse(firstParts[2] == secondParts[2])
        assertArrayEquals(plaintext, ZkCrypto.decryptField(vaultKey, aad, first))
        assertArrayEquals(plaintext, ZkCrypto.decryptField(vaultKey, aad, second))

        val emptyFirst = ZkCrypto.encryptField(vaultKey, aad, ByteArray(0))
        val emptySecond = ZkCrypto.encryptField(vaultKey, aad, ByteArray(0))
        assertNotEquals(emptyFirst, emptySecond)
        assertEquals(16, ZkBase64Url.decode(emptyFirst.split('.')[2]).size)
        assertArrayEquals(ByteArray(0), ZkCrypto.decryptField(vaultKey, aad, emptyFirst))
        assertArrayEquals(ByteArray(0), ZkCrypto.decryptField(vaultKey, aad, emptySecond))

        // 加密不得修改调用方明文；同一 IV 重用由调用方负责，本 API 默认每次随机 IV。
        val before = plaintext.copyOf()
        ZkCrypto.encryptField(vaultKey, aad, plaintext)
        assertArrayEquals(before, plaintext)
    }

    @Test
    fun decryptField_rejectsTamperedCiphertextTagIvAadRecordIdAndWrongKeyAsIntegrity() {
        val vaultKey = hexToBytes(FIXED_VAULT_KEY_HEX)
        val aad = ZkCrypto.recordAad(FIXED_RECORD_ID)
        val parts = FIXED_RECORD_B64.split('.')
        val iv = ZkBase64Url.decode(parts[1])
        val ciphertext = ZkBase64Url.decode(parts[2])
        assertEquals(FIXED_RECORD_PLAIN.toByteArray(Charsets.UTF_8).size + 16, ciphertext.size)

        // 篡改密文正文或 16 字节标签的任意位 → GCM 认证失败（INTEGRITY）。
        for (index in listOf(0, 1, ciphertext.size / 2, ciphertext.size - 17, ciphertext.size - 16, ciphertext.size - 1)) {
            val tampered = ciphertext.copyOf()
            tampered[index] = (tampered[index].toInt() xor 0x01).toByte()
            val encoded = "v3." + parts[1] + "." + ZkBase64Url.encode(tampered)
            assertZk(ZkCryptoException.Kind.INTEGRITY) { ZkCrypto.decryptField(vaultKey, aad, encoded) }
        }

        // 篡改 IV → GCM 认证失败。
        val tamperedIv = iv.copyOf()
        tamperedIv[0] = (tamperedIv[0].toInt() xor 0x01).toByte()
        val encodedBadIv = "v3." + ZkBase64Url.encode(tamperedIv) + "." + parts[2]
        assertZk(ZkCryptoException.Kind.INTEGRITY) { ZkCrypto.decryptField(vaultKey, aad, encodedBadIv) }

        // AAD 属于认证数据：换记录 ID、换成 tags AAD、空 AAD 都必须失败。
        assertZk(ZkCryptoException.Kind.INTEGRITY) {
            ZkCrypto.decryptField(vaultKey, ZkCrypto.recordAad("rec-zk-vector-002"), FIXED_RECORD_B64)
        }
        assertZk(ZkCryptoException.Kind.INTEGRITY) {
            ZkCrypto.decryptField(vaultKey, ZkCrypto.tagsAad, FIXED_RECORD_B64)
        }
        assertZk(ZkCryptoException.Kind.INTEGRITY) {
            ZkCrypto.decryptField(vaultKey, ByteArray(0), FIXED_RECORD_B64)
        }

        // 用同一 key/IV/明文但不同 AAD 加密出的合法密文，在记录 AAD 下也必须认证失败。
        val plaintext = FIXED_RECORD_PLAIN.toByteArray(Charsets.UTF_8)
        val otherContext = ZkCrypto.encryptField(vaultKey, ZkCrypto.recordAad("rec-zk-vector-002"), plaintext, iv)
        assertZk(ZkCryptoException.Kind.INTEGRITY) { ZkCrypto.decryptField(vaultKey, aad, otherContext) }
        val tagsContext = ZkCrypto.encryptField(vaultKey, ZkCrypto.tagsAad, plaintext, iv)
        assertZk(ZkCryptoException.Kind.INTEGRITY) { ZkCrypto.decryptField(vaultKey, aad, tagsContext) }

        // 错误的 32 字节 VaultKey → GCM 认证失败（INTEGRITY），不是 INVALID。
        val wrongKey = ByteArray(32) { 0x5a }
        assertZk(ZkCryptoException.Kind.INTEGRITY) { ZkCrypto.decryptField(wrongKey, aad, FIXED_RECORD_B64) }
    }

    @Test
    fun encryptAndDecryptField_rejectMalformedEncodingsAndKeyOrIvLengthsAsInvalid() {
        val key = ByteArray(32) { it.toByte() }
        val aad = ZkCrypto.recordAad("rec-format-check")
        val iv = byteArrayOf(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11)
        val valid = ZkCrypto.encryptField(key, aad, "ok".toByteArray(Charsets.UTF_8), iv)
        val parts = valid.split('.')
        assertEquals(3, parts.size)

        val malformed = listOf(
            "",
            "v3",
            "v3.",
            "v3..",
            "v2.${parts[1]}.${parts[2]}",
            "V3.${parts[1]}.${parts[2]}",
            "v3.${parts[1]}",
            "v3.${parts[1]}.",
            "v3..${parts[2]}",
            "v3.${parts[1]}.${parts[2]}.",
            "v3.${parts[1]}.${parts[2]}.extra",
            "v3..${parts[1]}.${parts[2]}",
            " v3.${parts[1]}.${parts[2]}",
            "v3.${parts[1]}.${parts[2]} ",
            "v3.${parts[1]}\n.${parts[2]}",
            "v3.${parts[1]}=.${parts[2]}",
            "v3.${parts[1]}.${parts[2]}=",
            "v3.${parts[1]}+.${parts[2]}",
            "v3.${parts[1]}.${parts[2]}/",
            "v3.${ZkBase64Url.encode(ByteArray(0))}.${parts[2]}",
            "v3.${ZkBase64Url.encode(ByteArray(11))}.${parts[2]}",
            "v3.${ZkBase64Url.encode(ByteArray(13))}.${parts[2]}",
            "v3.${parts[1]}.${ZkBase64Url.encode(ByteArray(0))}",
            "v3.${parts[1]}.${ZkBase64Url.encode(ByteArray(15))}",
            "v3.${parts[1]}.${ZkBase64Url.encode(ByteArray(16))}==",
            "A", // 长度 %4==1，即使前缀正确也应拒绝
        )
        for (bad in malformed) {
            assertZk(ZkCryptoException.Kind.INVALID) { ZkCrypto.decryptField(key, aad, bad) }
        }

        for (badKeySize in listOf(0, 1, 16, 31, 33, 48, 64)) {
            assertZk(ZkCryptoException.Kind.INVALID) {
                ZkCrypto.encryptField(ByteArray(badKeySize), aad, "x".toByteArray(Charsets.UTF_8), iv)
            }
            assertZk(ZkCryptoException.Kind.INVALID) {
                ZkCrypto.decryptField(ByteArray(badKeySize), aad, valid)
            }
        }
        for (badIvSize in listOf(0, 1, 11, 13, 16)) {
            assertZk(ZkCryptoException.Kind.INVALID) {
                ZkCrypto.encryptField(key, aad, "x".toByteArray(Charsets.UTF_8), ByteArray(badIvSize))
            }
        }
    }

    // ---------------------------------------------------------------------------------------------
    // 5. 通用工具
    // ---------------------------------------------------------------------------------------------

    @Test
    fun randomBytes_wipeAndConstantTimeEquals_behaveAsSpecified() {
        for (size in listOf(0, 1, 12, 16, 32, 48, 65, 256)) {
            assertEquals(size, ZkCrypto.randomBytes(size).size)
        }
        val first = ZkCrypto.randomBytes(32)
        val second = ZkCrypto.randomBytes(32)
        assertFalse(first.contentEquals(second))
        assertFalse(first.all { it == 0.toByte() })
        assertZk(ZkCryptoException.Kind.INVALID) { ZkCrypto.randomBytes(-1) }

        assertTrue(ZkCrypto.constantTimeEquals(byteArrayOf(1, 2, 3), byteArrayOf(1, 2, 3)))
        assertTrue(ZkCrypto.constantTimeEquals(ByteArray(0), ByteArray(0)))
        assertFalse(ZkCrypto.constantTimeEquals(byteArrayOf(1, 2, 3), byteArrayOf(1, 2, 4)))
        assertFalse(ZkCrypto.constantTimeEquals(byteArrayOf(1, 2, 3), byteArrayOf(1, 2)))
        assertFalse(ZkCrypto.constantTimeEquals(byteArrayOf(0), byteArrayOf(0x80.toByte())))

        val a = byteArrayOf(1, 2, 3, 4)
        val b = byteArrayOf(9, 8)
        ZkCrypto.wipe(a, null, b)
        assertArrayEquals(ByteArray(4), a)
        assertArrayEquals(ByteArray(2), b)
        ZkCrypto.wipe(null) // 全 null 不抛异常

        val defaultKind = ZkCryptoException("no detail")
        assertEquals(ZkCryptoException.Kind.INVALID, defaultKind.kind)
        assertEquals(
            ZkCryptoException.Kind.WRONG_KEY,
            ZkCryptoException("wrong key", ZkCryptoException.Kind.WRONG_KEY).kind,
        )
    }

    // ---------------------------------------------------------------------------------------------
    // 6. P-256 公钥与 QR 封装
    // ---------------------------------------------------------------------------------------------

    @Test
    fun p256PublicKey_encodingRoundTripsAndRejectsInvalidPoints() {
        val pair = ZkCrypto.newEphemeralP256()
        assertTrue(pair.public is ECPublicKey)
        assertTrue(pair.private is ECPrivateKey)
        val publicKey = pair.public as ECPublicKey
        val raw = ZkCrypto.p256PublicKeyUncompressed(publicKey)
        assertEquals(65, raw.size)
        assertEquals(0x04, raw[0].toInt() and 0xff)
        val decoded = ZkCrypto.decodeP256PublicKey(raw)
        assertArrayEquals(raw, ZkCrypto.p256PublicKeyUncompressed(decoded))

        val other = ZkCrypto.newEphemeralP256()
        assertFalse(raw.contentEquals(ZkCrypto.p256PublicKeyUncompressed(other.public as ECPublicKey)))

        val fixedWeb = hexToBytes(FIXED_QR_WEB_PUBLIC_HEX)
        assertEquals(FIXED_QR_WEB_PUBLIC_HEX, bytesToHex(ZkCrypto.p256PublicKeyUncompressed(ZkCrypto.decodeP256PublicKey(fixedWeb))))
        val fixedAndroid = hexToBytes(FIXED_QR_ANDROID_PUBLIC_HEX)
        assertEquals(FIXED_QR_ANDROID_PUBLIC_HEX, bytesToHex(ZkCrypto.p256PublicKeyUncompressed(ZkCrypto.decodeP256PublicKey(fixedAndroid))))

        val compressed = byteArrayOf(0x02) + raw.copyOfRange(1, 33)
        val badPoints = listOf(
            ByteArray(0),
            raw.copyOf(64),
            raw.copyOf(63),
            ByteArray(66).also { raw.copyInto(it) },
            byteArrayOf(0x00) + raw.copyOfRange(1, raw.size),
            byteArrayOf(0x02) + raw.copyOfRange(1, raw.size),
            byteArrayOf(0x03) + raw.copyOfRange(1, raw.size),
            byteArrayOf(0x05) + raw.copyOfRange(1, raw.size),
            compressed,
            ByteArray(65).also { it[0] = 0x04 },
            ByteArray(65).also { it[0] = 0x04; it[64] = 0x01 }, // (0,1) 不在 P-256 上
            ByteArray(65).also { it[0] = 0x04; it[32] = 0x01; it[64] = 0x01 }, // (1,1) 不在 P-256 上
            ByteArray(65).also { it[0] = 0x04; for (i in 1..32) it[i] = 0xff.toByte() }, // x >= p
        )
        for (bad in badPoints) {
            assertZk(ZkCryptoException.Kind.INVALID) { ZkCrypto.decodeP256PublicKey(bad) }
        }
    }

    /**
     * 固定 QR 向量：两侧私钥标量由测试写死，Python cryptography 独立计算未压缩公钥、ECDH 共享秘密、
     * HKDF wrapKey、AES-256-GCM 密文与规范信封。这里用 Kotlin/JCA 重算并逐字符比对。
     *
     * web d     = 11*32, Android 临时 d = 22*32（仅测试占位）
     * Z         = ccfc261f58193c98ca4ad4a53bbac6f0ee29bc4d48438090446908622ca79af6
     * wrapKey   = 1ef9f01897c57af43ee542882aa25dc787eb22e4c2d123a8eab9224dbc88ca7d
     * qrToken   = "qr-zk-vector-token-001"; IV = d0d1...db
     */
    @Test
    fun qrSealedKey_fixedVectorMatchesReferenceAndWebSideCanOpenIt() {
        val vaultKey = hexToBytes(FIXED_VAULT_KEY_HEX)
        val webPrivate = privateKeyFromScalar(FIXED_QR_WEB_PRIVATE_SCALAR_HEX)
        val webPublicBytes = hexToBytes(FIXED_QR_WEB_PUBLIC_HEX)
        val webPublic = ZkCrypto.decodeP256PublicKey(webPublicBytes)
        assertArrayEquals(webPublicBytes, ZkCrypto.p256PublicKeyUncompressed(webPublic))

        val androidPrivate = privateKeyFromScalar(FIXED_QR_ANDROID_PRIVATE_SCALAR_HEX)
        val androidPublic = ZkCrypto.decodeP256PublicKey(hexToBytes(FIXED_QR_ANDROID_PUBLIC_HEX))
        assertArrayEquals(hexToBytes(FIXED_QR_ANDROID_PUBLIC_HEX), ZkCrypto.p256PublicKeyUncompressed(androidPublic))
        val androidEphemeral = KeyPair(androidPublic, androidPrivate)

        val sealed = ZkCrypto.encryptQrVaultKey(
            vaultKey = vaultKey,
            qrToken = FIXED_QR_TOKEN,
            webPublicKey = webPublicBytes,
            ephemeral = androidEphemeral,
            iv = hexToBytes(FIXED_QR_IV_HEX),
        )
        assertEquals(FIXED_QR_SEALED_JSON, sealed)

        // 两个方向：直接解封参考 JSON 常量，以及解封本次重算结果。
        assertArrayEquals(vaultKey, ZkCrypto.openQrSealedKey(FIXED_QR_SEALED_JSON, webPrivate, FIXED_QR_TOKEN))
        assertArrayEquals(vaultKey, ZkCrypto.openQrSealedKey(sealed, webPrivate, FIXED_QR_TOKEN))
        // 采用前必须通过密钥包 keyCheck 校验（防止空库/恶意二维码注入任意 32 字节）。
        val bundle = ZkCrypto.parseKeyBundle(FIXED_BUNDLE_JSON)
        assertTrue(ZkCrypto.verifyVaultKeyCheck(bundle, vaultKey))
        assertArrayEquals(vaultKey, ZkCrypto.openQrSealedKeyChecked(FIXED_QR_SEALED_JSON, webPrivate, FIXED_QR_TOKEN, bundle))
        assertArrayEquals(vaultKey, ZkCrypto.openQrSealedKeyChecked(sealed, webPrivate, FIXED_QR_TOKEN, bundle))

        val obj = Json.parseToJsonElement(sealed).jsonObject
        assertEquals(listOf("v", "epk", "iv", "ciphertext"), obj.keys.toList())
        assertEquals(1, obj.getValue("v").jsonPrimitive.int)
        assertEquals(FIXED_QR_ANDROID_PUBLIC_B64, obj.getValue("epk").jsonPrimitive.content)
        assertEquals(ZkBase64Url.encode(hexToBytes(FIXED_QR_IV_HEX)), obj.getValue("iv").jsonPrimitive.content)
        assertEquals(48, ZkBase64Url.decode(obj.getValue("ciphertext").jsonPrimitive.content).size)
        assertFalse(sealed.any { it.isWhitespace() })
    }

    @Test
    fun qrSealedKeyCheckedRejectsAnyInjected32ByteKeyThatFailsKeyCheck() {
        val realVaultKey = hexToBytes(FIXED_VAULT_KEY_HEX)
        val injected = ZkCrypto.randomBytes(32)
        val web = ZkCrypto.newEphemeralP256()
        val webPublicRaw = ZkCrypto.p256PublicKeyUncompressed(web.public as ECPublicKey)
        // 攻击者/空库场景：QR 可以被正常解封成任意 32 字节，但它不是该保险箱的 VaultKey。
        val sealedInjected = ZkCrypto.encryptQrVaultKey(injected, FIXED_QR_TOKEN, webPublicRaw)
        assertArrayEquals(injected, ZkCrypto.openQrSealedKey(sealedInjected, web.private, FIXED_QR_TOKEN))
        val bundle = ZkCrypto.parseKeyBundle(FIXED_BUNDLE_JSON)
        assertFalse(ZkCrypto.verifyVaultKeyCheck(bundle, injected))
        assertZk(ZkCryptoException.Kind.WRONG_KEY) {
            ZkCrypto.openQrSealedKeyChecked(sealedInjected, web.private, FIXED_QR_TOKEN, bundle)
        }
        // 用被篡改的 keyCheck 也无法放行真实 VaultKey 的封装。
        val badCheck = ByteArray(32) { 0x7f }
        val badBundle = bundle.copy(keyCheck = ZkBase64Url.encode(badCheck))
        assertZk(ZkCryptoException.Kind.WRONG_KEY) {
            ZkCrypto.openQrSealedKeyChecked(sealedInjected, web.private, FIXED_QR_TOKEN, badBundle)
        }
        assertTrue(ZkCrypto.verifyVaultKeyCheck(bundle, realVaultKey))
    }

    @Test
    fun qrSealedKey_generatedKeysRoundTripAndUseExactCompactFieldOrder() {
        val vaultKey = ZkCrypto.randomBytes(32)
        val web = ZkCrypto.newEphemeralP256()
        val webPublicRaw = ZkCrypto.p256PublicKeyUncompressed(web.public as ECPublicKey)
        val android = ZkCrypto.newEphemeralP256()
        val token = "qr-token-任务-001"

        val sealed = ZkCrypto.encryptQrVaultKey(vaultKey, token, webPublicRaw, android)
        assertTrue(sealed.startsWith("{\"v\":1,\"epk\":\""))
        assertTrue(sealed.endsWith("\"}"))
        assertFalse(sealed.any { it.isWhitespace() })
        val obj = Json.parseToJsonElement(sealed).jsonObject
        assertEquals(listOf("v", "epk", "iv", "ciphertext"), obj.keys.toList())
        assertEquals(1, obj.getValue("v").jsonPrimitive.int)
        val epk = ZkBase64Url.decode(obj.getValue("epk").jsonPrimitive.content)
        assertEquals(65, epk.size)
        assertEquals(0x04, epk[0].toInt() and 0xff)
        assertArrayEquals(ZkCrypto.p256PublicKeyUncompressed(android.public as ECPublicKey), epk)
        assertEquals(12, ZkBase64Url.decode(obj.getValue("iv").jsonPrimitive.content).size)
        assertEquals(48, ZkBase64Url.decode(obj.getValue("ciphertext").jsonPrimitive.content).size)
        assertArrayEquals(vaultKey, ZkCrypto.openQrSealedKey(sealed, web.private, token))

        // 同一临时密钥再次封装：随机 IV 必须不同，epk 不变，二者都可解封。
        val sealedAgain = ZkCrypto.encryptQrVaultKey(vaultKey, token, webPublicRaw, android)
        assertNotEquals(sealed, sealedAgain)
        val objAgain = Json.parseToJsonElement(sealedAgain).jsonObject
        assertNotEquals(
            obj.getValue("iv").jsonPrimitive.content,
            objAgain.getValue("iv").jsonPrimitive.content,
        )
        assertEquals(
            obj.getValue("epk").jsonPrimitive.content,
            objAgain.getValue("epk").jsonPrimitive.content,
        )
        assertArrayEquals(vaultKey, ZkCrypto.openQrSealedKey(sealedAgain, web.private, token))

        // 默认 ephemeral 与默认 IV 的公开签名同样可用，且默认临时密钥每次不同。
        val sealedDefault = ZkCrypto.encryptQrVaultKey(vaultKey, token, webPublicRaw)
        assertArrayEquals(vaultKey, ZkCrypto.openQrSealedKey(sealedDefault, web.private, token))
        assertNotEquals(
            obj.getValue("epk").jsonPrimitive.content,
            Json.parseToJsonElement(sealedDefault).jsonObject.getValue("epk").jsonPrimitive.content,
        )
    }

    @Test
    fun qrSealedKey_rejectsWrongTokenWrongKeyAndTamperedCiphertext() {
        val vaultKey = hexToBytes(FIXED_VAULT_KEY_HEX)
        val webPrivate = privateKeyFromScalar(FIXED_QR_WEB_PRIVATE_SCALAR_HEX)
        val obj = Json.parseToJsonElement(FIXED_QR_SEALED_JSON).jsonObject
        val epk = obj.getValue("epk").jsonPrimitive.content
        val iv = obj.getValue("iv").jsonPrimitive.content
        val ct = obj.getValue("ciphertext").jsonPrimitive.content

        // qr_token 进入 AAD：换 token 后 GCM 认证失败。
        assertZk(ZkCryptoException.Kind.WRONG_KEY) {
            ZkCrypto.openQrSealedKey(FIXED_QR_SEALED_JSON, webPrivate, "wrong-qr-token")
        }
        assertZk(ZkCryptoException.Kind.WRONG_KEY) {
            ZkCrypto.openQrSealedKey(FIXED_QR_SEALED_JSON, webPrivate, "$FIXED_QR_TOKEN ")
        }
        // 另一把合法 P-256 私钥（标量 33*32）无法解出。
        val wrongPrivate = privateKeyFromScalar("33".repeat(32))
        assertZk(ZkCryptoException.Kind.WRONG_KEY) {
            ZkCrypto.openQrSealedKey(FIXED_QR_SEALED_JSON, wrongPrivate, FIXED_QR_TOKEN)
        }

        // 篡改密文/标签的任意位 → GCM 失败。
        val ciphertext = ZkBase64Url.decode(ct)
        assertEquals(48, ciphertext.size)
        for (index in listOf(0, 15, 16, 31, 32, ciphertext.size - 1)) {
            val tampered = ciphertext.copyOf()
            tampered[index] = (tampered[index].toInt() xor 0x01).toByte()
            val json = qrJson(1, epk, iv, ZkBase64Url.encode(tampered))
            assertZk(ZkCryptoException.Kind.WRONG_KEY) {
                ZkCrypto.openQrSealedKey(json, webPrivate, FIXED_QR_TOKEN)
            }
        }
        // 篡改 IV → GCM 失败。
        val tamperedIv = ZkBase64Url.decode(iv)
        tamperedIv[0] = (tamperedIv[0].toInt() xor 0x01).toByte()
        assertZk(ZkCryptoException.Kind.WRONG_KEY) {
            ZkCrypto.openQrSealedKey(qrJson(1, epk, ZkBase64Url.encode(tamperedIv), ct), webPrivate, FIXED_QR_TOKEN)
        }

        // 用另一把合法 Web 公钥封装：原 Web 私钥解封失败，对应 Web 私钥可解出。
        val otherWeb = ZkCrypto.newEphemeralP256()
        val otherWebPublic = ZkCrypto.p256PublicKeyUncompressed(otherWeb.public as ECPublicKey)
        val android = KeyPair(
            ZkCrypto.decodeP256PublicKey(hexToBytes(FIXED_QR_ANDROID_PUBLIC_HEX)),
            privateKeyFromScalar(FIXED_QR_ANDROID_PRIVATE_SCALAR_HEX),
        )
        val sealedForOther = ZkCrypto.encryptQrVaultKey(
            vaultKey,
            FIXED_QR_TOKEN,
            otherWebPublic,
            android,
            ZkCrypto.randomBytes(12),
        )
        assertZk(ZkCryptoException.Kind.WRONG_KEY) {
            ZkCrypto.openQrSealedKey(sealedForOther, webPrivate, FIXED_QR_TOKEN)
        }
        assertArrayEquals(vaultKey, ZkCrypto.openQrSealedKey(sealedForOther, otherWeb.private, FIXED_QR_TOKEN))
    }

    @Test
    fun qrSealedKey_rejectsMalformedEnvelopeFieldsAsInvalid() {
        val webPrivate = privateKeyFromScalar(FIXED_QR_WEB_PRIVATE_SCALAR_HEX)
        val obj = Json.parseToJsonElement(FIXED_QR_SEALED_JSON).jsonObject
        val epk = obj.getValue("epk").jsonPrimitive.content
        val iv = obj.getValue("iv").jsonPrimitive.content
        val ct = obj.getValue("ciphertext").jsonPrimitive.content
        val epkBytes = ZkBase64Url.decode(epk)
        assertEquals(65, epkBytes.size)

        val compressedPoint = byteArrayOf(0x02) + epkBytes.copyOfRange(1, 33)
        val offCurvePoint = ByteArray(65).also { it[0] = 0x04 }
        val wrongPrefix = byteArrayOf(0x05) + epkBytes.copyOfRange(1, 65)

        val malformed = listOf(
            "",
            "null",
            "[]",
            "{}",
            "not-json",
            FIXED_QR_SEALED_JSON.dropLast(1),
            FIXED_QR_SEALED_JSON + " trailing",
            qrJson(2, epk, iv, ct),
            qrJson(0, epk, iv, ct),
            qrJson(-1, epk, iv, ct),
            qrJson(1, ZkBase64Url.encode(ByteArray(64)), iv, ct),
            qrJson(1, ZkBase64Url.encode(ByteArray(66)), iv, ct),
            qrJson(1, ZkBase64Url.encode(compressedPoint), iv, ct),
            qrJson(1, ZkBase64Url.encode(offCurvePoint), iv, ct),
            qrJson(1, ZkBase64Url.encode(wrongPrefix), iv, ct),
            qrJson(1, "$epk=", iv, ct),
            qrJson(1, epk + "A", iv, ct),
            qrJson(1, "!!!", iv, ct),
            qrJson(1, epk, "", ct),
            qrJson(1, epk, ZkBase64Url.encode(ByteArray(11)), ct),
            qrJson(1, epk, ZkBase64Url.encode(ByteArray(13)), ct),
            qrJson(1, epk, "$iv=", ct),
            qrJson(1, epk, iv, ""),
            qrJson(1, epk, iv, ZkBase64Url.encode(ByteArray(47))),
            qrJson(1, epk, iv, ZkBase64Url.encode(ByteArray(49))),
            qrJson(1, epk, iv, "$ct="),
            qrJson(1, epk, iv, ct + "A"),
            """{"v":"1","epk":"$epk","iv":"$iv","ciphertext":"$ct"}""",
            """{"v":1.0,"epk":"$epk","iv":"$iv","ciphertext":"$ct"}""",
            """{"v":true,"epk":"$epk","iv":"$iv","ciphertext":"$ct"}""",
            """{"v":1,"epk":123,"iv":"$iv","ciphertext":"$ct"}""",
            """{"v":1,"epk":"$epk","iv":"$iv"}""",
            """{"epk":"$epk","iv":"$iv","ciphertext":"$ct"}""",
        )
        for ((index, raw) in malformed.withIndex()) {
            try {
                assertZk(ZkCryptoException.Kind.INVALID) {
                    ZkCrypto.openQrSealedKey(raw, webPrivate, FIXED_QR_TOKEN)
                }
            } catch (e: AssertionError) {
                throw AssertionError("malformed zk_sealed_key case #$index unexpectedly accepted: $raw", e)
            }
        }
    }

    @Test
    fun qrEncrypt_rejectsInvalidVaultKeyIvAndWebPublicKeyAsInvalid() {
        val vaultKey = hexToBytes(FIXED_VAULT_KEY_HEX)
        val web = ZkCrypto.newEphemeralP256()
        val webPublic = ZkCrypto.p256PublicKeyUncompressed(web.public as ECPublicKey)
        val android = ZkCrypto.newEphemeralP256()
        val iv = ByteArray(12) { it.toByte() }

        for (badSize in listOf(0, 1, 16, 31, 33, 48, 64)) {
            assertZk(ZkCryptoException.Kind.INVALID) {
                ZkCrypto.encryptQrVaultKey(ByteArray(badSize), FIXED_QR_TOKEN, webPublic, android, iv)
            }
        }
        for (badSize in listOf(0, 1, 11, 13, 16)) {
            assertZk(ZkCryptoException.Kind.INVALID) {
                ZkCrypto.encryptQrVaultKey(vaultKey, FIXED_QR_TOKEN, webPublic, android, ByteArray(badSize))
            }
        }

        val badWebPublicKeys = listOf(
            ByteArray(0),
            ByteArray(64),
            ByteArray(66),
            webPublic.copyOf(64),
            webPublic.copyOf(63),
            webPublic + byteArrayOf(0),
            byteArrayOf(0x02) + webPublic.copyOfRange(1, 33),
            byteArrayOf(0x03) + webPublic.copyOfRange(1, 65),
            byteArrayOf(0x04) + ByteArray(32) + ByteArray(32),
            byteArrayOf(0x05) + webPublic.copyOfRange(1, 65),
        )
        for (badPublic in badWebPublicKeys) {
            assertZk(ZkCryptoException.Kind.INVALID) {
                ZkCrypto.encryptQrVaultKey(vaultKey, FIXED_QR_TOKEN, badPublic, android, iv)
            }
        }

        // 非 P-256 私钥（P-384）不能作为临时私钥，也不能用于解封 P-256 信封。
        val generator = KeyPairGenerator.getInstance("EC")
        generator.initialize(ECGenParameterSpec("secp384r1"))
        val p384 = generator.generateKeyPair()
        assertZk(ZkCryptoException.Kind.INVALID) {
            ZkCrypto.encryptQrVaultKey(vaultKey, FIXED_QR_TOKEN, webPublic, p384, iv)
        }
        assertZk(ZkCryptoException.Kind.INVALID) {
            ZkCrypto.openQrSealedKey(FIXED_QR_SEALED_JSON, p384.private, FIXED_QR_TOKEN)
        }
    }

    // ---------------------------------------------------------------------------------------------
    // helpers
    // ---------------------------------------------------------------------------------------------

    private fun assertZk(kind: ZkCryptoException.Kind, block: () -> Unit): ZkCryptoException {
        val error = assertThrows(ZkCryptoException::class.java) { block() }
        assertEquals("unexpected ZkCryptoException kind (message=${error.message})", kind, error.kind)
        return error
    }

    private fun p256Params(): ECParameterSpec {
        val parameters = AlgorithmParameters.getInstance("EC")
        parameters.init(ECGenParameterSpec("secp256r1"))
        return parameters.getParameterSpec(ECParameterSpec::class.java)
    }

    private fun privateKeyFromScalar(scalarHex: String): ECPrivateKey {
        val factory = KeyFactory.getInstance("EC")
        return factory.generatePrivate(ECPrivateKeySpec(BigInteger(scalarHex, 16), p256Params())) as ECPrivateKey
    }

    private fun qrJson(v: Int, epk: String, iv: String, ciphertext: String): String =
        "{\"v\":$v,\"epk\":\"$epk\",\"iv\":\"$iv\",\"ciphertext\":\"$ciphertext\"}"

    private fun hexToBytes(hex: String): ByteArray {
        require(hex.length % 2 == 0) { "hex length must be even" }
        return ByteArray(hex.length / 2) { i ->
            val high = Character.digit(hex[i * 2], 16)
            val low = Character.digit(hex[i * 2 + 1], 16)
            require(high >= 0 && low >= 0) { "invalid hex" }
            ((high shl 4) or low).toByte()
        }
    }

    private fun bytesToHex(bytes: ByteArray): String =
        bytes.joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }

    private fun sha256Hex(bytes: ByteArray): String =
        bytesToHex(java.security.MessageDigest.getInstance("SHA-256").digest(bytes))

    companion object {
        // ---- docs/ZK_TEST_VECTORS.json v1 共享密钥包向量（Web/Worker/Android 互操作）----
        private const val FIXED_USER_KEY = "Correct-Horse-Battery-账号保险箱-Staple-2026"
        private const val FIXED_SALT_HEX = "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"
        private const val FIXED_VAULT_KEY_HEX = "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
        private const val FIXED_WRAP_IV_HEX = "303132333435363738393a3b"
        private const val FIXED_VERIFIER_B64 = "yYU1RlA2zJEDJxrUSkSR7xbPX3OOLenCXzLxeTl6NPc"
        private const val FIXED_KEY_CHECK_B64 = "9XksJtHy5p3hsDGKh3G9PPj4uu7cNpfwmu3BJ2abdz8"
        private const val FIXED_KEY_CHECK_HEX = "f5792c26d1f2e69de1b0318a8771bd3cf8f8baeedc3697f09aedc127669b773f"
        private const val FIXED_WRAP_CIPHERTEXT_B64 = "W2FFpJutkZj5G4o3J1547iDX2jdQk-_LoPzP_PM0yd9zcmu_c6M7Vl7vCTtR-33G"
        private const val FIXED_BUNDLE_JSON =
            """{"version":3,"kdf":{"name":"PBKDF2-HMAC-SHA256","iterations":600000,"salt":"EBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8"},"keyWrap":{"alg":"AES-256-GCM","iv":"MDEyMzQ1Njc4OTo7","ciphertext":"W2FFpJutkZj5G4o3J1547iDX2jdQk-_LoPzP_PM0yd9zcmu_c6M7Vl7vCTtR-33G"},"verifier":"yYU1RlA2zJEDJxrUSkSR7xbPX3OOLenCXzLxeTl6NPc","keyCheck":"9XksJtHy5p3hsDGKh3G9PPj4uu7cNpfwmu3BJ2abdz8"}"""

        // ---- docs/ZK_TEST_VECTORS.json v1 共享账号记录向量（含中文、转义引号、反斜杠）----
        private const val FIXED_RECORD_ID = "11111111-1111-4111-8111-111111111111"
        private const val FIXED_RECORD_PLAIN =
            """{"account":"示例账号","email":"demo@example.com","password":"P@ssw0rd-示例-\"quoted\"\\slash","totp_secret":"JBSWY3DPEHPK3PXP","totp_algorithm":"SHA1","totp_digits":6,"totp_period":30,"tags":["工作","个人"],"created_at":1767225600000,"updated_at":1767225660000}"""
        private const val FIXED_RECORD_PLAIN_SHA256 =
            "f6a6610f14cd425a9b621a3dad75d9b27641b9a839d8324979f1aae491c175d0"
        private const val FIXED_RECORD_IV_HEX = "505152535455565758595a5b"
        private const val FIXED_RECORD_B64 =
            "v3.UFFSU1RVVldYWVpb.yaf3JkQWdIgaeTEJaDpqe_j__HOawmefgOdtNLj_70UNSxLSJGcWsklbuBt4cnHMp6609ZlscAXC5oMJT1VLg6W2hasQajBKAY9FFnUoRPIawYz7oF_8evkmYlLyP2JmQcjv4C3FQoO8xEJB3UNaJEV6caZmotdxjSm7zxCuOYP2c1cO_vUpKwaoS49w6V9Ii8R6tTK7PjLbV2Kc2XHdS1EgHJhY2ayA75KEr-wq_K3JDLYLKbI4w5NyOkktQgS7-ZPdOo5CdA-lZ_QDONr6gIAKleG5GwUGwEM8HgM9tsCRybO_Ot6VCk2wruDkTUCTCOwlwPRz5nlTIwmrTzP0Ir5F32yEHHa9P2ifgaKGlMTGOPtyAzS9LQ2cT_fSBKY"

        // ---- docs/ZK_TEST_VECTORS.json v1 共享标签密文向量 ----
        private const val FIXED_TAGS_PLAIN = """{"tags":["工作","个人"]}"""
        private const val FIXED_TAGS_PLAIN_SHA256 =
            "d24869f10f9fab90b20557161cc3a3d3d4eaa609852ddc2b95bebe5260c401d2"
        private const val FIXED_TAGS_IV_HEX = "707172737475767778797a7b"
        private const val FIXED_TAGS_B64 =
            "v3.cHFyc3R1dnd4eXp7.UyJ5WLw4NoRARKFlp3Tr-8BMQB39zaR8HlSUIuUwpg-6iV1W88IbCBEWR7s"

        // ---- 空明文（共享 VaultKey 与记录 AAD；IV c0..cb）----
        private const val FIXED_EMPTY_IV_HEX = "c0c1c2c3c4c5c6c7c8c9cacb"
        private const val FIXED_EMPTY_B64 = "v3.wMHCw8TFxsfIycrL.-lVaofZwyExor_oLSaBXIA"

        // ---- 固定 QR 封装向量（Python cryptography 51.0.1 独立生成；仅测试占位标量）----
        private val FIXED_QR_WEB_PRIVATE_SCALAR_HEX = "11".repeat(32)
        private val FIXED_QR_ANDROID_PRIVATE_SCALAR_HEX = "22".repeat(32)
        private const val FIXED_QR_WEB_PUBLIC_HEX =
            "040217e617f0b6443928278f96999e69a23a4f2c152bdf6d6cdf66e5b80282d4ed194a7debcb97712d2dda3ca85aa8765a56f45fc758599652f2897c65306e5794"
        private const val FIXED_QR_ANDROID_PUBLIC_HEX =
            "04d65a93977caa3d1b081852ff57a79e465f1660577304baead505dd3a48589cf350185e895372df6221ea3a137557e473fddb6755f05bd507c3c533fce9c91285"
        private const val FIXED_QR_ANDROID_PUBLIC_B64 =
            "BNZak5d8qj0bCBhS_1ennkZfFmBXcwS66tUF3TpIWJzzUBheiVNy32Ih6joTdVfkc_3bZ1XwW9UHw8Uz_OnJEoU"
        private const val FIXED_QR_TOKEN = "qr-zk-vector-token-001"
        private const val FIXED_QR_IV_HEX = "d0d1d2d3d4d5d6d7d8d9dadb"
        private const val FIXED_QR_SEALED_JSON =
            """{"v":1,"epk":"BNZak5d8qj0bCBhS_1ennkZfFmBXcwS66tUF3TpIWJzzUBheiVNy32Ih6joTdVfkc_3bZ1XwW9UHw8Uz_OnJEoU","iv":"0NHS09TV1tfY2drb","ciphertext":"bp4zgKRAEs9jziB4DdMfEcOoe1vtLxWodAJ0vWUOo6J_xUQCNaSe_7qKfS1jtVPx"}"""
    }
}
