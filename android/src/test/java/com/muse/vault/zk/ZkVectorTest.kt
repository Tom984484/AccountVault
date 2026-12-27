package com.muse.vault.zk

import com.muse.vault.core.zk.ZkBackupCodec
import com.muse.vault.core.zk.ZkBackupPayload
import com.muse.vault.core.zk.ZkBackupRecord
import com.muse.vault.core.zk.ZkBase64Url
import com.muse.vault.core.zk.ZkCodec
import com.muse.vault.core.zk.ZkCrypto
import com.muse.vault.core.zk.ZkCryptoException
import com.muse.vault.core.zk.ZkKdfParams
import com.muse.vault.core.zk.ZkKeyBundle
import com.muse.vault.core.zk.ZkKeyWrap
import com.muse.vault.core.zk.ZkRecordPlain
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File

/**
 * 跨端共享向量（docs/ZK_TEST_VECTORS.json，v1）逐字节互操作测试。
 * 任何字节不一致都视为协议实现错误，不得修改协议迁就客户端。
 */
class ZkVectorTest {
    private val vectors: JsonObject by lazy {
        val candidates = listOf(
            File("../docs/ZK_TEST_VECTORS.json"),
            File("docs/ZK_TEST_VECTORS.json"),
            File("../../docs/ZK_TEST_VECTORS.json"),
        )
        val file = candidates.firstOrNull { it.isFile }
            ?: error("找不到 docs/ZK_TEST_VECTORS.json（candidates=${candidates.map { it.absolutePath }}）")
        Json.parseToJsonElement(file.readText(Charsets.UTF_8)).jsonObject
    }

    private fun obj(name: String): JsonObject = vectors.getValue(name).jsonObject
    private fun str(o: JsonObject, key: String): String = o.getValue(key).jsonPrimitive.content

    private fun unhex(hex: String): ByteArray = ByteArray(hex.length / 2) { i -> hex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }

    private fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it.toInt() and 0xFF) }

    @Test
    fun kdfMatchesSharedVector() {
        val kdf = obj("kdf")
        val userKey = str(kdf, "userKey")
        val salt = unhex(str(kdf, "saltHex"))
        val iterations = str(kdf, "iterations").toInt()
        assertEquals(600000, iterations)
        assertEquals(str(kdf, "saltB64"), ZkBase64Url.encode(salt))
        assertEquals(str(kdf, "userKeyNfkc"), ZkCrypto.normalizeUserKey(userKey))

        val master = ZkCrypto.pbkdf2(userKey, salt, iterations)
        assertEquals(str(kdf, "masterHex"), hex(master))
        assertEquals(str(kdf, "kekHex"), hex(ZkCrypto.deriveKek(master, salt)))
        assertEquals(str(kdf, "authDerivedHex"), hex(ZkCrypto.deriveAuth(master, salt)))
        // NFKC 规范化后的用户密钥必须得到完全相同的 master。
        assertEquals(str(kdf, "masterHex"), hex(ZkCrypto.pbkdf2(str(kdf, "userKeyNfkc"), salt, iterations)))
    }

    @Test
    fun fixedBundleUnlocksToFixedVaultKey() {
        val kdf = obj("kdf")
        val bundleVec = obj("keyBundle")
        val canonical = str(bundleVec, "canonicalBundleJson")
        val bundle = ZkCrypto.parseKeyBundle(canonical)
        assertEquals(canonical, ZkCrypto.encodeKeyBundle(bundle))
        assertEquals(
            str(bundleVec, "keyWrapAad"),
            ZkCrypto.keyBundleAad(bundle.kdf.iterations, bundle.kdf.salt).toString(Charsets.UTF_8),
        )
        val vaultKey = ZkCrypto.unlockKeyBundle(bundle, str(kdf, "userKey"))
        assertEquals(str(bundleVec, "plaintextVaultKeyHex"), hex(vaultKey))

        // 用固定 salt / IV 重建密钥包，应逐字节得到共享向量（含 wrappedVaultKey / verifier / 规范 JSON）。
        val rebuilt = ZkCrypto.createKeyBundle(
            vaultKey = vaultKey,
            userKey = str(kdf, "userKey"),
            salt = unhex(str(kdf, "saltHex")),
            iterations = kdf.getValue("iterations").jsonPrimitive.content.toInt(),
            wrapIv = unhex(str(bundleVec, "keyWrapIvHex")),
        )
        assertEquals(str(bundleVec, "wrappedVaultKeyHex"), hex(ZkBase64Url.decode(rebuilt.keyWrap.ciphertext)))
        assertEquals(str(bundleVec, "verifier"), rebuilt.verifier)
        assertEquals(canonical, ZkCrypto.encodeKeyBundle(rebuilt))

        try {
            ZkCrypto.unlockKeyBundle(bundle, "wrong-user-key")
            fail("错误用户密钥必须失败")
        } catch (e: ZkCryptoException) {
            assertEquals(ZkCryptoException.Kind.WRONG_KEY, e.kind)
        }
    }

    @Test
    fun fixedRecordCiphertextDecryptsAndReencryptsByteForByte() {
        val vaultKey = unhex(str(obj("keyBundle"), "plaintextVaultKeyHex"))
        val rec = obj("record")
        val id = str(rec, "id")
        val aad = str(rec, "aad")
        assertEquals(aad, ZkCrypto.recordAad(id).toString(Charsets.UTF_8))
        val plaintextJson = str(rec, "plaintextJson")
        val iv = unhex(str(rec, "ivHex"))
        val ciphertext = str(rec, "ciphertext")

        val decrypted = ZkCrypto.decryptField(vaultKey, ZkCrypto.recordAad(id), ciphertext)
        assertEquals(plaintextJson, decrypted.toString(Charsets.UTF_8))

        val plain = ZkCodec.decodeRecordPlain(decrypted)
        assertEquals("示例账号", plain.account)
        assertEquals("demo@example.com", plain.email)
        assertEquals("P@ssw0rd-示例-\"quoted\"\\slash", plain.password)
        assertEquals("JBSWY3DPEHPK3PXP", plain.totpSecret)
        assertEquals("SHA1", plain.totpAlgorithm)
        assertEquals(6, plain.totpDigits)
        assertEquals(30, plain.totpPeriod)
        assertEquals(listOf("工作", "个人"), plain.tags)
        assertEquals(1767225600000L, plain.createdAt)
        assertEquals(1767225660000L, plain.updatedAt)

        // 固定 IV、原始 plaintextJson 字节加密必须得到完全相同的密文。
        assertEquals(ciphertext, ZkCrypto.encryptField(vaultKey, ZkCrypto.recordAad(id), plaintextJson.toByteArray(Charsets.UTF_8), iv))
        // 规范序列化（ZkRecordPlain）必须与向量 plaintextJson 字节一致，且固定 IV 加密同样等于向量密文。
        assertEquals(plaintextJson, ZkCodec.encodeRecordPlain(plain).toString(Charsets.UTF_8))
        assertEquals(ciphertext, ZkCodec.encryptRecord(vaultKey, id, plain, iv))
        // 换一个记录 ID（AAD 变化）必须解密失败。
        try {
            ZkCodec.decryptRecord(vaultKey, "22222222-2222-4222-8222-222222222222", ciphertext)
            fail("AAD 应绑定 recordId")
        } catch (e: ZkCryptoException) {
            assertEquals(ZkCryptoException.Kind.INTEGRITY, e.kind)
        }
    }

    @Test
    fun fixedTagsCiphertextDecryptsAndReencryptsByteForByte() {
        val vaultKey = unhex(str(obj("keyBundle"), "plaintextVaultKeyHex"))
        val tags = obj("tags")
        val iv = unhex(str(tags, "ivHex"))
        val ciphertext = str(tags, "ciphertext")
        val plaintextJson = str(tags, "plaintextJson")
        assertEquals(str(tags, "aad"), ZkCrypto.tagsAad.toString(Charsets.UTF_8))
        assertEquals(plaintextJson, ZkCrypto.decryptField(vaultKey, ZkCrypto.tagsAad, ciphertext).toString(Charsets.UTF_8))
        assertEquals(listOf("工作", "个人"), ZkCodec.decryptTags(vaultKey, ciphertext))
        assertEquals(ciphertext, ZkCrypto.encryptField(vaultKey, ZkCrypto.tagsAad, plaintextJson.toByteArray(Charsets.UTF_8), iv))
        assertEquals(ciphertext, ZkCodec.encryptTags(vaultKey, listOf("工作", "个人"), iv))
    }

    @Test
    fun fixedBackupEnvelopeDecryptsAndReencryptsByteForByte() {
        val backup = obj("backup")
        val password = str(backup, "password")
        val salt = unhex(str(backup, "saltHex"))
        val iv = unhex(str(backup, "ivHex"))
        val plaintextJson = str(backup, "plaintextJson")
        val envelopeJson = backup.getValue("envelope").toString()
        val createdAt = 1767225700000L
        assertEquals(str(backup, "saltBase64url"), ZkBase64Url.encode(salt))

        // 解密固定信封 → payload 必须与向量 plaintextJson 逐字节一致。
        val payload = ZkBackupCodec.open(password, envelopeJson)
        assertEquals(plaintextJson, ZkCrypto.json.encodeToString(ZkBackupPayload.serializer(), payload))
        assertEquals("accountvault-v3-backup-payload", payload.format)
        assertEquals(1, payload.version)
        assertEquals(createdAt, payload.exportedAt)
        assertEquals(listOf("工作", "个人"), payload.tags)
        assertEquals(1, payload.records.size)
        val rec = payload.records[0]
        assertEquals("示例账号", rec.account)
        assertEquals("demo@example.com", rec.email)
        assertEquals("P@ssw0rd-示例-\"quoted\"\\slash", rec.password)
        assertEquals("JBSWY3DPEHPK3PXP", rec.totpSecret)
        assertEquals(listOf("工作", "个人"), rec.tags)

        // 用固定 salt / IV 重新封装：密文与完整信封都应与向量一致（字段顺序/转义/数字格式一致）。
        val raw = ZkBackupCodec.sealRaw(password, plaintextJson.toByteArray(Charsets.UTF_8), createdAt, salt, iv)
        assertEquals(str(backup, "ciphertextBase64url"), ZkCrypto.json.parseToJsonElement(raw).jsonObject.getValue("cipher").jsonObject.getValue("ciphertext").jsonPrimitive.content)
        assertEquals(envelopeJson, raw)

        val record = rec.toPlain()
        val resealed = ZkBackupCodec.seal(password, createdAt, payload.tags, listOf(null to record), salt, iv)
        assertEquals(envelopeJson, resealed)

        // 错误备份口令/篡改密文必须失败，不得返回任何记录。
        try {
            ZkBackupCodec.open("wrong-backup-passphrase", envelopeJson)
            fail("错误备份口令必须失败")
        } catch (e: ZkCryptoException) {
            assertEquals(ZkCryptoException.Kind.WRONG_KEY, e.kind)
        }
        // 篡改信封版本：外层结构校验拒绝。
        val tamperedVersion = envelopeJson.replaceFirst("\"version\":1", "\"version\":2")
        assertFalse(tamperedVersion == envelopeJson)
        try {
            ZkBackupCodec.open(password, tamperedVersion)
            fail("不支持的备份版本必须被拒绝")
        } catch (e: ZkCryptoException) {
            assertEquals(ZkCryptoException.Kind.INVALID, e.kind)
        }
        // 篡改密文：GCM 认证失败，不得返回任何记录。
        val ct = ZkBase64Url.decode(str(backup, "ciphertextBase64url"))
        ct[ct.size - 1] = (ct[ct.size - 1].toInt() xor 0x01).toByte()
        val tamperedCipher = envelopeJson.replace(str(backup, "ciphertextBase64url"), ZkBase64Url.encode(ct))
        assertFalse(tamperedCipher == envelopeJson)
        try {
            ZkBackupCodec.open(password, tamperedCipher)
            fail("被篡改的备份密文必须失败")
        } catch (e: ZkCryptoException) {
            assertEquals(ZkCryptoException.Kind.WRONG_KEY, e.kind)
        }
    }

    @Test
    fun recordPlainRoundTripsThroughCodec() {
        val plain = ZkRecordPlain(
            account = "a\"b\\c\n示例", email = "demo@example.com", password = "p@ss", totpSecret = "JBSWY3DPEHPK3PXP",
            tags = listOf("工作", "个人"), createdAt = 1, updatedAt = 2,
        )
        val bytes = ZkCodec.encodeRecordPlain(plain)
        assertEquals(plain, ZkCodec.decodeRecordPlain(bytes))
        val key = ByteArray(32) { it.toByte() }
        val ct = ZkCodec.encryptRecord(key, "11111111-1111-4111-8111-111111111111", plain)
        assertTrue(ct.startsWith("v3."))
        assertEquals(plain, ZkCodec.decryptRecord(key, "11111111-1111-4111-8111-111111111111", ct))
        assertEquals(listOf("工作", "个人"), ZkCodec.decryptTags(key, ZkCodec.encryptTags(key, listOf("工作", "个人"))))
        // 序列化字段顺序与协议一致。
        val json = bytes.toString(Charsets.UTF_8)
        val order = listOf("account", "email", "password", "totp_secret", "totp_algorithm", "totp_digits", "totp_period", "tags", "created_at", "updated_at")
        var last = -1
        for (name in order) {
            val pos = json.indexOf("\"$name\"")
            assertTrue("缺少字段 $name", pos > last)
            last = pos
        }
    }
}
