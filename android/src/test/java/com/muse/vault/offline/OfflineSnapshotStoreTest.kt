package com.muse.vault.offline

import com.muse.vault.core.offline.OfflineRecord
import com.muse.vault.core.offline.OfflineSnapshot
import com.muse.vault.core.offline.OfflineSnapshotCodec
import com.muse.vault.core.offline.OfflineSnapshotStore
import com.muse.vault.core.offline.SnapshotCipher
import com.muse.vault.core.offline.SnapshotReadResult
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.io.RandomAccessFile
import java.nio.file.Files
import java.security.GeneralSecurityException
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * 离线快照纯 JVM 测试：只加载 OfflineSnapshotCodec 与 OfflineSnapshotStore，
 * 用测试专用软件 AES-256-GCM [AesGcmSnapshotCipher] 代替 AndroidKeystore。
 */
class OfflineSnapshotStoreTest {
    private lateinit var root: File

    @Before
    fun createRoot() {
        root = Files.createTempDirectory("accountvault-offline-snapshot-test-").toFile()
    }

    @After
    fun removeRoot() {
        root.deleteRecursively()
    }

    // ---------------------------------------------------------------- 编解码

    @Test
    fun codecRoundTripsSnapshotAndPreservesKeyBundleVerbatim() {
        val snapshot = sampleSnapshot()
        val encoded = OfflineSnapshotCodec.encode(snapshot)
        val text = String(encoded, Charsets.UTF_8)

        // 协议 JSON 配置生效，且默认字段被显式写出。
        val configuration = OfflineSnapshotCodec.json.configuration
        assertTrue(configuration.ignoreUnknownKeys)
        assertFalse(configuration.explicitNulls)
        assertTrue(configuration.encodeDefaults)
        assertFalse(configuration.isLenient)
        assertTrue(text.startsWith("{\"format\":\"accountvault-offline-v3\",\"version\":1,"))
        assertTrue(text.contains("\"createdAt\":0,\"updatedAt\":0"))

        val decoded = decodeOrFail(encoded)
        assertEquals(snapshot, decoded)
        assertEquals(snapshot.keyBundle, decoded.keyBundle)
        assertEquals(snapshot.keyBundle.toString(), decoded.keyBundle.toString())
        assertEquals(snapshot.tagsCiphertext, decoded.tagsCiphertext)
        assertEquals(snapshot.records, decoded.records)
        assertEquals(snapshot.cursor, decoded.cursor)
        // 再编码保持稳定，keyBundle 原样保留（含嵌套数组、null 和 Unicode）。
        assertEquals(text, String(OfflineSnapshotCodec.encode(decoded), Charsets.UTF_8))
    }

    @Test
    fun decodeRejectsInvalidUtf8() {
        val valid = OfflineSnapshotCodec.encode(sampleSnapshot())
        val marker = "https://vault.example.test".toByteArray(Charsets.UTF_8)
        val start = indexOfBytes(valid, marker)
        assertTrue("夹具中应能找到 baseUrl 标记", start >= 0)

        val invalidSequences = listOf(
            byteArrayOf(0xFF.toByte()),
            byteArrayOf(0xC3.toByte(), 0x28.toByte()),
            byteArrayOf(0xE2.toByte(), 0x82.toByte()),
            byteArrayOf(0xC0.toByte(), 0xAF.toByte()),
            byteArrayOf(0xED.toByte(), 0xA0.toByte(), 0x80.toByte()),
        )
        for (bad in invalidSequences) {
            val corrupted = valid.copyOfRange(0, start) + bad + valid.copyOfRange(start + marker.size, valid.size)
            assertNull("含非法 UTF-8 序列的输入必须拒绝", OfflineSnapshotCodec.decode(corrupted))
        }
        // 原始合法输入仍然可读，说明上面不是整体夹具损坏。
        assertNotNull(OfflineSnapshotCodec.decode(valid))
    }

    @Test
    fun decodeRejectsMalformedOrLenientJson() {
        val validText = String(OfflineSnapshotCodec.encode(sampleSnapshot()), Charsets.UTF_8)
        val unquotedString = validText.replace("\"https://vault.example.test\"", "https://vault.example.test")
        assertTrue(unquotedString != validText)

        val malformed = listOf(
            "",
            "   ",
            "null",
            "[]",
            "\"accountvault-offline-v3\"",
            "{}",
            "{not-json}",
            "{'format':'accountvault-offline-v3'}",
            "{format:\"accountvault-offline-v3\"}",
            "{\"format\":\"accountvault-offline-v3\",}",
            validText.dropLast(1),
            "$validText trailing",
            "$validText$validText",
            unquotedString,
        )
        for (text in malformed) {
            assertNull("应拒绝非法 JSON: ${text.take(80)}", OfflineSnapshotCodec.decode(text.toByteArray(Charsets.UTF_8)))
        }
        assertNotNull(OfflineSnapshotCodec.decode(validText.toByteArray(Charsets.UTF_8)))
    }

    @Test
    fun decodeRejectsMissingFields() {
        val base = validJson()
        val snapshotFields = listOf("format", "version", "baseUrl", "savedAt", "cursor", "keyBundle", "tagsCiphertext", "records")
        for (field in snapshotFields) {
            assertNull("缺少 $field 必须拒绝", OfflineSnapshotCodec.decode(base.without(field).asBytes()))
        }

        val records = base["records"] as JsonArray
        for (field in listOf("id", "version", "ciphertext")) {
            val changed = records.map { element ->
                val record = element as JsonObject
                if (record.string("id") == "rec-1") record.without(field) else record
            }
            val raw = JsonObject(base + ("records" to JsonArray(changed)))
            assertNull("记录缺少 $field 必须拒绝", OfflineSnapshotCodec.decode(raw.asBytes()))
        }

        // createdAt / updatedAt 声明了默认 0L，允许省略；其余必填键仍在。
        val minimalRecord = buildJsonObject {
            put("id", "rec-min")
            put("version", 1)
            put("ciphertext", "v3.bWluLWl2.bWluLWN0")
        }
        val minimal = JsonObject(base + ("records" to JsonArray(listOf<JsonElement>(minimalRecord))))
        val decoded = decodeOrFail(minimal.asBytes())
        assertEquals(1, decoded.records.size)
        assertEquals("rec-min", decoded.records.single().id)
        assertEquals(0L, decoded.records.single().createdAt)
        assertEquals(0L, decoded.records.single().updatedAt)
    }

    @Test
    fun decodeRejectsWrongFormatOrVersion() {
        val base = validJson()
        assertNull(OfflineSnapshotCodec.decode(base.with("format", JsonPrimitive("accountvault-offline-v2")).asBytes()))
        assertNull(OfflineSnapshotCodec.decode(base.with("format", JsonPrimitive("")).asBytes()))
        assertNull(OfflineSnapshotCodec.decode(base.with("version", JsonPrimitive(2)).asBytes()))
        assertNull(OfflineSnapshotCodec.decode(base.with("version", JsonPrimitive(0)).asBytes()))

        val snapshot = sampleSnapshot()
        assertNull(OfflineSnapshotCodec.decode(OfflineSnapshotCodec.encode(snapshot.copy(format = "other-format"))))
        assertNull(OfflineSnapshotCodec.decode(OfflineSnapshotCodec.encode(snapshot.copy(version = 2))))
        assertNotNull(OfflineSnapshotCodec.decode(base.asBytes()))
    }

    @Test
    fun decodeRejectsInvalidRecordFieldsAndOutOfRangeValues() {
        val base = validJson()
        fun withFirstRecord(change: (JsonObject) -> JsonObject): ByteArray {
            val records = base["records"] as JsonArray
            val changed: List<JsonElement> = records.mapIndexed { index, element ->
                if (index == 0) change(element as JsonObject) else element
            }
            return JsonObject(base + ("records" to JsonArray(changed))).asBytes()
        }

        // 记录 id 必须非空且不能纯空白。
        assertNull(OfflineSnapshotCodec.decode(withFirstRecord { it.with("id", JsonPrimitive("")) }))
        assertNull(OfflineSnapshotCodec.decode(withFirstRecord { it.with("id", JsonPrimitive("   ")) }))
        // 记录 version 必须 >= 1。
        assertNull(OfflineSnapshotCodec.decode(withFirstRecord { it.with("version", JsonPrimitive(0)) }))
        assertNull(OfflineSnapshotCodec.decode(withFirstRecord { it.with("version", JsonPrimitive(-3)) }))
        // ciphertext 必须以小写 "v3." 开头。
        for (bad in listOf("", "v3", "v2.abc.def", "V3.abc.def", " v3.abc.def", "abc.v3.def", "v3x.abc.def")) {
            assertNull(
                "ciphertext 非法时不应通过: $bad",
                OfflineSnapshotCodec.decode(withFirstRecord { it.with("ciphertext", JsonPrimitive(bad)) }),
            )
        }
        // keyBundle 必须是非空 JSON 对象。
        assertNull(OfflineSnapshotCodec.decode(base.with("keyBundle", JsonObject(emptyMap())).asBytes()))
        assertNull(OfflineSnapshotCodec.decode(base.with("keyBundle", JsonPrimitive("not-an-object")).asBytes()))
        assertNull(OfflineSnapshotCodec.decode(base.with("keyBundle", JsonNull).asBytes()))
        // cursor 必须是非负整数。
        assertNull(OfflineSnapshotCodec.decode(base.with("cursor", JsonPrimitive(-1)).asBytes()))
        assertNull(OfflineSnapshotCodec.decode(base.with("cursor", JsonPrimitive("42")).asBytes()))
        // 数字字段不接受带引号的字符串、null 或布尔值（kotlinx 默认会接收带引号数字，这里由原始 JSON 校验拒绝）。
        assertNull(OfflineSnapshotCodec.decode(base.with("version", JsonPrimitive("1")).asBytes()))
        assertNull(OfflineSnapshotCodec.decode(base.with("savedAt", JsonPrimitive("1765000000000")).asBytes()))
        assertNull(OfflineSnapshotCodec.decode(base.with("cursor", JsonNull).asBytes()))
        assertNull(OfflineSnapshotCodec.decode(base.with("cursor", JsonPrimitive(true)).asBytes()))
        assertNull(OfflineSnapshotCodec.decode(withFirstRecord { it.with("version", JsonPrimitive("3")) }))
        assertNull(OfflineSnapshotCodec.decode(withFirstRecord { it.with("createdAt", JsonPrimitive("1")) }))
        assertNull(OfflineSnapshotCodec.decode(withFirstRecord { it.with("createdAt", JsonNull) }))
        // records / savedAt 等字段类型错误同样只是解码失败。
        assertNull(OfflineSnapshotCodec.decode(base.with("records", JsonPrimitive("not-an-array")).asBytes()))
        assertNull(OfflineSnapshotCodec.decode(base.with("records", JsonArray(listOf<JsonElement>(JsonPrimitive("x")))).asBytes()))
        assertNull(OfflineSnapshotCodec.decode(base.with("savedAt", JsonPrimitive("yesterday")).asBytes()))
        assertNull(OfflineSnapshotCodec.decode(base.with("baseUrl", JsonNull).asBytes()))

        // 合法边界：cursor = 0、空 records、记录 version = 1 都应接受。
        val zeroCursor = decodeOrFail(base.with("cursor", JsonPrimitive(0)).asBytes())
        assertEquals(0L, zeroCursor.cursor)
        val emptyRecords = decodeOrFail(base.with("records", JsonArray(emptyList())).asBytes())
        assertTrue(emptyRecords.records.isEmpty())
        val versionOne = decodeOrFail(withFirstRecord { it.with("version", JsonPrimitive(1)) })
        assertEquals(1, versionOne.records.first().version)
    }

    @Test
    fun decodeIgnoresUnknownFieldsButKeepsKeyBundleEntries() {
        val base = validJson()
        val withTopLevelUnknown = base.with("futureTopLevel", buildJsonObject { put("anything", true) })
        val records = withTopLevelUnknown["records"] as JsonArray
        val changed: List<JsonElement> = records.map { element ->
            val record = element as JsonObject
            if (record.string("id") == "rec-1") record.with("futureRecordField", JsonPrimitive("ignored")) else record
        }
        val bytes = JsonObject(withTopLevelUnknown + ("records" to JsonArray(changed))).asBytes()
        val decoded = decodeOrFail(bytes)
        // 未知字段被忽略，但 keyBundle 是原始 JsonObject，其中任何附加条目都原样保留。
        assertEquals(sampleSnapshot(), decoded)
        assertEquals(sampleSnapshot().keyBundle, decoded.keyBundle)
    }

    // ---------------------------------------------------------------- 存储：写读往返

    @Test
    fun writeThenReadRoundTripsAndNeverWritesRecognizablePlaintext() {
        val store = OfflineSnapshotStore(File(root, "offline_vault"))
        val cipher = workingCipher()
        val snapshot = sampleSnapshot()
        val plaintext = OfflineSnapshotCodec.encode(snapshot)
        val plainTextForm = String(plaintext, Charsets.UTF_8)
        // 夹具保证“账号/密码”可识别标记确实位于快照明文中。
        assertTrue(plainTextForm.contains("alice@example.com"))
        assertTrue(plainTextForm.contains("S3cret!Marker"))

        assertFalse(store.exists())
        assertSame(SnapshotReadResult.Missing, store.readAndDecrypt(cipher))

        assertTrue(store.writeAtomic(cipher, plaintext))
        assertTrue(store.exists())
        assertTrue(store.file.isFile)
        assertEquals("vault_snapshot.v3", store.file.name)
        assertEquals(store.dir, store.file.parentFile)
        assertEquals(listOf(OfflineSnapshotStore.FILE_NAME), entryNames(store))
        assertTrue(tempFiles(store).isEmpty())

        // 磁盘上是自包含密文：不含任何可识别的账号/密码字符串或 JSON 字段名。
        val disk = store.file.readBytes()
        val diskAsLatin1 = String(disk, Charsets.ISO_8859_1)
        assertFalse(diskAsLatin1.contains("alice@example.com"))
        assertFalse(diskAsLatin1.contains("S3cret!Marker"))
        assertFalse(diskAsLatin1.contains("fixturePlaintextMarker"))
        assertFalse(diskAsLatin1.contains("keyBundle"))
        assertFalse(diskAsLatin1.contains("PBKDF2-HMAC-SHA256"))
        assertFalse(disk.contentEquals(plaintext))
        assertTrue(disk.size < plaintext.size + 64)

        val result = store.readAndDecrypt(cipher)
        assertTrue("期望 Ok，实际 $result", result is SnapshotReadResult.Ok)
        val loaded = (result as SnapshotReadResult.Ok).plaintext
        assertArrayEquals(plaintext, loaded)

        val decoded = decodeOrFail(loaded)
        assertEquals(snapshot, decoded)
        assertEquals(snapshot.keyBundle, decoded.keyBundle)
        assertEquals(snapshot.tagsCiphertext, decoded.tagsCiphertext)
        assertEquals(snapshot.records, decoded.records)
        assertEquals(snapshot.cursor, decoded.cursor)
        assertEquals(snapshot.savedAt, decoded.savedAt)
        assertEquals(snapshot.baseUrl, decoded.baseUrl)
        assertEquals(OfflineSnapshotCodec.FORMAT, decoded.format)
        assertEquals(OfflineSnapshotCodec.VERSION, decoded.version)

        // 密文随机 IV：同一明文再次写入会得到不同的磁盘字节，但仍可解回同一快照。
        assertTrue(store.writeAtomic(cipher, plaintext))
        assertFalse(disk.contentEquals(store.file.readBytes()))
        val second = store.readAndDecrypt(cipher)
        assertTrue(second is SnapshotReadResult.Ok)
        assertEquals(snapshot, decodeOrFail((second as SnapshotReadResult.Ok).plaintext))
        assertTrue(tempFiles(store).isEmpty())
        assertEquals(listOf(OfflineSnapshotStore.FILE_NAME), entryNames(store))
    }

    // ---------------------------------------------------------------- 存储：原子替换

    @Test
    fun atomicReplaceSwapsTheWholeTargetAndLeavesNoTempBehind() {
        val store = OfflineSnapshotStore(File(root, "offline_vault"))
        val cipher = workingCipher()
        val oldSnapshot = sampleSnapshot()
        val newSnapshot = sampleSnapshot().copy(
            savedAt = oldSnapshot.savedAt + 60_000L,
            cursor = oldSnapshot.cursor + 7L,
            records = oldSnapshot.records.take(1),
        )
        val oldPlain = OfflineSnapshotCodec.encode(oldSnapshot)
        val newPlain = OfflineSnapshotCodec.encode(newSnapshot)
        assertTrue(store.writeAtomic(cipher, oldPlain))
        val oldSealed = store.file.readBytes()
        assertEquals(oldSnapshot, decodeOrFail(okPlaintext(store.readAndDecrypt(cipher))))

        var probeCalls = 0
        val probe = object : SnapshotCipher {
            override fun encrypt(plaintext: ByteArray): ByteArray {
                probeCalls += 1
                // 新明文加密完成之前（也即任何临时文件创建之前），旧目标必须仍完整可读。
                assertTrue(store.exists())
                assertArrayEquals(oldSealed, store.file.readBytes())
                assertEquals(listOf(OfflineSnapshotStore.FILE_NAME), entryNames(store))
                return cipher.encrypt(plaintext)
            }

            override fun decrypt(sealed: ByteArray): ByteArray = cipher.decrypt(sealed)
        }

        assertTrue(store.writeAtomic(probe, newPlain))
        assertEquals(1, probeCalls)
        val newSealed = store.file.readBytes()
        assertFalse(oldSealed.contentEquals(newSealed))
        assertArrayEquals(newPlain, cipher.decrypt(newSealed))

        val result = store.readAndDecrypt(cipher)
        assertEquals(newSnapshot, decodeOrFail(okPlaintext(result)))
        assertTrue(tempFiles(store).isEmpty())
        assertEquals(listOf(OfflineSnapshotStore.FILE_NAME), entryNames(store))

        // 连续替换多次也不会堆积临时文件。
        repeat(3) { index ->
            val next = sampleSnapshot().copy(cursor = 100L + index)
            assertTrue(store.writeAtomic(cipher, OfflineSnapshotCodec.encode(next)))
            assertEquals(next, decodeOrFail(okPlaintext(store.readAndDecrypt(cipher))))
            assertEquals(listOf(OfflineSnapshotStore.FILE_NAME), entryNames(store))
        }
    }

    // ---------------------------------------------------------------- 存储：失败保护

    @Test
    fun failedEncryptionPreservesPreviousTargetAndLeavesNoTempFiles() {
        val store = OfflineSnapshotStore(File(root, "offline_vault"))
        val cipher = workingCipher()
        val oldPlain = OfflineSnapshotCodec.encode(sampleSnapshot())
        assertTrue(store.writeAtomic(cipher, oldPlain))
        val oldSealed = store.file.readBytes()

        var calls = 0
        val failing = object : SnapshotCipher {
            override fun encrypt(plaintext: ByteArray): ByteArray {
                calls += 1
                // 加密失败发生时旧目标仍必须原封不动。
                assertTrue(store.exists())
                assertArrayEquals(oldSealed, store.file.readBytes())
                throw IllegalStateException("模拟 Keystore 加密失败")
            }

            override fun decrypt(sealed: ByteArray): ByteArray = cipher.decrypt(sealed)
        }

        val newPlain = OfflineSnapshotCodec.encode(sampleSnapshot().copy(cursor = 9L))
        assertFalse(store.writeAtomic(failing, newPlain))
        assertEquals(1, calls)
        assertTrue(store.exists())
        assertArrayEquals(oldSealed, store.file.readBytes())
        assertTrue(tempFiles(store).isEmpty())
        assertEquals(listOf(OfflineSnapshotStore.FILE_NAME), entryNames(store))
        assertArrayEquals(oldPlain, okPlaintext(store.readAndDecrypt(cipher)))
    }

    @Test
    fun invalidSealedOutputIsRejectedAndPreviousTargetRemainsIntact() {
        val store = OfflineSnapshotStore(File(root, "offline_vault"))
        val cipher = workingCipher()
        val oldPlain = OfflineSnapshotCodec.encode(sampleSnapshot())
        assertTrue(store.writeAtomic(cipher, oldPlain))
        val oldSealed = store.file.readBytes()
        val newPlain = OfflineSnapshotCodec.encode(sampleSnapshot().copy(cursor = 1L))

        val outputs = listOf(
            ByteArray(0),
            ByteArray(OfflineSnapshotStore.MAX_SNAPSHOT_BYTES + 4096 + 1) { 0x5A },
        )
        for (output in outputs) {
            var calls = 0
            val badCipher = object : SnapshotCipher {
                override fun encrypt(plaintext: ByteArray): ByteArray {
                    calls += 1
                    return output
                }

                override fun decrypt(sealed: ByteArray): ByteArray = cipher.decrypt(sealed)
            }
            assertFalse(store.writeAtomic(badCipher, newPlain))
            assertEquals(1, calls)
            assertArrayEquals(oldSealed, store.file.readBytes())
            assertTrue(tempFiles(store).isEmpty())
            assertEquals(listOf(OfflineSnapshotStore.FILE_NAME), entryNames(store))
        }
        assertArrayEquals(oldPlain, okPlaintext(store.readAndDecrypt(cipher)))
    }

    @Test
    fun emptyAndOversizedPlaintextsAreRejectedWithoutTouchingTheStore() {
        val store = OfflineSnapshotStore(File(root, "offline_vault"))
        val cipher = workingCipher()
        val tooLarge = ByteArray(OfflineSnapshotStore.MAX_SNAPSHOT_BYTES + 1) { 0x41 }

        // 目标不存在时：拒绝且不留下任何文件或目录项。
        assertFalse(store.exists())
        assertSame(SnapshotReadResult.Missing, store.readAndDecrypt(cipher))
        assertEquals(0, store.cleanupTempFiles())
        assertFalse(store.writeAtomic(cipher, ByteArray(0)))
        assertFalse(store.writeAtomic(cipher, tooLarge))
        assertFalse(store.exists())
        assertFalse(store.file.exists())
        assertTrue(tempFiles(store).isEmpty())
        assertTrue(store.delete())

        // 旧目标存在时：被拒绝的写入不得改动旧密文。
        val oldPlain = "old-target-must-survive".toByteArray(Charsets.UTF_8)
        assertTrue(store.writeAtomic(cipher, oldPlain))
        val oldSealed = store.file.readBytes()
        assertFalse(store.writeAtomic(cipher, ByteArray(0)))
        assertFalse(store.writeAtomic(cipher, tooLarge))
        assertTrue(store.exists())
        assertArrayEquals(oldSealed, store.file.readBytes())
        assertTrue(tempFiles(store).isEmpty())
        assertEquals(listOf(OfflineSnapshotStore.FILE_NAME), entryNames(store))
        assertArrayEquals(oldPlain, okPlaintext(store.readAndDecrypt(cipher)))
    }

    @Test
    fun plaintextAtExactMaximumSizeIsAccepted() {
        val store = OfflineSnapshotStore(File(root, "offline_vault"))
        val cipher = workingCipher()
        val max = OfflineSnapshotStore.MAX_SNAPSHOT_BYTES
        assertEquals(OfflineSnapshotCodec.MAX_SNAPSHOT_BYTES, max)
        val plaintext = ByteArray(max) { (it * 31 + 7).toByte() }

        assertTrue(store.writeAtomic(cipher, plaintext))
        assertEquals((max + 12 + 16).toLong(), store.file.length())
        assertTrue(tempFiles(store).isEmpty())
        val result = store.readAndDecrypt(cipher)
        assertTrue("期望 Ok，实际 $result", result is SnapshotReadResult.Ok)
        assertArrayEquals(plaintext, (result as SnapshotReadResult.Ok).plaintext)
        assertTrue(store.delete())
        assertFalse(store.exists())
        assertSame(SnapshotReadResult.Missing, store.readAndDecrypt(cipher))
    }

    // ---------------------------------------------------------------- 存储：删除与临时文件清理

    @Test
    fun deleteRemovesTargetAndAllPrefixedTempFiles() {
        val store = OfflineSnapshotStore(File(root, "offline_vault"))
        val cipher = workingCipher()
        val plain = OfflineSnapshotCodec.encode(sampleSnapshot())
        assertTrue(store.writeAtomic(cipher, plain))

        val tempA = File(store.dir, OfflineSnapshotStore.TEMP_PREFIX + "leftover-a").apply { writeBytes("temp-a".toByteArray()) }
        val tempB = File(store.dir, OfflineSnapshotStore.TEMP_PREFIX + "leftover-b").apply { writeBytes("temp-b".toByteArray()) }
        val unrelated = File(store.dir, "vault_snapshot.v3.backup").apply { writeBytes("keep-me".toByteArray()) }
        assertTrue(tempA.isFile && tempB.isFile && unrelated.isFile)

        assertTrue(store.delete())
        assertFalse(store.exists())
        assertFalse(store.file.exists())
        assertFalse(tempA.exists())
        assertFalse(tempB.exists())
        assertTrue("非临时文件不应被删除", unrelated.isFile)
        assertSame(SnapshotReadResult.Missing, store.readAndDecrypt(cipher))
        assertTrue(tempFiles(store).isEmpty())
        // 重复删除是幂等的，仍返回目标已不存在。
        assertTrue(store.delete())
        assertEquals(0, store.cleanupTempFiles())
    }

    @Test
    fun cleanupTempFilesDeletesOnlyPrefixedTempsAndKeepsTheTarget() {
        val store = OfflineSnapshotStore(File(root, "offline_vault"))
        val cipher = workingCipher()
        val plain = OfflineSnapshotCodec.encode(sampleSnapshot())
        assertTrue(store.writeAtomic(cipher, plain))
        val targetBytes = store.file.readBytes()

        val temps = listOf("a", "b", "c").map { suffix ->
            File(store.dir, OfflineSnapshotStore.TEMP_PREFIX + suffix).apply { writeBytes("partial-$suffix".toByteArray()) }
        }
        val almostPrefix = File(store.dir, "vault_snapshot.v3.tmpX").apply { writeBytes("not-a-temp".toByteArray()) }
        val unrelated = File(store.dir, "vault_snapshot.v3").apply { /* 目标本身不得被清理 */ }
        assertTrue(unrelated.isFile)
        // 前缀相似的子目录与其中的文件不属于本类的直属临时文件，不应被递归处理。
        val nestedDir = File(store.dir, "nested").apply { mkdirs() }
        val nestedTemp = File(nestedDir, OfflineSnapshotStore.TEMP_PREFIX + "nested").apply { writeBytes("nested".toByteArray()) }

        assertEquals(3, store.cleanupTempFiles())
        assertTrue(temps.none { it.exists() })
        assertTrue("目标文件必须保留", store.exists())
        assertArrayEquals(targetBytes, store.file.readBytes())
        assertTrue(almostPrefix.isFile)
        assertTrue(nestedTemp.isFile)
        assertArrayEquals(plain, okPlaintext(store.readAndDecrypt(cipher)))
        assertEquals(0, store.cleanupTempFiles())
        assertTrue(store.exists())
        assertArrayEquals(targetBytes, store.file.readBytes())
    }

    // ---------------------------------------------------------------- 存储：损坏、错误密钥

    @Test
    fun tamperedCiphertextIsReportedCorruptAndLeftInPlace() {
        val store = OfflineSnapshotStore(File(root, "offline_vault"))
        val cipher = workingCipher()
        val plain = OfflineSnapshotCodec.encode(sampleSnapshot())
        assertTrue(store.writeAtomic(cipher, plain))
        val original = store.file.readBytes()

        val tampered = original.copyOf()
        tampered[tampered.lastIndex] = (tampered[tampered.lastIndex].toInt() xor 0x01).toByte()
        store.file.writeBytes(tampered)

        val result = store.readAndDecrypt(cipher)
        assertSame(SnapshotReadResult.Corrupt, result)
        assertTrue("Corrupt 不应删除文件", store.exists())
        assertArrayEquals("Corrupt 不应改写文件", tampered, store.file.readBytes())
        assertTrue(tempFiles(store).isEmpty())

        // 截断一个字节同样损坏，仍然保留现场。
        store.file.writeBytes(original.copyOf(original.size - 1))
        assertSame(SnapshotReadResult.Corrupt, store.readAndDecrypt(cipher))
        assertTrue(store.exists())

        // 恢复原密文后可正常读取，说明 Corrupt 不是破坏性操作。
        store.file.writeBytes(original)
        val restored = store.readAndDecrypt(cipher)
        assertArrayEquals(plain, okPlaintext(restored))
    }

    @Test
    fun wrongKeyOrWrongAadIsCorruptAndFileSurvives() {
        val store = OfflineSnapshotStore(File(root, "offline_vault"))
        val cipher = workingCipher()
        val plain = "sealed-by-the-right-key".toByteArray(Charsets.UTF_8)
        assertTrue(store.writeAtomic(cipher, plain))
        val sealedOnDisk = store.file.readBytes()

        val wrongKey = AesGcmSnapshotCipher(ByteArray(32) { (it + 0x6B).toByte() }, TEST_AAD)
        assertSame(SnapshotReadResult.Corrupt, store.readAndDecrypt(wrongKey))
        val wrongAad = AesGcmSnapshotCipher(ByteArray(32) { (it + 0x2A).toByte() }, "another-aad".toByteArray(Charsets.UTF_8))
        assertSame(SnapshotReadResult.Corrupt, store.readAndDecrypt(wrongAad))
        assertTrue("错误密钥/错误 AAD 不应删除文件", store.exists())
        assertArrayEquals(sealedOnDisk, store.file.readBytes())

        assertArrayEquals(plain, okPlaintext(store.readAndDecrypt(cipher)))
    }

    @Test
    fun emptyAndOversizedCiphertextFilesAreCorrupt() {
        val store = OfflineSnapshotStore(File(root, "offline_vault"))
        val cipher = workingCipher()
        assertTrue(store.dir.mkdirs())

        store.file.writeBytes(ByteArray(0))
        assertSame(SnapshotReadResult.Corrupt, store.readAndDecrypt(cipher))
        assertTrue(store.exists())

        // 密文上限 = MAX_SNAPSHOT_BYTES + 4096；超过 1 字节即判 Corrupt，不尝试解密。
        val overLimit = OfflineSnapshotStore.MAX_SNAPSHOT_BYTES + 4096L + 1L
        RandomAccessFile(store.file, "rw").use { it.setLength(overLimit) }
        assertEquals(overLimit, store.file.length())
        val countingCipher = object : SnapshotCipher {
            var calls = 0
            override fun encrypt(plaintext: ByteArray): ByteArray = cipher.encrypt(plaintext)
            override fun decrypt(sealed: ByteArray): ByteArray {
                calls += 1
                return cipher.decrypt(sealed)
            }
        }
        assertSame(SnapshotReadResult.Corrupt, store.readAndDecrypt(countingCipher))
        assertEquals("超限文件不应进入解密器", 0, countingCipher.calls)
        assertTrue(store.exists())
    }

    // ---------------------------------------------------------------- 夹具与辅助

    private fun workingCipher(): AesGcmSnapshotCipher = AesGcmSnapshotCipher(ByteArray(32) { (it + 0x2A).toByte() }, TEST_AAD)

    private fun sampleSnapshot(): OfflineSnapshot = OfflineSnapshot(
        baseUrl = "https://vault.example.test",
        savedAt = 1_765_000_000_000L,
        cursor = 42L,
        keyBundle = sampleKeyBundle(),
        tagsCiphertext = "v3.dGFncy1pdi1mb3Itb2ZmbGluZQ.dGFncy1jaXBoZXJ0ZXh0LWZvci1vZmZsaW5l",
        records = listOf(
            OfflineRecord(
                id = "rec-1",
                version = 3,
                createdAt = 1_765_000_000_010L,
                updatedAt = 1_765_000_000_020L,
                ciphertext = "v3.cmVjLTEtaXYtZm9yLW9mZmxpbmU.cmVjLTEtY2lwaGVydGV4dC1mb3Itb2ZmbGluZQ",
            ),
            OfflineRecord(
                id = "rec-2",
                version = 1,
                ciphertext = "v3.cmVjLTItaXYtZm9yLW9mZmxpbmU.cmVjLTItY2lwaGVydGV4dC1mb3Itb2ZmbGluZQ",
            ),
        ),
    )

    private fun sampleKeyBundle(): JsonObject = buildJsonObject {
        put("version", 3)
        put("kdf", buildJsonObject {
            put("name", "PBKDF2-HMAC-SHA256")
            put("iterations", 600_000)
            put("salt", "c2FsdC1mb3Itb2ZmbGluZS10ZXN0")
        })
        put("keyWrap", buildJsonObject {
            put("alg", "AES-256-GCM")
            put("iv", "MTIzNDU2Nzg5MDEy")
            put("ciphertext", "Y2lwaGVydGV4dC1mb3Itb2ZmbGluZS10ZXN0")
        })
        put("verifier", "dmVyaWZpZXItZm9yLW9mZmxpbmUtdGVzdA")
        put("suites", buildJsonArray {
            add(JsonPrimitive("AES-256-GCM"))
            add(JsonPrimitive("PBKDF2-HMAC-SHA256"))
        })
        put("optional", JsonNull)
        put("note", "离线密钥包 · 嵌套字段原样保留")
        // 仅测试夹具：把可识别的“账号 / 密码”标记放进快照明文 JSON，才能证明落盘的是密文。
        put("fixturePlaintextMarker", "alice@example.com / S3cret!Marker")
    }

    private fun validJson(): JsonObject =
        OfflineSnapshotCodec.json.parseToJsonElement(
            String(OfflineSnapshotCodec.encode(sampleSnapshot()), Charsets.UTF_8),
        ) as JsonObject

    private fun JsonObject.without(key: String): JsonObject = JsonObject(filterKeys { it != key })

    private fun JsonObject.with(key: String, value: JsonElement): JsonObject = JsonObject(this + (key to value))

    private fun JsonObject.asBytes(): ByteArray = toString().toByteArray(Charsets.UTF_8)

    private fun JsonObject.string(key: String): String? = (this[key] as? JsonPrimitive)?.takeIf { it.isString }?.content

    private fun decodeOrFail(bytes: ByteArray): OfflineSnapshot =
        requireNotNull(OfflineSnapshotCodec.decode(bytes)) { "期望字节可解码为合法 OfflineSnapshot" }

    private fun okPlaintext(result: SnapshotReadResult): ByteArray {
        assertTrue("期望 SnapshotReadResult.Ok，实际 $result", result is SnapshotReadResult.Ok)
        return (result as SnapshotReadResult.Ok).plaintext
    }

    private fun tempFiles(store: OfflineSnapshotStore): List<File> =
        store.dir.listFiles().orEmpty().filter { it.name.startsWith(OfflineSnapshotStore.TEMP_PREFIX) }

    private fun entryNames(store: OfflineSnapshotStore): List<String> =
        store.dir.listFiles().orEmpty().map { it.name }.sorted()

    private fun indexOfBytes(haystack: ByteArray, needle: ByteArray): Int {
        if (needle.isEmpty()) return 0
        for (start in 0..haystack.size - needle.size) {
            var matched = true
            for (offset in needle.indices) {
                if (haystack[start + offset] != needle[offset]) {
                    matched = false
                    break
                }
            }
            if (matched) return start
        }
        return -1
    }

    private companion object {
        val TEST_AAD: ByteArray = "accountvault-offline-v3|test-software-cipher|v1".toByteArray(Charsets.UTF_8)
    }
}

/**
 * 测试专用软件 AES-256-GCM 包裹：每次加密随机 12 字节 IV，blob = iv(12) || ciphertext || tag(16)，自包含。
 * 与生产实现一样在解密失败时抛出 GeneralSecurityException 子类（AEADBadTagException / 参数异常）。
 */
private class AesGcmSnapshotCipher(key: ByteArray, aad: ByteArray) : SnapshotCipher {
    private val keySpec = SecretKeySpec(key.copyOf(), "AES")
    private val aadBytes = aad.copyOf()
    private val random = SecureRandom()

    override fun encrypt(plaintext: ByteArray): ByteArray {
        val iv = ByteArray(IV_BYTES).also { random.nextBytes(it) }
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, GCMParameterSpec(TAG_BITS, iv))
        cipher.updateAAD(aadBytes)
        val body = cipher.doFinal(plaintext)
        val blob = ByteArray(IV_BYTES + body.size)
        System.arraycopy(iv, 0, blob, 0, IV_BYTES)
        System.arraycopy(body, 0, blob, IV_BYTES, body.size)
        return blob
    }

    override fun decrypt(sealed: ByteArray): ByteArray {
        if (sealed.size < IV_BYTES + TAG_BYTES) throw GeneralSecurityException("sealed blob is too short")
        val iv = sealed.copyOfRange(0, IV_BYTES)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, keySpec, GCMParameterSpec(TAG_BITS, iv))
        cipher.updateAAD(aadBytes)
        return cipher.doFinal(sealed, IV_BYTES, sealed.size - IV_BYTES)
    }

    private companion object {
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val IV_BYTES = 12
        const val TAG_BITS = 128
        const val TAG_BYTES = TAG_BITS / 8
    }
}
