package com.muse.vault.zk

import com.muse.vault.core.AccountWriteRequest
import com.muse.vault.core.ApiException
import com.muse.vault.core.SessionRevocationPolicy
import com.muse.vault.core.SimpleResponse
import com.muse.vault.core.TotpConfig
import com.muse.vault.core.TotpMath
import com.muse.vault.core.VaultApi
import com.muse.vault.core.ZkRecordDto
import com.muse.vault.core.ZkRecordUpdateRequest
import com.muse.vault.core.ZkRecordWriteRequest
import com.muse.vault.core.ZkRecordWriteResponse
import com.muse.vault.core.ZkRecordsResponse
import com.muse.vault.core.ZkStatusResponse
import com.muse.vault.core.ZkTagsRequest
import com.muse.vault.core.ZkTagsWriteResponse
import com.muse.vault.core.zk.ZkCodec
import com.muse.vault.core.zk.ZkBackupCodec
import com.muse.vault.core.zk.ZkCrypto
import com.muse.vault.core.zk.ZkCryptoException
import com.muse.vault.core.zk.ZkKeyBundle
import com.muse.vault.core.zk.ZkRecordPlain
import com.muse.vault.core.zk.ZkVaultEngine
import kotlinx.serialization.json.JsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.lang.reflect.Proxy
import kotlin.math.floor

/**
 * 用动态代理伪造 VaultApi 的纯 JVM 行为测试：验证 active 模式只调用 /api/zk/ 盲存储方法、
 * 本地过滤/排序/TOTP/reveal、乐观锁、增删改、标签重加密、增量同步（hasMore/删除 ID/tags/游标失效全量回退）、
 * 401 吊销回调判定与 lock 清零。不依赖 Android 或真实服务器。
 */
class ZkVaultEngineTest {
    private val userKey = "Engine-Test-User-Key-2026"
    private val vaultKey = ByteArray(32) { (0x40 + it).toByte() }
    private var masterNow = 1_767_225_600_000L // 2026-01-01T00:00:00Z 附近固定时间
    private var monotonicNow = 0L
    private var callbackCount = 0
    private var revocationHandled = true
    private lateinit var bundle: ZkKeyBundle
    private lateinit var bundleJson: JsonObject

    private class FakeApi {
        val calls = ArrayList<Pair<String, List<Any?>>>()
        var status: ZkStatusResponse = ZkStatusResponse()
        var getRecords: (Long?) -> ZkRecordsResponse = { ZkRecordsResponse(cursor = 1, full = true) }
        var postRecord: (ZkRecordWriteRequest) -> ZkRecordWriteResponse = { req -> throw AssertionError("unexpected POST") }
        var putRecord: (String, ZkRecordUpdateRequest) -> ZkRecordWriteResponse = { _, _ -> throw AssertionError("unexpected PUT") }
        var deleteRecord: (String, Int) -> SimpleResponse = { _, _ -> SimpleResponse(ok = true) }
        var putTags: (ZkTagsRequest) -> ZkTagsWriteResponse = { req ->
            ZkTagsWriteResponse(ok = true, tagsCiphertext = req.ciphertext, tagsVersion = req.version + 1)
        }
        val api: VaultApi = Proxy.newProxyInstance(
            VaultApi::class.java.classLoader,
            arrayOf(VaultApi::class.java),
        ) { _, method, rawArgs ->
            if (method.declaringClass == Any::class.java) return@newProxyInstance when (method.name) {
                "toString" -> "FakeVaultApi"
                "hashCode" -> System.identityHashCode(this)
                else -> false
            }
            val args = rawArgs?.toList().orEmpty()
            val publicArgs = args.dropLast(1) // 挂起函数最后一个参数是 Continuation
            calls.add(method.name to publicArgs)
            when (method.name) {
                "zkStatus" -> status
                "getZkRecords" -> getRecords(publicArgs.getOrNull(0) as Long?)
                "createZkRecord" -> postRecord(publicArgs[0] as ZkRecordWriteRequest)
                "updateZkRecord" -> putRecord(publicArgs[0] as String, publicArgs[1] as ZkRecordUpdateRequest)
                "deleteZkRecord" -> deleteRecord(publicArgs[0] as String, publicArgs[1] as Int)
                "putZkTags" -> putTags(publicArgs[0] as ZkTagsRequest)
                else -> throw AssertionError("engine 在 v3 模式调用了非盲存储接口：${method.name}")
            }
        } as VaultApi
    }

    private fun newEngine(fake: FakeApi): ZkVaultEngine = ZkVaultEngine(
        api = { fake.api },
        wallClock = { masterNow },
        monotonic = { monotonicNow },
        onRevoked = { callbackCount++; revocationHandled },
    )

    private fun plain(
        account: String = "alice@example.com", email: String = "alice@example.com", password: String = "pw-初始",
        totp: String = "JBSWY3DPEHPK3PXP", tags: List<String> = listOf("工作"), createdAt: Long = 1000, updatedAt: Long = 2000,
    ) = ZkRecordPlain(account = account, email = email, password = password, totpSecret = totp, tags = tags, createdAt = createdAt, updatedAt = updatedAt)

    private fun dto(id: String, version: Int, plain: ZkRecordPlain, key: ByteArray = vaultKey): ZkRecordDto =
        ZkRecordDto(id = id, version = version, ciphertext = ZkCodec.encryptRecord(key, id, plain), createdAt = 1, updatedAt = plain.updatedAt)

    private fun fullResponse(
        records: List<ZkRecordDto>,
        tags: List<String>,
        cursor: Long,
        key: ByteArray = vaultKey,
        tagsVersion: Int = tags.size,
    ) = ZkRecordsResponse(
        ok = true, records = records, deletedIds = emptyList(), tagsCiphertext = ZkCodec.encryptTags(key, tags),
        cursor = cursor, full = true, hasMore = false, tagsVersion = tagsVersion,
    )

    private fun setUpActive(fake: FakeApi, response: ZkRecordsResponse): ZkVaultEngine {
        bundle = ZkCrypto.createKeyBundle(vaultKey, userKey, salt = ByteArray(32) { 0x11 }, wrapIv = ByteArray(12) { 0x22 })
        bundleJson = ZkCrypto.json.parseToJsonElement(ZkCrypto.encodeKeyBundle(bundle)) as JsonObject
        fake.status = ZkStatusResponse(ok = true, zkEnabled = true, zkState = "active", keyBundle = bundleJson, serverNow = masterNow)
        fake.getRecords = { since -> if (since == null) response else throw AssertionError("unexpected delta before full") }
        return newEngine(fake)
    }

    @Test
    fun activeModeReadsLocallyAndNeverTouchesLegacyBusinessEndpoints() {
        val fake = FakeApi()
        val r1 = dto("11111111-1111-4111-8111-111111111111", 2, plain(account = "Zeta 工作", email = "z@example.com", tags = listOf("工作"), updatedAt = 5000)).let { it.copy(ciphertext = ZkCodec.encryptRecord(vaultKey, it.id, plain(account = "Zeta 工作", email = "z@example.com", tags = listOf("工作"), updatedAt = 5000))) }
        val r2 = dto("22222222-2222-4222-8222-222222222222", 1, plain(account = "alpha 个人", email = "alpha@example.com", totp = "", tags = emptyList(), updatedAt = 3000))
        val r3 = dto("33333333-3333-4333-8333-333333333333", 4, plain(account = "Beta", email = "beta@example.com", tags = listOf("个人", "工作"), updatedAt = 9000))
        val engine = setUpActive(fake, fullResponse(listOf(r1, r2, r3), listOf("工作", "个人"), cursor = 12))

        val status = kotlinx.coroutines.runBlocking { engine.refreshStatus() }
        assertTrue(status.zkEnabled)
        assertEquals(ZkVaultEngine.Mode.ACTIVE, engine.mode)
        assertFalse(engine.isUnlocked)

        // 错误用户密钥：WRONG_KEY，且不发起任何业务请求。
        try {
            engine.unlockWithUserKey("wrong-key")
            org.junit.Assert.fail("wrong user key must fail")
        } catch (e: ZkCryptoException) {
            assertEquals(ZkCryptoException.Kind.WRONG_KEY, e.kind)
        }
        assertFalse(engine.isUnlocked)
        engine.unlockWithUserKey(userKey)
        assertTrue(engine.isUnlocked)
        kotlinx.coroutines.runBlocking { engine.loadFull() }
        assertEquals(listOf("zkStatus", "getZkRecords"), fake.calls.map { it.first })
        assertNull(fake.calls[1].second[0])

        // 本地搜索 / 标签过滤 / 排序 / 分页；不产生任何新的网络调用。
        val all = engine.getAccounts(limit = 40, offset = 0, group = null, query = null, sort = "account_asc")
        assertEquals(listOf("alpha 个人", "Beta", "Zeta 工作"), all.accounts.map { it.account })
        assertEquals(3, all.summary.total)
        assertEquals(2, all.summary.withTotp)
        assertEquals(1, all.summary.untagged)
        assertEquals(2, all.summary.tagCounts.first { it.name == "工作" }.count)
        assertEquals(1, all.summary.tagCounts.first { it.name == "个人" }.count)
        assertEquals(3, all.total)
        assertFalse(all.hasMore)

        val search = engine.getAccounts(limit = 1, offset = 0, group = null, query = "example.com", sort = "updated")
        assertEquals(1, search.accounts.size)
        assertEquals("Beta", search.accounts[0].account) // updatedAt 9000 最新
        assertTrue(search.hasMore)
        assertEquals(3, search.total)
        val page2 = engine.getAccounts(limit = 1, offset = 1, group = null, query = "example.com", sort = "updated")
        assertEquals("11111111-1111-4111-8111-111111111111", page2.accounts[0].id)
        assertTrue(page2.hasMore)
        val page3 = engine.getAccounts(limit = 1, offset = 2, group = null, query = "example.com", sort = "updated")
        assertFalse(page3.hasMore)

        assertEquals(listOf("Beta"), engine.getAccounts(group = "个人", sort = "account_asc").accounts.map { it.account })
        assertEquals(1, engine.getAccounts(group = "__UNTAGGED__").accounts.size)
        assertEquals(listOf("alpha 个人", "Beta", "Zeta 工作"), engine.getAccounts(group = null, query = "e", sort = "account_asc").accounts.map { it.account })
        assertEquals(listOf("Beta"), engine.getAccounts(group = null, query = "beta", sort = "updated").accounts.map { it.account })

        // reveal 与 TOTP 都在本机；无额外网络请求。
        assertEquals("pw-初始", engine.reveal(r3.id).password)
        assertEquals("JBSWY3DPEHPK3PXP", engine.reveal(r3.id).totpSecret)
        val totp = engine.getTotp(r3.id, windows = 4)
        val periodMs = 30_000.0
        val window = floor(masterNow / periodMs).toLong()
        assertEquals(window, totp.codes.getValue(r3.id).window)
        assertEquals(4, totp.codes.getValue(r3.id).codes.size)
        assertEquals(
            TotpMath.generate(TotpConfig(secret = "JBSWY3DPEHPK3PXP", algorithm = "SHA1", digits = 6, period = 30), window * 30),
            totp.codes.getValue(r3.id).codes[0],
        )
        assertEquals(masterNow, totp.serverNow)
        // 无 TOTP 的记录不参与；未知 ID 被忽略。
        assertFalse(totp.codes.containsKey(r2.id))
        assertFalse(totp.codes.containsKey("no-such-id"))
        assertEquals(listOf("zkStatus", "getZkRecords"), fake.calls.map { it.first })
    }

    @Test
    fun createUpdateDeleteAndTagsUseVersionedBlindStorageWithLocalEncryption() {
        val fake = FakeApi()
        val engine = setUpActive(fake, fullResponse(emptyList(), emptyList(), cursor = 5))
        kotlinx.coroutines.runBlocking { engine.refreshStatus() }
        engine.unlockWithUserKey(userKey)
        kotlinx.coroutines.runBlocking { engine.loadFull() }
        fake.calls.clear()

        // ---- create ----
        var createdId = ""
        var createdVersionSeen = -1
        fake.postRecord = { req ->
            val id = req.id ?: throw AssertionError("v3 客户端必须在加密前生成记录 ID（AAD 绑定）")
            createdId = id
            val decrypted = ZkCodec.decryptRecord(vaultKey, id, req.ciphertext)
            assertEquals("新账号 account", decrypted.account)
            assertEquals("new-secret", decrypted.password)
            assertEquals(listOf("新标签"), decrypted.tags)
            assertEquals(masterNow, decrypted.createdAt)
            createdVersionSeen = 1
            ZkRecordWriteResponse(ok = true, record = ZkRecordDto(id = id, version = 1, createdAt = masterNow, updatedAt = masterNow))
        }
        fake.putTags = { req ->
            // 新账号携带的新标签会自动并入自定义标签并 PUT /api/zk/tags。
            assertEquals(listOf("新标签"), ZkCodec.decryptTags(vaultKey, req.ciphertext))
            ZkTagsWriteResponse(ok = true, tagsCiphertext = req.ciphertext, tagsVersion = req.version + 1)
        }
        val created = kotlinx.coroutines.runBlocking {
            engine.createAccount(
                AccountWriteRequest(
                    account = " 新账号 account ", email = "new@example.com", password = "new-secret",
                    totpSecret = "JBSWY3DPEHPK3PXP", totpAlgorithm = "SHA1", totpDigits = 6, totpPeriod = 30, tags = listOf("新标签"),
                )
            )
        }
        assertEquals(1, createdVersionSeen)
        assertTrue(Regex("^[0-9a-f-]{36}$").matches(createdId))
        assertEquals(createdId, created.id)
        assertEquals(1, created.version)
        assertEquals(listOf("createZkRecord", "putZkTags"), fake.calls.map { it.first })
        assertEquals(listOf("新标签"), engine.currentTags)
        assertNotNull(engine.currentTagsCiphertext)

        // ---- update：空密码/空种子保留原值；乐观锁带当前 version ----
        fake.calls.clear()
        var putVersion = -1
        fake.putTags = { req -> ZkTagsWriteResponse(ok = true, tagsCiphertext = req.ciphertext, tagsVersion = req.version + 1) }
        fake.putRecord = { id, req ->
            assertEquals(createdId, id)
            putVersion = req.version
            val decrypted = ZkCodec.decryptRecord(vaultKey, id, req.ciphertext)
            assertEquals("new-secret", decrypted.password) // 编辑弹窗留空密码 = 保留旧密码
            assertEquals("JBSWY3DPEHPK3PXP", decrypted.totpSecret)
            assertEquals("改名后的账号", decrypted.account)
            assertEquals(2, decrypted.tags.size)
            ZkRecordWriteResponse(ok = true, record = ZkRecordDto(id = id, version = req.version + 1, createdAt = masterNow, updatedAt = masterNow + 10))
        }
        masterNow += 10
        val updated = kotlinx.coroutines.runBlocking {
            engine.updateAccount(
                created.id,
                AccountWriteRequest(account = "改名后的账号", email = "new@example.com", password = "", tags = listOf("新标签", "次标签"), version = 1),
            )
        }
        assertEquals(1, putVersion)
        assertEquals(2, updated.version)
        assertEquals("改名后的账号", updated.account)
        assertEquals(2, updated.tags.size)
        assertTrue("putZkTags" in fake.calls.map { it.first })

        // 过期版本（客户端携带的 version 与缓存不一致）：直接 409，不发网络请求。
        fake.calls.clear()
        try {
            kotlinx.coroutines.runBlocking {
                engine.updateAccount(createdId, AccountWriteRequest(account = "stale", email = "", password = "x", version = 1))
            }
            org.junit.Assert.fail("stale version must fail")
        } catch (e: ApiException) {
            assertEquals(409, e.status)
        }
        assertTrue(fake.calls.isEmpty())

        // 服务端返回 409：转换为清晰版本冲突错误，不覆盖本地缓存。
        fake.putRecord = { _, _ -> throw ApiException("版本冲突", 409, "version_conflict") }
        masterNow += 10
        try {
            kotlinx.coroutines.runBlocking {
                engine.updateAccount(createdId, AccountWriteRequest(account = "conflict", email = "", password = "x", tags = listOf("新标签", "次标签"), version = 2))
            }
            org.junit.Assert.fail("409 must surface")
        } catch (e: ApiException) {
            assertEquals(409, e.status)
            assertTrue(e.message.orEmpty().contains("版本冲突"))
        }
        assertEquals("改名后的账号", engine.getAccounts().accounts.first { it.id == createdId }.account)

        // ---- renameTag / deleteTag：本地重加密受影响记录并 PUT /api/zk/tags ----
        fake.calls.clear()
        fake.putTags = { req -> ZkTagsWriteResponse(ok = true, tagsCiphertext = req.ciphertext, tagsVersion = req.version + 1) }
        fake.putRecord = { id, req ->
            ZkRecordWriteResponse(ok = true, record = ZkRecordDto(id = id, version = req.version + 1, createdAt = masterNow, updatedAt = masterNow))
        }
        masterNow += 10
        val renamed = kotlinx.coroutines.runBlocking { engine.renameTag("新标签", "重命名标签") }
        assertEquals(1, renamed.updatedAccounts)
        assertEquals(1, putVersion) // previous local var unchanged; actual req.version checked inside handler below
        assertTrue(fake.calls.any { it.first == "putZkTags" })
        assertTrue(engine.currentTags.contains("重命名标签"))
        assertFalse(engine.currentTags.contains("新标签"))
        val afterRename = engine.getAccounts().accounts.first { it.id == createdId }
        assertEquals(3, afterRename.version) // 1 -> 2 (update) -> 3 (rename re-encrypt)
        assertTrue(afterRename.tags.contains("重命名标签"))
        assertEquals(2, afterRename.tags.size)

        fake.calls.clear()
        val deletedTag = kotlinx.coroutines.runBlocking { engine.deleteTag("重命名标签") }
        assertEquals(1, deletedTag.updatedAccounts)
        assertEquals(4, engine.getAccounts().accounts.first { it.id == createdId }.version)
        assertEquals(1, engine.getAccounts().accounts.first { it.id == createdId }.tags.size)
        assertFalse(engine.currentTags.contains("重命名标签"))

        // ---- delete：DELETE 带当前 version，成功后从缓存移除 ----
        fake.calls.clear()
        var deletedWithVersion = -1
        fake.deleteRecord = { id, version -> deletedWithVersion = version; SimpleResponse(ok = true) }
        kotlinx.coroutines.runBlocking { engine.deleteAccount(createdId) }
        assertEquals(4, deletedWithVersion)
        assertTrue(engine.getAccounts().accounts.none { it.id == createdId })
        assertEquals(listOf("deleteZkRecord"), fake.calls.map { it.first })

        // lock 之后 VaultKey/缓存全部清零，任何业务读不再返回旧明文。
        val keyCopyBefore = engine.copyVaultKeyForWrap()
        assertNotNull(keyCopyBefore)
        engine.lock()
        assertFalse(engine.isUnlocked)
        assertEquals(0, engine.recordCount)
        assertNull(engine.copyVaultKeyForWrap())
        assertTrue(engine.getAccounts().accounts.isEmpty())
        assertTrue(engine.getTotp(createdId).codes.isEmpty())
        try {
            engine.reveal(createdId)
            org.junit.Assert.fail("locked reveal must fail")
        } catch (e: ApiException) {
            assertEquals(423, e.status)
        }
    }

    @Test
    fun updateRejectsNonPositiveServerVersionInsteadOfGuessingNextVersion() {
        val fake = FakeApi()
        val id = "44444444-4444-4444-8444-444444444444"
        val original = plain(account = "原账号", password = "pw-原始", tags = listOf("工作"))
        val engine = setUpActive(fake, fullResponse(listOf(dto(id, 3, original)), listOf("工作"), cursor = 7))
        kotlinx.coroutines.runBlocking { engine.refreshStatus() }
        engine.unlockWithUserKey(userKey)
        kotlinx.coroutines.runBlocking { engine.loadFull() }

        for (badVersion in listOf(0, -1, Int.MIN_VALUE)) {
            var putCalls = 0
            fake.putRecord = { rid, req ->
                assertEquals(id, rid)
                assertEquals(3, req.version)
                putCalls++
                ZkRecordWriteResponse(
                    ok = true,
                    record = ZkRecordDto(id = rid, version = badVersion, ciphertext = "server-must-not-be-cached", createdAt = 1, updatedAt = masterNow),
                )
            }
            masterNow += 10
            val error: ApiException? = try {
                kotlinx.coroutines.runBlocking {
                    engine.updateAccount(
                        id,
                        AccountWriteRequest(account = "未确认的新账号", email = "", password = "pw-新", tags = listOf("工作"), version = 3),
                    )
                }
                null
            } catch (e: ApiException) {
                e
            }
            assertNotNull("version=$badVersion 必须严格报错而不是静默推算", error)
            assertEquals("version=$badVersion", 502, error!!.status)
            assertEquals("invalid_server_version", error.code)
            assertTrue(error.message.orEmpty().contains("version=$badVersion"))
            assertTrue(error.message.orEmpty().contains("刷新"))
            assertEquals(1, putCalls)
            // 失败不得静默推算 existing.version+1，也不得把未确认的密文/版本写进缓存。
            val cached = engine.getAccounts().accounts.single { it.id == id }
            assertEquals("version=$badVersion 不得推进本地版本", 3, cached.version)
            assertEquals("原账号", cached.account)
            assertEquals("pw-原始", engine.reveal(id).password)
        }

        // 正常成功路径：严格采用服务端返回的正数版本（而非 expectedVersion+1 推算）并缓存新密文。
        var putVersionSeen = -1
        fake.putRecord = { rid, req ->
            putVersionSeen = req.version
            ZkRecordWriteResponse(
                ok = true,
                record = ZkRecordDto(id = rid, version = 9, createdAt = 1, updatedAt = masterNow),
            )
        }
        masterNow += 10
        val saved = kotlinx.coroutines.runBlocking {
            engine.updateAccount(
                id,
                AccountWriteRequest(account = "确认后的新账号", email = "", password = "pw-新", tags = listOf("工作"), version = 3),
            )
        }
        assertEquals(3, putVersionSeen)
        assertEquals(9, saved.version)
        assertEquals("确认后的新账号", saved.account)
        assertEquals(9, engine.getAccounts().accounts.single { it.id == id }.version)
        assertEquals("pw-新", engine.reveal(id).password)
    }

    @Test
    fun deltaSyncHandlesHasMoreDeletesTagsAndFallsBackToFullOnStaleCursor() {
        val fake = FakeApi()
        val idA = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        val idB = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
        val idC = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
        val idD = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
        val idE = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
        val idF = "ffffffff-ffff-4fff-8fff-ffffffffffff"
        val engine = setUpActive(
            fake,
            fullResponse(listOf(dto(idA, 1, plain(account = "A", tags = listOf("旧标签"), updatedAt = 100)), dto(idB, 1, plain(account = "B", tags = listOf("旧标签"), updatedAt = 200))), listOf("旧标签"), cursor = 10),
        )
        kotlinx.coroutines.runBlocking { engine.refreshStatus() }
        engine.unlockWithUserKey(userKey)
        kotlinx.coroutines.runBlocking { engine.loadFull() }
        fake.calls.clear()

        val a2 = dto(idA, 3, plain(account = "A2", email = "a2@example.com", tags = listOf("新标签"), updatedAt = 300))
        val c1 = dto(idC, 1, plain(account = "C", email = "c@example.com", tags = listOf("共享"), updatedAt = 400))
        val d1 = dto(idD, 1, plain(account = "D", email = "d@example.com", tags = listOf("共享"), updatedAt = 500))
        val tagsAfterFirst = ZkCodec.encryptTags(vaultKey, listOf("新标签", "共享"))
        fake.getRecords = { since ->
            when (since) {
                10L -> ZkRecordsResponse(
                    ok = true, records = listOf(a2, c1), deletedIds = listOf(idB), tagsCiphertext = tagsAfterFirst,
                    cursor = 14, full = false, hasMore = true,
                )
                14L -> ZkRecordsResponse(
                    ok = true, records = listOf(d1), deletedIds = emptyList(), tagsCiphertext = null,
                    cursor = 17, full = false, hasMore = false,
                )
                else -> throw AssertionError("unexpected since=$since")
            }
        }
        kotlinx.coroutines.runBlocking { engine.syncFromCloud() }
        assertEquals(listOf("getZkRecords", "getZkRecords"), fake.calls.map { it.first })
        assertEquals(listOf(10L, 14L), fake.calls.map { it.second[0] })
        assertEquals(17L, engine.currentCursor)
        val after = engine.getAccounts(limit = 40, sort = "updated").accounts
        assertEquals(setOf(idA, idC, idD), after.map { it.id }.toSet())
        assertEquals("A2", after.first { it.id == idA }.account)
        assertEquals(3, after.first { it.id == idA }.version)
        assertEquals("pw-初始", engine.reveal(idA).password) // 更新后的记录仍可从本地内存 reveal
        assertEquals(listOf("新标签", "共享"), engine.currentTags)
        assertFalse(engine.getAccounts().accounts.any { it.id == idB })

        // 游标失效（409 等非 401 的 4xx）→ 自动全量回退；服务端为权威，替换当前缓存。
        fake.calls.clear()
        fake.getRecords = { since ->
            when (since) {
                null -> fullResponse(listOf(dto(idE, 1, plain(account = "E", tags = listOf("全量"))), dto(idF, 1, plain(account = "F", tags = listOf("全量")))), listOf("全量"), cursor = 20)
                17L -> throw ApiException("cursor stale", 409, "cursor_stale")
                else -> throw AssertionError("unexpected since=$since")
            }
        }
        kotlinx.coroutines.runBlocking { engine.syncFromCloud() }
        assertEquals(listOf("getZkRecords", "getZkRecords"), fake.calls.map { it.first })
        assertEquals(listOf(17L, null), fake.calls.map { it.second[0] })
        assertEquals(20L, engine.currentCursor)
        assertEquals(setOf(idE, idF), engine.getAccounts().accounts.map { it.id }.toSet())
        assertEquals(listOf("全量"), engine.currentTags)

        // 网络错误：原样抛出，不触发吊销回调，也不破坏当前缓存。
        fake.calls.clear()
        fake.getRecords = { _ -> throw ApiException("无法连接服务器", 0) }
        try {
            kotlinx.coroutines.runBlocking { engine.syncFromCloud() }
            org.junit.Assert.fail("network error must propagate")
        } catch (e: ApiException) {
            assertEquals(0, e.status)
        }
        assertEquals(0, callbackCount)
        assertEquals(setOf(idE, idF), engine.getAccounts().accounts.map { it.id }.toSet())
    }

    @Test
    fun revokedCallbackOnlyFor401ThatIsNotInvalidPassword() {
        val fake = FakeApi()
        val id = "11111111-1111-4111-8111-111111111111"
        val engine = setUpActive(fake, fullResponse(listOf(dto(id, 1, plain(account = "A", updatedAt = 100))), listOf("工作"), cursor = 10))
        kotlinx.coroutines.runBlocking { engine.refreshStatus() }
        engine.unlockWithUserKey(userKey)
        kotlinx.coroutines.runBlocking { engine.loadFull() }
        callbackCount = 0

        // 401 + invalid_token：吊销，回调一次。
        fake.getRecords = { _ -> throw ApiException("登录状态已失效", 401, "invalid_token") }
        try { kotlinx.coroutines.runBlocking { engine.syncFromCloud() }; org.junit.Assert.fail("401 must surface") } catch (e: ApiException) {
            assertEquals(401, e.status)
            assertTrue(SessionRevocationPolicy.isRevocation(e))
        }
        assertEquals(1, callbackCount)

        // 401 + invalid_password：管理员密码错误，不是会话吊销，不回调、不擦除。
        fake.getRecords = { _ -> throw ApiException("管理员密码验证失败", 401, "invalid_password") }
        try { kotlinx.coroutines.runBlocking { engine.syncFromCloud() } } catch (_: ApiException) { }
        assertEquals(1, callbackCount)
        assertFalse(SessionRevocationPolicy.isRevocation(401, "invalid_password"))

        // 网络错误 / 426 / 403 / 429 / 500：都不回调。
        for (status in listOf(0, 426, 403, 429, 500)) {
            fake.getRecords = { _ -> throw ApiException("failure-$status", status) }
            try { kotlinx.coroutines.runBlocking { engine.syncFromCloud() } } catch (_: ApiException) { }
        }
        assertEquals(1, callbackCount)
        // 缓存仍在：普通错误没有清空内存保险箱。
        assertEquals(1, engine.recordCount)
        assertTrue(engine.isUnlocked)
    }

    @Test
    fun AV_B01_stale401RevocationIsMappedToSessionChangedAndCannotClearNewSession() {
        val fake = FakeApi()
        val id = "11111111-1111-4111-8111-111111111111"
        val engine = setUpActive(fake, fullResponse(listOf(dto(id, 1, plain(account = "A", updatedAt = 100))), listOf("工作"), cursor = 10))
        kotlinx.coroutines.runBlocking { engine.refreshStatus() }
        engine.unlockWithUserKey(userKey)
        kotlinx.coroutines.runBlocking { engine.loadFull() }
        callbackCount = 0

        // 模拟旧请求的 401 到达 zkCall 时，logout/新登录已经推进了凭据代际：
        // 受保护的吊销回调拒绝清除新会话并返回 false，错误必须降为 409，而不是继续作为可吊销 401 交回 UI。
        revocationHandled = false
        fake.getRecords = { _ -> throw ApiException("旧会话的迟到 401", 401, "invalid_token") }
        try {
            kotlinx.coroutines.runBlocking { engine.syncFromCloud() }
            org.junit.Assert.fail("stale 401 must not be reported as current revocation")
        } catch (e: ApiException) {
            assertEquals(1, callbackCount)
            assertEquals(409, e.status)
            assertEquals("session_changed", e.code)
            assertFalse(SessionRevocationPolicy.isRevocation(e))
        }
        assertEquals("engine memory must remain untouched by a stale revocation", 1, engine.recordCount)
        assertTrue(engine.isUnlocked)

        // 当前会话的真实 401 仍然由回调吊销并按原 401 向上报告，不能因防迟到而吞掉吊销语义。
        revocationHandled = true
        fake.getRecords = { _ -> throw ApiException("当前会话已吊销", 401, "invalid_token") }
        try {
            kotlinx.coroutines.runBlocking { engine.syncFromCloud() }
            org.junit.Assert.fail("genuine 401 must still surface")
        } catch (e: ApiException) {
            assertEquals(2, callbackCount)
            assertEquals(401, e.status)
            assertTrue(SessionRevocationPolicy.isRevocation(e))
        }
    }

    // ---------------------------------------------------------------- M-5：tags CAS / 冲突合并 / 回源

    @Test
    fun tagCreateSendsVersionAndMergesServerCatalogueFromConflictHints() {
        val fake = FakeApi()
        val id = "11111111-1111-4111-8111-111111111111"
        val initial = fullResponse(
            listOf(dto(id, 1, plain(tags = listOf("工作"), updatedAt = 100))),
            listOf("工作"), cursor = 5, tagsVersion = 7,
        )
        val engine = setUpActive(fake, initial)
        kotlinx.coroutines.runBlocking { engine.refreshStatus() }
        engine.unlockWithUserKey(userKey)
        kotlinx.coroutines.runBlocking { engine.loadFull() }
        assertEquals(7, engine.currentTagsVersion)
        fake.calls.clear()

        val serverCipher = ZkCodec.encryptTags(vaultKey, listOf("工作", "云端新增"))
        val sent = ArrayList<Pair<Int, List<String>>>()
        fake.putTags = { req ->
            sent.add(req.version to ZkCodec.decryptTags(vaultKey, req.ciphertext))
            if (sent.size == 1) {
                throw ApiException("标签目录已被其他设备更新", 409, "tags_version_conflict", currentVersion = 9, tagsCiphertext = serverCipher)
            }
            ZkTagsWriteResponse(ok = true, tagsCiphertext = req.ciphertext, tagsVersion = req.version + 1)
        }
        val result = kotlinx.coroutines.runBlocking { engine.createTag("新标签") }

        assertEquals(
            listOf(7 to listOf("工作", "新标签"), 9 to listOf("工作", "云端新增", "新标签")),
            sent,
        )
        assertEquals(listOf("工作", "云端新增", "新标签"), result.tags)
        assertEquals(listOf("工作", "云端新增", "新标签"), engine.currentTags)
        assertEquals(10, engine.currentTagsVersion)
        assertEquals(listOf("工作", "云端新增", "新标签"), ZkCodec.decryptTags(vaultKey, engine.currentTagsCiphertext!!))
        assertEquals(listOf("putZkTags", "putZkTags"), fake.calls.map { it.first })
    }

    @Test
    fun tagConflictWithoutHintsForcesFullRefreshThenRetriesWithServerVersion() {
        val fake = FakeApi()
        val id = "11111111-1111-4111-8111-111111111111"
        val engine = setUpActive(
            fake,
            fullResponse(listOf(dto(id, 1, plain(account = "本地旧值", tags = listOf("本地"), updatedAt = 100))), listOf("本地"), cursor = 5, tagsVersion = 5),
        )
        kotlinx.coroutines.runBlocking { engine.refreshStatus() }
        engine.unlockWithUserKey(userKey)
        kotlinx.coroutines.runBlocking { engine.loadFull() }
        fake.calls.clear()

        val authoritative = fullResponse(
            listOf(dto(id, 2, plain(account = "云端权威值", tags = listOf("云端", "共享"), updatedAt = 200))),
            listOf("云端", "共享"), cursor = 8, tagsVersion = 11,
        )
        fake.getRecords = { since ->
            if (since == null) authoritative else throw AssertionError("冲突回源必须是全量，实际 since=$since")
        }
        val sent = ArrayList<Pair<Int, List<String>>>()
        fake.putTags = { req ->
            sent.add(req.version to ZkCodec.decryptTags(vaultKey, req.ciphertext))
            if (sent.size == 1) {
                // 服务器 409 未带 currentVersion/tagsCiphertext（例如网关裁掉扩展字段）：必须回源，不可猜版本。
                throw ApiException("标签冲突", 409, "tags_version_conflict")
            }
            assertEquals(11, req.version)
            ZkTagsWriteResponse(ok = true, tagsCiphertext = req.ciphertext, tagsVersion = req.version + 1)
        }
        val result = kotlinx.coroutines.runBlocking { engine.createTag("新增") }

        assertEquals(listOf(5, 11), sent.map { it.first })
        assertEquals(listOf("云端", "共享", "新增"), sent[1].second)
        assertEquals(listOf("云端", "共享", "新增"), result.tags)
        assertEquals(12, engine.currentTagsVersion)
        assertEquals(listOf("云端", "共享", "新增"), ZkCodec.decryptTags(vaultKey, engine.currentTagsCiphertext!!))
        // 回源刷新了本地记录（旧缓存被服务端权威全量替换）。
        assertEquals("云端权威值", engine.getAccounts().accounts.single().account)
        assertEquals(listOf("putZkTags", "getZkRecords", "putZkTags"), fake.calls.map { it.first })
        assertNull(fake.calls[1].second[0])
    }

    @Test
    fun repeatedTagConflictsExhaustBoundedRetriesAndNeverClaimSuccess() {
        val fake = FakeApi()
        val id = "11111111-1111-4111-8111-111111111111"
        val engine = setUpActive(
            fake,
            fullResponse(listOf(dto(id, 1, plain(tags = listOf("初始"), updatedAt = 100))), listOf("初始"), cursor = 5, tagsVersion = 3),
        )
        kotlinx.coroutines.runBlocking { engine.refreshStatus() }
        engine.unlockWithUserKey(userKey)
        kotlinx.coroutines.runBlocking { engine.loadFull() }
        fake.calls.clear()

        val sentVersions = ArrayList<Int>()
        fake.putTags = { req ->
            sentVersions.add(req.version)
            val round = sentVersions.size
            val serverVersion = 10 + round
            throw ApiException(
                "冲突", 409, "tags_version_conflict",
                currentVersion = serverVersion,
                tagsCiphertext = ZkCodec.encryptTags(vaultKey, listOf("服务端第${round}版")),
            )
        }
        try {
            kotlinx.coroutines.runBlocking { engine.createTag("始终冲突") }
            org.junit.Assert.fail("连续冲突必须失败而不是静默成功")
        } catch (e: ApiException) {
            assertEquals(409, e.status)
            assertEquals("tags_version_conflict", e.code)
            assertTrue(e.message.orEmpty().contains("反复修改"))
        }
        assertEquals(listOf(3, 11, 12), sentVersions)
        assertEquals(3, fake.calls.size)
        assertEquals(13, engine.currentTagsVersion)
        assertEquals(listOf("服务端第3版"), engine.currentTags)
        assertEquals(listOf("服务端第3版"), ZkCodec.decryptTags(vaultKey, engine.currentTagsCiphertext!!))
    }

    @Test
    fun undecryptableConflictCiphertextAbortsImmediatelyWithoutLosingLocalCatalogue() {
        val fake = FakeApi()
        val id = "11111111-1111-4111-8111-111111111111"
        val initial = fullResponse(listOf(dto(id, 1, plain(tags = listOf("本地"), updatedAt = 100))), listOf("本地"), cursor = 5, tagsVersion = 5)
        val engine = setUpActive(fake, initial)
        kotlinx.coroutines.runBlocking { engine.refreshStatus() }
        engine.unlockWithUserKey(userKey)
        kotlinx.coroutines.runBlocking { engine.loadFull() }
        fake.calls.clear()
        val originalCipher = engine.currentTagsCiphertext
        fake.putTags = { _ ->
            throw ApiException("冲突", 409, "tags_version_conflict", currentVersion = 6, tagsCiphertext = "v3.%EyJub3QiOiJ2YWxpZCJ9")
        }
        try {
            kotlinx.coroutines.runBlocking { engine.createTag("新标签") }
            org.junit.Assert.fail("无法解密服务端标签密文必须中止")
        } catch (e: ApiException) {
            assertEquals(409, e.status)
            assertEquals("tags_conflict_decrypt_failed", e.code)
        }
        assertEquals(1, fake.calls.size)
        assertEquals(listOf("本地"), engine.currentTags)
        assertEquals(5, engine.currentTagsVersion)
        assertEquals(originalCipher, engine.currentTagsCiphertext)
    }

    @Test
    fun deleteTagConflictMergesRemovalAgainstServerUnionWithoutResurrectingTarget() {
        val fake = FakeApi()
        val id = "11111111-1111-4111-8111-111111111111"
        val target = "待删除"
        val engine = setUpActive(
            fake,
            fullResponse(listOf(dto(id, 1, plain(tags = listOf(target, "保留"), updatedAt = 100))), listOf(target, "保留"), cursor = 5, tagsVersion = 5),
        )
        kotlinx.coroutines.runBlocking { engine.refreshStatus() }
        engine.unlockWithUserKey(userKey)
        kotlinx.coroutines.runBlocking { engine.loadFull() }
        fake.calls.clear()
        fake.putRecord = { _, req -> ZkRecordWriteResponse(ok = true, record = ZkRecordDto(id = id, version = req.version + 1, createdAt = masterNow, updatedAt = masterNow)) }
        val sent = ArrayList<Pair<Int, List<String>>>()
        fake.putTags = { req ->
            sent.add(req.version to ZkCodec.decryptTags(vaultKey, req.ciphertext))
            if (sent.size == 1) {
                throw ApiException(
                    "冲突", 409, "tags_version_conflict", currentVersion = 8,
                    tagsCiphertext = ZkCodec.encryptTags(vaultKey, listOf(target, "保留", "云端新增")),
                )
            }
            ZkTagsWriteResponse(ok = true, tagsCiphertext = req.ciphertext, tagsVersion = req.version + 1)
        }
        val result = kotlinx.coroutines.runBlocking { engine.deleteTag(target) }
        assertEquals(1, result.updatedAccounts)
        assertEquals(
            listOf(5 to listOf("保留"), 8 to listOf("保留", "云端新增")),
            sent,
        )
        assertEquals(listOf("保留", "云端新增"), engine.currentTags)
        assertEquals(9, engine.currentTagsVersion)
        assertEquals(listOf("保留", "云端新增"), ZkCodec.decryptTags(vaultKey, engine.currentTagsCiphertext!!))
        assertEquals(listOf("保留"), engine.getAccounts().accounts.single().tags)
        assertEquals(2, engine.getAccounts().accounts.single().version)
        assertEquals(listOf("updateZkRecord", "putZkTags", "putZkTags"), fake.calls.map { it.first })
    }

    // ---------------------------------------------------------------- Info：adoptVaultKey 无 keyBundle 必须拒绝

    @Test
    fun adoptVaultKeyRejectsMissingBundleOrWrongKeyAndNeverSkipsKeyCheck() {
        val fakeNoBundle = FakeApi()
        fakeNoBundle.status = ZkStatusResponse(ok = true, zkEnabled = true, zkState = "active", keyBundle = null)
        val noBundle = newEngine(fakeNoBundle)
        kotlinx.coroutines.runBlocking { noBundle.refreshStatus() }
        assertEquals(ZkVaultEngine.Mode.ACTIVE, noBundle.mode)
        assertNull(noBundle.keyBundle)
        try {
            noBundle.adoptVaultKey(vaultKey.copyOf())
            org.junit.Assert.fail("没有 keyBundle 时无法做 keyCheck，必须拒绝 adopt")
        } catch (e: ZkCryptoException) {
            assertEquals(ZkCryptoException.Kind.INVALID, e.kind)
        }
        assertFalse(noBundle.isUnlocked)
        assertNull(noBundle.copyVaultKeyForWrap())
        assertTrue(noBundle.getAccounts().accounts.isEmpty())

        val fake = FakeApi()
        val withBundle = setUpActive(fake, fullResponse(emptyList(), emptyList(), cursor = 1))
        kotlinx.coroutines.runBlocking { withBundle.refreshStatus() }
        assertNotNull(withBundle.keyBundle)
        assertFalse(withBundle.isUnlocked)
        val wrong = ByteArray(32) { (0x70 + it).toByte() }
        try {
            withBundle.adoptVaultKey(wrong)
            org.junit.Assert.fail("keyCheck 不匹配的 VaultKey 必须拒绝")
        } catch (e: ZkCryptoException) {
            assertEquals(ZkCryptoException.Kind.WRONG_KEY, e.kind)
        }
        assertFalse(withBundle.isUnlocked)
        assertNull(withBundle.copyVaultKeyForWrap())
        try {
            withBundle.adoptVaultKey(ByteArray(31))
            org.junit.Assert.fail("长度无效必须拒绝")
        } catch (e: ApiException) {
            assertEquals(422, e.status)
        }
        assertFalse(withBundle.isUnlocked)
        withBundle.adoptVaultKey(vaultKey.copyOf())
        assertTrue(withBundle.isUnlocked)
        assertNotNull(withBundle.copyVaultKeyForWrap())
        // 仅校验通过才进入可解密状态：完全空缓存也不会因无 key 而假成功。
        kotlinx.coroutines.runBlocking { withBundle.loadFull() }
        assertEquals(0, withBundle.recordCount)
        assertTrue(withBundle.isUnlocked)
    }

    // ---------------------------------------------------------------- M-4：别名/邮箱合批、create-first、补偿、回源与计数

    @Test
    fun aliasAndEmailLinesHitSameExistingRecordAreMergedAndCountedOnce() {
        val fake = FakeApi()
        val id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        val existingPlain = plain(
            account = "Alice", email = "alice@example.com", password = "old-password",
            totp = "JBSWY3DPEHPK3PXP", tags = listOf("工作"), createdAt = 100, updatedAt = 200,
        )
        val existingDto = dto(id, 1, existingPlain)
        val engine = setUpActive(fake, fullResponse(listOf(existingDto), listOf("工作"), cursor = 10, tagsVersion = 4))
        kotlinx.coroutines.runBlocking { engine.refreshStatus() }
        engine.unlockWithUserKey(userKey)
        kotlinx.coroutines.runBlocking { engine.loadFull() }
        fake.calls.clear()
        val putReqs = ArrayList<Pair<String, ZkRecordUpdateRequest>>()
        fake.putRecord = { rid, req ->
            putReqs.add(rid to req)
            ZkRecordWriteResponse(ok = true, record = ZkRecordDto(id = rid, version = req.version + 1, createdAt = masterNow, updatedAt = masterNow))
        }

        // 同一现有记录的两种键：账号别名 Alice -> "alice"；邮箱 alice@example.com -> "alice@example.com"。
        // 首行带新 TOTP，后行只改密码：必须合并后只 PUT 一次，后行覆盖密码，前行的新 TOTP/原邮箱/显示名保留。
        val text = "Alice----p1----GEZDGNBVGY3TQOJQ\nalice@example.com----p2"
        val result = kotlinx.coroutines.runBlocking { engine.batchImport("工作", text) }

        assertEquals(1, putReqs.size)
        assertEquals(id, putReqs[0].first)
        assertEquals(1, putReqs[0].second.version)
        val saved = ZkCodec.decryptRecord(vaultKey, id, putReqs[0].second.ciphertext)
        assertEquals("Alice", saved.account)
        assertEquals("alice@example.com", saved.email)
        assertEquals("p2", saved.password)
        assertEquals("GEZDGNBVGY3TQOJQ", saved.totpSecret)
        assertEquals(listOf("工作"), saved.tags)

        assertTrue(result.ok)
        assertEquals(2, result.total)
        assertEquals(0, result.imported)
        assertEquals(1, result.updated) // 同一 ID 只计一次
        assertEquals(0, result.attached)
        assertEquals(1, result.dedupedInBatch) // 别名命中的重复行计入批内去重（与 Web aliasDeduped 对齐）
        assertEquals(0, result.failedCount)
        assertTrue(result.errors.isEmpty())
        assertFalse(result.partial)
        assertEquals(listOf("updateZkRecord"), fake.calls.map { it.first })
        assertEquals(1, engine.recordCount)
        assertEquals(2, engine.getAccounts().accounts.single().version)
        assertEquals("p2", engine.reveal(id).password)
        assertEquals("GEZDGNBVGY3TQOJQ", engine.reveal(id).totpSecret)
    }

    @Test
    fun emailLineFirstThenAliasLineStillMergesOnceAndAliasSuppliesDisplayName() {
        val fake = FakeApi()
        val id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        val existing = dto(id, 2, plain(
            account = "Alice", email = "alice@example.com", password = "old", totp = "JBSWY3DPEHPK3PXP", tags = listOf("工作"),
        ))
        val engine = setUpActive(fake, fullResponse(listOf(existing), listOf("工作"), cursor = 10, tagsVersion = 4))
        kotlinx.coroutines.runBlocking { engine.refreshStatus() }
        engine.unlockWithUserKey(userKey)
        kotlinx.coroutines.runBlocking { engine.loadFull() }
        fake.calls.clear()
        val putReqs = ArrayList<ZkRecordUpdateRequest>()
        fake.putRecord = { rid, req ->
            putReqs.add(req)
            ZkRecordWriteResponse(ok = true, record = ZkRecordDto(id = rid, version = req.version + 1, createdAt = masterNow, updatedAt = masterNow))
        }
        val result = kotlinx.coroutines.runBlocking {
            engine.batchImport("工作", "alice@example.com----p1----GEZDGNBVGY3TQOJQ\nAlice----p2")
        }
        assertEquals(1, putReqs.size)
        assertEquals(2, putReqs[0].version)
        val saved = ZkCodec.decryptRecord(vaultKey, id, putReqs[0].ciphertext)
        assertEquals("Alice", saved.account)
        assertEquals("alice@example.com", saved.email)
        assertEquals("p2", saved.password)
        assertEquals("GEZDGNBVGY3TQOJQ", saved.totpSecret)
        assertEquals(listOf("工作"), saved.tags)
        assertEquals(1, result.updated)
        assertEquals(1, result.dedupedInBatch)
        assertEquals(0, result.failedCount)
        assertTrue(result.ok)
        assertEquals(3, engine.getAccounts().accounts.single().version)
    }

    @Test
    fun multiTagImportCreatesFreshRecordFirstThenDetachesOldAndCountsBothCompletedChanges() {
        val fake = FakeApi()
        val id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
        val existingPlain = plain(
            account = "Bob", email = "bob@example.com", password = "old-secret",
            totp = "JBSWY3DPEHPK3PXP", tags = listOf("工作", "个人"), createdAt = 100, updatedAt = 200,
        )
        val engine = setUpActive(fake, fullResponse(listOf(dto(id, 3, existingPlain)), listOf("工作", "个人"), cursor = 10, tagsVersion = 4))
        kotlinx.coroutines.runBlocking { engine.refreshStatus() }
        engine.unlockWithUserKey(userKey)
        kotlinx.coroutines.runBlocking { engine.loadFull() }
        fake.calls.clear()
        var createdRequest: ZkRecordWriteRequest? = null
        fake.postRecord = { req ->
            createdRequest = req
            ZkRecordWriteResponse(ok = true, record = ZkRecordDto(id = req.id!!, version = 1, createdAt = masterNow, updatedAt = masterNow))
        }
        var detachVersion = -1
        fake.putRecord = { rid, req ->
            assertEquals(id, rid)
            detachVersion = req.version
            ZkRecordWriteResponse(ok = true, record = ZkRecordDto(id = rid, version = req.version + 1, createdAt = masterNow, updatedAt = masterNow))
        }

        val result = kotlinx.coroutines.runBlocking { engine.batchImport("工作", "Bob----new-secret") }
        val req = createdRequest ?: throw AssertionError("必须先发起 createZkRecord")
        val createdId = req.id!!
        assertTrue(createdId != id)
        val createdPlain = ZkCodec.decryptRecord(vaultKey, createdId, req.ciphertext)
        assertEquals("Bob", createdPlain.account)
        assertEquals("bob@example.com", createdPlain.email)
        assertEquals("new-secret", createdPlain.password)
        assertEquals("JBSWY3DPEHPK3PXP", createdPlain.totpSecret) // 合并保留旧 TOTP
        assertEquals(listOf("工作"), createdPlain.tags)
        assertEquals(masterNow, createdPlain.createdAt)
        assertEquals(3, detachVersion) // 旧记录必须带它当时的 version 才条件剥离

        assertEquals("createZkRecord", fake.calls[0].first)
        assertEquals("updateZkRecord", fake.calls[1].first)
        assertTrue(result.ok)
        assertEquals(0, result.imported)
        assertEquals(1, result.updated) // 旧记录成功剥离当前标签，只计一次
        assertEquals(1, result.attached) // 新记录另存到当前分组，单独计数
        assertEquals(0, result.failedCount)
        assertEquals(0, result.dedupedInBatch)
        assertFalse(result.partial)
        assertEquals(2, engine.recordCount)
        val oldMeta = engine.getAccounts().accounts.first { it.id == id }
        val newMeta = engine.getAccounts().accounts.first { it.id == createdId }
        assertEquals(listOf("个人"), oldMeta.tags)
        assertEquals(4, oldMeta.version)
        assertEquals(listOf("工作"), newMeta.tags)
        assertEquals(1, newMeta.version)
        assertEquals("new-secret", engine.reveal(createdId).password)
        assertEquals("old-secret", engine.reveal(id).password)
        assertTrue(engine.getAccounts(group = "工作").accounts.none { it.id == id })
        assertEquals(listOf(createdId), engine.getAccounts(group = "工作").accounts.map { it.id })
        assertEquals(listOf(id), engine.getAccounts(group = "个人").accounts.map { it.id })
        assertTrue(fake.calls.none { it.first == "putZkTags" })
    }

    @Test
    fun multiTagCreateFailureLeavesOldRecordAndTagsUntouchedAndReportsFailureWithoutCounts() {
        val fake = FakeApi()
        val id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
        val existingPlain = plain(account = "Bob", email = "bob@example.com", password = "old-secret", totp = "JBSWY3DPEHPK3PXP", tags = listOf("工作", "个人"), createdAt = 100, updatedAt = 200)
        val existingDto = dto(id, 3, existingPlain)
        val engine = setUpActive(fake, fullResponse(listOf(existingDto), listOf("工作", "个人"), cursor = 10, tagsVersion = 4))
        kotlinx.coroutines.runBlocking { engine.refreshStatus() }
        engine.unlockWithUserKey(userKey)
        kotlinx.coroutines.runBlocking { engine.loadFull() }
        fake.calls.clear()
        // 明确 4xx 拒绝（400/422，排除 408/409/425/429）才是确定未创建；409 等不确定结果一律回源/待确认。
        fake.postRecord = { throw ApiException("参数校验失败", 422, "validation_failed") }
        fake.putRecord = { _, _ -> throw AssertionError("create 失败时绝不能提前剥离旧记录") }
        val result = kotlinx.coroutines.runBlocking { engine.batchImport("工作", "Bob----new-secret") }
        assertEquals(listOf("createZkRecord"), fake.calls.map { it.first })
        assertFalse(result.ok)
        assertEquals(0, result.imported)
        assertEquals(0, result.updated)
        assertEquals(0, result.attached)
        assertEquals(1, result.failedCount)
        assertEquals(0, result.pending)
        assertEquals(0, engine.pendingCreates)
        assertTrue(result.errors.single().contains("原记录与标签未改动"))
        assertFalse(result.partial)
        assertNotNull(result.error)
        assertEquals(1, engine.recordCount)
        val meta = engine.getAccounts().accounts.single()
        assertEquals(listOf("工作", "个人"), meta.tags)
        assertEquals(3, meta.version)
        assertEquals("old-secret", engine.reveal(id).password)
        assertEquals(listOf("工作", "个人"), engine.currentTags)
    }

    @Test
    fun detachExplicit422RejectionCompensatesByDeletingCreatedRecordAndForcesAuthoritativeResync() {
        val fake = FakeApi()
        val id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
        val existingDto = dto(id, 3, plain(account = "Bob", email = "bob@example.com", password = "old-secret", tags = listOf("工作", "个人"), createdAt = 100, updatedAt = 200))
        val serverTruth = fullResponse(listOf(existingDto), listOf("工作", "个人"), cursor = 20, tagsVersion = 6)
        val engine = setUpActive(fake, serverTruth)
        kotlinx.coroutines.runBlocking { engine.refreshStatus() }
        engine.unlockWithUserKey(userKey)
        kotlinx.coroutines.runBlocking { engine.loadFull() }
        fake.calls.clear()
        fake.getRecords = { since ->
            if (since == null) serverTruth else throw AssertionError("强制回源必须是全量")
        }
        var createdId: String? = null
        fake.postRecord = { req ->
            createdId = req.id
            ZkRecordWriteResponse(ok = true, record = ZkRecordDto(id = req.id!!, version = 1, createdAt = masterNow, updatedAt = masterNow))
        }
        // 明确 422 拒绝才可证明 PUT 未应用并自动补偿；409 不再属于可证明未应用的失败。
        fake.putRecord = { _, _ -> throw ApiException("记录校验失败", 422, "validation_failed") }
        var deleteId: String? = null
        var deleteVersion = -1
        fake.deleteRecord = { did, version ->
            deleteId = did
            deleteVersion = version
            SimpleResponse(ok = true)
        }
        val result = kotlinx.coroutines.runBlocking { engine.batchImport("工作", "Bob----new-secret") }

        val newId = createdId ?: throw AssertionError("必须已创建过补偿候选")
        assertEquals(newId, deleteId)
        assertEquals(1, deleteVersion) // 补偿删除使用服务端返回的新记录 version
        assertEquals(listOf("createZkRecord", "updateZkRecord", "deleteZkRecord", "getZkRecords"), fake.calls.map { it.first })
        assertNull(fake.calls.last().second[0])
        assertFalse(result.ok)
        assertEquals(0, result.imported)
        assertEquals(0, result.updated) // detach 失败绝不能计为已更新
        assertEquals(0, result.attached) // 补偿成功的新记录也不算成功导入
        assertEquals(1, result.failedCount)
        assertTrue(result.errors.single().contains("记录校验失败"))
        assertTrue(result.errors.single().contains("已删除刚创建的新记录"))
        assertTrue(result.errors.single().contains("强制回源"))
        assertEquals(1, result.failedCount)
        assertEquals(0, result.pending)
        assertEquals(0, engine.pendingDetaches)
        assertFalse(result.partial)
        assertNotNull(result.error)
        assertEquals(1, engine.recordCount)
        assertEquals(id, engine.getAccounts().accounts.single().id)
        assertEquals(listOf("工作", "个人"), engine.getAccounts().accounts.single().tags)
        assertEquals(3, engine.getAccounts().accounts.single().version)
    }

    @Test
    fun failedCompensationStillForcesResyncAndReportsResidualDuplicateWithoutCountingSuccess() {
        val fake = FakeApi()
        val id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
        val existingDto = dto(id, 3, plain(account = "Bob", email = "bob@example.com", password = "old-secret", tags = listOf("工作", "个人"), createdAt = 100, updatedAt = 200))
        val engine = setUpActive(fake, fullResponse(listOf(existingDto), listOf("工作", "个人"), cursor = 10, tagsVersion = 4))
        kotlinx.coroutines.runBlocking { engine.refreshStatus() }
        engine.unlockWithUserKey(userKey)
        kotlinx.coroutines.runBlocking { engine.loadFull() }
        fake.calls.clear()
        var createdId: String? = null
        var createdCipher: String? = null
        fake.postRecord = { req ->
            createdId = req.id
            createdCipher = req.ciphertext
            ZkRecordWriteResponse(ok = true, record = ZkRecordDto(id = req.id!!, version = 1, createdAt = masterNow, updatedAt = masterNow))
        }
        fake.putRecord = { _, _ -> throw ApiException("记录校验失败", 422, "validation_failed") }
        fake.deleteRecord = { _, _ -> throw ApiException("删除暂时失败", 500) }
        fake.getRecords = { since ->
            if (since != null) throw AssertionError("强制回源必须是全量")
            val rows = ArrayList<ZkRecordDto>()
            rows.add(existingDto)
            val orphanId = createdId
            val orphanCipher = createdCipher
            if (orphanId != null && orphanCipher != null) {
                rows.add(ZkRecordDto(id = orphanId, version = 1, ciphertext = orphanCipher, createdAt = masterNow, updatedAt = masterNow))
            }
            fullResponse(rows, listOf("工作", "个人"), cursor = 21, tagsVersion = 6)
        }
        val result = kotlinx.coroutines.runBlocking { engine.batchImport("工作", "Bob----new-secret") }

        val orphanId = createdId ?: throw AssertionError("必须已创建新记录")
        assertEquals(listOf("createZkRecord", "updateZkRecord", "deleteZkRecord", "getZkRecords"), fake.calls.map { it.first })
        assertFalse(result.ok)
        assertEquals(0, result.imported)
        assertEquals(0, result.updated)
        assertEquals(0, result.attached)
        assertEquals(1, result.failedCount)
        val message = result.errors.single()
        assertTrue(message.contains("记录校验失败"))
        assertTrue(message.contains("补偿删除新记录失败"))
        assertTrue(message.contains("可能残留一条重复记录"))
        assertTrue(message.contains("已按服务端强制回源刷新本地状态"))
        assertEquals(0, result.pending)
        assertEquals(0, engine.pendingDetaches)
        assertFalse(result.partial)
        assertNotNull(result.error)
        // 服务端确实残留新记录时，回源后的本地状态如实包含它（不虚报清除，也不把它计为成功）。
        assertEquals(setOf(id, orphanId), engine.getAccounts().accounts.map { it.id }.toSet())
        // detach 本身失败（409），因此回源后原记录仍是两个标签；新记录只是补偿失败残留，不计成功。
        assertEquals(listOf("工作", "个人"), engine.getAccounts().accounts.first { it.id == id }.tags)
        assertEquals(3, engine.getAccounts().accounts.first { it.id == id }.version)
        assertEquals("new-secret", engine.reveal(orphanId).password)
    }

    // ---------------------------------------------------------------- R-M1：已提交丢响应的 create-first / createPlain 保守恢复

    @Test
    fun R_M1_ambiguousDetachThatCommittedKeepsNewCopyAndCountsConfirmedFinalState() {
        val fake = FakeApi()
        val id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
        val existingPlain = plain(account = "Bob", email = "bob@example.com", password = "old-secret", tags = listOf("工作", "个人"), createdAt = 100, updatedAt = 200)
        val existingDto = dto(id, 3, existingPlain)
        val engine = setUpActive(fake, fullResponse(listOf(existingDto), listOf("工作", "个人"), cursor = 10, tagsVersion = 4))
        kotlinx.coroutines.runBlocking { engine.refreshStatus() }
        engine.unlockWithUserKey(userKey)
        kotlinx.coroutines.runBlocking { engine.loadFull() }
        fake.calls.clear()
        var createdId = ""
        var createdCipher = ""
        var oldAfter: ZkRecordDto? = null
        fake.postRecord = { req ->
            createdId = req.id!!
            createdCipher = req.ciphertext
            ZkRecordWriteResponse(ok = true, record = ZkRecordDto(id = createdId, version = 1, createdAt = masterNow, updatedAt = masterNow))
        }
        fake.putRecord = { rid, req ->
            assertEquals(id, rid)
            assertEquals(3, req.version)
            val newTags = ZkCodec.decryptRecord(vaultKey, id, req.ciphertext).tags
            assertEquals(listOf("个人"), newTags)
            // 服务端已经提交 detach、version 前进到 4，只是响应在网络上丢失（status=0）。
            oldAfter = ZkRecordDto(id = id, version = 4, ciphertext = req.ciphertext, createdAt = existingDto.createdAt, updatedAt = masterNow)
            throw ApiException("连接中断：PUT 已应用但响应丢失", 0)
        }
        var deleteCalls = 0
        fake.deleteRecord = { _, _ ->
            deleteCalls++
            throw AssertionError("回源已确认旧记录剥离、新副本完好：绝不能删除唯一的目标副本")
        }
        fake.getRecords = { since ->
            if (since != null) throw AssertionError("不确定提交必须先全量回源，实际 since=$since")
            val rows = listOfNotNull(
                oldAfter,
                ZkRecordDto(id = createdId, version = 1, ciphertext = createdCipher, createdAt = masterNow, updatedAt = masterNow),
            )
            fullResponse(rows, listOf("工作", "个人"), cursor = 20, tagsVersion = 4)
        }

        val result = kotlinx.coroutines.runBlocking { engine.batchImport("工作", "Bob----new-secret") }

        assertEquals(listOf("createZkRecord", "updateZkRecord", "getZkRecords"), fake.calls.map { it.first })
        assertNull(fake.calls.last().second[0])
        assertEquals(0, deleteCalls)
        assertTrue(result.ok)
        assertEquals(0, result.imported)
        assertEquals(1, result.updated)
        assertEquals(1, result.attached)
        assertEquals(0, result.failedCount)
        assertFalse(result.partial)
        assertTrue(result.errors.isEmpty())
        assertEquals(mapOf(id to 4, createdId to 1), engine.getAccounts().accounts.associate { it.id to it.version })
        assertEquals(listOf("个人"), engine.getAccounts().accounts.first { it.id == id }.tags)
        assertEquals(listOf("工作"), engine.getAccounts().accounts.first { it.id == createdId }.tags)
        assertEquals("new-secret", engine.reveal(createdId).password)
        assertEquals("old-secret", engine.reveal(id).password)
    }

    @Test
    fun R_M1_ambiguousDetachOldStateAfterResyncKeepsBothCopiesPendingAndNeverDeletes() {
        val fake = FakeApi()
        val id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
        val existingDto = dto(id, 3, plain(account = "Bob", email = "bob@example.com", password = "old-secret", tags = listOf("工作", "个人"), createdAt = 100, updatedAt = 200))
        val engine = setUpActive(fake, fullResponse(listOf(existingDto), listOf("工作", "个人"), cursor = 10, tagsVersion = 4))
        kotlinx.coroutines.runBlocking { engine.refreshStatus() }
        engine.unlockWithUserKey(userKey)
        kotlinx.coroutines.runBlocking { engine.loadFull() }
        fake.calls.clear()
        var createdId = ""
        var createdCipher = ""
        fake.postRecord = { req ->
            createdId = req.id!!
            createdCipher = req.ciphertext
            ZkRecordWriteResponse(ok = true, record = ZkRecordDto(id = createdId, version = 1, createdAt = masterNow, updatedAt = masterNow))
        }
        fake.putRecord = { _, _ -> throw ApiException("网关超时，响应丢失", 504, "gateway_timeout") }
        var deleteCalls = 0
        fake.deleteRecord = { _, _ ->
            deleteCalls++
            throw AssertionError("回源此刻仍是旧状态，不能证明在途 PUT 以后不会落库：绝不能删除唯一的新副本")
        }
        fake.getRecords = { since ->
            if (since != null) throw AssertionError("不确定提交必须先全量回源")
            fullResponse(
                listOf(
                    existingDto,
                    ZkRecordDto(id = createdId, version = 1, ciphertext = createdCipher, createdAt = masterNow, updatedAt = masterNow),
                ),
                listOf("工作", "个人"), cursor = 20, tagsVersion = 4,
            )
        }

        val result = kotlinx.coroutines.runBlocking { engine.batchImport("工作", "Bob----new-secret") }

        assertEquals(listOf("createZkRecord", "updateZkRecord", "getZkRecords"), fake.calls.map { it.first })
        assertEquals(0, deleteCalls)
        assertEquals(0, fake.calls.count { it.first == "deleteZkRecord" })
        assertFalse(result.ok)
        assertEquals(0, result.imported)
        assertEquals(0, result.updated)
        assertEquals(0, result.attached)
        assertEquals(0, result.failedCount)
        assertEquals(1, result.pending)
        assertFalse(result.partial)
        assertNotNull(result.error)
        val message = result.errors.single()
        assertTrue(message.contains("提交结果待确认"))
        assertTrue(message.contains("可能仍在服务器处理中"))
        assertTrue(message.contains("已保留新副本"))
        assertTrue(message.contains("请刷新核对"))
        assertTrue(message.contains("未计入成功数"))
        // 不得谎称旧记录完整/已回滚/已确认未应用/已删除新副本。
        assertFalse(message.contains("旧记录及标签保持不变"))
        assertFalse(message.contains("旧记录及标签完整"))
        assertFalse(message.contains("已回滚"))
        assertFalse(message.contains("已确认未应用"))
        assertFalse(message.contains("已删除刚创建的新副本"))
        assertEquals(1, engine.pendingDetaches)
        assertEquals(0, engine.pendingCreates)
        assertEquals(setOf(id, createdId), engine.getAccounts().accounts.map { it.id }.toSet())
        assertEquals(listOf("工作", "个人"), engine.getAccounts().accounts.first { it.id == id }.tags)
        assertEquals(3, engine.getAccounts().accounts.first { it.id == id }.version)
        assertEquals("old-secret", engine.reveal(id).password)
        assertEquals(listOf("工作"), engine.getAccounts().accounts.first { it.id == createdId }.tags)
        assertEquals("new-secret", engine.reveal(createdId).password)
    }

    @Test
    fun R_M1_ambiguousDetachWhenResyncFailsKeepsBothCopiesAndReportsUnconfirmedWithoutCounts() {
        val fake = FakeApi()
        val id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
        val existingDto = dto(id, 3, plain(account = "Bob", email = "bob@example.com", password = "old-secret", tags = listOf("工作", "个人"), createdAt = 100, updatedAt = 200))
        val engine = setUpActive(fake, fullResponse(listOf(existingDto), listOf("工作", "个人"), cursor = 10, tagsVersion = 4))
        kotlinx.coroutines.runBlocking { engine.refreshStatus() }
        engine.unlockWithUserKey(userKey)
        kotlinx.coroutines.runBlocking { engine.loadFull() }
        fake.calls.clear()
        var createdId = ""
        fake.postRecord = { req ->
            createdId = req.id!!
            ZkRecordWriteResponse(ok = true, record = ZkRecordDto(id = createdId, version = 1, createdAt = masterNow, updatedAt = masterNow))
        }
        fake.putRecord = { _, _ -> throw ApiException("响应丢失，无法判断是否已提交", 0) }
        fake.deleteRecord = { _, _ -> throw AssertionError("回源未确认前绝不能删除新副本") }
        fake.getRecords = { _ -> throw ApiException("回源仍不可用", 0) }

        val result = kotlinx.coroutines.runBlocking { engine.batchImport("工作", "Bob----new-secret") }

        assertEquals(listOf("createZkRecord", "updateZkRecord", "getZkRecords"), fake.calls.map { it.first })
        assertFalse(result.ok)
        assertEquals(0, result.imported)
        assertEquals(0, result.updated)
        assertEquals(0, result.attached)
        assertEquals(0, result.failedCount)
        assertEquals(1, result.pending)
        assertFalse(result.partial)
        val message = result.errors.single()
        assertTrue(message.contains("结果待确认"))
        assertTrue(message.contains("可能仍在服务器处理中"))
        assertTrue(message.contains("已保留新副本"))
        assertTrue(message.contains("请刷新核对"))
        assertTrue(message.contains("未计入成功数"))
        // 回源失败时保留服务端可能已经写入的新副本和旧本地记录，不删除、不重试、不声称已恢复成功。
        assertEquals(1, engine.pendingDetaches)
        assertEquals(setOf(id, createdId), engine.getAccounts().accounts.map { it.id }.toSet())
        assertEquals("new-secret", engine.reveal(createdId).password)
        assertEquals("old-secret", engine.reveal(id).password)
        assertEquals(listOf("工作", "个人"), engine.getAccounts().accounts.first { it.id == id }.tags)
    }

    @Test
    fun R_M1_lostCreateResponseIsReconciledByFullResyncWithoutDuplicatePostOrLostImportedCount() {
        val fake = FakeApi()
        val engine = setUpActive(fake, fullResponse(emptyList(), emptyList(), cursor = 5))
        kotlinx.coroutines.runBlocking { engine.refreshStatus() }
        engine.unlockWithUserKey(userKey)
        kotlinx.coroutines.runBlocking { engine.loadFull() }
        fake.calls.clear()
        val serverRows = ArrayList<ZkRecordDto>()
        var postId = ""
        fake.postRecord = { req ->
            postId = req.id!!
            // POST 已在服务端落盘为版本 1，但响应丢失；engine 不能再发第二次 POST。
            serverRows.add(ZkRecordDto(id = postId, version = 1, ciphertext = req.ciphertext, createdAt = masterNow, updatedAt = masterNow))
            throw ApiException("连接重置：创建已提交但响应丢失", 0)
        }
        fake.getRecords = { since ->
            if (since != null) throw AssertionError("创建不确定必须全量回源")
            fullResponse(serverRows.toList(), emptyList(), cursor = 6, tagsVersion = 0)
        }
        fake.putTags = { req -> ZkTagsWriteResponse(ok = true, tagsCiphertext = req.ciphertext, tagsVersion = req.version + 1) }

        val created = kotlinx.coroutines.runBlocking {
            engine.createAccount(AccountWriteRequest(account = "新账号", email = "new@example.com", password = "new-secret", tags = listOf("新标签")))
        }

        assertEquals(postId, created.id)
        assertEquals(1, created.version)
        assertEquals(1, fake.calls.count { it.first == "createZkRecord" })
        assertEquals(listOf("createZkRecord", "getZkRecords", "putZkTags"), fake.calls.map { it.first })
        assertEquals(1, engine.recordCount)
        assertEquals("new-secret", engine.reveal(postId).password)
        assertEquals(listOf("新标签"), engine.currentTags)
        assertEquals(0, engine.pendingCreates)
    }

    @Test
    fun R_M1_lostCreateResponseNotYetVisibleStaysPendingThenRefreshAdoptsLateRecordWithoutSecondPost() {
        val fake = FakeApi()
        val engine = setUpActive(fake, fullResponse(emptyList(), emptyList(), cursor = 5))
        kotlinx.coroutines.runBlocking { engine.refreshStatus() }
        engine.unlockWithUserKey(userKey)
        kotlinx.coroutines.runBlocking { engine.loadFull() }
        fake.calls.clear()
        val serverRows = ArrayList<ZkRecordDto>()
        var postId = ""
        var postCipher = ""
        var lateRow: ZkRecordDto? = null
        fake.postRecord = { req ->
            postId = req.id!!
            postCipher = req.ciphertext
            // 模拟最危险的时序：POST 已离开发送但此刻尚未提交，响应丢失；迟到提交稍后才落库。
            lateRow = ZkRecordDto(id = postId, version = 1, ciphertext = postCipher, createdAt = masterNow, updatedAt = masterNow)
            throw ApiException("连接重置，响应丢失", 0)
        }
        fake.getRecords = { since ->
            if (since != null) throw AssertionError("创建不确定必须全量回源")
            fullResponse(serverRows.toList(), emptyList(), cursor = 6)
        }
        try {
            kotlinx.coroutines.runBlocking {
                engine.createAccount(AccountWriteRequest(account = "迟到账号", email = "late@example.com", password = "pw-late"))
            }
            org.junit.Assert.fail("回源暂未见到记录只能报待确认，不能当作确定成功")
        } catch (e: ApiException) {
            assertEquals(0, e.status)
            assertEquals("write_unconfirmed", e.code)
            val message = e.message.orEmpty()
            assertTrue(message.contains("提交结果待确认"))
            assertTrue(message.contains("可能仍在服务器处理中"))
            assertTrue(message.contains("请刷新核对"))
            assertTrue(message.contains("未自动重试或换 ID 重发"))
            assertFalse(message.contains("未创建"))
            assertFalse(message.contains("未导入"))
        }
        assertEquals(listOf("createZkRecord", "getZkRecords"), fake.calls.map { it.first })
        assertEquals(1, fake.calls.count { it.first == "createZkRecord" })
        assertEquals(0, engine.recordCount)
        assertEquals(1, engine.pendingCreates)
        assertEquals(listOf(postId), engine.pendingCreateIds)

        // 迟到提交落库后，用户刷新：真实状态可见，pending 自动清除，绝不自动补发第二次 POST。
        val committed = lateRow ?: throw AssertionError("必须先留下可能迟到提交的 POST")
        serverRows.add(committed)
        kotlinx.coroutines.runBlocking { engine.loadFull() }
        assertEquals(0, engine.pendingCreates)
        assertEquals(1, engine.recordCount)
        assertEquals("pw-late", engine.reveal(postId).password)
        assertEquals(1, fake.calls.count { it.first == "createZkRecord" })
        assertEquals(0, fake.calls.count { it.first == "deleteZkRecord" })
    }

    // ---------------------------------------------------------------- R-M1 追加审计：409 透明重放 / 迟到提交 / createPlain 待确认 / M-5 恢复告警

    @Test
    fun R_M1_audit_replayedDetachPut409AfterFirstCommitCountsConfirmedSuccessWithoutDelete() {
        val fake = FakeApi()
        val id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
        val existingDto = dto(id, 3, plain(account = "Bob", email = "bob@example.com", password = "old-secret", tags = listOf("工作", "个人"), createdAt = 100, updatedAt = 200))
        val engine = setUpActive(fake, fullResponse(listOf(existingDto), listOf("工作", "个人"), cursor = 10, tagsVersion = 4))
        kotlinx.coroutines.runBlocking { engine.refreshStatus() }
        engine.unlockWithUserKey(userKey)
        kotlinx.coroutines.runBlocking { engine.loadFull() }
        fake.calls.clear()
        var createdId = ""
        var createdCipher = ""
        var oldAfter: ZkRecordDto? = null
        fake.postRecord = { req ->
            createdId = req.id!!
            createdCipher = req.ciphertext
            ZkRecordWriteResponse(ok = true, record = ZkRecordDto(id = createdId, version = 1, createdAt = masterNow, updatedAt = masterNow))
        }
        var putAttempts = 0
        fake.putRecord = { rid, req ->
            assertEquals(id, rid)
            assertEquals(3, req.version)
            putAttempts++
            // 真实 OkHttp 透明重放模型：同一 PUT（旧 version=3）被服务端接受两次。
            // 第一次已提交（旧记录 v4、目标标签已剥离）；重放带着旧 version 到达，服务端返回 409。
            oldAfter = ZkRecordDto(id = id, version = 4, ciphertext = req.ciphertext, createdAt = existingDto.createdAt, updatedAt = masterNow)
            throw ApiException("记录版本冲突", 409, "version_conflict")
        }
        var deleteCalls = 0
        fake.deleteRecord = { _, _ ->
            deleteCalls++
            throw AssertionError("409 可能来自透明重放后的已提交 PUT：绝不能删除新副本")
        }
        fake.getRecords = { since ->
            if (since != null) throw AssertionError("409 不确定提交必须先全量回源，实际 since=$since")
            val committedOld = oldAfter ?: throw AssertionError("必须先留下已提交的旧记录 v4")
            fullResponse(
                listOf(
                    committedOld,
                    ZkRecordDto(id = createdId, version = 1, ciphertext = createdCipher, createdAt = masterNow, updatedAt = masterNow),
                ),
                listOf("工作", "个人"), cursor = 21, tagsVersion = 4,
            )
        }

        val result = kotlinx.coroutines.runBlocking { engine.batchImport("工作", "Bob----new-secret") }

        assertEquals(1, putAttempts)
        assertEquals(0, deleteCalls)
        assertEquals(listOf("createZkRecord", "updateZkRecord", "getZkRecords"), fake.calls.map { it.first })
        assertNull(fake.calls.last().second[0])
        assertTrue(result.ok)
        assertEquals(0, result.imported)
        assertEquals(1, result.updated)
        assertEquals(1, result.attached)
        assertEquals(0, result.failedCount)
        assertEquals(0, result.pending)
        assertFalse(result.partial)
        assertTrue(result.errors.isEmpty())
        assertEquals(0, engine.pendingDetaches)
        assertEquals(0, engine.pendingCreates)
        assertEquals(mapOf(id to 4, createdId to 1), engine.getAccounts().accounts.associate { it.id to it.version })
        assertEquals(listOf("个人"), engine.getAccounts().accounts.first { it.id == id }.tags)
        assertEquals(listOf("工作"), engine.getAccounts().accounts.first { it.id == createdId }.tags)
        assertEquals("new-secret", engine.reveal(createdId).password)
        assertEquals("old-secret", engine.reveal(id).password)
    }

    @Test
    fun R_M1_audit_detach409NotObservedAsCommittedKeepsBothCopiesPendingWithoutDelete() {
        val fake = FakeApi()
        val id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
        val existingDto = dto(id, 3, plain(account = "Bob", email = "bob@example.com", password = "old-secret", tags = listOf("工作", "个人"), createdAt = 100, updatedAt = 200))
        val engine = setUpActive(fake, fullResponse(listOf(existingDto), listOf("工作", "个人"), cursor = 10, tagsVersion = 4))
        kotlinx.coroutines.runBlocking { engine.refreshStatus() }
        engine.unlockWithUserKey(userKey)
        kotlinx.coroutines.runBlocking { engine.loadFull() }
        fake.calls.clear()
        var createdId = ""
        var createdCipher = ""
        fake.postRecord = { req ->
            createdId = req.id!!
            createdCipher = req.ciphertext
            ZkRecordWriteResponse(ok = true, record = ZkRecordDto(id = createdId, version = 1, createdAt = masterNow, updatedAt = masterNow))
        }
        // 纯真实并发冲突：PUT 被明确以 409 拒绝且未应用；但 409 无法与“透明重放后的已提交”区分，只能待确认。
        fake.putRecord = { _, _ -> throw ApiException("版本冲突", 409, "version_conflict") }
        var deleteCalls = 0
        fake.deleteRecord = { _, _ ->
            deleteCalls++
            throw AssertionError("并发 409 未经回源证实已提交，不得删除新副本")
        }
        fake.getRecords = { since ->
            if (since != null) throw AssertionError("409 不确定提交必须先全量回源")
            fullResponse(
                listOf(
                    existingDto,
                    ZkRecordDto(id = createdId, version = 1, ciphertext = createdCipher, createdAt = masterNow, updatedAt = masterNow),
                ),
                listOf("工作", "个人"), cursor = 20, tagsVersion = 4,
            )
        }

        val result = kotlinx.coroutines.runBlocking { engine.batchImport("工作", "Bob----new-secret") }

        assertEquals(0, deleteCalls)
        assertEquals(listOf("createZkRecord", "updateZkRecord", "getZkRecords"), fake.calls.map { it.first })
        assertNull(fake.calls.last().second[0])
        assertFalse(result.ok)
        assertEquals(0, result.imported)
        assertEquals(0, result.updated)
        assertEquals(0, result.attached)
        assertEquals(0, result.failedCount)
        assertEquals(1, result.pending)
        assertFalse(result.partial)
        assertNotNull(result.error)
        val message = result.errors.single()
        assertTrue(message.contains("提交结果待确认"))
        assertTrue(message.contains("可能仍在服务器处理中"))
        assertTrue(message.contains("已保留新副本"))
        assertTrue(message.contains("请刷新核对"))
        assertTrue(message.contains("未计入成功数"))
        assertFalse(message.contains("旧记录及标签保持不变"))
        assertFalse(message.contains("已确认未应用"))
        assertFalse(message.contains("已回滚"))
        assertEquals(1, engine.pendingDetaches)
        assertEquals(0, engine.pendingCreates)
        assertEquals(setOf(id, createdId), engine.getAccounts().accounts.map { it.id }.toSet())
        assertEquals(listOf("工作", "个人"), engine.getAccounts().accounts.first { it.id == id }.tags)
        assertEquals(3, engine.getAccounts().accounts.first { it.id == id }.version)
        assertEquals(listOf("工作"), engine.getAccounts().accounts.first { it.id == createdId }.tags)
        assertEquals("new-secret", engine.reveal(createdId).password)
        assertEquals("old-secret", engine.reveal(id).password)
    }

    @Test
    fun R_M1_audit_lateDetachCommitAfterOldStateResyncNeverDeletesNewCopyAndRefreshSeesStrippedOldRecord() {
        val fake = FakeApi()
        val id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
        val existingDto = dto(id, 3, plain(account = "Bob", email = "bob@example.com", password = "old-secret", tags = listOf("工作", "个人"), createdAt = 100, updatedAt = 200))
        val engine = setUpActive(fake, fullResponse(listOf(existingDto), listOf("工作", "个人"), cursor = 10, tagsVersion = 4))
        kotlinx.coroutines.runBlocking { engine.refreshStatus() }
        engine.unlockWithUserKey(userKey)
        kotlinx.coroutines.runBlocking { engine.loadFull() }
        fake.calls.clear()
        // 真实时序的服务端真值：create 立即落库；PUT 先离开发送但暂不提交，之后“迟到提交”才改旧行。
        val serverRows = ArrayList<ZkRecordDto>()
        serverRows.add(existingDto)
        var createdId = ""
        var deleteCalls = 0
        var lateCommit: (() -> Unit)? = null
        fake.postRecord = { req ->
            createdId = req.id!!
            val row = ZkRecordDto(id = createdId, version = 1, ciphertext = req.ciphertext, createdAt = masterNow, updatedAt = masterNow)
            serverRows.add(row)
            ZkRecordWriteResponse(ok = true, record = row)
        }
        fake.putRecord = { rid, req ->
            assertEquals(id, rid)
            assertEquals(3, req.version)
            val committed = ZkRecordDto(id = id, version = 4, ciphertext = req.ciphertext, createdAt = existingDto.createdAt, updatedAt = masterNow)
            lateCommit = {
                val idx = serverRows.indexOfFirst { it.id == id }
                serverRows[idx] = committed
            }
            // 请求已离开发送、服务端尚未提交、响应丢失（status=0）。此刻回源仍是旧状态。
            throw ApiException("连接中断：PUT 已发出但响应丢失", 0)
        }
        fake.deleteRecord = { _, _ ->
            deleteCalls++
            throw AssertionError("迟到 detach 仍可能落库：绝不能在看到旧状态后删除新副本")
        }
        fake.getRecords = { since ->
            if (since != null) throw AssertionError("不确定提交必须先全量回源")
            fullResponse(serverRows.toList(), listOf("工作", "个人"), cursor = 20, tagsVersion = 4)
        }

        val result = kotlinx.coroutines.runBlocking { engine.batchImport("工作", "Bob----new-secret") }

        val commitLater = lateCommit ?: throw AssertionError("PUT 必须已发出并留下可能迟到提交")
        // 客户端第一次全量回源看到的是旧状态：只能待确认、保留新旧两副本；不能删除、不能报成功、不能称旧记录完整。
        assertEquals(0, deleteCalls)
        assertEquals(listOf("createZkRecord", "updateZkRecord", "getZkRecords"), fake.calls.map { it.first })
        assertNull(fake.calls.last().second[0])
        assertFalse(result.ok)
        assertEquals(0, result.imported)
        assertEquals(0, result.updated)
        assertEquals(0, result.attached)
        assertEquals(0, result.failedCount)
        assertEquals(1, result.pending)
        assertFalse(result.partial)
        assertNotNull(result.error)
        val message = result.errors.single()
        assertTrue(message.contains("提交结果待确认"))
        assertTrue(message.contains("可能仍在服务器处理中"))
        assertTrue(message.contains("已保留新副本"))
        assertTrue(message.contains("请刷新核对"))
        assertTrue(message.contains("未计入成功数"))
        assertFalse(message.contains("旧记录及标签保持不变"))
        assertFalse(message.contains("旧记录及标签完整"))
        assertFalse(message.contains("已确认未应用"))
        assertFalse(message.contains("已回滚"))
        assertFalse(message.contains("已删除刚创建的新副本"))
        assertEquals(1, engine.pendingDetaches)
        assertEquals(0, engine.pendingCreates)
        assertEquals(2, engine.recordCount)
        assertEquals(listOf("工作", "个人"), engine.getAccounts().accounts.first { it.id == id }.tags)
        assertEquals(3, engine.getAccounts().accounts.first { it.id == id }.version)
        assertEquals("old-secret", engine.reveal(id).password)
        assertEquals(listOf("工作"), engine.getAccounts().accounts.first { it.id == createdId }.tags)
        assertEquals("new-secret", engine.reveal(createdId).password)

        // 迟到提交现在才落库（旧记录 v4 已剥离）；随后用户刷新：真实状态可读，新副本仍在，pending 自动消失。
        commitLater()
        kotlinx.coroutines.runBlocking { engine.loadFull() }
        assertEquals(0, deleteCalls)
        assertEquals(0, engine.pendingDetaches)
        assertEquals(2, engine.recordCount)
        val oldMeta = engine.getAccounts().accounts.first { it.id == id }
        val newMeta = engine.getAccounts().accounts.first { it.id == createdId }
        assertEquals(listOf("个人"), oldMeta.tags)
        assertEquals(4, oldMeta.version)
        assertEquals(listOf("工作"), newMeta.tags)
        assertEquals(1, newMeta.version)
        assertEquals("new-secret", engine.reveal(createdId).password)
        assertEquals("old-secret", engine.reveal(id).password)
        assertEquals(listOf(createdId), engine.getAccounts(group = "工作").accounts.map { it.id })
        assertEquals(1, fake.calls.count { it.first == "createZkRecord" })
        assertEquals(1, fake.calls.count { it.first == "updateZkRecord" })
        assertEquals(0, fake.calls.count { it.first == "deleteZkRecord" })
    }

    @Test
    fun R_M1_audit_createPost409RecordExistsWithSameIdAndCipherIsConfirmedByResyncWithoutSecondPost() {
        val fake = FakeApi()
        val engine = setUpActive(fake, fullResponse(emptyList(), emptyList(), cursor = 5))
        kotlinx.coroutines.runBlocking { engine.refreshStatus() }
        engine.unlockWithUserKey(userKey)
        kotlinx.coroutines.runBlocking { engine.loadFull() }
        fake.calls.clear()
        val serverRows = ArrayList<ZkRecordDto>()
        var postId = ""
        var postCount = 0
        fake.postRecord = { req ->
            postCount++
            postId = req.id!!
            // 模拟 OkHttp 透明重放：第一次 POST 已落库；同一 UUID+密文的重复 POST 到达服务端返回 409 record_exists。
            serverRows.add(ZkRecordDto(id = postId, version = 1, ciphertext = req.ciphertext, createdAt = masterNow, updatedAt = masterNow))
            throw ApiException("记录已存在", 409, "record_exists")
        }
        fake.getRecords = { since ->
            if (since != null) throw AssertionError("POST 409 也必须全量回源按 id+密文核对")
            fullResponse(serverRows.toList(), emptyList(), cursor = 6, tagsVersion = 0)
        }

        val created = kotlinx.coroutines.runBlocking {
            engine.createAccount(AccountWriteRequest(account = "重放账号", email = "replay@example.com", password = "replay-secret", tags = emptyList()))
        }

        assertEquals(1, postCount)
        assertEquals(listOf("createZkRecord", "getZkRecords"), fake.calls.map { it.first })
        assertEquals(postId, created.id)
        assertEquals(1, created.version)
        assertEquals(0, engine.pendingCreates)
        assertEquals(1, engine.recordCount)
        assertEquals("replay-secret", engine.reveal(postId).password)
        assertEquals(0, fake.calls.count { it.first == "deleteZkRecord" })
    }

    @Test
    fun R_M1_audit_createPost409WithDifferentCipherAtSameIdReportsWriteConflictWithoutPendingOrRetry() {
        val fake = FakeApi()
        val engine = setUpActive(fake, fullResponse(emptyList(), emptyList(), cursor = 5))
        kotlinx.coroutines.runBlocking { engine.refreshStatus() }
        engine.unlockWithUserKey(userKey)
        kotlinx.coroutines.runBlocking { engine.loadFull() }
        fake.calls.clear()
        var postId = ""
        var postCount = 0
        var otherCipher = ""
        fake.postRecord = { req ->
            postCount++
            postId = req.id!!
            otherCipher = ZkCodec.encryptRecord(vaultKey, postId, plain(account = "别的设备", email = "other@example.com", password = "other-secret", totp = "", tags = emptyList()))
            throw ApiException("记录已存在", 409, "record_exists")
        }
        fake.getRecords = { since ->
            if (since != null) throw AssertionError("POST 409 也必须全量回源按 id+密文核对")
            fullResponse(
                listOf(ZkRecordDto(id = postId, version = 2, ciphertext = otherCipher, createdAt = masterNow, updatedAt = masterNow)),
                emptyList(), cursor = 6, tagsVersion = 0,
            )
        }
        try {
            kotlinx.coroutines.runBlocking {
                engine.createAccount(AccountWriteRequest(account = "冲突账号", email = "clash@example.com", password = "clash-secret", tags = emptyList()))
            }
            org.junit.Assert.fail("回源发现同一 ID 的内容不同必须报 write_conflict")
        } catch (e: ApiException) {
            assertEquals(409, e.status)
            assertEquals("write_conflict", e.code)
            assertTrue(e.message.orEmpty().contains("同一 ID 的内容不同"))
        }
        assertEquals(1, postCount)
        assertEquals(listOf("createZkRecord", "getZkRecords"), fake.calls.map { it.first })
        assertEquals(0, engine.pendingCreates)
        assertEquals(1, engine.recordCount)
        assertEquals("other-secret", engine.reveal(postId).password)
        assertEquals(0, fake.calls.count { it.first == "deleteZkRecord" })
    }

    @Test
    fun R_M1_audit_batchFreshCreateResyncUnavailableStaysPendingNotImportedThenRefreshAdoptsLateRecord() {
        val fake = FakeApi()
        val engine = setUpActive(fake, fullResponse(emptyList(), emptyList(), cursor = 5))
        kotlinx.coroutines.runBlocking { engine.refreshStatus() }
        engine.unlockWithUserKey(userKey)
        kotlinx.coroutines.runBlocking { engine.loadFull() }
        fake.calls.clear()
        val serverRows = ArrayList<ZkRecordDto>()
        var postId = ""
        var postCipher = ""
        var lateRow: ZkRecordDto? = null
        var postCount = 0
        fake.postRecord = { req ->
            postCount++
            postId = req.id!!
            postCipher = req.ciphertext
            lateRow = ZkRecordDto(id = postId, version = 1, ciphertext = postCipher, createdAt = masterNow, updatedAt = masterNow)
            throw ApiException("网关超时，响应丢失", 504, "gateway_timeout")
        }
        fake.getRecords = { since ->
            if (since != null) throw AssertionError("创建不确定必须全量回源")
            throw ApiException("回源仍不可用", 0)
        }
        fake.deleteRecord = { _, _ -> throw AssertionError("待确认创建绝不能被补偿删除") }

        val result = kotlinx.coroutines.runBlocking { engine.batchImport("工作", "carol@example.com----brand-new") }

        assertEquals(listOf("createZkRecord", "getZkRecords"), fake.calls.map { it.first })
        assertEquals(1, postCount)
        assertFalse(result.ok)
        assertEquals(0, result.imported)
        assertEquals(0, result.updated)
        assertEquals(0, result.attached)
        assertEquals(0, result.failedCount)
        assertEquals(1, result.pending)
        assertFalse(result.partial)
        assertNotNull(result.error)
        val message = result.errors.single()
        assertTrue(message.contains("提交结果待确认"))
        assertTrue(message.contains("可能仍在服务器处理中"))
        assertTrue(message.contains("请刷新核对"))
        assertTrue(message.contains("未计入成功数"))
        assertFalse(message.contains("未创建"))
        assertFalse(message.contains("未导入"))
        assertEquals(1, engine.pendingCreates)
        assertEquals(listOf(postId), engine.pendingCreateIds)
        assertEquals(0, engine.recordCount)

        // 迟到提交落库后刷新：真实记录出现并被纳入，pending 清零，没有自动第二次 POST / DELETE。
        serverRows.add(lateRow ?: throw AssertionError("必须先留下可能迟到提交的 POST"))
        fake.getRecords = { since ->
            if (since != null) throw AssertionError("刷新应走全量")
            fullResponse(serverRows.toList(), emptyList(), cursor = 6, tagsVersion = 0)
        }
        kotlinx.coroutines.runBlocking { engine.loadFull() }
        assertEquals(0, engine.pendingCreates)
        assertEquals(1, engine.recordCount)
        assertEquals("brand-new", engine.reveal(postId).password)
        assertEquals(1, fake.calls.count { it.first == "createZkRecord" })
        assertEquals(0, fake.calls.count { it.first == "deleteZkRecord" })
    }

    @Test
    fun R_M1_audit_multiTagCreateUnconfirmedStaysPendingNeverDetachesOldRecordAndLateCommitIsSeenOnRefresh() {
        val fake = FakeApi()
        val id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
        val existingDto = dto(id, 3, plain(account = "Bob", email = "bob@example.com", password = "old-secret", tags = listOf("工作", "个人"), createdAt = 100, updatedAt = 200))
        val engine = setUpActive(fake, fullResponse(listOf(existingDto), listOf("工作", "个人"), cursor = 10, tagsVersion = 4))
        kotlinx.coroutines.runBlocking { engine.refreshStatus() }
        engine.unlockWithUserKey(userKey)
        kotlinx.coroutines.runBlocking { engine.loadFull() }
        fake.calls.clear()
        val serverRows = ArrayList<ZkRecordDto>()
        serverRows.add(existingDto)
        var createdId = ""
        var lateRow: ZkRecordDto? = null
        fake.postRecord = { req ->
            createdId = req.id!!
            // 新副本提交已离开发送但此刻服务端不可见；迟到提交稍后才落库。
            lateRow = ZkRecordDto(id = createdId, version = 1, ciphertext = req.ciphertext, createdAt = masterNow, updatedAt = masterNow)
            throw ApiException("连接中断，响应丢失", 0)
        }
        fake.putRecord = { _, _ -> throw AssertionError("创建待确认时绝不能进入 detach/修改旧记录标签") }
        fake.deleteRecord = { _, _ -> throw AssertionError("绝不能删除待确认的新副本") }
        fake.getRecords = { since ->
            if (since != null) throw AssertionError("创建不确定必须全量回源")
            fullResponse(serverRows.toList(), listOf("工作", "个人"), cursor = 10, tagsVersion = 4)
        }

        val result = kotlinx.coroutines.runBlocking { engine.batchImport("工作", "Bob----new-secret") }

        assertEquals(listOf("createZkRecord", "getZkRecords"), fake.calls.map { it.first })
        assertEquals(1, fake.calls.count { it.first == "createZkRecord" })
        assertFalse(result.ok)
        assertEquals(0, result.imported)
        assertEquals(0, result.updated)
        assertEquals(0, result.attached)
        assertEquals(0, result.failedCount)
        assertEquals(1, result.pending)
        assertFalse(result.partial)
        assertNotNull(result.error)
        val message = result.errors.single()
        assertTrue(message.contains("提交结果待确认"))
        assertTrue(message.contains("可能仍在服务器处理中"))
        assertTrue(message.contains("请刷新核对"))
        assertTrue(message.contains("未计入成功数"))
        assertFalse(message.contains("未创建"))
        assertFalse(message.contains("未导入"))
        assertEquals(1, engine.pendingCreates)
        assertEquals(0, engine.pendingDetaches)
        assertEquals(1, engine.recordCount)
        assertEquals(listOf("工作", "个人"), engine.getAccounts().accounts.single().tags)
        assertEquals(3, engine.getAccounts().accounts.single().version)
        assertEquals("old-secret", engine.reveal(id).password)
        assertEquals(0, fake.calls.count { it.first == "updateZkRecord" })
        assertEquals(0, fake.calls.count { it.first == "deleteZkRecord" })

        // 迟到提交落库后刷新：新副本出现，旧记录仍带两个标签（未进入 detach），pending 清零，不丢新密码。
        serverRows.add(lateRow ?: throw AssertionError("必须先留下可能迟到提交的 POST"))
        kotlinx.coroutines.runBlocking { engine.loadFull() }
        assertEquals(0, engine.pendingCreates)
        assertEquals(0, engine.pendingDetaches)
        assertEquals(2, engine.recordCount)
        assertEquals(listOf("工作", "个人"), engine.getAccounts().accounts.first { it.id == id }.tags)
        assertEquals(3, engine.getAccounts().accounts.first { it.id == id }.version)
        assertEquals(listOf("工作"), engine.getAccounts().accounts.first { it.id == createdId }.tags)
        assertEquals("new-secret", engine.reveal(createdId).password)
        assertEquals("old-secret", engine.reveal(id).password)
        assertEquals(1, fake.calls.count { it.first == "createZkRecord" })
        assertEquals(0, fake.calls.count { it.first == "updateZkRecord" })
        assertEquals(0, fake.calls.count { it.first == "deleteZkRecord" })
    }

    @Test
    fun M5_backupRestoreOverTagCatalogCapacityImportsRecordsButReportsMissingTagNamesAndIsNotPlainSuccess() {
        val fake = FakeApi()
        val seedPlain = plain(account = "Seed", email = "seed@example.com", password = "seed-secret", totp = "", tags = listOf("Seed"), createdAt = 100, updatedAt = 200)
        val seedDto = dto("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", 2, seedPlain)
        val engine = setUpActive(fake, fullResponse(listOf(seedDto), listOf("Seed"), cursor = 10, tagsVersion = 1))
        kotlinx.coroutines.runBlocking { engine.refreshStatus() }
        engine.unlockWithUserKey(userKey)
        kotlinx.coroutines.runBlocking { engine.loadFull() }
        fake.calls.clear()
        val backupTags = (1..20).map { "备份标签%02d".format(it) }
        val records: List<Pair<String?, ZkRecordPlain>> = (1..21).map { i ->
            val p = plain(
                account = "备份账号%02d".format(i), email = "backup%02d@example.com".format(i),
                password = "backup-secret-%02d".format(i), totp = "", tags = listOf(backupTags[(i - 1) % backupTags.size]),
                createdAt = 1000L + i, updatedAt = 2000L + i,
            )
            (null as String?) to p
        }
        val sealed = ZkBackupCodec.seal("backup-pass-2026", masterNow, backupTags, records)
        val backupJson = ZkCrypto.json.parseToJsonElement(sealed) as JsonObject
        var postCount = 0
        fake.postRecord = { req ->
            postCount++
            ZkRecordWriteResponse(ok = true, record = ZkRecordDto(id = req.id!!, version = 1, createdAt = masterNow, updatedAt = masterNow))
        }
        var tagPutCalls = 0
        fake.putTags = { _ ->
            tagPutCalls++
            throw AssertionError("容量冲突不得写入截断/挤掉已有 Seed 的标签目录")
        }

        val response = kotlinx.coroutines.runBlocking { engine.importBackupV3("backup-pass-2026", "merge-new", backupJson) }

        assertEquals(21, postCount)
        assertEquals(21, response.imported)
        assertEquals(0, response.pending)
        assertEquals(21, response.totalInBackup)
        assertEquals(0, tagPutCalls)
        // M-5：记录导入成功，但标签目录未同步必须显式告警且不能算普通 ok。
        assertFalse(response.ok)
        assertNotNull(response.error)
        val warning = response.tagWarning ?: throw AssertionError("容量冲突必须返回 tagWarning")
        assertTrue(warning.contains("20"))
        assertTrue(warning.contains("备份标签01"))
        assertTrue(warning.contains("备份标签20"))
        assertTrue(warning.contains("未同步"))
        assertTrue(response.warnings.contains(warning))
        assertTrue(response.error!!.contains("备份标签01"))
        assertEquals(listOf("Seed"), engine.currentTags)
        assertEquals(22, engine.recordCount)
        // 账号记录及其记录内标签保留，不回滚已成功导入的账号；用户需知晓目录待清理/重试。
        val restoredFirst = engine.getAccounts().accounts.first { it.account == "备份账号01" }
        assertEquals(listOf("备份标签01"), restoredFirst.tags)
        assertEquals("backup-secret-01", engine.reveal(restoredFirst.id).password)
        assertEquals(2, engine.getAccounts(group = "备份标签01").accounts.size)
        assertEquals(1, engine.getAccounts(group = "Seed").accounts.size)
    }

    @Test
    fun R_M1_audit_backupRestoreUnconfirmedCreateStaysPendingNotImportedAndRefreshAdoptsLateRecord() {
        val fake = FakeApi()
        val engine = setUpActive(fake, fullResponse(emptyList(), emptyList(), cursor = 5))
        kotlinx.coroutines.runBlocking { engine.refreshStatus() }
        engine.unlockWithUserKey(userKey)
        kotlinx.coroutines.runBlocking { engine.loadFull() }
        fake.calls.clear()
        val serverRows = ArrayList<ZkRecordDto>()
        val record = plain(account = "恢复账号", email = "restore@example.com", password = "restore-secret", totp = "", tags = emptyList(), createdAt = 1000, updatedAt = 2000)
        val sealed = ZkBackupCodec.seal("backup-pass-2026", masterNow, emptyList(), listOf((null as String?) to record))
        val backupJson = ZkCrypto.json.parseToJsonElement(sealed) as JsonObject
        var postId = ""
        var postCount = 0
        var lateRow: ZkRecordDto? = null
        fake.postRecord = { req ->
            postCount++
            postId = req.id!!
            lateRow = ZkRecordDto(id = postId, version = 1, ciphertext = req.ciphertext, createdAt = masterNow, updatedAt = masterNow)
            throw ApiException("连接中断，响应丢失", 0)
        }
        fake.getRecords = { since ->
            if (since != null) throw AssertionError("创建不确定必须全量回源")
            fullResponse(serverRows.toList(), emptyList(), cursor = 6, tagsVersion = 0)
        }
        fake.deleteRecord = { _, _ -> throw AssertionError("待确认创建绝不能被补偿删除") }

        val response = kotlinx.coroutines.runBlocking { engine.importBackupV3("backup-pass-2026", "skip", backupJson) }

        assertEquals(1, postCount)
        assertFalse(response.ok)
        assertEquals(0, response.imported)
        assertEquals(0, response.overwritten)
        assertEquals(0, response.skipped)
        assertEquals(1, response.pending)
        assertNotNull(response.error)
        assertTrue(response.error!!.contains("待确认"))
        assertTrue(response.warnings.any { it.contains("提交结果待确认") })
        assertEquals(1, engine.pendingCreates)
        assertEquals(0, engine.recordCount)
        assertEquals(listOf("createZkRecord", "getZkRecords"), fake.calls.map { it.first })

        serverRows.add(lateRow ?: throw AssertionError("必须先留下可能迟到提交的 POST"))
        kotlinx.coroutines.runBlocking { engine.loadFull() }
        assertEquals(0, engine.pendingCreates)
        assertEquals(1, engine.recordCount)
        assertEquals("restore-secret", engine.reveal(postId).password)
        assertEquals(1, postCount)
        assertEquals(0, fake.calls.count { it.first == "deleteZkRecord" })
    }

    // ---------------------------------------------------------------- R-L4：标签目录 20 上限合并不得截断假成功

    @Test
    fun R_L4_totalCapConflictWithServerConcurrent20RejectsNewTagWithoutTruncatedPut() {
        val fake = FakeApi()
        val localTags = (1..19).map { "本地%02d".format(it) }
        val serverTags = localTags + "云端20"
        val id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        val engine = setUpActive(
            fake,
            fullResponse(listOf(dto(id, 1, plain(account = "A", tags = listOf("本地01"), updatedAt = 100))), localTags, cursor = 5, tagsVersion = 4),
        )
        kotlinx.coroutines.runBlocking { engine.refreshStatus() }
        engine.unlockWithUserKey(userKey)
        kotlinx.coroutines.runBlocking { engine.loadFull() }
        fake.calls.clear()
        val serverCipher = ZkCodec.encryptTags(vaultKey, serverTags)
        val sent = ArrayList<Pair<Int, List<String>>>()
        fake.putTags = { req ->
            sent.add(req.version to ZkCodec.decryptTags(vaultKey, req.ciphertext))
            // 第一次 PUT 期间另一设备把服务器目录更新到 20 个（含“云端20”）。
            throw ApiException("标签目录已被其他设备更新", 409, "tags_version_conflict", currentVersion = 9, tagsCiphertext = serverCipher)
        }

        try {
            kotlinx.coroutines.runBlocking { engine.createTag("LocalA") }
            org.junit.Assert.fail("21st tag must not be silently dropped while reporting success")
        } catch (e: ApiException) {
            assertEquals(409, e.status)
            assertEquals("tag_limit_conflict", e.code)
            assertTrue(e.message.orEmpty().contains("20"))
            assertTrue(e.message.orEmpty().contains("LocalA"))
            assertTrue(e.message.orEmpty().contains("挤掉"))
        }

        // 只有最初的 PUT（version=4，本地19+LocalA）发生；合并后的 21→截断结果绝不能被 PUT。
        assertEquals(1, sent.size)
        assertEquals(4, sent.single().first)
        assertEquals(20, sent.single().second.size)
        assertTrue(sent.single().second.contains("LocalA"))
        assertEquals(listOf("putZkTags"), fake.calls.map { it.first })
        // 409 冲突响应带回的服务器权威目录成为本地状态：真实 20 个、版本 9，没有吞掉 LocalA 的假成功写入。
        assertEquals(serverTags, engine.currentTags)
        assertEquals(9, engine.currentTagsVersion)
        assertEquals(serverCipher, engine.currentTagsCiphertext)
    }

    @Test
    fun R_L4_renameAtFullCapStillReplacesOldNameAndPersistsNewName() {
        val fake = FakeApi()
        val old = "旧名称"
        val other = (1..19).map { "保留%02d".format(it) }
        val initialTags = listOf(old) + other
        val engine = setUpActive(fake, fullResponse(emptyList(), initialTags, cursor = 5, tagsVersion = 8))
        kotlinx.coroutines.runBlocking { engine.refreshStatus() }
        engine.unlockWithUserKey(userKey)
        kotlinx.coroutines.runBlocking { engine.loadFull() }
        fake.calls.clear()
        val sent = ArrayList<Pair<Int, List<String>>>()
        fake.putTags = { req ->
            sent.add(req.version to ZkCodec.decryptTags(vaultKey, req.ciphertext))
            ZkTagsWriteResponse(ok = true, tagsCiphertext = req.ciphertext, tagsVersion = req.version + 1)
        }

        val result = kotlinx.coroutines.runBlocking { engine.renameTag(old, "新名称") }

        assertEquals(0, result.updatedAccounts)
        assertEquals(8, sent.single().first)
        assertEquals(20, sent.single().second.size)
        assertTrue(sent.single().second.contains("新名称"))
        assertFalse(sent.single().second.contains(old))
        assertEquals(setOf("新名称") + other, engine.currentTags.toSet())
        assertEquals(9, engine.currentTagsVersion)
        assertEquals(engine.currentTags, ZkCodec.decryptTags(vaultKey, engine.currentTagsCiphertext!!))
    }

    @Test
    fun concurrentLockDuringWritesNeverEncryptsWithZeroKeyOrRepopulatesCache() {
        val fake = FakeApi()
        val r1 = dto("11111111-1111-4111-8111-111111111111", 1, plain(account = "one@example.com", tags = listOf("旧标签")))
        val r2 = dto("22222222-2222-4222-8222-222222222222", 1, plain(account = "two@example.com", tags = listOf("旧标签")))
        val engine = setUpActive(fake, fullResponse(listOf(r1, r2), listOf("旧标签"), cursor = 10, tagsVersion = 2))
        kotlinx.coroutines.runBlocking { engine.refreshStatus() }
        engine.unlockWithUserKey(userKey)
        kotlinx.coroutines.runBlocking { engine.loadFull() }
        fake.calls.clear()

        val zeroKey = ByteArray(32)
        val uploadedPuts = ArrayList<Pair<String, String>>()
        fake.putRecord = { id, req ->
            uploadedPuts.add(id to req.ciphertext)
            // 模拟首条记录上传期间主线程切后台触发 lock() 清零引擎主密钥
            engine.lock()
            ZkRecordWriteResponse(ok = true, record = ZkRecordDto(id = id, version = req.version + 1, createdAt = 1, updatedAt = masterNow))
        }

        try {
            kotlinx.coroutines.runBlocking { engine.renameTag("旧标签", "新标签") }
            org.junit.Assert.fail("lock() during renameTag must abort remaining writes with vault_locked")
        } catch (e: ApiException) {
            assertEquals(423, e.status)
            assertEquals("vault_locked", e.code)
        }

        // 仅首条已发出，且该密文必须能用原始有效 vaultKey 正常解密，绝不能使用全零密钥加密
        assertEquals(1, uploadedPuts.size)
        val (firstId, firstCt) = uploadedPuts.single()
        val decrypted = ZkCodec.decryptRecord(vaultKey, firstId, firstCt)
        assertEquals(listOf("新标签"), decrypted.tags)
        try {
            ZkCodec.decryptRecord(zeroKey, firstId, firstCt)
            org.junit.Assert.fail("ciphertext must never be decryptable with an all-zero key")
        } catch (_: ZkCryptoException) {
            // expected
        }
        // lock 后缓存必须保持清空，不能被并发返回的结果重新塞回明文
        assertFalse(engine.isUnlocked)
        assertEquals(0, engine.recordCount)
        assertTrue(engine.currentTags.isEmpty())
    }
}
