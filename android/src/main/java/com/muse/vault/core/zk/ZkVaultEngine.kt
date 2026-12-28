package com.muse.vault.core.zk

import com.muse.vault.core.AccountMeta
import com.muse.vault.core.AccountWriteRequest
import com.muse.vault.core.AccountsResponse
import com.muse.vault.core.AccountsSummary
import com.muse.vault.core.ApiException
import com.muse.vault.core.BackupImportResponse
import com.muse.vault.core.BatchImportResponse
import com.muse.vault.core.RevealResponse
import com.muse.vault.core.SessionRevocationPolicy
import com.muse.vault.core.SimpleResponse
import com.muse.vault.core.TagCountDto
import com.muse.vault.core.TagMutationResponse
import com.muse.vault.core.TagsResponse
import com.muse.vault.core.TextExportResponse
import com.muse.vault.core.TotpConfig
import com.muse.vault.core.TotpMath
import com.muse.vault.core.TotpParseOutcome
import com.muse.vault.core.TotpResponse
import com.muse.vault.core.TotpWindowDto
import com.muse.vault.core.VaultApi
import com.muse.vault.core.ZkRecordDto
import com.muse.vault.core.ZkRecordUpdateRequest
import com.muse.vault.core.ZkRecordWriteRequest
import com.muse.vault.core.ZkRecordsResponse
import com.muse.vault.core.ZkStatusResponse
import com.muse.vault.core.ZkTagsRequest
import com.muse.vault.core.apiCall
import com.muse.vault.core.offline.OfflineRecord
import com.muse.vault.core.offline.OfflineSnapshot
import kotlinx.coroutines.CancellationException
import kotlinx.serialization.json.JsonObject
import java.util.UUID
import kotlin.math.floor

/**
 * v3 零知识保险箱的纯 JVM 内存引擎（不依赖 Android API，可用假 VaultApi 单测）。
 *
 * - VaultKey、解密后的完整记录/标签只存在于本对象内存；[lock] 清零并丢弃。
 * - active 后所有业务方法只走 /api/zk/ 下的盲存储接口，绝不回退 /api/accounts 等旧接口。
 * - 业务写入使用乐观锁（POST/PUT/DELETE 带 version）；冲突抛 409 ApiException，不静默覆盖。
 * - 网络 401（非 invalid_password）先触发 [onRevoked]；仅当回调确认该错误所属 tag 仍是当前会话才吊销。
 *   已被 logout/新登录取代的迟到 401 映射为 session_changed 409，绝不能误清随后建立的新会话。
 */
class ZkVaultEngine(
    private val api: () -> VaultApi,
    private val wallClock: () -> Long = { System.currentTimeMillis() },
    private val monotonic: () -> Long = { System.nanoTime() / 1_000_000L },
    private val onRevoked: (ApiException) -> Boolean = { true },
) {
    enum class Mode { LEGACY, MIGRATING, ACTIVE }

    @Volatile
    var mode: Mode = Mode.LEGACY
        private set

    @Volatile
    var zkEnabled: Boolean = false
        private set

    @Volatile
    var keyBundleRaw: JsonObject? = null
        private set
    @Volatile
    var keyBundle: ZkKeyBundle? = null
        private set

    private class Cached(val dto: ZkRecordDto, val plain: ZkRecordPlain)

    /** R-M1：结果不确定的创建尝试，只保留 (id, 密文) 供后续全量/增量回源核验，不保存任何新的明文。 */
    private class PendingCreate(val id: String, val ciphertext: String)

    /**
     * R-M1：新副本已确认创建、但旧记录 detach PUT 结果不确定。
     * 保留新旧两副本，绝不自动删除新副本或重试 detach；由后续回源核验是否已提交。
     */
    private class PendingDetach(
        val sourceId: String,
        val sourceVersion: Int,
        val sourceCiphertext: String,
        val newId: String,
        val newCiphertext: String,
        val targetTag: String,
    )

    private val pendingCreateAttempts = LinkedHashMap<String, PendingCreate>()
    private val pendingDetachAttempts = LinkedHashMap<String, PendingDetach>()

    /** createPlain 的集中结果：确认成功（含回源核验成功）/ 提交结果待确认（未计入成功、不自动重试）。 */
    private sealed interface CreateOutcome {
        data class Confirmed(val cached: Cached) : CreateOutcome
        data class Pending(val id: String, val reason: String) : CreateOutcome
    }

    private class KeySnapshot(val key: ByteArray, val epoch: Long)

    // 统一保护 vaultKey、keyEpoch、cache、tags、cursor 与 pending 集合的并发读写；持锁期间不发起任何网络 IO 或耗时 KDF。
    private val stateLock = Any()
    private var keyEpoch: Long = 0L

    private val cache = LinkedHashMap<String, Cached>()
    private var tags: List<String> = emptyList()
    private var tagsCiphertext: String? = null
    private var tagsVersion: Int = 0
    private var cursor: Long = 0L
    @Volatile
    private var vaultKey: ByteArray? = null
    private var serverNowBase: Long = 0L
    private var elapsedBase: Long = 0L

    val isActive: Boolean get() = mode == Mode.ACTIVE
    val isUnlocked: Boolean get() = synchronized(stateLock) { mode == Mode.ACTIVE && vaultKey != null }
    val isMigrating: Boolean get() = mode == Mode.MIGRATING
    val recordCount: Int get() = synchronized(stateLock) { cache.size }
    val currentTags: List<String> get() = synchronized(stateLock) { tags.toList() }
    val currentTagsCiphertext: String? get() = synchronized(stateLock) { tagsCiphertext }
    val currentTagsVersion: Int get() = synchronized(stateLock) { tagsVersion }
    val currentCursor: Long get() = synchronized(stateLock) { cursor }

    /** 仍待服务器核验的创建尝试数；后续刷新/回源看到同 ID 且密文一致的记录后自动转为已确认。 */
    val pendingCreates: Int get() = synchronized(stateLock) { pendingCreateAttempts.size }

    /** 已保留新副本但旧记录剥离结果未确认的操作数；刷新看到旧记录已剥离且新副本仍在后自动清除。 */
    val pendingDetaches: Int get() = synchronized(stateLock) { pendingDetachAttempts.size }

    /** 仅供测试/界面核对：待确认创建尝试的客户端 ID（不含明文）。 */
    val pendingCreateIds: List<String> get() = synchronized(stateLock) { pendingCreateAttempts.keys.toList() }

    /** 仅供测试/界面核对：待确认剥离操作对应的新副本 ID。 */
    val pendingDetachIds: List<String> get() = synchronized(stateLock) { pendingDetachAttempts.keys.toList() }

    /** 仅供硬件认证封装使用：在状态锁内原子校验并返回 VaultKey 的临时副本，调用方必须在用完后 fill(0)。 */
    fun copyVaultKeyForWrap(): ByteArray? = synchronized(stateLock) {
        val key = vaultKey?.takeIf { mode == Mode.ACTIVE } ?: return@synchronized null
        val bundle = keyBundle ?: return@synchronized null
        if (!ZkCrypto.verifyVaultKeyCheck(bundle, key)) return@synchronized null
        key.copyOf()
    }

    /** 校验当前内存中的 VaultKey 是否仍与最新服务端密钥包的 keyCheck 一致（离线切回在线时复核）。 */
    fun verifyCurrentKeyMatchesBundle(): Boolean = synchronized(stateLock) {
        val key = vaultKey?.takeIf { mode == Mode.ACTIVE } ?: return@synchronized false
        val bundle = keyBundle ?: return@synchronized false
        runCatching { ZkCrypto.verifyVaultKeyCheck(bundle, key) }.getOrDefault(false)
    }

    /** 当前校准后的服务端时间（毫秒）。status.serverNow 为基准，叠加开机单调时钟。 */
    fun calibratedNowMs(): Long = synchronized(stateLock) {
        if (vaultKey == null) return@synchronized wallClock()
        if (serverNowBase > 0L) serverNowBase + (monotonic() - elapsedBase) else wallClock()
    }

    private fun calibratedNowMsUnsafe(): Long = synchronized(stateLock) {
        if (serverNowBase > 0L) serverNowBase + (monotonic() - elapsedBase) else wallClock()
    }

    /** 在状态锁内拷贝当前 VaultKey 与解锁代际，确保后台并发 lock() 绝不会把进行中的加密密钥原地清零。 */
    private fun snapshotKey(): KeySnapshot = synchronized(stateLock) {
        val current = vaultKey?.takeIf { mode == Mode.ACTIVE }
            ?: throw ApiException("保险箱尚未解锁，请先输入用户密钥", 423)
        KeySnapshot(current.copyOf(), keyEpoch)
    }

    private suspend fun <T> withKeySnapshot(block: suspend (key: ByteArray, epoch: Long) -> T): T {
        val snap = snapshotKey()
        return try {
            block(snap.key, snap.epoch)
        } finally {
            snap.key.fill(0)
        }
    }

    private fun <T> withKeySnapshotSync(block: (key: ByteArray, epoch: Long) -> T): T {
        val snap = snapshotKey()
        return try {
            block(snap.key, snap.epoch)
        } finally {
            snap.key.fill(0)
        }
    }

    private fun isKeyEpochActiveLocked(epoch: Long): Boolean =
        mode == Mode.ACTIVE && vaultKey != null && keyEpoch == epoch

    private fun ensureKeyEpoch(epoch: Long) {
        val valid = synchronized(stateLock) { isKeyEpochActiveLocked(epoch) }
        if (!valid) throw ApiException("保险箱已锁定，操作已中止", 423, "vault_locked")
    }

    private suspend fun <T> zkCall(block: suspend () -> T): T {
        try {
            return apiCall(block)
        } catch (e: ApiException) {
            if (SessionRevocationPolicy.isRevocation(e)) {
                // 回调必须把吊销绑定到产生错误的请求 tag/origin/epoch，并仅在实际清除了该会话时返回 true。
                // 返回 false（旧请求迟到）或回调失败时，不擦新会话，并把错误降为非吊销的 session_changed。
                val revokedCurrentSession = runCatching { onRevoked(e) }.getOrDefault(false)
                if (!revokedCurrentSession) {
                    throw ApiException("登录会话已切换，已丢弃旧的吊销结果", 409, "session_changed")
                }
            }
            throw e
        }
    }

    /* ==================== 状态与解锁 ==================== */

    /** 查询 /api/zk/status 并更新模式。网络错误向上抛出，调用方不得猜测为 legacy。 */
    suspend fun refreshStatus(): ZkStatusResponse {
        val response = zkCall { api().zkStatus() }
        val nextMode = when {
            response.zkState.equals("migrating", ignoreCase = true) && !response.zkEnabled -> Mode.MIGRATING
            response.zkEnabled || response.zkState.equals("active", ignoreCase = true) -> Mode.ACTIVE
            else -> Mode.LEGACY
        }
        val parsedBundle = if (nextMode == Mode.ACTIVE) {
            response.keyBundle?.let { raw -> runCatching { ZkCrypto.parseKeyBundle(raw.toString()) }.getOrNull() }
        } else {
            null
        }
        synchronized(stateLock) {
            zkEnabled = response.zkEnabled
            mode = nextMode
            if (nextMode == Mode.ACTIVE) {
                keyBundleRaw = response.keyBundle
                keyBundle = parsedBundle
                if (response.serverNow > 0L) {
                    serverNowBase = response.serverNow
                    elapsedBase = monotonic()
                }
            } else {
                keyBundleRaw = null
                keyBundle = null
                wipeKeyAndCacheLocked()
            }
        }
        return response
    }

    /** 用用户密钥（NFKC → PBKDF2 → HKDF）解包 VaultKey；错误密钥抛 ZkCryptoException(WRONG_KEY)。 */
    fun unlockWithUserKey(userKey: String) {
        val bundle = synchronized(stateLock) { keyBundle }
            ?: throw ApiException("服务器密钥包缺失或格式无效，无法解锁", 422)
        val derived = ZkCrypto.unlockKeyBundle(bundle, userKey)
        try {
            adoptVaultKey(derived)
        } finally {
            derived.fill(0)
        }
    }

    /** 采用已在外部解出的 32 字节 VaultKey（硬件解封路径）；复制后清零调用方数组。 */
    fun adoptVaultKey(raw: ByteArray) {
        if (raw.size != ZkCrypto.VAULT_KEY_BYTES) throw ApiException("解锁得到的 VaultKey 长度无效", 422)
        synchronized(stateLock) {
            // keyCheck 是采用 VaultKey 的必要条件：没有密钥包（无法校验）同样拒绝，不允许跳过校验。
            val bundle = keyBundle ?: throw ZkCryptoException("缺少密钥包，无法校验 VaultKey", ZkCryptoException.Kind.INVALID)
            if (!ZkCrypto.verifyVaultKeyCheck(bundle, raw)) {
                throw ZkCryptoException("解出的 VaultKey 与密钥包 keyCheck 不匹配", ZkCryptoException.Kind.WRONG_KEY)
            }
            keyEpoch += 1L
            vaultKey?.fill(0)
            vaultKey = raw.copyOf()
        }
    }

    /** 离线冷启动：从快照内嵌的 key_bundle 建立 active 模式（无需网络）。 */
    fun enterOfflineWithBundle(bundleRaw: JsonObject) {
        val parsed = ZkCrypto.parseKeyBundle(bundleRaw.toString())
        synchronized(stateLock) {
            keyBundleRaw = bundleRaw
            keyBundle = parsed
            zkEnabled = true
            mode = Mode.ACTIVE
            wipeKeyAndCacheLocked()
        }
    }

    /** 在线解锁后网络失败回退离线快照时，仅改挂快照中的 key_bundle，保留已解出的 VaultKey。 */
    fun attachBundleFromSnapshot(bundleRaw: JsonObject) {
        val parsed = ZkCrypto.parseKeyBundle(bundleRaw.toString())
        synchronized(stateLock) {
            keyBundleRaw = bundleRaw
            keyBundle = parsed
            zkEnabled = true
            mode = Mode.ACTIVE
        }
    }

    /** 丢弃 VaultKey 与所有解密缓存（保留已公开的 keyBundle 供重新解锁；锁屏/切后台调用）。 */
    fun lock() {
        synchronized(stateLock) { wipeKeyAndCacheLocked() }
    }

    /** 退出/吊销：连同 keyBundle、状态、服务器校准时钟一起清理。 */
    fun resetCompletely() {
        synchronized(stateLock) {
            wipeKeyAndCacheLocked()
            keyBundleRaw = null
            keyBundle = null
            zkEnabled = false
            mode = Mode.LEGACY
            serverNowBase = 0L
            elapsedBase = 0L
        }
    }

    private fun wipeKeyAndCacheLocked() {
        keyEpoch += 1L
        vaultKey?.fill(0)
        vaultKey = null
        cache.clear()
        tags = emptyList()
        tagsCiphertext = null
        tagsVersion = 0
        cursor = 0L
        pendingCreateAttempts.clear()
        pendingDetachAttempts.clear()
    }

    /* ==================== 全量 / 增量同步 ==================== */

    /** 全量拉取并替换内存缓存；任一记录解密失败则整体失败且不破坏旧缓存。 */
    suspend fun loadFull() {
        withKeySnapshot { key, epoch ->
            loadFullWithSnapshot(key, epoch)
        }
    }

    private suspend fun loadFullWithSnapshot(key: ByteArray, epoch: Long) {
        ensureKeyEpoch(epoch)
        val response = zkCall { api().getZkRecords(null) }
        replaceFromFull(key, epoch, response)
    }

    private fun replaceFromFull(key: ByteArray, epoch: Long, response: ZkRecordsResponse) {
        val newCache = LinkedHashMap<String, Cached>()
        for (dto in response.records) {
            if (dto.id.isBlank()) throw ZkCryptoException("服务器返回了缺少 ID 的记录")
            val plain = ZkCodec.decryptRecord(key, dto.id, dto.ciphertext)
            newCache[dto.id] = Cached(dto.copy(version = dto.version.coerceAtLeast(1)), plain)
        }
        val newTagsCipher = response.tagsCiphertext
        val newTags: List<String> = if (newTagsCipher.isNullOrBlank()) emptyList() else ZkCodec.decryptTags(key, newTagsCipher)
        val normalizedTags = normalizeCustomTags(newTags)
        synchronized(stateLock) {
            if (!isKeyEpochActiveLocked(epoch)) {
                throw ApiException("保险箱已锁定，操作已中止", 423, "vault_locked")
            }
            cache.clear()
            cache.putAll(newCache)
            tags = normalizedTags
            tagsCiphertext = newTagsCipher
            tagsVersion = response.tagsVersion.coerceAtLeast(0)
            cursor = response.cursor.coerceAtLeast(0L)
            reconcilePendingWritesLocked()
        }
    }

    /** 从增量响应合并：records 为当前行，deletedIds 为已删除 ID，tags 取最新，full=true 时按全量替换。 */
    private fun applyDelta(key: ByteArray, epoch: Long, response: ZkRecordsResponse) {
        if (response.full) {
            replaceFromFull(key, epoch, response)
            return
        }
        val decodedUpdates = LinkedHashMap<String, Cached>()
        for (dto in response.records) {
            if (dto.id.isBlank()) continue
            val plain = ZkCodec.decryptRecord(key, dto.id, dto.ciphertext)
            decodedUpdates[dto.id] = Cached(dto.copy(version = dto.version.coerceAtLeast(1)), plain)
        }
        val rawTags = response.tagsCiphertext
        val decodedTags = if (!rawTags.isNullOrBlank()) normalizeCustomTags(ZkCodec.decryptTags(key, rawTags)) else null
        synchronized(stateLock) {
            if (!isKeyEpochActiveLocked(epoch)) {
                throw ApiException("保险箱已锁定，操作已中止", 423, "vault_locked")
            }
            cache.putAll(decodedUpdates)
            for (deletedId in response.deletedIds) cache.remove(deletedId)
            if (decodedTags != null) {
                tags = decodedTags
                tagsCiphertext = rawTags
            }
            if (response.tagsVersion > 0) tagsVersion = response.tagsVersion
            if (response.cursor > 0L) cursor = response.cursor
            reconcilePendingWritesLocked()
        }
    }

    /**
     * 回源只做“确认成功”的收敛，绝不把“仍未看见”当成未提交。
     * - 待确认创建：缓存出现同 ID 且密文一致的记录 → 确认成功（移出 pending）。
     * - 待确认剥离：源记录版本前进/密文变化/已去掉目标标签，且新副本 id+密文仍完整 → 确认成功（移出 pending）。
     * 其它情况继续保留 pending，由界面提示用户刷新核对。
     */
    private fun reconcilePendingWritesLocked() {
        val createIt = pendingCreateAttempts.entries.iterator()
        while (createIt.hasNext()) {
            val p = createIt.next().value
            val now = cache[p.id]
            if (now != null && now.dto.ciphertext == p.ciphertext) createIt.remove()
        }
        val detachIt = pendingDetachAttempts.entries.iterator()
        while (detachIt.hasNext()) {
            val p = detachIt.next().value
            val sourceNow = cache[p.sourceId]
            val newNow = cache[p.newId]
            val newCopyIntact = newNow != null && newNow.dto.ciphertext == p.newCiphertext
            val sourceDetached = sourceNow != null &&
                sourceNow.dto.version > p.sourceVersion &&
                sourceNow.dto.ciphertext != p.sourceCiphertext &&
                sourceNow.plain.tags.none { it.equals(p.targetTag, ignoreCase = true) }
            if (newCopyIntact && sourceDetached) detachIt.remove()
        }
    }

    /**
     * 联网同步：首次或 cursor 失效时全量；否则 since=cursor 拉增量并处理 hasMore。
     * 以服务端为权威；409/400/410/422 等游标类错误自动回退全量。网络错误/401 原样抛出。
     */
    suspend fun syncFromCloud() {
        withKeySnapshot { key, epoch ->
            var since = synchronized(stateLock) { cursor }
            if (since <= 0L) {
                loadFullWithSnapshot(key, epoch)
                return@withKeySnapshot
            }
            var loop = 0
            while (true) {
                ensureKeyEpoch(epoch)
                val response: ZkRecordsResponse = try {
                    zkCall { api().getZkRecords(since) }
                } catch (e: ApiException) {
                    if (isCursorFallback(e)) {
                        loadFullWithSnapshot(key, epoch)
                        return@withKeySnapshot
                    }
                    throw e
                }
                applyDelta(key, epoch, response)
                val next = response.cursor.takeIf { it > 0L } ?: since
                val advanced = next > since
                since = next
                synchronized(stateLock) {
                    if (isKeyEpochActiveLocked(epoch)) cursor = next
                }
                if (!response.hasMore || !advanced) break
                loop++
                if (loop >= 500) break
            }
        }
    }

    private fun isCursorFallback(e: ApiException): Boolean =
        e.code != "session_changed" &&
            e.status in 400..499 && e.status != 401 && e.status != 403 && e.status != 429

    /* ==================== 离线快照装载 / 导出 ==================== */

    /** 用已解锁的 VaultKey 解密离线快照到内存（不联网）；任何一条失败抛 ZkCryptoException。 */
    fun loadFromSnapshot(snapshot: OfflineSnapshot) {
        withKeySnapshotSync { key, epoch ->
            val newCache = LinkedHashMap<String, Cached>()
            for (record in snapshot.records) {
                if (record.id.isBlank()) throw ZkCryptoException("离线快照包含缺少 ID 的记录")
                val plain = ZkCodec.decryptRecord(key, record.id, record.ciphertext)
                newCache[record.id] = Cached(
                    ZkRecordDto(
                        id = record.id, version = record.version.coerceAtLeast(1), ciphertext = record.ciphertext,
                        createdAt = record.createdAt, updatedAt = record.updatedAt,
                    ),
                    plain,
                )
            }
            val snapshotTags = if (snapshot.tagsCiphertext.isBlank()) emptyList() else ZkCodec.decryptTags(key, snapshot.tagsCiphertext)
            val normalizedTags = normalizeCustomTags(snapshotTags)
            synchronized(stateLock) {
                if (!isKeyEpochActiveLocked(epoch)) {
                    throw ApiException("保险箱已锁定，操作已中止", 423, "vault_locked")
                }
                cache.clear()
                cache.putAll(newCache)
                tags = normalizedTags
                tagsCiphertext = snapshot.tagsCiphertext.ifBlank { null }
                tagsVersion = snapshot.tagsVersion.coerceAtLeast(0)
                cursor = snapshot.cursor.coerceAtLeast(0L)
            }
        }
    }

    /** 当前内存中的密文事实（全量、已与服务端同步）用于构建离线快照。 */
    fun toOfflineRecords(): List<OfflineRecord> = synchronized(stateLock) {
        cache.values.map { c ->
            OfflineRecord(
                id = c.dto.id,
                version = c.dto.version.coerceAtLeast(1),
                createdAt = c.dto.createdAt,
                updatedAt = c.dto.updatedAt,
                ciphertext = c.dto.ciphertext,
            )
        }
    }

    /* ==================== 本地读：列表 / 搜索 / 排序 / TOTP / reveal ==================== */

    fun getAccounts(
        limit: Int = 40,
        offset: Int = 0,
        group: String? = null,
        query: String? = null,
        sort: String = "updated",
    ): AccountsResponse {
        val (all, customTags, nowMs) = synchronized(stateLock) {
            Triple(cache.values.toList(), mergedCustomTagsLocked(), if (serverNowBase > 0L) serverNowBase + (monotonic() - elapsedBase) else wallClock())
        }
        val summary = buildSummary(all, customTags)
        val needle = query?.trim()?.lowercase().orEmpty()
        val filtered = all.filter { c ->
            val inGroup = when {
                group.isNullOrBlank() -> true
                group == ZkTextCodec.UNTAGGED -> c.plain.tags.isEmpty()
                else -> c.plain.tags.any { it.equals(group, ignoreCase = true) }
            }
            if (!inGroup) return@filter false
            if (needle.isEmpty()) return@filter true
            c.plain.account.lowercase().contains(needle) ||
                c.plain.email.lowercase().contains(needle) ||
                c.plain.tags.any { it.lowercase().contains(needle) }
        }.sortedWith(comparatorFor(sort))
        val safeLimit = limit.coerceIn(1, 500)
        val safeOffset = offset.coerceAtLeast(0)
        val page = filtered.drop(safeOffset).take(safeLimit)
        return AccountsResponse(
            accounts = page.map { toMeta(it) },
            tags = customTags,
            decryptFailedCount = 0,
            legacyV1Count = 0,
            serverNow = nowMs,
            total = filtered.size,
            hasMore = safeOffset + page.size < filtered.size,
            nextOffset = safeOffset + page.size,
            summary = summary,
        )
    }

    private fun comparatorFor(sort: String): Comparator<Cached> = when (sort) {
        "account_asc" -> compareBy<Cached> { it.plain.account.ifBlank { it.plain.email }.lowercase() }.thenBy { it.dto.id }
        "account_desc" -> compareByDescending<Cached> { it.plain.account.ifBlank { it.plain.email }.lowercase() }.thenBy { it.dto.id }
        else -> compareByDescending<Cached> { effectiveUpdatedAt(it) }.thenBy { it.dto.id }
    }

    private fun effectiveUpdatedAt(c: Cached): Long = c.plain.updatedAt.takeIf { it > 0L } ?: c.dto.updatedAt

    private fun buildSummary(all: List<Cached>, customTags: List<String>): AccountsSummary {
        val counts = LinkedHashMap<String, Pair<String, Int>>()
        for (name in customTags) counts[name.lowercase()] = name to 0
        for (c in all) {
            for (tag in c.plain.tags.distinctBy { it.lowercase() }) {
                val existing = counts[tag.lowercase()]
                counts[tag.lowercase()] = (existing?.first ?: tag) to ((existing?.second ?: 0) + 1)
            }
        }
        return AccountsSummary(
            total = all.size,
            withTotp = all.count { it.plain.totpSecret.isNotBlank() },
            untagged = all.count { it.plain.tags.isEmpty() },
            tagCounts = counts.values.map { TagCountDto(it.first, it.second) },
        )
    }

    private fun mergedCustomTagsLocked(): List<String> {
        val merged = LinkedHashMap<String, String>()
        for (tag in tags) if (tag.isNotBlank()) merged.putIfAbsent(tag.lowercase(), tag)
        return merged.values.toList()
    }

    private fun toMeta(c: Cached): AccountMeta {
        val p = c.plain
        val period = p.totpPeriod.takeIf { it in 1..3600 } ?: 30
        val digits = p.totpDigits.takeIf { it == 6 || it == 8 } ?: 6
        val algorithm = TotpMath.normalizeAlgorithm(p.totpAlgorithm) ?: "SHA1"
        return AccountMeta(
            id = c.dto.id,
            account = p.account,
            email = p.email,
            tags = normalizeCustomTags(p.tags),
            hasPassword = p.password.isNotEmpty(),
            passwordLength = p.password.length,
            hasTotp = p.totpSecret.isNotBlank(),
            totpSecretLength = p.totpSecret.length,
            totpAlgorithm = algorithm,
            totpDigits = digits,
            totpPeriod = period,
            version = c.dto.version.coerceAtLeast(1),
            createdAt = p.createdAt.takeIf { it > 0L } ?: c.dto.createdAt,
            updatedAt = p.updatedAt.takeIf { it > 0L } ?: c.dto.updatedAt,
            broken = false,
        )
    }

    /** v3 reveal 完全来自内存明文，不发任何网络请求。 */
    fun reveal(id: String): RevealResponse = synchronized(stateLock) {
        if (mode != Mode.ACTIVE || vaultKey == null) {
            throw ApiException("保险箱尚未解锁，请先输入用户密钥", 423)
        }
        val c = cache[id] ?: throw ApiException("记录不存在或已删除，请刷新后重试", 404)
        RevealResponse(id = id, password = c.plain.password, totpSecret = c.plain.totpSecret)
    }

    /** 本机校准时钟本地计算 TOTP（不使用服务端 /api/totp）。 */
    fun getTotp(ids: String, windows: Int = 4): TotpResponse {
        val requestedIds = ids.split(',').map { it.trim() }.filter { it.isNotEmpty() }
        val snapshot: Pair<Long, List<Pair<String, ZkRecordPlain>>> = synchronized(stateLock) {
            if (vaultKey == null || mode != Mode.ACTIVE) {
                return TotpResponse(serverNow = wallClock(), codes = emptyMap())
            }
            val nowMs = if (serverNowBase > 0L) serverNowBase + (monotonic() - elapsedBase) else wallClock()
            val list = requestedIds.mapNotNull { id -> cache[id]?.plain?.let { id to it } }
            nowMs to list
        }
        val (nowMs, items) = snapshot
        val count = windows.coerceIn(1, 10)
        val result = LinkedHashMap<String, TotpWindowDto>()
        for ((id, plain) in items) {
            if (plain.totpSecret.isBlank()) continue
            val period = plain.totpPeriod.takeIf { it in 1..3600 } ?: 30
            val digits = plain.totpDigits.takeIf { it == 6 || it == 8 } ?: 6
            val algorithm = TotpMath.normalizeAlgorithm(plain.totpAlgorithm) ?: "SHA1"
            val config = TotpConfig(secret = plain.totpSecret, algorithm = algorithm, digits = digits, period = period)
            try {
                val periodMs = period * 1000.0
                val currentWindow = floor(nowMs / periodMs).toLong()
                val codes = (0 until count).map { i -> TotpMath.generate(config, (currentWindow + i) * period) }
                result[id] = TotpWindowDto(
                    window = currentWindow, period = period, digits = digits, algorithm = algorithm,
                    codes = codes, code = codes.firstOrNull(), nextCode = codes.getOrNull(1), error = null,
                )
            } catch (_: Exception) {
                result[id] = TotpWindowDto(error = true)
            }
        }
        return TotpResponse(serverNow = nowMs, codes = result)
    }

    /* ==================== 业务写：账号 ==================== */

    suspend fun createAccount(request: AccountWriteRequest): AccountMeta = withKeySnapshot { key, epoch ->
        val now = wallClock()
        val plainTags = normalizeCustomTags(request.tags)
        val plain = ZkRecordPlain(
            account = request.account.trim(), email = request.email.trim(), password = request.password,
            totpSecret = request.totpSecret, totpAlgorithm = normalizeAlgorithm(request.totpAlgorithm),
            totpDigits = request.totpDigits, totpPeriod = request.totpPeriod, tags = plainTags,
            createdAt = now, updatedAt = now,
        )
        when (val outcome = createPlain(key, epoch, UUID.randomUUID().toString(), plain)) {
            is CreateOutcome.Confirmed -> {
                runCatching { mergeCustomTagsBestEffort(key, epoch, plainTags) }
                toMeta(outcome.cached)
            }
            is CreateOutcome.Pending -> throw ApiException(
                "创建账号的提交结果待确认：${outcome.reason}。可能仍在服务器处理中，新记录可能稍后出现；已保留本次尝试信息（同一 ID 与密文），未自动重试或换 ID 重发，请刷新核对",
                0,
                "write_unconfirmed",
            )
        }
    }

    /**
     * 创建统一入口（新增账号 / 多标签另存 / 文本新增 / 备份恢复）。
     *
     * - 发送前固定客户端 UUID + 密文，POST 永不自动重发，也绝不换 UUID 重试。
     * - 明确 4xx 拒绝（400/422 等，408/409/425/429 除外）抛 ApiException：确定失败。
     * - 其余失败（status 0/408/409/425/429/5xx、3xx/未知/响应不可核验）一律先登记 pending，
     *   再强制全量回源按 id+密文核验：
     *   · 已存在且密文一致 → 确认成功，返回真实版本并纳入缓存/计数；
     *   · 已存在但密文不同 → 明确 write_conflict（不是本次内容，未重试）；
     *   · 回源未见该记录或回源失败 → 保持 pending，返回 CreateOutcome.Pending，由调用方如实报“待确认”。
     *   “回源暂时未见”不能证明稍后不会迟到提交，绝不能据此断言未创建或自动换 ID 重发。
     */
    private suspend fun createPlain(key: ByteArray, epoch: Long, id: String, plain: ZkRecordPlain): CreateOutcome {
        val ct = ZkCodec.encryptRecord(key, id, plain)
        ensureKeyEpoch(epoch)
        val resp = try {
            zkCall { api().createZkRecord(ZkRecordWriteRequest(id, ct)) }
        } catch (e: CancellationException) {
            throw e
        } catch (e: ApiException) {
            if (!isAmbiguousCommitFailure(e)) throw e
            return reconcileUncertainCreate(key, epoch, id, ct, e)
        } catch (e: Exception) {
            // 响应不可核验（例如传输/序列化异常没有包装成 ApiException）：与丢响应同等对待。
            return reconcileUncertainCreate(key, epoch, id, ct, ApiException(e.message ?: "响应不可核验", 0, "write_unconfirmed"))
        }
        val returned = resp.record
        val savedId = returned.id.ifBlank { id }
        val dto = ZkRecordDto(
            id = savedId, version = returned.version.takeIf { it > 0 } ?: 1, ciphertext = ct,
            createdAt = returned.createdAt.takeIf { it > 0 } ?: plain.createdAt,
            updatedAt = returned.updatedAt.takeIf { it > 0 } ?: plain.updatedAt,
        )
        val cached = Cached(dto, plain.copy(createdAt = plain.createdAt.takeIf { it > 0 } ?: dto.createdAt, updatedAt = plain.updatedAt.takeIf { it > 0 } ?: dto.updatedAt))
        synchronized(stateLock) {
            if (!isKeyEpochActiveLocked(epoch)) {
                throw ApiException("保险箱已锁定，操作已中止", 423, "vault_locked")
            }
            pendingCreateAttempts.remove(id)
            cache[savedId] = cached
        }
        return CreateOutcome.Confirmed(cached)
    }

    /**
     * 不确定创建的统一核验（只针对 id+密文，不重发 POST）。
     * 先登记 pending：即使随后回源被取消/吊销/失败，也保留“可能已提交”的尝试信息。
     */
    private suspend fun reconcileUncertainCreate(key: ByteArray, epoch: Long, id: String, ct: String, failure: ApiException): CreateOutcome {
        synchronized(stateLock) {
            if (!isKeyEpochActiveLocked(epoch)) {
                throw ApiException("保险箱已锁定，操作已中止", 423, "vault_locked")
            }
            pendingCreateAttempts[id] = PendingCreate(id, ct)
        }
        val reason = failure.message ?: "响应丢失/超时"
        var resyncFailure: Exception? = null
        try {
            loadFullWithSnapshot(key, epoch)
        } catch (re: CancellationException) {
            throw re
        } catch (re: Exception) {
            resyncFailure = re
        }
        if (resyncFailure == null) {
            val now = synchronized(stateLock) { cache[id] }
            if (now != null) {
                if (now.dto.ciphertext == ct) {
                    synchronized(stateLock) {
                        if (isKeyEpochActiveLocked(epoch)) pendingCreateAttempts.remove(id)
                    }
                    return CreateOutcome.Confirmed(now)
                }
                synchronized(stateLock) {
                    if (isKeyEpochActiveLocked(epoch)) pendingCreateAttempts.remove(id)
                }
                throw ApiException("创建记录的结果冲突：回源发现同一 ID 的内容不同，未重试写入；请刷新核对", 409, "write_conflict")
            }
            // 回源（当前）没有看到记录：不能证明在途请求之后不会落库 → 保持 pending，由调用方报“待确认”。
            return CreateOutcome.Pending(id, "$reason；回源暂未见到本次记录，可能仍在服务器处理中")
        }
        val sessionLost = SessionRevocationPolicy.isRevocation(resyncFailure) ||
            (resyncFailure is ApiException && (resyncFailure.code == "session_changed" || resyncFailure.code == "vault_locked"))
        if (sessionLost) throw resyncFailure
        return CreateOutcome.Pending(id, "$reason；回源核对也失败（${resyncFailure.message ?: "未知错误"}），可能仍在服务器处理中")
    }

    /**
     * 只有明确的 4xx 拒绝（408/409/425/429 除外，且不是会话吊销/切换）才可视为“服务器确定未应用”。
     * 其余（status 0/408/429/5xx/3xx/未知，以及 409）都可能来自已提交但响应丢失：
     * 必须按不确定处理——全量回源核验，绝不自动删除新副本、绝不换 ID 重发。
     */
    private fun isAmbiguousCommitFailure(error: ApiException): Boolean {
        if (SessionRevocationPolicy.isRevocation(error) || error.code == "session_changed" || error.code == "vault_locked") return false
        val definiteRejection = error.status in 400..499 &&
            error.status != 408 && error.status != 409 && error.status != 425 && error.status != 429
        return !definiteRejection
    }

    suspend fun updateAccount(id: String, request: AccountWriteRequest): AccountMeta = withKeySnapshot { key, epoch ->
        val existing = synchronized(stateLock) { cache[id] }
            ?: throw ApiException("记录不存在或已在其他设备删除，请刷新后重试", 404)
        if (request.version != null && request.version != existing.dto.version) {
            throw ApiException("云端记录已被其他设备修改（版本冲突），请刷新后重试", 409, "version_conflict")
        }
        val old = existing.plain
        val now = wallClock()
        val password = if (request.password.isNotEmpty()) request.password else old.password
        val totpSecret: String
        val algorithm: String
        val digits: Int
        val period: Int
        if (request.clearTotp) {
            totpSecret = ""; algorithm = "SHA1"; digits = 6; period = 30
        } else if (request.totpSecret.isNotBlank()) {
            totpSecret = request.totpSecret; algorithm = normalizeAlgorithm(request.totpAlgorithm)
            digits = request.totpDigits; period = request.totpPeriod
        } else {
            totpSecret = old.totpSecret; algorithm = normalizeAlgorithm(old.totpAlgorithm)
            digits = old.totpDigits; period = old.totpPeriod
        }
        val plain = ZkRecordPlain(
            account = request.account.trim(), email = request.email.trim(), password = password,
            totpSecret = totpSecret, totpAlgorithm = algorithm, totpDigits = digits, totpPeriod = period,
            tags = normalizeCustomTags(request.tags),
            createdAt = old.createdAt.takeIf { it > 0 } ?: existing.dto.createdAt, updatedAt = now,
        )
        val updated = putExisting(key, epoch, existing, plain)
        runCatching { mergeCustomTagsBestEffort(key, epoch, plain.tags) }
        toMeta(updated)
    }

    private suspend fun putExisting(key: ByteArray, epoch: Long, existing: Cached, newPlain: ZkRecordPlain): Cached {
        val id = existing.dto.id
        val expectedVersion = existing.dto.version.coerceAtLeast(1)
        val ct = ZkCodec.encryptRecord(key, id, newPlain)
        ensureKeyEpoch(epoch)
        val resp = try {
            zkCall { api().updateZkRecord(id, ZkRecordUpdateRequest(ct, expectedVersion)) }
        } catch (e: ApiException) {
            if (e.status == 409 && e.code != "session_changed") throw ApiException("云端记录已被其他设备修改（版本冲突），请刷新后重试", 409, "version_conflict")
            throw e
        }
        val returned = resp.record
        // 更新已提交但服务端返回的版本不可信（<=0）：绝不静默推算 expectedVersion+1、也绝不把未知版本写进缓存。
        // 明确报错并保留本地原记录/原版本，由用户刷新后以服务器权威版本为准；避免后续乐观锁带着伪造版本继续写。
        if (returned.version <= 0) {
            throw ApiException(
                "服务器返回的记录版本无效（version=${returned.version}），无法确认本次保存结果；已保留本地原记录，请刷新后核对",
                502,
                "invalid_server_version",
            )
        }
        val dto = ZkRecordDto(
            id = returned.id.ifBlank { id },
            version = returned.version,
            ciphertext = ct,
            createdAt = existing.dto.createdAt.takeIf { it > 0 } ?: returned.createdAt,
            updatedAt = returned.updatedAt.takeIf { it > 0 } ?: newPlain.updatedAt,
        )
        val cached = Cached(dto, newPlain.copy(updatedAt = newPlain.updatedAt.takeIf { it > 0 } ?: dto.updatedAt))
        synchronized(stateLock) {
            if (!isKeyEpochActiveLocked(epoch)) {
                throw ApiException("保险箱已锁定，操作已中止", 423, "vault_locked")
            }
            cache[id] = cached
        }
        return cached
    }

    suspend fun deleteAccount(id: String): SimpleResponse {
        val (epoch, existing) = synchronized(stateLock) {
            if (mode != Mode.ACTIVE || vaultKey == null) {
                throw ApiException("保险箱尚未解锁，请先输入用户密钥", 423)
            }
            val row = cache[id] ?: throw ApiException("记录不存在或已删除，请刷新后重试", 404)
            keyEpoch to row
        }
        val resp = try {
            zkCall { api().deleteZkRecord(id, existing.dto.version.coerceAtLeast(1)) }
        } catch (e: ApiException) {
            if (e.status == 409) throw ApiException("云端记录已被其他设备修改（版本冲突），请刷新后重试", 409, "version_conflict")
            throw e
        }
        synchronized(stateLock) {
            if (isKeyEpochActiveLocked(epoch)) cache.remove(id)
        }
        return resp
    }

    /* ==================== 业务写：标签 ==================== */

    suspend fun createTag(name: String): TagMutationResponse = withKeySnapshot { key, epoch ->
        val clean = requireValidTag(name)
        val existingTags = currentTags
        if (existingTags.any { it.equals(clean, ignoreCase = true) }) {
            return@withKeySnapshot TagMutationResponse(ok = true, tags = existingTags, updatedAccounts = 0)
        }
        // 标签 CAS：写入带当前 tagsVersion；冲突时回源合并（服务器最新标签 ∪ 本次新增）后重试，不静默覆盖。
        pushTags(key, epoch, { server -> server + clean }, requiredTags = listOf(clean))
        TagMutationResponse(ok = true, tags = currentTags, updatedAccounts = 0)
    }

    suspend fun renameTag(oldName: String, newName: String): TagMutationResponse = withKeySnapshot { key, epoch ->
        val cleanNew = requireValidTag(newName)
        val old = oldName.trim()
        val affectedIds = synchronized(stateLock) {
            cache.values.filter { c -> c.plain.tags.any { it.equals(old, ignoreCase = true) } }.map { it.dto.id }
        }
        var updated = 0
        for (id in affectedIds) {
            ensureKeyEpoch(epoch)
            val current = synchronized(stateLock) { cache[id] } ?: continue
            val newPlainTags = current.plain.tags.map { if (it.equals(old, ignoreCase = true)) cleanNew else it }
                .distinctBy { it.lowercase() }
            val newPlain = current.plain.copy(tags = newPlainTags, updatedAt = wallClock())
            try {
                putExisting(key, epoch, current, newPlain)
                updated++
            } catch (e: ApiException) {
                if (e.status == 409) {
                    throw ApiException("标签重命名已更新 $updated 条，其余记录因版本冲突未生效，请刷新后重试", 409, "version_conflict")
                }
                throw e
            }
        }
        pushTags(
            key,
            epoch,
            { server -> server.map { if (it.equals(old, ignoreCase = true)) cleanNew else it } + cleanNew },
            requiredTags = listOf(cleanNew),
            removedTags = listOf(old),
        )
        TagMutationResponse(ok = true, tags = currentTags, updatedAccounts = updated)
    }

    suspend fun deleteTag(name: String): TagMutationResponse = withKeySnapshot { key, epoch ->
        val target = name.trim()
        val affectedIds = synchronized(stateLock) {
            cache.values.filter { c -> c.plain.tags.any { it.equals(target, ignoreCase = true) } }.map { it.dto.id }
        }
        var updated = 0
        for (id in affectedIds) {
            ensureKeyEpoch(epoch)
            val current = synchronized(stateLock) { cache[id] } ?: continue
            val newPlain = current.plain.copy(
                tags = current.plain.tags.filterNot { it.equals(target, ignoreCase = true) },
                updatedAt = wallClock(),
            )
            try {
                putExisting(key, epoch, current, newPlain)
                updated++
            } catch (e: ApiException) {
                if (e.status == 409) {
                    throw ApiException("标签删除已更新 $updated 条，其余记录因版本冲突未生效，请刷新后重试", 409, "version_conflict")
                }
                throw e
            }
        }
        pushTags(
            key,
            epoch,
            { server -> server.filterNot { it.equals(target, ignoreCase = true) } },
            removedTags = listOf(target),
        )
        TagMutationResponse(ok = true, tags = currentTags, updatedAccounts = updated)
    }

    /**
     * 标签列表 CAS 写入：
     * - PUT /api/zk/tags 携带 {ciphertext, version=当前 tagsVersion}；
     * - 成功按服务端返回更新 tagsCiphertext/tagsVersion（缺失时仅以旧+1 兜底）；
     * - 409 tags_version_conflict：使用响应里的 currentVersion/tagsCiphertext 解密出服务端最新标签（缺字段则全量回源），
     *   以 [transform] 把本次期望变更合并到服务器最新列表后带新版本重试；多次冲突则明确报错，绝不静默覆盖。
     */
    private suspend fun pushTags(
        key: ByteArray,
        epoch: Long,
        transform: (List<String>) -> List<String>,
        maxAttempts: Int = 3,
        requiredTags: List<String> = emptyList(),
        removedTags: List<String> = emptyList(),
    ) {
        require(maxAttempts >= 1)
        var baseline: List<String>? = null
        var attempt = 0
        while (attempt < maxAttempts) {
            attempt++
            val (source, expectedVersion) = synchronized(stateLock) {
                if (!isKeyEpochActiveLocked(epoch)) {
                    throw ApiException("保险箱已锁定，操作已中止", 423, "vault_locked")
                }
                (baseline ?: tags) to tagsVersion
            }
            val required = dedupeValidTags(requiredTags)
            val desired = dedupeValidTags(transform(source))
            val requiredAlreadyPresent = required.all { req -> desired.any { it.equals(req, ignoreCase = true) } }
            val clean = if (desired.size <= MAX_CUSTOM_TAGS && requiredAlreadyPresent) {
                desired
            } else {
                dedupeValidTags(required + desired).take(MAX_CUSTOM_TAGS)
            }
            val kept = clean.mapTo(HashSet()) { it.lowercase() }
            val missingRequired = required.filter { it.lowercase() !in kept }
            if (missingRequired.isNotEmpty()) {
                throw ApiException(
                    "标签目录最多 $MAX_CUSTOM_TAGS 个；本次必须保存的标签「${missingRequired.joinToString("、")}」无法保留，已中止且未写入标签目录，请减少标签后重试",
                    409,
                    "tag_limit_conflict",
                )
            }
            val intentionallyRemoved = removedTags.mapTo(HashSet()) { it.trim().lowercase() }
            val evictedServerTags = normalizeCustomTags(source).filter {
                it.lowercase() !in kept && it.lowercase() !in intentionallyRemoved
            }
            if (evictedServerTags.isNotEmpty()) {
                throw ApiException(
                    "标签目录已达 $MAX_CUSTOM_TAGS 个上限；保存「${required.joinToString("、").ifBlank { "本次变更" }}」会挤掉已有标签「${evictedServerTags.joinToString("、")}」，已中止且未写入标签目录，请先删除不用的标签后重试",
                    409,
                    "tag_limit_conflict",
                )
            }
            val ct = ZkCodec.encryptTags(key, clean)
            ensureKeyEpoch(epoch)
            try {
                val resp = zkCall { api().putZkTags(ZkTagsRequest(ct, expectedVersion)) }
                synchronized(stateLock) {
                    if (!isKeyEpochActiveLocked(epoch)) {
                        throw ApiException("保险箱已锁定，操作已中止", 423, "vault_locked")
                    }
                    tags = clean
                    tagsCiphertext = resp.tagsCiphertext?.takeIf { it.isNotBlank() } ?: ct
                    tagsVersion = if (resp.tagsVersion > 0) resp.tagsVersion else expectedVersion + 1
                }
                return
            } catch (e: ApiException) {
                if (e.status == 409 && e.code == "tags_version_conflict") {
                    val serverTags: List<String>
                    val serverCipher = e.tagsCiphertext
                    val serverVersion = e.currentVersion
                    if (!serverCipher.isNullOrBlank() && serverVersion != null && serverVersion > 0) {
                        serverTags = try {
                            normalizeCustomTags(ZkCodec.decryptTags(key, serverCipher))
                        } catch (_: Exception) {
                            throw ApiException("标签版本冲突，且服务器下发的标签密文无法用当前密钥解密，已中止写入；请刷新后重试", 409, "tags_conflict_decrypt_failed")
                        }
                        synchronized(stateLock) {
                            if (!isKeyEpochActiveLocked(epoch)) {
                                throw ApiException("保险箱已锁定，操作已中止", 423, "vault_locked")
                            }
                            tags = serverTags
                            tagsCiphertext = serverCipher
                            tagsVersion = serverVersion
                        }
                    } else {
                        // 冲突响应缺少 currentVersion/tagsCiphertext：全量回源取权威标签与版本。
                        loadFullWithSnapshot(key, epoch)
                        serverTags = currentTags
                    }
                    baseline = serverTags
                    continue
                }
                throw e
            }
        }
        throw ApiException("标签列表被其他设备反复修改，已回源合并仍发生版本冲突，请刷新后重试", 409, "tags_version_conflict")
    }

    /** 账号保存时顺带合并自定义标签；失败不影响已成功的账号写入（401 已由 zkCall 触发吊销回收）。 */
    private suspend fun mergeCustomTagsBestEffort(key: ByteArray, epoch: Long, extra: List<String>) {
        val additions = normalizeCustomTags(extra)
        val alreadyHasAll = synchronized(stateLock) {
            if (!isKeyEpochActiveLocked(epoch)) return@synchronized true
            additions.isEmpty() || additions.all { a -> tags.any { it.equals(a, ignoreCase = true) } }
        }
        if (alreadyHasAll) return
        try {
            pushTags(key, epoch, { server -> server + additions }, requiredTags = additions)
        } catch (e: ApiException) {
            if (SessionRevocationPolicy.isRevocation(e)) throw e
            // 标签元数据失败不撤销已成功的账号写入；上限冲突同样不会写入截断目录，下次标签操作/刷新会收敛。
        }
    }

    /* ==================== v3 文本导入 / 导出（仅本机） ==================== */

    suspend fun batchImport(tag: String, text: String): BatchImportResponse = withKeySnapshot { key, epoch ->
        val rawTag = tag.trim()
        if (rawTag.isEmpty() || rawTag == "__ALL__" || rawTag == "全部账号") {
            throw ApiException("文本导入仅支持在具体标签分组内进行，请先进入目标标签分组后再导入", 400)
        }
        val targetTag = if (rawTag == ZkTextCodec.UNTAGGED) ZkTextCodec.UNTAGGED else requireValidTag(rawTag)
        val targetTags = ZkTextCodec.targetTags(targetTag)
        val total = text.split(Regex("\\r?\\n")).count { it.trim().isNotEmpty() }
        val outcome = ZkTextCodec.parse(text, targetTag)
        val errors = outcome.errors.toMutableList()
        val parseErrorCount = errors.size

        // 第一阶段：批内按账号/邮箱键去重（后行覆盖前行，并沿用 v2 合并规则）。
        val deduped = LinkedHashMap<String, ZkRecordPlain>()
        var dedupedInBatch = 0
        for (item in outcome.items) {
            val k = ZkTextCodec.emailKey(item.account, item.email)
            if (k.isEmpty()) continue
            val prev = deduped[k]
            if (prev != null) {
                dedupedInBatch++
                deduped[k] = ZkTextCodec.mergeImported(prev, item, targetTags)
            } else {
                deduped[k] = item
            }
        }

        // 第二阶段：当前分组已有记录（按 updated_at 倒序；账号名也做别名索引）。
        val existingSorted = synchronized(stateLock) {
            cache.values.filter { ZkTextCodec.inGroup(it.plain.tags, targetTag) }
        }.sortedByDescending { effectiveUpdatedAt(it) }
        val existingMap = HashMap<String, String>()
        for (item in existingSorted) {
            val id = item.dto.id
            val k = ZkTextCodec.emailKey(item.plain.account, item.plain.email)
            if (k.isNotEmpty()) existingMap.putIfAbsent(k, id)
            val alias = item.plain.account.trim().lowercase()
            if (alias.isNotEmpty()) existingMap.putIfAbsent(alias, id)
        }

        // M-4（与 Web planTextImport 对齐）：按现有记录 ID 合并命中同一源的多个别名/邮箱键。
        // 例如现有 Alice / alice@example.com 时，同批「Alice----p1」与「alice@example.com----p2」
        // 只生成一个 matched 计划：后行覆盖密码/显式字段，缺失的邮箱/TOTP 由前行和现有记录保留。
        val matchedIncoming = LinkedHashMap<String, ZkRecordPlain>()
        val freshIncoming = ArrayList<ZkRecordPlain>()
        var aliasDeduped = 0
        for ((k, incoming) in deduped) {
            val existingId = existingMap[k]
            if (existingId == null) {
                freshIncoming.add(incoming)
            } else {
                val prior = matchedIncoming[existingId]
                if (prior != null) {
                    aliasDeduped++
                    matchedIncoming[existingId] = ZkTextCodec.mergeImported(prior, incoming, targetTags)
                } else {
                    matchedIncoming[existingId] = incoming
                }
            }
        }
        dedupedInBatch += aliasDeduped

        var imported = 0
        var updated = 0
        var attached = 0
        var failed = 0
        var pending = 0
        var conflicts = 0
        val now = wallClock()

        fun labelOf(incoming: ZkRecordPlain, current: ZkRecordPlain? = null): String =
            current?.account?.ifBlank { current.email }.orEmpty()
                .ifBlank { incoming.account }.ifBlank { incoming.email }.ifBlank { "未命名账号" }

        for ((sourceId, incoming) in matchedIncoming) {
            ensureKeyEpoch(epoch)
            val match = synchronized(stateLock) { cache[sourceId] }
            if (match == null) {
                failed++
                errors.add("有记录在导入过程中已不存在，未写入，请刷新后重试")
                continue
            }
            val label = labelOf(incoming, match.plain)
            val merged = ZkTextCodec.mergeImported(match.plain, incoming, targetTags)
            if (targetTag == ZkTextCodec.UNTAGGED || match.plain.tags.size <= 1) {
                // 仅属于当前分组：原地更新（同一条现有记录的多条别名行已在上方合批，只写一次、只计一次 updated）。
                val newPlain = merged.copy(
                    tags = targetTags,
                    createdAt = match.plain.createdAt.takeIf { it > 0 } ?: match.dto.createdAt,
                    updatedAt = now,
                )
                try {
                    putExisting(key, epoch, match, newPlain)
                    updated++
                } catch (e: ApiException) {
                    if (SessionRevocationPolicy.isRevocation(e) || e.code == "vault_locked") throw e
                    failed++
                    if (e.status == 409) conflicts++
                    errors.add("「$label」写入失败：${e.message ?: "请稍后重试"}；未计入成功数")
                }
            } else {
                // create-first：先成功 create 目标分组的新记录，再条件 PUT 把旧记录从当前标签剥离。
                // create 失败时旧记录/标签完全不动；只有两步都成功才计入成果。
                val labelForNew = labelOf(incoming)
                val fresh = merged.copy(tags = targetTags, createdAt = now, updatedAt = now)
                val createOutcome = try {
                    createPlain(key, epoch, UUID.randomUUID().toString(), fresh)
                } catch (e: ApiException) {
                    if (SessionRevocationPolicy.isRevocation(e) || e.code == "vault_locked") throw e
                    failed++
                    if (e.status == 409) conflicts++
                    errors.add("「$labelForNew」新建目标记录失败：${e.message ?: "写入失败"}；原记录与标签未改动，未计入成功数")
                    continue
                }
                if (createOutcome is CreateOutcome.Pending) {
                    // 创建结果不确定 → 绝不进入 detach/修改旧标签；保留旧记录与（可能稍后出现的）新副本。
                    pending++
                    errors.add("「$labelForNew」新建目标记录提交结果待确认：${createOutcome.reason}；可能仍在服务器处理中，新记录可能稍后出现；未继续剥离或修改旧记录，未计入成功数，已保留本次尝试信息、未自动换 ID 重发，请刷新核对")
                    continue
                }
                val created = (createOutcome as CreateOutcome.Confirmed).cached
                // 若 createPlain 的保守回源刷新了缓存，必须基于回源后的源记录决定是否还能剥离；
                // 源记录已被其它操作改变时保留两副本并报告待确认，绝不拿过期快照继续写或删新副本。
                val liveMatch = synchronized(stateLock) { cache[sourceId] }
                if (liveMatch == null ||
                    liveMatch.dto.version != match.dto.version ||
                    liveMatch.dto.ciphertext != match.dto.ciphertext
                ) {
                    failed++
                    errors.add("「$label」新建的目标副本已写入，但源记录已被其它操作修改或删除；为防丢失未自动删除新副本，未计入成功数，请刷新核对")
                    continue
                }
                val remaining = liveMatch.plain.tags.filterNot { it.equals(targetTag, ignoreCase = true) }
                val detached = liveMatch.plain.copy(tags = remaining, updatedAt = now)
                val detachFailure: ApiException? = try {
                    putExisting(key, epoch, liveMatch, detached)
                    null
                } catch (e: CancellationException) {
                    throw e
                } catch (e: ApiException) {
                    if (e.code == "vault_locked") throw e
                    e
                } catch (e: Exception) {
                    // 响应不可核验（未包装成 ApiException）：与超时/断连同等对待，不得当作确定未应用。
                    ApiException(e.message ?: "响应不可核验", 0, "write_unconfirmed")
                }
                if (detachFailure == null) {
                    // 旧记录成功剥离当前标签；新记录已在目标分组另存。两者都是本次实际完成的变更，分别计数。
                    updated++
                    attached++
                } else {
                    val e = detachFailure
                    val revoked = SessionRevocationPolicy.isRevocation(e)
                    // 断网/超时/5xx/限流/409 等无法证明 PUT 未提交：先登记 pending（保留新旧两副本），再全量回源核对。
                    if (!revoked && isAmbiguousCommitFailure(e)) {
                        synchronized(stateLock) {
                            if (!isKeyEpochActiveLocked(epoch)) {
                                throw ApiException("保险箱已锁定，操作已中止", 423, "vault_locked")
                            }
                            pendingDetachAttempts[created.dto.id] = PendingDetach(
                                sourceId = sourceId,
                                sourceVersion = liveMatch.dto.version,
                                sourceCiphertext = liveMatch.dto.ciphertext,
                                newId = created.dto.id,
                                newCiphertext = created.dto.ciphertext,
                                targetTag = targetTag,
                            )
                        }
                        var resyncError: Exception? = null
                        try {
                            loadFullWithSnapshot(key, epoch)
                        } catch (re: CancellationException) {
                            throw re
                        } catch (re: Exception) {
                            resyncError = re
                        }
                        val reasonAmbiguous = if (e.status == 409) "HTTP 409 冲突" else (e.message ?: "响应丢失/超时")
                        if (resyncError != null) {
                            if (SessionRevocationPolicy.isRevocation(resyncError) ||
                                (resyncError as? ApiException)?.code in setOf("session_changed", "vault_locked")
                            ) throw resyncError
                            pending++
                            errors.add("「$label」多标签记录写入提交结果待确认：旧记录剥离遇到「$reasonAmbiguous」，回源核对失败（${resyncError.message ?: "未知错误"}）；可能仍在服务器处理中，已保留新副本，未自动删除或重试，未计入成功数，请刷新核对")
                            continue
                        }
                        val (sourceNow, newNow) = synchronized(stateLock) {
                            cache[sourceId] to cache[created.dto.id]
                        }
                        val newCopyIntact = newNow != null && newNow.dto.ciphertext == created.dto.ciphertext
                        val sourceDetached = sourceNow != null &&
                            sourceNow.dto.version > liveMatch.dto.version &&
                            sourceNow.dto.ciphertext != liveMatch.dto.ciphertext &&
                            sourceNow.plain.tags.none { it.equals(targetTag, ignoreCase = true) }
                        if (sourceDetached && newCopyIntact) {
                            synchronized(stateLock) {
                                if (isKeyEpochActiveLocked(epoch)) pendingDetachAttempts.remove(created.dto.id)
                            }
                            updated++
                            attached++
                            continue
                        }
                        val copiesNote = when {
                            newCopyIntact && sourceNow != null -> "已保留新副本（新旧两副本均保留）"
                            newCopyIntact -> "回源未见旧记录，但新副本仍完整保留"
                            else -> "回源未见与本次创建一致的新副本完整密文，未自动删除或重试"
                        }
                        pending++
                        errors.add("「$label」多标签记录写入提交结果待确认：旧记录剥离遇到「$reasonAmbiguous」，可能仍在服务器处理中；$copiesNote，未计入成功数，请刷新核对（旧记录、新副本与标签状态以刷新后的服务器为准）")
                        continue
                    }
                    // 仅明确的 4xx 拒绝（400/422 等，408/409/425/429 除外）可证明未应用：补偿删除刚创建的新记录；
                    // 失败也如实报告并强制回源（吊销除外，由会话事件统一擦除）。
                    val compensationOk = try {
                        deleteAccount(created.dto.id)
                        true
                    } catch (_: Exception) {
                        false
                    }
                    var reconciled = false
                    var resyncRevoked: ApiException? = null
                    if (!revoked) {
                        try {
                            loadFullWithSnapshot(key, epoch)
                            reconciled = true
                        } catch (re: CancellationException) {
                            throw re
                        } catch (re: Exception) {
                            if (re is ApiException && SessionRevocationPolicy.isRevocation(re)) resyncRevoked = re
                        }
                    }
                    val sessionLost = revoked || resyncRevoked != null
                    val reason = e.message ?: "写入失败"
                    val compensation = if (compensationOk) {
                        "已删除刚创建的新记录，原记录及标签保持不变，本次未计入成功数"
                    } else {
                        "补偿删除新记录失败，可能残留一条重复记录；已强制回源，请刷新核对后重试，本次未计入成功数"
                    }
                    val resyncNote = when {
                        sessionLost -> "；登录状态已失效，已中止导入"
                        reconciled -> "；已按服务端强制回源刷新本地状态"
                        else -> "；强制回源失败，本地状态可能不是最新，请联网后刷新核对"
                    }
                    val prior = "；此前已成功新增 $imported、更新 $updated、另存 $attached、批内去重 $dedupedInBatch"
                    val message = "「$label」多标签记录写入未完成：$reason；$compensation$resyncNote$prior"
                    if (sessionLost) {
                        val lost = resyncRevoked ?: e
                        throw ApiException(message, 401, lost.code ?: "session_revoked")
                    }
                    failed++
                    errors.add(message)
                }
            }
        }

        // 第三阶段：没有命中任何现有记录的行各自新建（不因为另一条的失败而虚增 imported）。
        for (incoming in freshIncoming) {
            ensureKeyEpoch(epoch)
            val label = labelOf(incoming)
            val fresh = incoming.copy(tags = targetTags, createdAt = now, updatedAt = now)
            val createOutcome: CreateOutcome = try {
                createPlain(key, epoch, UUID.randomUUID().toString(), fresh)
            } catch (e: ApiException) {
                if (SessionRevocationPolicy.isRevocation(e) || e.code == "vault_locked") throw e
                failed++
                if (e.status == 409) conflicts++
                errors.add("「$label」新增失败：${e.message ?: "写入失败"}；未计入成功数")
                continue
            }
            when (createOutcome) {
                is CreateOutcome.Confirmed -> imported++
                is CreateOutcome.Pending -> {
                    pending++
                    errors.add("「$label」新增提交结果待确认：${createOutcome.reason}；可能仍在服务器处理中，新记录可能稍后出现，已保留本次尝试信息、未自动换 ID 重发，未计入成功数，请刷新核对")
                }
            }
        }

        if (imported + updated + attached > 0) {
            runCatching { mergeCustomTagsBestEffort(key, epoch, targetTags) }
        }
        val ok = conflicts == 0 && failed == 0 && pending == 0
        val failedCount = failed + parseErrorCount
        BatchImportResponse(
            ok = ok,
            tag = targetTag,
            total = total,
            imported = imported,
            updated = updated,
            attached = attached,
            dedupedInBatch = dedupedInBatch,
            failedCount = failedCount,
            pending = pending,
            errors = errors.take(20),
            error = if (!ok) "有记录写入失败、提交结果待确认或因版本冲突未生效，未成功的部分未计入成功数，请查看明细并刷新后重试" else null,
            partial = !ok && (imported + updated + attached) > 0,
        )
    }

    suspend fun textExport(tag: String): TextExportResponse {
        val rawTag = tag.trim()
        if (rawTag.isEmpty()) throw ApiException("文本格式导出仅支持在具体标签分组内进行", 400)
        if (rawTag != ZkTextCodec.UNTAGGED && isReservedTagName(rawTag)) {
            throw ApiException("目标标签名无效", 400, "reserved_tag_name")
        }
        val items = synchronized(stateLock) {
            if (mode != Mode.ACTIVE || vaultKey == null) {
                throw ApiException("保险箱尚未解锁，请先输入用户密钥", 423)
            }
            cache.values.filter { ZkTextCodec.inGroup(it.plain.tags, rawTag) }
                .map { it.plain to effectiveUpdatedAt(it) }
        }
        val exported = ZkTextCodec.export(items)
        return TextExportResponse(
            ok = true,
            tag = rawTag,
            count = exported.count,
            dedupedCount = exported.dedupedCount,
            brokenCount = 0,
            unsafeCount = exported.unsafeCount,
            warning = if (exported.unsafeCount > 0) "有 ${exported.unsafeCount} 条记录包含 ---- 或换行符，无法安全写入文本格式，已跳过；请改用加密 JSON 备份导出" else "",
            text = exported.text,
        )
    }

    /* ==================== v3 加密 JSON 备份（docs §5，备份口令独立） ==================== */

    fun exportBackupV3(backupPassphrase: String): JsonObject {
        if (backupPassphrase.isEmpty()) throw ApiException("请输入备份口令", 400)
        val (records, customTags) = synchronized(stateLock) {
            if (mode != Mode.ACTIVE || vaultKey == null) {
                throw ApiException("保险箱尚未解锁，请先输入用户密钥", 423)
            }
            cache.values.toList().sortedByDescending { effectiveUpdatedAt(it) } to mergedCustomTagsLocked()
        }
        val sealed = ZkBackupCodec.seal(
            backupPassphrase = backupPassphrase,
            exportedAt = wallClock(),
            tags = customTags,
            records = records.map { it.dto.id to it.plain },
        )
        return ZkCrypto.json.parseToJsonElement(sealed) as JsonObject
    }

    suspend fun importBackupV3(backupPassphrase: String, conflictMode: String, backup: JsonObject): BackupImportResponse = withKeySnapshot { key, epoch ->
        if (conflictMode !in setOf("skip", "merge-new", "overwrite")) throw ApiException("无效的冲突处理策略", 400)
        if (backupPassphrase.isEmpty()) throw ApiException("请输入备份口令", 400)
        val payload = try {
            ZkBackupCodec.open(backupPassphrase, backup.toString())
        } catch (e: ZkCryptoException) {
            throw ApiException(e.message ?: "备份校验或解密失败", 400, "invalid_backup")
        }
        val now = wallClock()
        // 先完整校验全部记录，任何一条无效则一条都不写。
        val normalized = ArrayList<Pair<String?, ZkRecordPlain>>()
        for ((index, rec) in payload.records.withIndex()) {
            val label = "第 ${index + 1} 条记录"
            val plain = validateBackupRecord(rec, label)
            val validId = rec.id?.takeIf { Regex("^[a-zA-Z0-9-]{8,64}$").matches(it) }
            normalized.add(validId to plain)
        }
        val idPattern = Regex("^[a-zA-Z0-9-]{8,64}$")
        var imported = 0
        var skipped = 0
        var overwritten = 0
        var conflicts = 0
        var pending = 0
        val pendingNotes = ArrayList<String>()

        suspend fun recordCreate(label: String, id: String, plainToCreate: ZkRecordPlain) {
            when (val outcome = createPlain(key, epoch, id, plainToCreate)) {
                is CreateOutcome.Confirmed -> imported++
                is CreateOutcome.Pending -> {
                    pending++
                    pendingNotes.add("「$label」提交结果待确认：${outcome.reason}；可能仍在服务器处理中，新记录可能稍后出现，已保留本次尝试信息、未自动换 ID 重发，未计入成功数，请刷新核对")
                }
            }
        }

        for ((index, item) in normalized.withIndex()) {
            ensureKeyEpoch(epoch)
            val sourceId = item.first
            val plain = item.second
            val label = "第 ${index + 1} 条记录"
            val existing = synchronized(stateLock) { sourceId?.let { cache[it] } }
            when (conflictMode) {
                "skip" -> {
                    if (existing != null) {
                        skipped++
                    } else {
                        val id = sourceId?.takeIf { idPattern.matches(it) } ?: UUID.randomUUID().toString()
                        recordCreate(label, id, plain.copy(createdAt = plain.createdAt.takeIf { it > 0 } ?: now, updatedAt = plain.updatedAt.takeIf { it > 0 } ?: now))
                    }
                }
                "merge-new" -> {
                    recordCreate(label, UUID.randomUUID().toString(), plain.copy(createdAt = plain.createdAt.takeIf { it > 0 } ?: now, updatedAt = plain.updatedAt.takeIf { it > 0 } ?: now))
                }
                else -> {
                    if (existing != null) {
                        val keepCreated = existing.plain.createdAt.takeIf { it > 0 } ?: existing.dto.createdAt.takeIf { it > 0 } ?: plain.createdAt
                        val newPlain = plain.copy(createdAt = keepCreated, updatedAt = now)
                        try {
                            putExisting(key, epoch, existing, newPlain)
                            overwritten++
                        } catch (e: ApiException) {
                            if (e.status == 409) conflicts++ else throw e
                        }
                    } else {
                        recordCreate(label, sourceId ?: UUID.randomUUID().toString(), plain.copy(createdAt = plain.createdAt.takeIf { it > 0 } ?: now, updatedAt = plain.updatedAt.takeIf { it > 0 } ?: now))
                    }
                }
            }
        }
        var tagWarning: String? = null
        if (imported + overwritten > 0) {
            val extra = payload.tags + normalized.flatMap { it.second.tags }
            tagWarning = mergeRestoredTags(key, epoch, extra)
        }
        val warnings = ArrayList<String>()
        if (tagWarning != null) warnings.add(tagWarning)
        warnings.addAll(pendingNotes)
        val problems = ArrayList<String>()
        if (conflicts > 0) problems.add("有 $conflicts 条记录因版本冲突未覆盖，请刷新后重试")
        if (pending > 0) problems.add("有 $pending 条记录提交结果待确认，可能仍在服务器处理中，已保留本次尝试信息、未计入成功数，请刷新核对")
        if (tagWarning != null) problems.add(tagWarning)
        val ok = problems.isEmpty()
        BackupImportResponse(
            ok = ok,
            totalInBackup = payload.records.size,
            imported = imported,
            skipped = skipped,
            overwritten = overwritten,
            pending = pending,
            warnings = warnings,
            tagWarning = tagWarning,
            error = if (ok) null else problems.joinToString("；"),
        )
    }

    /**
     * 备份恢复后的标签目录同步必须把备份的完整期望标签送入容量判定，并把未同步的标签明确回报。
     * 记录本身已写入（标签保留在记录密文里），目录同步失败不回滚记录；但绝不再把 tag_limit_conflict 当作无提示成功。
     * 返回 null 表示目录已包含全部期望标签；否则返回含缺失数量与名称的告警。
     */
    private suspend fun mergeRestoredTags(key: ByteArray, epoch: Long, extra: List<String>): String? {
        val desired = dedupeValidTags(extra)
        val additions = synchronized(stateLock) {
            if (!isKeyEpochActiveLocked(epoch)) {
                throw ApiException("保险箱已锁定，操作已中止", 423, "vault_locked")
            }
            desired.filter { a -> tags.none { it.equals(a, ignoreCase = true) } }
        }
        if (additions.isEmpty()) return null
        var failure: ApiException? = null
        try {
            pushTags(key, epoch, { server -> dedupeValidTags(server + additions) }, requiredTags = additions)
            return null
        } catch (e: CancellationException) {
            throw e
        } catch (e: ApiException) {
            if (SessionRevocationPolicy.isRevocation(e) || e.code == "vault_locked") throw e
            failure = e
        } catch (e: Exception) {
            failure = ApiException(e.message ?: "标签目录同步失败", 0, "tag_sync_unconfirmed")
        }
        val missing = synchronized(stateLock) {
            additions.filter { a -> tags.none { it.equals(a, ignoreCase = true) } }
        }
        val names = missing.joinToString("、").ifBlank { additions.joinToString("、") }
        val count = if (missing.isNotEmpty()) missing.size else additions.size
        val detail = failure.message ?: "标签目录写入失败"
        return if (failure.code == "tag_limit_conflict") {
            "标签目录已达 $MAX_CUSTOM_TAGS 个上限，备份中的 $count 个标签未同步到标签目录：$names（记录已导入且记录内标签保留，但标签目录未写入；请先清理不用的标签后重试恢复或手动创建这些标签）"
        } else {
            "标签目录同步结果待确认或失败：$count 个标签未见于本地目录（$names；$detail）；记录已导入且记录内标签保留，但标签目录可能未完整同步，请刷新核对并在需要时重试"
        }
    }

    private fun validateBackupRecord(rec: ZkBackupRecord, label: String): ZkRecordPlain {
        val account = rec.account.trim()
        val email = rec.email.trim()
        if (account.length > ZkTextCodec.MAX_ACCOUNT_LEN) throw ApiException("${label}校验失败：账号过长", 400)
        if (email.length > ZkTextCodec.MAX_EMAIL_LEN) throw ApiException("${label}校验失败：邮箱过长", 400)
        if (email.isNotEmpty() && !Regex("^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$").matches(email)) throw ApiException("${label}校验失败：邮箱格式不正确", 400)
        if (account.isEmpty() && email.isEmpty()) throw ApiException("${label}校验失败：账号和邮箱至少填写一项", 400)
        if (rec.password.isEmpty()) throw ApiException("${label}校验失败：密码为空", 400)
        if (rec.password.length > ZkTextCodec.MAX_PASSWORD_LEN) throw ApiException("${label}校验失败：密码过长", 400)
        var secret = ""
        var algorithm = "SHA1"
        var digits = 6
        var period = 30
        if (rec.totpSecret.isNotBlank()) {
            when (val parsed = TotpMath.parse(rec.totpSecret, rec.totpAlgorithm, rec.totpDigits, rec.totpPeriod)) {
                is TotpParseOutcome.Invalid -> throw ApiException("${label}校验失败：${parsed.message}", 400)
                is TotpParseOutcome.Valid -> {
                    secret = parsed.config.secret
                    algorithm = parsed.config.algorithm
                    digits = parsed.config.digits
                    period = parsed.config.period
                }
            }
        }
        return ZkRecordPlain(
            account = account, email = email, password = rec.password, totpSecret = secret,
            totpAlgorithm = algorithm, totpDigits = digits, totpPeriod = period,
            tags = normalizeCustomTags(rec.tags),
            createdAt = rec.createdAt.coerceAtLeast(0L), updatedAt = rec.updatedAt.coerceAtLeast(0L),
        )
    }

    /* ==================== 工具 ==================== */

    private fun normalizeAlgorithm(raw: String): String = TotpMath.normalizeAlgorithm(raw) ?: "SHA1"

    private fun normalizeCustomTags(raw: List<String>): List<String> = dedupeValidTags(raw).take(MAX_CUSTOM_TAGS)

    /** 去空白/保留名/大小写重复，但不做 20 上限截断，供上限冲突检测看见完整候选集。 */
    private fun dedupeValidTags(raw: List<String>): List<String> {
        val seen = HashSet<String>()
        val out = ArrayList<String>()
        for (item in raw) {
            val trimmed = item.trim().take(32)
            if (trimmed.isEmpty()) continue
            if (trimmed == "未分组" || trimmed == "全部账号") continue
            if (trimmed.lowercase() in setOf("__overview__", "__all__", "__untagged__")) continue
            if (!seen.add(trimmed.lowercase())) continue
            out.add(trimmed)
        }
        return out
    }

    private fun isReservedTagName(name: String): Boolean {
        val trimmed = name.trim()
        return trimmed == "未分组" || trimmed == "全部账号" ||
            trimmed.lowercase() in setOf("__overview__", "__all__", "__untagged__")
    }

    private fun requireValidTag(name: String): String {
        val clean = name.trim()
        if (clean.isEmpty() || clean.length > 32 || isReservedTagName(clean)) {
            throw ApiException("目标标签名无效：不能使用系统保留标签，且长度不能超过 32 个字符", 400)
        }
        return clean
    }

    private companion object {
        const val MAX_CUSTOM_TAGS = 20
    }
}
