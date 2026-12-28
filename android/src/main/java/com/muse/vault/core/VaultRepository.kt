package com.muse.vault.core

import com.muse.vault.core.offline.KeystoreSnapshotCipher
import com.muse.vault.core.offline.OfflineCleanupResult
import com.muse.vault.core.offline.OfflineKeyWrap
import com.muse.vault.core.offline.OfflineKeyResult
import com.muse.vault.core.offline.OfflineWrapFailureKind
import com.muse.vault.core.offline.OfflineWrapPolicy
import com.muse.vault.core.offline.OfflineSnapshot
import com.muse.vault.core.offline.OfflineSnapshotCodec
import com.muse.vault.core.offline.OfflineSnapshotCommitter
import com.muse.vault.core.offline.OfflineSnapshotStore
import com.muse.vault.core.offline.SnapshotReadResult
import com.muse.vault.core.zk.ZkBase64Url
import com.muse.vault.core.zk.ZkCrypto
import com.muse.vault.core.zk.ZkCryptoException
import com.muse.vault.core.zk.ZkVaultEngine
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.JsonObject
import java.io.File
import javax.crypto.Cipher

/**
 * 网络仓库 + v3 零知识模式路由。
 *
 * 模式由 `/api/zk/status` 决定：
 * - Legacy：保留原 v2 行为，调用 `/api/accounts` 等旧接口；
 * - Migrating：拒绝所有业务调用，由界面提示在 Web 完成迁移；
 * - Active：所有业务读写只走 /api/zk/ 下的盲存储接口或本机内存/离线快照，绝不调用旧业务接口（旧接口会 426）。
 *   VaultKey、解密后的记录与标签只存在于 [zk] 内存引擎，锁屏/切后台即清零。
 *
 * 离线包（`filesDir/offline_vault/vault_snapshot.v3`）只保存设备密文：外层由 AndroidKeystore
 * 非导出 AES-256-GCM 包密钥加密；离线生物解锁所需的 VaultKey 另由独立认证绑定 Keystore 密钥
 * 封装后存 SecureStore。任何明文账号/密码都不落盘、不写日志。
 */
class VaultRepository(
    private val hub: NetworkHub,
    private val store: SecureStore,
    offlineDir: File,
    private val wallClock: () -> Long = { System.currentTimeMillis() },
    monotonic: () -> Long = { System.nanoTime() / 1_000_000L },
) {
    private fun api(): VaultApi = hub.vaultApi(store.baseUrl)

    private val zk = ZkVaultEngine(
        api = { api() },
        wallClock = wallClock,
        monotonic = monotonic,
        onRevoked = { error -> hub.expireSession(error) },
    )
    private val offlineStore = OfflineSnapshotStore(offlineDir)
    private val snapshotCipher = KeystoreSnapshotCipher()
    /** {@code persistSnapshot} 与 wipe/delete/corrupt-cleanup 的统一互斥 + offlineEpoch。 */
    private val offlineCommitter = OfflineSnapshotCommitter(offlineStore, snapshotCipher)
    /**
     * H-2：PBKDF2/下载/硬件解封/离线解密都在 IO 线程执行，协程取消不能中断阻塞中的 KDF/IO。
     * 同一时刻只允许一个解锁尝试操作共享 ZkVaultEngine；被取消的旧尝试先退出，新尝试随后从 zk.lock() 开始。
     */
    private val unlockMutex = Mutex()

    val zkMode: ZkVaultEngine.Mode get() = zk.mode
    val isZkActive: Boolean get() = zk.isActive
    val isZkMigrating: Boolean get() = zk.isMigrating
    val isZkUnlocked: Boolean get() = zk.isUnlocked

    /** 旧业务接口的守卫：只有已确认 legacy 才允许调用，Unknown/Migrating/Active 一律拒绝。 */
    private suspend fun <T> legacyCall(block: suspend VaultApi.() -> T): T {
        if (zk.mode != ZkVaultEngine.Mode.LEGACY) {
            throw ApiException(
                "服务端已启用或正在迁移零知识加密，已阻止调用旧业务接口，请刷新后重试",
                426,
                "client_upgrade_required",
            )
        }
        return apiCall { api().block() }
    }

    /* ==================== 认证（与零知识模式无关） ==================== */

    suspend fun login(baseUrl: String, request: LoginRequest): TokenResponse =
        apiCall { hub.authApi(baseUrl).login(request) }

    suspend fun exchangePair(baseUrl: String, request: PairExchangeRequest): TokenResponse =
        apiCall { hub.authApi(baseUrl).pairExchange(request) }

    suspend fun refreshForStartup(): TokenResponse = hub.forceRefreshForStartup()

    /**
     * 管理员密码二次确认。密码只作为本次请求体发送给当前已登录的服务器，不落盘、不记日志。
     * 失败抛 ApiException：401 invalid_password、429 限流（retryAfterSeconds 可用于退避倒计时）。
     * 该 401 由 TokenAuthenticator 明确排除，不会当作会话吊销，也不会触发离线擦除。
     */
    suspend fun reauthenticateAdmin(password: String) {
        val response = apiCall { api().reauthAdmin(AdminReauthRequest(password)) }
        if (!response.ok) throw ApiException("管理员密码验证失败，请重试", 401)
    }

    /* ==================== 模式探测 / 解锁 ==================== */

    /** 查询 /api/zk/status（任意已登录会话）；网络失败直接抛出，由界面重试，不回退猜测 legacy。 */
    suspend fun fetchZkStatus(): ZkStatusResponse = zk.refreshStatus()

    /**
     * 在线用用户密钥解锁 VaultKey 并装载记录。若装载时网络不可用且存在离线快照，自动回退为离线只读数据。
     * 错误密钥抛 ZkCryptoException(WRONG_KEY)，不发起网络请求，不记录密钥。
     */
    suspend fun unlockZkWithUserKey(userKey: String): ZkUnlockOutcome = unlockMutex.withLock {
        if (!zk.isActive) throw ApiException("服务端未启用零知识模式", 409)
        zk.lock()
        zk.unlockWithUserKey(userKey)
        loadAfterUnlock()
    }

    /** 生物识别/设备凭据解封得到的 VaultKey（32 字节，用后清零）解锁；供锁屏后重新解锁使用。 */
    suspend fun unlockZkWithVaultKey(raw: ByteArray): ZkUnlockOutcome = unlockMutex.withLock {
        if (!zk.isActive) throw ApiException("服务端未启用零知识模式", 409)
        val keyCopy = raw.copyOf()
        raw.fill(0)
        zk.lock()
        try {
            zk.adoptVaultKey(keyCopy)
            loadAfterUnlock()
        } catch (e: Exception) {
            zk.lock()
            throw e
        } finally {
            keyCopy.fill(0)
        }
    }

    private suspend fun loadAfterUnlock(): ZkUnlockOutcome {
        return try {
            // 严格二选一：在线模式解锁只从云端拉取实时密文，绝不落盘离线快照，也绝不暗中切入离线模式。
            zk.loadFull()
            ZkUnlockOutcome.ONLINE
        } catch (e: Exception) {
            zk.lock()
            throw e
        }
    }

    fun lockZk() {
        zk.lock()
    }

    /* ==================== 账号 / 标签 / TOTP / 文本 / 备份：legacy ↔ v3 路由 ==================== */

    suspend fun getAccounts(
        limit: Int = PAGE_SIZE,
        offset: Int = 0,
        group: String? = null,
        query: String? = null,
        sort: String = "updated",
    ): AccountsResponse {
        if (zk.isActive) return zk.getAccounts(limit = limit, offset = offset, group = group, query = query, sort = sort)
        return legacyCall { getAccounts(limit = limit, offset = offset, group = group, q = query, sort = sort) }
    }

    suspend fun createAccount(request: AccountWriteRequest): AccountMeta {
        if (!zk.isActive) return legacyCall { createAccount(request).account }
        return zk.createAccount(request)
    }

    suspend fun updateAccount(id: String, request: AccountWriteRequest): AccountMeta {
        if (!zk.isActive) return legacyCall { updateAccount(id, request).account }
        return zk.updateAccount(id, request)
    }

    suspend fun deleteAccount(id: String): SimpleResponse {
        if (!zk.isActive) return legacyCall { deleteAccount(id) }
        return zk.deleteAccount(id)
    }

    suspend fun reveal(id: String): RevealResponse {
        if (zk.isActive) return zk.reveal(id)
        return legacyCall { reveal(id, RevealRequest(listOf("password", "totp_secret"))) }
    }

    suspend fun getTotp(ids: String, windows: Int = 4): TotpResponse {
        if (zk.isActive) return zk.getTotp(ids, windows)
        return legacyCall { getTotp(ids, windows) }
    }

    suspend fun createTag(name: String): TagMutationResponse {
        if (!zk.isActive) return legacyCall { createTag(TagNameRequest(name)) }
        return zk.createTag(name)
    }

    suspend fun renameTag(oldName: String, newName: String): TagMutationResponse {
        if (!zk.isActive) return legacyCall { renameTag(TagRenameRequest(oldName, newName)) }
        return zk.renameTag(oldName, newName)
    }

    suspend fun deleteTag(name: String): TagMutationResponse {
        if (!zk.isActive) return legacyCall { deleteTag(TagNameRequest(name)) }
        return zk.deleteTag(name)
    }

    suspend fun batchImport(tag: String, text: String): BatchImportResponse {
        if (!zk.isActive) return legacyCall { batchImport(BatchImportRequest(tag, text)) }
        return zk.batchImport(tag, text)
    }

    suspend fun textExport(password: String, tag: String): TextExportResponse {
        if (!zk.isActive) return legacyCall { textExport(TextExportRequest(password, tag)) }
        // v3：仍要求服务器二次验证管理员密码（/api/mobile/reauth 与零知识数据无关），导出文本完全在本机生成。
        reauthenticateAdmin(password)
        return zk.textExport(tag)
    }

    /** legacy：password 是服务器管理员密码；v3：password 是独立的「备份口令」（信封见 docs §5）。 */
    suspend fun exportBackup(password: String): JsonObject {
        if (zk.isActive) return zk.exportBackupV3(password)
        return legacyCall { exportBackup(BackupExportRequest(password)).backup }
    }

    suspend fun importBackup(password: String, conflictMode: String, backup: JsonObject): BackupImportResponse {
        if (!zk.isActive) return legacyCall { importBackup(BackupImportRequest(password, conflictMode, backup)) }
        return zk.importBackupV3(password, conflictMode, backup)
    }

    /* ==================== 设备 / 会话 / 扫码审批 ==================== */

    suspend fun getDevices(): DevicesResponse = apiCall { api().getDevices() }

    suspend fun deleteDevice(deviceId: String): SimpleResponse = apiCall { api().deleteDevice(deviceId) }

    suspend fun getSessions(): SessionsResponse = apiCall { api().getSessions() }

    suspend fun deleteSession(id: String): SimpleResponse = apiCall { api().deleteSession(id) }

    suspend fun inspectQrLogin(qrToken: String): QrLoginInspectResponse =
        apiCall { api().inspectQrLogin(QrLoginTokenRequest(qrToken)) }

    /** v3 审批必须带 zk_sealed_key；legacy 为 null（不序列化）。 */
    suspend fun approveQrLogin(qrToken: String, zkSealedKey: String? = null): QrLoginApproveResponse =
        apiCall { api().approveQrLogin(QrLoginApproveRequest(qrToken = qrToken, confirm = true, zkSealedKey = zkSealedKey)) }

    /**
     * v3 扫码审批零知识封装：用 Web 临时 P-256 公钥（65 字节未压缩点 Base64URL）ECDH + HKDF + AES-GCM
     * 封装当前内存中的 VaultKey，返回 `zk_sealed_key` JSON。临时 ECDH 私钥/共享秘密仅存在于本次调用，
     * 用后清零；VaultKey 只取临时副本并在 finally 清零。保险箱已锁定时返回 null。
     */
    fun sealQrVaultKey(qrToken: String, webPublicKeyB64: String): String? {
        val keyCopy = zk.copyVaultKeyForWrap() ?: return null
        try {
            if (webPublicKeyB64.isBlank()) throw ZkCryptoException("二维码缺少零知识公钥")
            val webPublicKey = ZkBase64Url.decode(webPublicKeyB64)
            return ZkCrypto.encryptQrVaultKey(keyCopy, qrToken, webPublicKey)
        } finally {
            keyCopy.fill(0)
        }
    }

    suspend fun logout(): SimpleResponse = apiCall { api().logout() }

    /** 本地已锁定并清凭证后，用退出前捕获的 Authorization 对旧 origin 做一次 best-effort 服务端撤销。 */
    suspend fun logoutWithCapturedToken(baseUrl: String, authorizationHeader: String): SimpleResponse =
        apiCall { hub.vaultApi(baseUrl).logoutWithAuthorization(authorizationHeader) }

    /* ==================== 离线只读子系统：原子快照 / 硬件解封 / 吊销擦除 ==================== */

    /** 读取离线包元信息（仅 savedAt，不解密任何账号记录）。损坏/跨服务器/不存在的快照会被清理并视为未启用。 */
    fun offlineMeta(): OfflineMeta {
        val snapshot = loadSnapshotPlain() ?: return OfflineMeta(false, 0L)
        return OfflineMeta(true, snapshot.savedAt)
    }

    fun offlineSnapshotExists(): Boolean = offlineStore.exists()

    /** 当前是否存有硬件封装的 VaultKey（SecureStore）；离线生物解锁按钮据此展示。 */
    fun hasOfflineKeyWrap(): Boolean = store.loadOfflineKeyWrap() != null

    fun readOfflineKeyWrap(): Pair<String, String>? = store.loadOfflineKeyWrap()

    /**
     * 在 BiometricPrompt(CryptoObject) 成功回调中完成 VaultKey 硬件封装：
     * 取 VaultKey 的临时副本交给 [OfflineKeyWrap.finishWrap]（内部 finally 清零），成功返回 iv+ciphertext。
     * 保险箱已因切后台而锁定时返回可重试失败，绝不放行。
     */
    fun finishOfflineKeyWrap(resultCipher: Cipher?, expectedCipher: Cipher): OfflineKeyResult {
        val keyCopy = zk.copyVaultKeyForWrap()
            ?: return OfflineWrapPolicy.failure(OfflineWrapFailureKind.USER_NOT_AUTHENTICATED)
        return OfflineKeyWrap.finishWrap(resultCipher, expectedCipher, store.baseUrl, keyCopy)
    }

    /**
     * 仅持久化独立硬件封装的 VaultKey（不下载离线快照）：
     * 快捷生物识别解锁与离线模式解耦，在在线模式与离线模式下均可独立使用。必须在 IO 线程调用。
     */
    fun saveHardwareKeyWrap(ivB64: String, ciphertextB64: String): Boolean =
        store.saveOfflineKeyWrap(ivB64, ciphertextB64)

    /** 硬件封装已失效（缺失/永久失效/不可恢复/GCM 失败）时调用：删除别名并清除 SecureStore 中的封装。 */
    fun discardOfflineHardwareWrap(): Boolean {
        var aliasGone = false
        var storedCleared = false
        repeat(2) {
            if (!aliasGone) aliasGone = runCatching { OfflineKeyWrap.deleteAlias() }.getOrDefault(false)
            if (!storedCleared) {
                storedCleared = runCatching { store.clearOfflineKeyWrap() && store.loadOfflineKeyWrap() == null }.getOrDefault(false)
            }
        }
        return aliasGone && storedCleared
    }

    /**
     * 离线冷启动：用用户密钥经快照内嵌 key_bundle 解包 VaultKey 并解密全部记录到内存。
     * 错误密钥抛 ZkCryptoException(WRONG_KEY)。不发起任何网络请求、不触碰登录凭证。
     */
    suspend fun unlockOfflineWithUserKey(userKey: String): Long = unlockMutex.withLock {
        val snapshot = loadSnapshotPlain() ?: throw ApiException("离线包不存在或已损坏，请联网后重新下载", 404)
        zk.enterOfflineWithBundle(snapshot.keyBundle)
        try {
            zk.unlockWithUserKey(userKey)
            zk.loadFromSnapshot(snapshot)
            snapshot.savedAt
        } catch (e: Exception) {
            zk.lock()
            throw e
        }
    }

    /** 离线冷启动：用 BiometricPrompt(CryptoObject) 解封出的 VaultKey（用后清零）解密快照。 */
    suspend fun unlockOfflineWithVaultKey(raw: ByteArray): Long = unlockMutex.withLock {
        val snapshot = loadSnapshotPlain() ?: throw ApiException("离线包不存在或已损坏，请联网后重新下载", 404)
        zk.enterOfflineWithBundle(snapshot.keyBundle)
        try {
            zk.adoptVaultKey(raw)
            zk.loadFromSnapshot(snapshot)
            snapshot.savedAt
        } catch (e: Exception) {
            zk.lock()
            throw e
        } finally {
            raw.fill(0)
        }
    }

    /**
     * 在线模式 → 离线模式（严格二选一开关开启）：
     * 联网全量拉取最新密文 → 设备包密钥加密 → 临时文件/fsync/原子写入 → 持久化 offlineMode=true。
     * 任一步写入失败都会回滚并保持在线模式，不留下半成品离线包。不触碰独立硬件封装 VaultKey。
     */
    suspend fun enableOfflineModeSnapshot(): Long {
        if (!zk.isActive || !zk.isUnlocked) throw ApiException("请先联网并解锁零知识保险箱，再开启离线模式", 423)
        zk.loadFull()
        // 允许显式 ensureKey（在 commit 锁内、epoch/有效性校验通过后才创建包密钥）。
        val savedAt = persistSnapshot(requireExisting = false, prepareCipher = { snapshotCipher.ensureKey() })
        val modePersisted = try {
            store.setOfflineMode(true)
        } catch (_: Exception) {
            false
        }
        if (!modePersisted) {
            val cleanup = deleteOfflineSnapshotOnly()
            val suffix = if (cleanup.complete) "" else "；清理未完成：${cleanup.failureSummary()}"
            throw ApiException("本机安全存储写入失败，离线模式未开启，请重试$suffix", 0)
        }
        return savedAt
    }

    /**
     * 离线模式 → 在线模式（严格二选一开关关闭）：
     * 1. 先联网校验 /api/zk/status 与当前 VaultKey 仍匹配服务端最新 keyBundle（断网或失败保留离线包不动，401 走吊销全清）；
     * 2. 全量拉取最新云端密文替换内存缓存；
     * 3. 确认云端可用后彻底删除本地离线快照与包密钥并置 offlineMode=false，但保留独立硬件封装 VaultKey。
     */
    suspend fun switchToOnlineMode(): OfflineCleanupResult {
        if (!zk.isActive || !zk.isUnlocked) throw ApiException("请先解锁保险箱，再切换回在线模式", 423)
        val previousBundle = zk.keyBundleRaw
        zk.refreshStatus()
        if (!zk.isActive) {
            throw ApiException("服务端零知识状态已变化，无法直接切回在线模式，请退出后重新登录", 409)
        }
        if (!zk.verifyCurrentKeyMatchesBundle()) {
            previousBundle?.let { runCatching { zk.attachBundleFromSnapshot(it) } }
            throw ApiException("服务端密钥包已更新，当前离线密钥不再匹配；请清除离线包或退出后重新登录", 409, "key_bundle_changed")
        }
        try {
            zk.loadFull()
        } catch (e: Exception) {
            previousBundle?.let { runCatching { zk.attachBundleFromSnapshot(it) } }
            throw e
        }
        return deleteOfflineSnapshotOnly()
    }

    /** 在线模式纯云端增量同步：只更新内存缓存，绝不写入或保留任何离线快照。 */
    suspend fun syncCloudOnlineOnly() {
        if (!zk.isActive || !zk.isUnlocked) throw ApiException("保险箱尚未解锁，无法同步", 423)
        zk.syncFromCloud()
    }

    /**
     * 仅清除离线快照文件、临时文件、包密钥与 offlineMode/lastSync 元数据，
     * 保留独立硬件封装 VaultKey（供在线模式继续使用快捷生物识别解锁）。
     */
    fun deleteOfflineSnapshotOnly(): OfflineCleanupResult =
        offlineCommitter.wipe { clearOfflineSnapshotOnlyLocked() }

    /** 在线模式启动兜底：清理旧版本或异常中断残留的离线快照，确保在线模式磁盘零离线包（保留硬件封装）。 */
    fun purgeStaleSnapshotForOnlineMode(): OfflineCleanupResult {
        if (!offlineStore.exists() && pendingTempFiles() == 0 && store.offlineLastSyncAt == 0L && !store.offlineModeEnabled) {
            return OfflineCleanupResult(
                snapshotDeleted = true,
                tempFilesCleared = true,
                hardwareAliasDeleted = true,
                packageKeyDeleted = true,
                secureStoreCleared = true,
            )
        }
        return deleteOfflineSnapshotOnly()
    }

    /**
     * 从当前内存密文事实构建快照并通过 [offlineCommitter] 原子提交；返回 savedAt。
     * AV-A04：构造前捕获 offlineEpoch 与会话 origin；commit 在入锁后、写盘后、写元数据前再次校验
     * epoch + 保险箱仍 Active/Unlocked + 服务器 origin 未变（+ 启用时要求旧快照已存在）。
     * 任意校验失败都会中止并清零明文缓冲，不更新 lastSyncAt、不宣称成功。
     */
    private fun persistSnapshot(requireExisting: Boolean, prepareCipher: (() -> Unit)? = null): Long {
        val expectedEpoch = offlineCommitter.currentEpoch()
        val expectedBaseUrl = store.baseUrl
        val bundle = zk.keyBundleRaw ?: throw ApiException("缺少密钥包，无法写入离线快照", 422)
        val savedAt = wallClock()
        val snapshot = OfflineSnapshot(
            baseUrl = expectedBaseUrl,
            savedAt = savedAt,
            cursor = zk.currentCursor,
            tagsVersion = zk.currentTagsVersion,
            keyBundle = bundle,
            tagsCiphertext = zk.currentTagsCiphertext.orEmpty(),
            records = zk.toOfflineRecords(),
        )
        val plaintext = OfflineSnapshotCodec.encode(snapshot)
        val valid = { zk.isActive && zk.isUnlocked && store.baseUrl == expectedBaseUrl }
        val committed = offlineCommitter.commit(
            plaintext = plaintext,
            expectedEpoch = expectedEpoch,
            requireExisting = requireExisting,
            valid = valid,
            prepareCipher = prepareCipher,
            writeMetadata = { store.setOfflineLastSyncAt(savedAt) },
        )
        if (!committed) {
            throw ApiException("离线包写入已取消或失败（保险箱已锁定、会话已切换或存储不可用），请重试", 0, "offline_aborted")
        }
        return savedAt
    }

    /** 用设备包密钥读取并校验快照（不联网、不需要用户在场）；损坏快照仅清理快照保留硬件封装，跨服务器快照全清。 */
    private fun loadSnapshotPlain(): OfflineSnapshot? {
        val bytes = when (val read = offlineStore.readAndDecrypt(snapshotCipher)) {
            is SnapshotReadResult.Ok -> read.plaintext
            SnapshotReadResult.Missing -> return null
            SnapshotReadResult.Corrupt -> {
                // 损坏快照清理也在同一互斥/代际内进行，阻止并发 persist 写回。
                offlineCommitter.wipe { clearOfflineSnapshotOnlyLocked() }
                return null
            }
        }
        val snapshot = OfflineSnapshotCodec.decode(bytes)
        if (snapshot == null) {
            offlineCommitter.wipe { clearOfflineSnapshotOnlyLocked() }
            return null
        }
        if (snapshot.baseUrl != store.baseUrl) {
            offlineCommitter.wipe { clearOfflineStorageOnly() }
            return null
        }
        return snapshot
    }

    /**
     * 远端吊销（同步/刷新/启动刷新返回 401 且非 invalid_password，或 refresh 被吊销触发 SessionEvent.Expired）：
     * 立即删除离线包、清空 SecureStore 中硬件封装 VaultKey 与普通缓存、销毁对应 Keystore 别名、内存清零。
     * 必须在 IO 线程调用；不抛出。
     */
    fun wipeOfflineForRevocation(): OfflineCleanupResult =
        offlineCommitter.wipe {
            zk.resetCompletely()
            clearOfflineStorageOnly()
        }

    /**
     * 用户主动「删除离线包」：清空 SecureStore 封装、删除认证绑定别名与包密钥别名、删除快照及临时文件。
     * 不清除在线内存保险箱（在线时可继续使用，只是不再有离线副本）。
     */
    fun deleteOfflinePackage(): OfflineCleanupResult =
        offlineCommitter.wipe { clearOfflineStorageOnly() }

    /**
     * 清除全部离线磁盘/Keystore/SecureStore 痕迹。不触碰在线 VaultKey（需要时由调用方先/后 zk.lock/reset）。
     */
    private fun pendingTempFiles(): Int = try {
        offlineStore.dir.listFiles()?.count { it.name.startsWith(OfflineSnapshotStore.TEMP_PREFIX) } ?: 0
    } catch (_: Exception) {
        1
    }

    /**
     * 仅清除离线快照文件、临时文件、包密钥别名与快照元数据（保留独立硬件封装 VaultKey）；
     * 调用方须持有 offlineCommitter 互斥。
     */
    private fun clearOfflineSnapshotOnlyLocked(): OfflineCleanupResult {
        var snapshotOk = false
        var temps = pendingTempFiles()
        for (round in 0 until 2) {
            if (!snapshotOk) {
                snapshotOk = try {
                    offlineStore.delete()
                } catch (_: Exception) {
                    false
                } && !offlineStore.exists()
            }
            try {
                if (pendingTempFiles() > 0) offlineStore.cleanupTempFiles()
            } catch (_: Exception) {
                // 下一轮/最终 pendingTempFiles 校验会如实反映残留。
            }
            temps = pendingTempFiles()
            if (snapshotOk && temps == 0) break
        }
        snapshotOk = snapshotOk && !offlineStore.exists()
        temps = pendingTempFiles()

        var packageKeyGone = false
        for (round in 0 until 2) {
            if (!packageKeyGone) {
                packageKeyGone = try {
                    snapshotCipher.deleteKey()
                } catch (_: Exception) {
                    false
                }
            }
            if (packageKeyGone) break
        }

        var secureCleared = false
        for (round in 0 until 2) {
            if (!secureCleared) {
                val committed = try {
                    store.clearOfflineSnapshotMetadata()
                } catch (_: Exception) {
                    false
                }
                val verified = try {
                    !store.offlineModeEnabled && store.offlineLastSyncAt == 0L
                } catch (_: Exception) {
                    false
                }
                secureCleared = committed && verified
            }
            if (secureCleared) break
        }

        return OfflineCleanupResult(
            snapshotDeleted = snapshotOk && !offlineStore.exists(),
            tempFilesCleared = temps == 0,
            hardwareAliasDeleted = true,
            packageKeyDeleted = packageKeyGone,
            secureStoreCleared = secureCleared,
        )
    }

    /**
     * 清除全部离线磁盘/Keystore/SecureStore 痕迹（调用方须持有 offlineCommitter 互斥）。
     * L-7：每一步都实际尝试、失败再重试一次并最终校验；不吞掉失败结果，全部步骤始终尽力执行
     * （即使快照删除失败也继续销毁别名与 SecureStore）。返回逐步结果供调用方如实告警。
     */
    private fun clearOfflineStorageOnly(): OfflineCleanupResult {
        var snapshotOk = false
        var temps = pendingTempFiles()
        for (round in 0 until 2) {
            if (!snapshotOk) {
                snapshotOk = try {
                    offlineStore.delete()
                } catch (_: Exception) {
                    false
                } && !offlineStore.exists()
            }
            try {
                if (pendingTempFiles() > 0) offlineStore.cleanupTempFiles()
            } catch (_: Exception) {
                // 下一轮/最终 pendingTempFiles 校验会如实反映残留。
            }
            temps = pendingTempFiles()
            if (snapshotOk && temps == 0) break
        }
        snapshotOk = snapshotOk && !offlineStore.exists()
        temps = pendingTempFiles()

        var hardwareAliasGone = false
        var packageKeyGone = false
        for (round in 0 until 2) {
            if (!hardwareAliasGone) {
                hardwareAliasGone = try {
                    OfflineKeyWrap.deleteAlias()
                } catch (_: Exception) {
                    false
                }
            }
            if (!packageKeyGone) {
                packageKeyGone = try {
                    snapshotCipher.deleteKey()
                } catch (_: Exception) {
                    false
                }
            }
            if (hardwareAliasGone && packageKeyGone) break
        }

        var secureCleared = false
        for (round in 0 until 2) {
            if (!secureCleared) {
                val committed = try {
                    store.clearOfflineArtifacts()
                } catch (_: Exception) {
                    false
                }
                val verified = try {
                    store.loadOfflineKeyWrap() == null && store.offlineLastSyncAt == 0L && !store.offlineModeEnabled
                } catch (_: Exception) {
                    false
                }
                secureCleared = committed && verified
            }
            if (secureCleared) break
        }

        return OfflineCleanupResult(
            snapshotDeleted = snapshotOk && !offlineStore.exists(),
            tempFilesCleared = temps == 0,
            hardwareAliasDeleted = hardwareAliasGone,
            packageKeyDeleted = packageKeyGone,
            secureStoreCleared = secureCleared,
        )
    }

    companion object {
        const val PAGE_SIZE = 40
        const val OVERVIEW_RECENT_LIMIT = 6
    }
}
