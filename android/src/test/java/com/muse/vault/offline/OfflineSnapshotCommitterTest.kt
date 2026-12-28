package com.muse.vault.offline

import com.muse.vault.core.offline.OfflineSnapshotCommitter
import com.muse.vault.core.offline.OfflineSnapshotStore
import com.muse.vault.core.offline.SnapshotCipher
import com.muse.vault.core.offline.SnapshotReadResult
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.security.GeneralSecurityException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * AV-A04：persist 与 wipe/delete 的共同锁 + 离线 epoch。
 * 使用临时目录与软件可逆“包裹”替代 AndroidKeyStore；并发用真实线程/闩锁推进 commit/wipe 交叠。
 * 生产 KeystoreSnapshotCipher 的“只取已存在密钥、不隐式生成”仍需 AndroidKeyStore 真机/instrumented 验证。
 */
class OfflineSnapshotCommitterTest {
    private lateinit var root: File
    private lateinit var store: OfflineSnapshotStore
    private lateinit var cipher: FakeSnapshotCipher
    private lateinit var committer: OfflineSnapshotCommitter
    private val metadataCalls = AtomicInteger(0)
    private val pool = Executors.newFixedThreadPool(2)

    private class FakeSnapshotCipher(
        @Volatile var hasKey: Boolean = true,
        @Volatile var onEncrypt: ((ByteArray) -> Unit)? = null,
    ) : SnapshotCipher {
        val encryptCalls = AtomicInteger(0)
        val decryptCalls = AtomicInteger(0)

        override fun encrypt(plaintext: ByteArray): ByteArray {
            encryptCalls.incrementAndGet()
            onEncrypt?.invoke(plaintext)
            if (!hasKey) throw GeneralSecurityException("软件包裹密钥不存在")
            val sealed = ByteArray(plaintext.size + 1)
            sealed[0] = 0x5A
            for (i in plaintext.indices) sealed[i + 1] = (plaintext[i].toInt() xor 0xA5).toByte()
            return sealed
        }

        override fun decrypt(sealed: ByteArray): ByteArray {
            decryptCalls.incrementAndGet()
            if (!hasKey) throw GeneralSecurityException("软件包裹密钥不存在")
            if (sealed.isEmpty() || sealed[0] != 0x5A.toByte()) throw GeneralSecurityException("包裹头无效")
            return ByteArray(sealed.size - 1) { i -> (sealed[i + 1].toInt() xor 0xA5).toByte() }
        }
    }

    @Before
    fun setUp() {
        root = Files.createTempDirectory("accountvault-offline-committer-test-").toFile()
        // 故意使用尚不存在的子目录：验证只有校验通过的首次启用才允许创建目录/包密钥并写入。
        store = OfflineSnapshotStore(File(root, "offline_vault"))
        cipher = FakeSnapshotCipher(hasKey = true)
        committer = OfflineSnapshotCommitter(store, cipher)
        metadataCalls.set(0)
    }

    @After
    fun tearDown() {
        pool.shutdownNow()
        root.deleteRecursively()
    }

    private fun metadata() {
        metadataCalls.incrementAndGet()
    }

    private fun readCommits(plain: ByteArray, expectedEpoch: Long, requireExisting: Boolean, valid: () -> Boolean = { true }, prepareCipher: (() -> Unit)? = null): Boolean =
        committer.commit(
            plaintext = plain,
            expectedEpoch = expectedEpoch,
            requireExisting = requireExisting,
            valid = valid,
            prepareCipher = prepareCipher,
            writeMetadata = { metadata() },
        )

    private fun assertZero(bytes: ByteArray) {
        assertArrayEquals(ByteArray(bytes.size), bytes)
    }

    @Test
    fun successfulCommitWritesWrappedSnapshotAndMetadataThenZeroesPlaintext() {
        val plain = "snapshot-secret-payload".toByteArray()
        val copy = plain.copyOf()
        assertTrue(readCommits(plain, expectedEpoch = 0L, requireExisting = false))
        assertZero(plain)
        assertEquals(1, metadataCalls.get())
        assertEquals(1, cipher.encryptCalls.get())
        assertTrue(store.exists())
        val read = store.readAndDecrypt(cipher)
        assertTrue(read is SnapshotReadResult.Ok)
        assertArrayEquals(copy, (read as SnapshotReadResult.Ok).plaintext)
        // 落盘的只是包裹后的字节，不包含明文。
        assertFalse(store.file.readBytes().toString(Charsets.ISO_8859_1).contains("snapshot-secret-payload"))
    }

    @Test
    fun staleEpochAfterWipeCannotRecreateSnapshotOrCallEnsureKey() {
        assertTrue(readCommits("old-snapshot".toByteArray(), expectedEpoch = 0L, requireExisting = false))
        assertEquals(1, metadataCalls.get())
        val staleEpoch = committer.currentEpoch()
        val wiped = committer.wipe {
            store.delete()
            cipher.hasKey = false
            "cleared"
        }
        assertEquals("cleared", wiped)
        assertFalse(store.exists())
        assertEquals(staleEpoch + 1, committer.currentEpoch())

        var prepareCalls = 0
        val late = "late-secret-must-not-be-written".toByteArray()
        val committed = readCommits(
            late, expectedEpoch = staleEpoch, requireExisting = false,
            prepareCipher = { prepareCalls++; cipher.hasKey = true },
        )
        assertFalse(committed)
        assertZero(late)
        assertEquals(0, prepareCalls) // ensureKey 绝不能在过期 commit 中调用
        assertEquals(1, cipher.encryptCalls.get()) // 只有 wipe 前那次成功加密
        assertFalse(store.exists())
        assertFalse(cipher.hasKey)
        assertEquals(1, metadataCalls.get()) // lastSyncAt 不能被迟到写回更新

        // 同一协调器在 wipe 后以新 epoch 正常 commit 仍可工作（不是把锁永久关死）。
        cipher.hasKey = true
        assertTrue(readCommits("fresh-after-wipe".toByteArray(), expectedEpoch = committer.currentEpoch(), requireExisting = false))
        assertEquals(2, metadataCalls.get())
        assertTrue(store.exists())
    }

    @Test
    fun wipeStartedFirstRejectsAlreadyCapturedEpochCommitWithoutTouchingCipher() {
        val wipeEntered = CountDownLatch(1)
        val allowWipeToFinish = CountDownLatch(1)
        val staleEpoch = committer.currentEpoch()
        val wipeFuture = pool.submit<String> {
            committer.wipe {
                wipeEntered.countDown()
                assertTrue(allowWipeToFinish.await(5, TimeUnit.SECONDS))
                store.delete()
                cipher.hasKey = false
                "wiped"
            }
        }
        assertTrue(wipeEntered.await(2, TimeUnit.SECONDS))
        // wipe 已在锁内并递增 epoch/正在清除；此时先前捕获 epoch 的 persist 才到 commit。
        var prepareCalls = 0
        val late = "late-while-wipe-in-progress".toByteArray()
        val commitFuture = pool.submit<Boolean> {
            readCommits(late, expectedEpoch = staleEpoch, requireExisting = false, prepareCipher = { prepareCalls++; cipher.hasKey = true })
        }
        // epoch 在 wipe 拿到锁后立即递增；commit 在锁外预检就应看到代际过期并快速放弃，不等待也不碰 cipher/磁盘。
        assertFalse("过期 epoch 的 commit 必须直接失败", commitFuture.get(3, TimeUnit.SECONDS))
        allowWipeToFinish.countDown()
        assertEquals("wiped", wipeFuture.get(3, TimeUnit.SECONDS))
        assertZero(late)
        assertEquals(0, prepareCalls)
        assertEquals(0, cipher.encryptCalls.get())
        assertEquals(0, metadataCalls.get())
        assertFalse(store.exists())
        assertFalse(cipher.hasKey)
    }

    @Test
    fun wipeCallsShareLockAndWaitForInFlightCommitThenRemoveWhatItWrote() {
        val encryptEntered = CountDownLatch(1)
        val allowCommitToFinishEncrypt = CountDownLatch(1)
        cipher.onEncrypt = {
            encryptEntered.countDown()
            assertTrue(allowCommitToFinishEncrypt.await(5, TimeUnit.SECONDS))
        }
        val plain = "in-flight-secret".toByteArray()
        val commitFuture = pool.submit<Boolean> {
            readCommits(plain, expectedEpoch = 0L, requireExisting = false)
        }
        assertTrue(encryptEntered.await(2, TimeUnit.SECONDS))
        val wipeEntered = CountDownLatch(1)
        val wipeFuture = pool.submit<String> {
            committer.wipe {
                wipeEntered.countDown()
                store.delete()
                cipher.hasKey = false
                "wiped"
            }
        }
        // commit 仍持有同一把锁进行写盘：wipe 必须等它退出临界区后才能进入。
        assertFalse("wipe 不得越过在途 commit 的锁", wipeEntered.await(150, TimeUnit.MILLISECONDS))
        allowCommitToFinishEncrypt.countDown()
        assertTrue(commitFuture.get(3, TimeUnit.SECONDS)) // 这份快照确实在 wipe 前提交成功
        assertEquals("wiped", wipeFuture.get(3, TimeUnit.SECONDS))
        assertZero(plain)
        assertEquals(1, metadataCalls.get())
        assertEquals(1, cipher.encryptCalls.get())
        // wipe 严格在 commit 之后执行：最终既无快照也无包密钥，不存在迟到重建。
        assertFalse(store.exists())
        assertFalse(cipher.hasKey)
        assertEquals(1L, committer.currentEpoch())
    }

    @Test
    fun validityLossDuringEncryptionDeletesJustWrittenFileAndNeverUpdatesMetadata() {
        assertTrue(readCommits("old-valid".toByteArray(), expectedEpoch = 0L, requireExisting = false))
        var validNow = true
        cipher.onEncrypt = { validNow = false } // 模拟写入过程中 onStop/锁屏使引擎失效
        val plain = "must-not-survive-lock".toByteArray()
        val committed = readCommits(plain, expectedEpoch = 0L, requireExisting = true, valid = { validNow })
        assertFalse(committed)
        assertZero(plain)
        assertFalse("写入后校验发现已锁定：新写文件必须删除", store.exists())
        assertEquals(1, metadataCalls.get())
    }

    @Test
    fun requireExistingRejectsMissingSnapshotBeforeEnsureKeyOrEncryption() {
        cipher.hasKey = false
        var prepareCalls = 0
        val plain = "enable-without-old-snapshot".toByteArray()
        val committed = readCommits(
            plain, expectedEpoch = 0L, requireExisting = true,
            prepareCipher = { prepareCalls++; cipher.hasKey = true },
        )
        assertFalse(committed)
        assertZero(plain)
        assertEquals(0, prepareCalls)
        assertEquals(0, cipher.encryptCalls.get())
        assertEquals(0, metadataCalls.get())
        assertFalse(store.exists())
        assertFalse(cipher.hasKey)
    }

    @Test
    fun firstEnableCreatesKeyInsideLockAfterChecksThenWrites() {
        cipher.hasKey = false
        var prepareCalls = 0
        val plain = "first-enable".toByteArray()
        val committed = readCommits(
            plain, expectedEpoch = 0L, requireExisting = false,
            prepareCipher = { prepareCalls++; cipher.hasKey = true },
        )
        assertTrue(committed)
        assertZero(plain)
        assertEquals(1, prepareCalls)
        assertEquals(1, cipher.encryptCalls.get())
        assertEquals(1, metadataCalls.get())
        assertTrue(store.exists())
        assertTrue(cipher.hasKey)
    }

    @Test
    fun prepareFailureOrInvalidOrMissingEncryptionKeyNeverWritesOrUpdatesMetadata() {
        var prepareCalls = 0
        val plain = "fail-prepare".toByteArray()
        assertFalse(readCommits(plain, expectedEpoch = 0L, requireExisting = false, prepareCipher = { prepareCalls++; throw GeneralSecurityException("no key") }))
        assertZero(plain)
        assertEquals(1, prepareCalls)
        assertEquals(0, cipher.encryptCalls.get())
        assertFalse(store.exists())
        assertEquals(0, metadataCalls.get())

        // 没有密钥且没有显式 ensureKey：existing-only cipher 抛错 -> store 拒绝写入 -> commit false。
        cipher.hasKey = false
        val plain2 = "no-existing-key".toByteArray()
        assertFalse(readCommits(plain2, expectedEpoch = 0L, requireExisting = false))
        assertZero(plain2)
        assertEquals(1, cipher.encryptCalls.get())
        assertFalse(store.exists())
        assertEquals(0, metadataCalls.get())

        cipher.hasKey = true
        val plain3 = "invalid-session".toByteArray()
        assertFalse(readCommits(plain3, expectedEpoch = 0L, requireExisting = false, valid = { false }))
        assertZero(plain3)
        assertEquals(1, cipher.encryptCalls.get())
        assertFalse(store.exists())
        assertEquals(0, metadataCalls.get())
    }

    @Test
    fun metadataFailureDoesNotRollBackAlreadyCommittedEncryptedSnapshot() {
        val plain = "metadata-failure".toByteArray()
        val committed = committer.commit(
            plaintext = plain,
            expectedEpoch = 0L,
            requireExisting = false,
            valid = { true },
            writeMetadata = { throw IllegalStateException("disk meta failed") },
        )
        assertTrue(committed)
        assertZero(plain)
        assertTrue(store.exists())
        val read = store.readAndDecrypt(cipher)
        assertTrue(read is SnapshotReadResult.Ok)
        assertArrayEquals("metadata-failure".toByteArray(), (read as SnapshotReadResult.Ok).plaintext)
    }

    @Test
    fun rollbackOnMetadataFailureDeletesSnapshotAndReturnsFalseInsideSameLock() {
        val plain = "offline-mode-meta-failure".toByteArray()
        val committed = committer.commit(
            plaintext = plain,
            expectedEpoch = 0L,
            requireExisting = false,
            valid = { true },
            writeMetadata = { throw IllegalStateException("offline_mode_persist_failed") },
            rollbackOnMetadataFailure = true,
        )
        assertFalse(committed)
        assertZero(plain)
        assertFalse(store.exists())
    }
}
