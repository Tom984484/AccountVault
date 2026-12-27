package com.muse.vault.core.offline

import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption

/** 可替换的设备包裹加解密器（生产实现由 AndroidKeystore 非导出密钥完成；单测用软件 AES-GCM）。返回的是自包含的磁盘密文 blob。 */
interface SnapshotCipher {
    fun encrypt(plaintext: ByteArray): ByteArray
    fun decrypt(sealed: ByteArray): ByteArray
}

/** 读取离线快照包裹的结果；[Corrupt] 只说明无法解出可信明文，不擅自删除现场，由调用方决定如何处理。 */
sealed interface SnapshotReadResult {
    data object Missing : SnapshotReadResult
    data object Corrupt : SnapshotReadResult
    data class Ok(val plaintext: ByteArray) : SnapshotReadResult
}

/**
 * 离线快照密文包裹的磁盘存储。
 *
 * 目录里只保存经 [SnapshotCipher] 包裹后的自包含密文 `vault_snapshot.v3`，明文永远不落盘：
 * - 写入时先在内存完成加密，再把密文写入同目录唯一临时文件 `vault_snapshot.v3.tmp.<random>`，
 *   `flush` + `fd.sync()` 落稳后，用 `Files.move(..., ATOMIC_MOVE, REPLACE_EXISTING)` 原子替换目标；
 * - 任一步失败都会清理本次临时文件并保留旧目标不变；
 * - 读取失败（[SnapshotReadResult.Corrupt]）不会删除或改写文件；
 * - [delete]、[cleanupTempFiles] 只处理目标文件与本类前缀的临时文件，绝不触碰目录中的其他内容。
 *
 * 同一实例上的读写删操作串行执行。写入/读取会做加解密与同步 I/O，调用方应在后台/IO 线程使用。
 */
class OfflineSnapshotStore(val dir: File) {
    val file: File get() = File(dir, FILE_NAME)

    fun exists(): Boolean = file.exists()

    /**
     * 加密 [plaintext] 并以原子替换方式写入 [file]，成功返回 true。
     *
     * 严格要求：plaintext 大小在 1..[MAX_SNAPSHOT_BYTES]；目录不存在时先 `mkdirs()`；密文在写盘前已全部
     * 在内存生成；临时文件与目标位于同一目录，使用 [FileOutputStream] 写入后 `flush()` + `fd.sync()` 再关闭；
     * 最后用 `Files.move` 原子替换（不支持原子移动时退化为带 `REPLACE_EXISTING` 的同目录移动）。
     * 加密抛异常、密文长度异常、建目录/建临时文件/写盘/同步/移动任一步失败都清理临时文件、保留旧目标并返回 false。
     * 临时文件中只写入密文，成功后不会残留。
     */
    @Synchronized
    fun writeAtomic(cipher: SnapshotCipher, plaintext: ByteArray): Boolean {
        if (plaintext.isEmpty() || plaintext.size > MAX_SNAPSHOT_BYTES) return false
        var temp: File? = null
        var moved = false
        return try {
            // 先加密到内存；cipher 失败时还没有创建任何临时文件，旧目标保持原样。
            val sealedBytes = try {
                cipher.encrypt(plaintext)
            } catch (_: Exception) {
                return false
            }
            if (sealedBytes.isEmpty() || sealedBytes.size > MAX_SEALED_BYTES) return false

            if (!dir.isDirectory && !dir.mkdirs() && !dir.isDirectory) return false
            // 目标路径若是目录则不是本类写出的密文文件，直接拒绝，不做任何替换。
            if (file.isDirectory) return false

            val created = Files.createTempFile(dir.toPath(), TEMP_PREFIX, null).toFile()
            temp = created
            FileOutputStream(created).use { output ->
                output.write(sealedBytes)
                output.flush()
                output.fd.sync()
            }

            val tempPath = created.toPath()
            val targetPath = file.toPath()
            try {
                Files.move(tempPath, targetPath, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
            } catch (_: AtomicMoveNotSupportedException) {
                Files.move(tempPath, targetPath, StandardCopyOption.REPLACE_EXISTING)
            }
            moved = true
            syncDirectoryBestEffort()
            true
        } catch (_: Exception) {
            false
        } finally {
            if (!moved) {
                val leftover = temp
                if (leftover != null) {
                    try {
                        leftover.delete()
                    } catch (_: Exception) {
                        // 清理临时文件是尽力而为；此分支中旧目标文件从未被替换。
                    }
                }
            }
        }
    }

    /**
     * 读取 [file] 并交给 [cipher] 解密。
     *
     * - 文件不存在 → [SnapshotReadResult.Missing]；
     * - 不是普通文件、长度为 0、超过密文上限（[MAX_SNAPSHOT_BYTES] + 4096）或读取失败 → [SnapshotReadResult.Corrupt]；
     * - [SnapshotCipher.decrypt] 抛任何异常（如 GCM 标签校验失败、错误密钥、密钥不可用）→ [SnapshotReadResult.Corrupt]；
     * - 成功 → [SnapshotReadResult.Ok]，其中是解密得到的明文字节。
     *
     * 任何 Corrupt 分支都不删除、不改写文件；调用方自行决定是否清理。
     */
    @Synchronized
    fun readAndDecrypt(cipher: SnapshotCipher): SnapshotReadResult {
        return try {
            val target = file
            if (!target.exists()) return SnapshotReadResult.Missing
            if (!target.isFile) return SnapshotReadResult.Corrupt
            val sealedBytes = readSealed(target) ?: return SnapshotReadResult.Corrupt
            val plaintext = try {
                cipher.decrypt(sealedBytes)
            } catch (_: Exception) {
                return SnapshotReadResult.Corrupt
            }
            SnapshotReadResult.Ok(plaintext)
        } catch (_: Exception) {
            SnapshotReadResult.Corrupt
        }
    }

    /**
     * 删除目标文件以及目录内所有 [TEMP_PREFIX] 临时文件，返回目标文件是否已不存在。
     * 即使目标删除失败，也会继续清理临时文件；目录内其他文件不受影响。
     */
    @Synchronized
    fun delete(): Boolean {
        val target = file
        try {
            target.delete()
        } catch (_: Exception) {
            // 继续清理临时文件，最终以目标是否仍存在为准。
        }
        cleanupTempFilesLocked()
        return !target.exists()
    }

    /** 删除目录内直属的 [TEMP_PREFIX] 临时文件并返回成功删除的数量；不递归，不触碰目标文件或其他文件。 */
    @Synchronized
    fun cleanupTempFiles(): Int = cleanupTempFilesLocked()

    private fun cleanupTempFilesLocked(): Int {
        val entries = try {
            dir.listFiles()
        } catch (_: Exception) {
            null
        } ?: return 0
        var removed = 0
        for (entry in entries) {
            if (!entry.name.startsWith(TEMP_PREFIX) || !entry.isFile) continue
            val deleted = try {
                entry.delete()
            } catch (_: Exception) {
                false
            }
            if (deleted) removed += 1
        }
        return removed
    }

    /**
     * 有界读取密文文件：先核对声明大小，再最多读取上限 + 1 字节，避免文件在校验后被替换/增长时无界分配。
     * 返回 null 表示大小非法、读取失败或内容为空。
     */
    private fun readSealed(target: File): ByteArray? {
        val limit = MAX_SEALED_BYTES
        val declared = target.length()
        if (declared <= 0L || declared > limit.toLong()) return null
        return try {
            FileInputStream(target).use { input ->
                val output = ByteArrayOutputStream(declared.toInt())
                val buffer = ByteArray(READ_BUFFER_BYTES)
                var total = 0
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    if (count == 0) continue
                    total += count
                    if (total > limit) return null
                    output.write(buffer, 0, count)
                }
                if (total == 0 || total > limit) null else output.toByteArray()
            }
        } catch (_: IOException) {
            null
        }
    }

    /** 原子替换成功后尽力对目录 fsync 以增强持久性；部分平台不允许只读打开目录，失败忽略。 */
    private fun syncDirectoryBestEffort() {
        try {
            FileChannel.open(dir.toPath(), StandardOpenOption.READ).use { channel ->
                channel.force(true)
            }
        } catch (_: Exception) {
            // 目录 fsync 是增强持久性的可选步骤，失败不影响已经完成的原子替换。
        }
    }

    companion object {
        const val FILE_NAME = "vault_snapshot.v3"
        const val TEMP_PREFIX = "vault_snapshot.v3.tmp."
        const val MAX_SNAPSHOT_BYTES = OfflineSnapshotCodec.MAX_SNAPSHOT_BYTES

        private const val SEALED_OVERHEAD_BYTES = 4096
        private const val MAX_SEALED_BYTES = MAX_SNAPSHOT_BYTES + SEALED_OVERHEAD_BYTES
        private const val READ_BUFFER_BYTES = 8 * 1024
    }
}
