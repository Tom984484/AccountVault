package com.muse.vault.core.offline

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.UnrecoverableKeyException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * 离线快照包裹的生产 [SnapshotCipher]：由 AndroidKeyStore 中不可导出的 AES-256-GCM 包密钥完成。
 *
 * 密钥只用于把离线快照明文加密成落盘的单一私密包，不保护用户密钥或 VaultKey 本身：
 * 离线解锁仍依赖用户密钥（经 KDF 解包 VaultKey）或独立的认证绑定 Keystore 密钥。
 * 因此这里不要求用户认证，后台刷新/同步可以在无界面交互时先远端成功后原子写入新快照；
 * 设备被锁定时应用私有目录与 Keystore 仍由系统保护。
 *
 * 磁盘 blob 布局：`MAGIC("AVOF", 4) || version(1, =1) || ivLen(1, =12) || iv(12) || ciphertext || tag(16)`。
 * IV 每次加密都由 AndroidKeyStore 在 `Cipher.init(ENCRYPT_MODE, key)` 时随机生成（GCM 默认 12 字节）。
 * 密文头、AAD 任一不匹配都会在解密时失败：格式问题抛 [GeneralSecurityException]（或
 * [IllegalArgumentException]），GCM 标签失败原样抛出 `AEADBadTagException`，由 [OfflineSnapshotStore] 判为损坏。
 * 本类不捕获后降级、不返回部分明文、不打印任何日志或异常内容。
 */
class KeystoreSnapshotCipher(
    private val keyAlias: String = DEFAULT_ALIAS,
    private val aad: ByteArray = DEFAULT_AAD,
) : SnapshotCipher {
    /** 构造时复制 AAD，避免调用方随后改动传入数组影响后续加解密。 */
    private val aadBytes: ByteArray = aad.copyOf()

    /**
     * 加密离线快照明文。plaintext 必须在 1..[OfflineSnapshotCodec.MAX_SNAPSHOT_BYTES] 内，输出 blob 不超过
     * [MAX_SEALED_BYTES]。密钥不可用、Keystore 失败、大小越界等都以异常向上抛出，由 store 捕获并返回 false。
     * 明文只作为 [Cipher.doFinal] 的输入，不会被复制进任何返回结构或日志。
     */
    override fun encrypt(plaintext: ByteArray): ByteArray {
        if (plaintext.isEmpty() || plaintext.size > OfflineSnapshotCodec.MAX_SNAPSHOT_BYTES) {
            throw IllegalArgumentException("离线快照明文大小超出允许范围")
        }
        // AV-A04：加解密只使用已存在的包密钥，绝不在写/读路径隐式生成密钥；创建只由显式 ensureKey() 完成。
        val key = getExistingKey() ?: throw GeneralSecurityException("离线快照包密钥不存在")
        val cipher = Cipher.getInstance(TRANSFORMATION)
        // 不传 IV：随机 12 字节 IV 由 AndroidKeyStore 生成（setRandomizedEncryptionRequired 默认开启）。
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val iv = cipher.iv ?: throw GeneralSecurityException("Android Keystore 未返回 GCM IV")
        if (iv.size != IV_BYTES) throw GeneralSecurityException("Android Keystore 返回的 GCM IV 长度无效")
        cipher.updateAAD(aadBytes)
        val sealedBody = cipher.doFinal(plaintext)
        if (sealedBody.size < GCM_TAG_BYTES) throw GeneralSecurityException("Android Keystore 返回的 GCM 密文缺少认证标签")

        val headerSize = MAGIC_BYTES.size + HEADER_NUMERIC_BYTES + iv.size
        if (sealedBody.size > MAX_SEALED_BYTES - headerSize) throw GeneralSecurityException("离线快照密文超过大小上限")
        val blob = ByteArray(headerSize + sealedBody.size)
        System.arraycopy(MAGIC_BYTES, 0, blob, 0, MAGIC_BYTES.size)
        blob[MAGIC_BYTES.size] = FORMAT_VERSION.toByte()
        blob[MAGIC_BYTES.size + 1] = iv.size.toByte()
        System.arraycopy(iv, 0, blob, MAGIC_BYTES.size + HEADER_NUMERIC_BYTES, iv.size)
        System.arraycopy(sealedBody, 0, blob, headerSize, sealedBody.size)
        return blob
    }

    /**
     * 严格校验 blob 头与长度后解密。
     *
     * 任何格式错误都在触碰 GCM 之前抛出 [GeneralSecurityException]；格式合法但标签校验失败时，
     * [Cipher.doFinal] 的 `AEADBadTagException` 原样向上抛出。不会返回未经认证的明文。
     */
    override fun decrypt(sealed: ByteArray): ByteArray {
        val blob = sealed
        if (blob.size > MAX_SEALED_BYTES) throw GeneralSecurityException("离线快照密文超过大小上限")
        if (blob.size < MIN_SEALED_BYTES) throw GeneralSecurityException("离线快照密文长度不足")

        for (index in MAGIC_BYTES.indices) {
            if (blob[index] != MAGIC_BYTES[index]) throw GeneralSecurityException("离线快照密文头无效")
        }
        val formatVersion = blob[MAGIC_BYTES.size].toInt() and 0xFF
        if (formatVersion != FORMAT_VERSION) throw GeneralSecurityException("离线快照密文版本不受支持")
        val ivLength = blob[MAGIC_BYTES.size + 1].toInt() and 0xFF
        if (ivLength !in MIN_IV_BYTES..MAX_IV_BYTES || ivLength != IV_BYTES) {
            throw GeneralSecurityException("离线快照密文 IV 长度无效")
        }

        val headerSize = MAGIC_BYTES.size + HEADER_NUMERIC_BYTES + ivLength
        val bodySize = blob.size - headerSize
        if (bodySize < GCM_TAG_BYTES) throw GeneralSecurityException("离线快照密文缺少认证标签")

        val iv = blob.copyOfRange(MAGIC_BYTES.size + HEADER_NUMERIC_BYTES, headerSize)
        val key = getExistingKey() ?: throw GeneralSecurityException("离线快照包密钥不存在")
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
        cipher.updateAAD(aadBytes)
        return cipher.doFinal(blob, headerSize, bodySize)
    }

    /**
     * 删除本实例别名对应的 AndroidKeyStore 条目（退出离线模式/会话被吊销时使用）。
     * 清理是尽力而为的：别名不存在或 Keystore 暂时不可用时不抛出、不打印日志。之后旧离线包将无法再解密。
     */
    fun deleteKey(): Boolean {
        synchronized(KEY_LOCK) {
            try {
                val keyStore = KeyStore.getInstance(KEYSTORE)
                keyStore.load(null)
                if (keyStore.containsAlias(keyAlias)) keyStore.deleteEntry(keyAlias)
                val verify = KeyStore.getInstance(KEYSTORE)
                verify.load(null)
                return !verify.containsAlias(keyAlias)
            } catch (_: Exception) {
                // 不记录异常内容，避免输出任何密钥材料；调用方随后仍会删除磁盘离线包。
                return false
            }
        }
    }

    /**
     * 显式准备离线包密钥（仅启用/刷新快照且校验通过后在互斥锁内调用）：不存在时生成，
     * 旧条目不可恢复/不是 AES SecretKey 时删除并重建。撤销/清理路径绝不调用本方法。
     * 新密钥参数：AES-256-GCM，仅 ENCRYPT/DECRYPT 用途，不要求用户认证，不设置任何认证有效期。
     * 与 [deleteKey] 共用同一把进程内锁，避免并发首次使用时重复生成。
     */
    fun ensureKey(): SecretKey = synchronized(KEY_LOCK) {
        getExistingKey()?.let { return@synchronized it }
        val keyStore = KeyStore.getInstance(KEYSTORE)
        keyStore.load(null)
        if (keyStore.containsAlias(keyAlias)) keyStore.deleteEntry(keyAlias)

        val generator = KeyGenerator.getInstance(KEY_ALGORITHM, KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            keyAlias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setKeySize(KEY_SIZE_BITS)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            // 后台刷新/同步写快照不能弹认证；解锁仍由用户密钥或独立的认证绑定密钥负责。
            .setUserAuthenticationRequired(false)
            .build()
        generator.init(spec)
        generator.generateKey()
    }

    /** 只读取已存在的包密钥；缺失、不可恢复、非 AES 条目一律返回 null（不创建、不重建）。 */
    private fun getExistingKey(): SecretKey? = synchronized(KEY_LOCK) {
        try {
            val keyStore = KeyStore.getInstance(KEYSTORE)
            keyStore.load(null)
            val existing = keyStore.getKey(keyAlias, null)
            if (existing is SecretKey && existing.algorithm == KEY_ALGORITHM) existing else null
        } catch (_: UnrecoverableKeyException) {
            null
        } catch (_: Exception) {
            null
        }
    }

    companion object {
        const val DEFAULT_ALIAS = "av_offline_snapshot_pkg_v1"
        val DEFAULT_AAD: ByteArray = "accountvault-offline-v3|snapshot-package|v1".toByteArray(Charsets.UTF_8)
        const val KEYSTORE = "AndroidKeyStore"
        const val MAX_SEALED_BYTES = OfflineSnapshotCodec.MAX_SNAPSHOT_BYTES + 4096
        val MAGIC = byteArrayOf('A'.code.toByte(), 'V'.code.toByte(), 'O'.code.toByte(), 'F'.code.toByte())
        const val FORMAT_VERSION = 1

        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val KEY_ALGORITHM = "AES"
        private const val KEY_SIZE_BITS = 256
        private const val GCM_TAG_BITS = 128
        private const val GCM_TAG_BYTES = GCM_TAG_BITS / 8
        private const val IV_BYTES = 12
        private const val MIN_IV_BYTES = 1
        private const val MAX_IV_BYTES = 16
        private const val HEADER_NUMERIC_BYTES = 2
        private const val MIN_SEALED_BYTES = 4 + HEADER_NUMERIC_BYTES + IV_BYTES + GCM_TAG_BYTES

        /** 私有副本：即使外部改动了公开的 [MAGIC] 数组，解析逻辑仍以固定魔数为准。 */
        private val MAGIC_BYTES: ByteArray = MAGIC.copyOf()
        private val KEY_LOCK = Any()
    }
}
