package com.muse.vault.core.offline

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets

/**
 * 离线快照里的一条账号记录。
 *
 * [ciphertext] 是 v3 业务密文（`v3.<base64url(iv)>.<base64url(ciphertext || tag)>`）；
 * [version] 是服务端乐观锁版本；[createdAt]/[updatedAt] 只是本地展示/排序用的元数据。
 * 记录本身只保存密文，不含账号、密码或 TOTP 明文。
 */
@Serializable
data class OfflineRecord(
    val id: String,
    val version: Int,
    val createdAt: Long = 0L,
    val updatedAt: Long = 0L,
    val ciphertext: String,
)

/**
 * Android v3 离线只读模式使用的完整快照明文结构。
 *
 * [keyBundle] 是服务端 `zk_key_bundle` 的原始 JSON 对象（KDF 参数、被 KEK 包装的 VaultKey 与
 * verifier），解码后原样保留；[tagsCiphertext] 与 [records] 保持 `v3.` 密文形态；
 * [baseUrl]、[savedAt]、[cursor] 标识快照来源、保存时间与同步位置。
 */
@Serializable
data class OfflineSnapshot(
    val format: String = OfflineSnapshotCodec.FORMAT,
    val version: Int = OfflineSnapshotCodec.VERSION,
    val baseUrl: String,
    val savedAt: Long,
    val cursor: Long,
    /** 服务端标签列表 CAS 版本（GET /api/zk/records 顶层 tagsVersion；旧快照缺省为 0，可继续离线读）。 */
    val tagsVersion: Int = 0,
    val keyBundle: JsonObject,
    val tagsCiphertext: String,
    val records: List<OfflineRecord>,
)

/**
 * [OfflineSnapshot] 的严格 JSON 编解码器。
 *
 * 编码固定输出 UTF-8，并写入所有带默认值的字段；解码对字节数、UTF-8、JSON 语法和字段语义逐项校验，
 * 任何不符合协议的输入只返回 null，不抛出、不截断、不尝试修复。
 */
object OfflineSnapshotCodec {
    const val FORMAT = "accountvault-offline-v3"
    const val VERSION = 1
    const val MAX_SNAPSHOT_BYTES = 16 * 1024 * 1024

    /** 协议约定的 JSON 配置：忽略未来新增字段，但拒绝宽松语法、尾随内容和 null 字段。 */
    val json: Json = Json {
        ignoreUnknownKeys = true
        explicitNulls = false
        encodeDefaults = true
        isLenient = false
    }

    fun encode(snapshot: OfflineSnapshot): ByteArray =
        json.encodeToString(OfflineSnapshot.serializer(), snapshot).toByteArray(StandardCharsets.UTF_8)

    /**
     * 把磁盘明文字节严格解码为快照。
     *
     * 返回 null 的情形：输入为空或超过 [MAX_SNAPSHOT_BYTES]；不是合法 UTF-8；JSON 语法错误或带尾随内容；
     * 缺少必填字段；format/version 不是当前协议；记录 id 为空或纯空白、version < 1、ciphertext 不以
     * `v3.` 开头；keyBundle 不是非空对象；cursor < 0；或任何字段类型不符（包括用 JSON 字符串代替数字）。
     *
     * [OfflineSnapshot] 的 format/version 带默认值，因此先从原始 JSON 确认必填键真实存在，
     * 避免缺字段被默认值掩盖。记录的时间字段声明了默认 0L，可以省略。
     */
    fun decode(bytes: ByteArray): OfflineSnapshot? {
        if (bytes.isEmpty() || bytes.size > MAX_SNAPSHOT_BYTES) return null
        val text = decodeStrictUtf8(bytes) ?: return null
        return try {
            val raw = json.parseToJsonElement(text)
            if (raw !is JsonObject || !hasRequiredFields(raw)) return null
            val snapshot = json.decodeFromString(OfflineSnapshot.serializer(), text)
            if (isValid(snapshot)) snapshot else null
        } catch (_: Exception) {
            null
        } catch (_: StackOverflowError) {
            // 恶意构造的极深嵌套 JSON 只会导致解码失败，不能让调用方崩溃。
            null
        }
    }

    private const val CIPHERTEXT_PREFIX = "v3."

    private val SNAPSHOT_REQUIRED_FIELDS = listOf(
        "format", "version", "baseUrl", "savedAt", "cursor", "keyBundle", "tagsCiphertext", "records",
    )
    private val RECORD_REQUIRED_FIELDS = listOf("id", "version", "ciphertext")
    private val JSON_NUMBER_PATTERN = Regex("-?(?:0|[1-9][0-9]*)(?:\\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")

    /**
     * 检查原始 JSON 是否显式包含所有必填键且顶层/记录字段的 JSON 类型正确。
     *
     * 两道都必要：data class 的默认值会让缺失字段蒙混过关；kotlinx.serialization 在非宽松模式下
     * 仍会把 `"42"` 这样的带引号数字解析成 Long/Int，因此数字字段必须确认是 JSON number。
     */
    private fun hasRequiredFields(raw: JsonObject): Boolean {
        if (!raw.keys.containsAll(SNAPSHOT_REQUIRED_FIELDS)) return false
        if (!raw.hasStringField("format") || !raw.hasStringField("baseUrl") || !raw.hasStringField("tagsCiphertext")) {
            return false
        }
        if (!raw.hasNumberField("version") || !raw.hasNumberField("savedAt") || !raw.hasNumberField("cursor")) {
            return false
        }
        if (raw.containsKey("tagsVersion") && !raw.hasNumberField("tagsVersion")) return false
        if (raw["keyBundle"] !is JsonObject) return false
        val records = raw["records"] as? JsonArray ?: return false
        return records.all { element ->
            val record = element as? JsonObject ?: return@all false
            if (!record.keys.containsAll(RECORD_REQUIRED_FIELDS)) return@all false
            if (!record.hasStringField("id") || !record.hasStringField("ciphertext") || !record.hasNumberField("version")) {
                return@all false
            }
            if (record.containsKey("createdAt") && !record.hasNumberField("createdAt")) return@all false
            if (record.containsKey("updatedAt") && !record.hasNumberField("updatedAt")) return@all false
            true
        }
    }

    private fun JsonObject.hasStringField(key: String): Boolean {
        val primitive = this[key] as? JsonPrimitive ?: return false
        return primitive.isString
    }

    /** JSON number：不是带引号的字符串，也不是 null / true / false。 */
    private fun JsonObject.hasNumberField(key: String): Boolean {
        val primitive = this[key] as? JsonPrimitive ?: return false
        if (primitive.isString || primitive is JsonNull) return false
        return JSON_NUMBER_PATTERN.matches(primitive.content)
    }

    private fun isValid(snapshot: OfflineSnapshot): Boolean {
        if (snapshot.format != FORMAT || snapshot.version != VERSION) return false
        if (snapshot.cursor < 0L) return false
        if (snapshot.tagsVersion < 0) return false
        if (snapshot.keyBundle.isEmpty()) return false
        return snapshot.records.all { record ->
            record.id.isNotBlank() &&
                record.version >= 1 &&
                record.ciphertext.startsWith(CIPHERTEXT_PREFIX)
        }
    }

    /** 严格 UTF-8 解码：非法字节、过长编码、UTF-8 代理项和截断的多字节序列都直接失败。 */
    private fun decodeStrictUtf8(bytes: ByteArray): String? {
        val decoder = StandardCharsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
        return try {
            decoder.decode(ByteBuffer.wrap(bytes)).toString()
        } catch (_: CharacterCodingException) {
            null
        }
    }
}
