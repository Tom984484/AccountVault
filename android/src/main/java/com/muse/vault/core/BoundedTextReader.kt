package com.muse.vault.core

import android.content.Context
import android.net.Uri
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction

/** 单个文本/备份文件允许读取的最大原始字节数：2 MiB（2,097,152 字节）。 */
const val MAX_SENSITIVE_TEXT_BYTES: Int = 2 * 1024 * 1024

private const val READ_CHUNK_BYTES: Int = 8 * 1024

/** 限长读取的结果。 */
sealed interface BoundedTextResult {
    /** 已在原始字节上限内完整读取并按 UTF-8 解码的文本。 */
    data class Loaded(val text: String) : BoundedTextResult

    /** 原始字节累计超过 [MAX_SENSITIVE_TEXT_BYTES]，读取已立即中止。 */
    data object TooLarge : BoundedTextResult

    /** 无法打开或读取所选文件。 */
    data object Unreadable : BoundedTextResult

    /** 文件字节能读取，但不是合法 UTF-8（非法字节、截断的多字节序列或多余续字节）；绝不静默替换为 U+FFFD。 */
    data object InvalidEncoding : BoundedTextResult
}

/**
 * 从 [uri] 分块读取 UTF-8 文本：累计原始字节数超过 [MAX_SENSITIVE_TEXT_BYTES] 立即停止并返回
 * [BoundedTextResult.TooLarge]。读取在 IO 线程执行，最多缓存上限大小的字节，不会先全量读入再判断。
 */
suspend fun readBoundedUtf8Text(context: Context, uri: Uri): BoundedTextResult =
    withContext(Dispatchers.IO) {
        try {
            val input = context.contentResolver.openInputStream(uri)
                ?: return@withContext BoundedTextResult.Unreadable
            input.use { readBoundedUtf8Stream(it) }
        } catch (_: Exception) {
            BoundedTextResult.Unreadable
        }
    }

/**
 * 按 8 KB 分块流式读取并限制原始字节数。每轮最多读取 8 KB，累计字节超限的那一块读完即返回
 * [BoundedTextResult.TooLarge]，不再读取后续内容；限制以原始字节计数而非字符数。
 * 仅当完整读完且未超限时才把缓存的 UTF-8 字节解码为字符串。
 */
internal fun readBoundedUtf8Stream(
    input: InputStream,
    maxBytes: Int = MAX_SENSITIVE_TEXT_BYTES,
): BoundedTextResult {
    val buffer = ByteArray(READ_CHUNK_BYTES)
    val collected = ByteArrayOutputStream(minOf(maxBytes, 64 * 1024).coerceAtLeast(READ_CHUNK_BYTES))
    var total = 0
    while (true) {
        val read = input.read(buffer)
        if (read < 0) break
        if (read == 0) continue
        if (total > maxBytes - read) return BoundedTextResult.TooLarge
        collected.write(buffer, 0, read)
        total += read
    }
    return try {
        val decoder = Charsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
        BoundedTextResult.Loaded(decoder.decode(ByteBuffer.wrap(collected.toByteArray())).toString())
    } catch (_: CharacterCodingException) {
        BoundedTextResult.InvalidEncoding
    }
}
