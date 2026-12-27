package com.muse.vault

import com.muse.vault.core.BoundedTextResult
import com.muse.vault.core.MAX_SENSITIVE_TEXT_BYTES
import com.muse.vault.core.readBoundedUtf8Stream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.InputStream

class BoundedTextReaderTest {
    @Test
    fun acceptsContentExactlyAtTheByteLimit() {
        val data = ByteArray(MAX_SENSITIVE_TEXT_BYTES) { 'a'.code.toByte() }
        val result = readBoundedUtf8Stream(ByteArrayInputStream(data))
        assertTrue(result is BoundedTextResult.Loaded)
        assertEquals(MAX_SENSITIVE_TEXT_BYTES, (result as BoundedTextResult.Loaded).text.length)
    }

    @Test
    fun rejectsContentOneByteOverTheLimit() {
        val data = ByteArray(MAX_SENSITIVE_TEXT_BYTES + 1) { 'a'.code.toByte() }
        assertEquals(BoundedTextResult.TooLarge, readBoundedUtf8Stream(ByteArrayInputStream(data)))
    }

    @Test
    fun limitCountsRawUtf8BytesNotCharacters() {
        val text = "密".repeat(MAX_SENSITIVE_TEXT_BYTES / 3 + 1)
        val bytes = text.toByteArray(Charsets.UTF_8)
        assertTrue(text.length < MAX_SENSITIVE_TEXT_BYTES)
        assertTrue(bytes.size > MAX_SENSITIVE_TEXT_BYTES)
        assertEquals(BoundedTextResult.TooLarge, readBoundedUtf8Stream(ByteArrayInputStream(bytes)))
    }

    @Test
    fun decodesMultibyteTextSplitAcrossChunkBoundary() {
        val text = "a".repeat(8191) + "密码"
        val bytes = text.toByteArray(Charsets.UTF_8)
        assertTrue(bytes.size <= MAX_SENSITIVE_TEXT_BYTES)
        assertEquals(BoundedTextResult.Loaded(text), readBoundedUtf8Stream(ByteArrayInputStream(bytes)))
    }

    @Test
    fun stopsReadingAfterTheChunkThatCrossesTheLimit() {
        val counting = CountingInputStream(ByteArray(10 * 1024 * 1024) { 0x41 })
        val result = readBoundedUtf8Stream(counting, maxBytes = 100)
        assertEquals(BoundedTextResult.TooLarge, result)
        assertTrue("期望只消费首个 8 KB 分块，实际 ${counting.bytesRead}", counting.bytesRead <= 8192)
    }

    @Test
    fun emptyStreamLoadsEmptyText() {
        assertEquals(BoundedTextResult.Loaded(""), readBoundedUtf8Stream(ByteArrayInputStream(ByteArray(0))))
    }

    private class CountingInputStream(private val data: ByteArray) : InputStream() {
        var bytesRead: Int = 0
            private set
        private var position: Int = 0

        override fun read(): Int {
            if (position >= data.size) return -1
            bytesRead += 1
            return data[position++].toInt() and 0xFF
        }

        override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
            if (position >= data.size) return -1
            if (length == 0) return 0
            val count = minOf(length, data.size - position)
            System.arraycopy(data, position, buffer, offset, count)
            position += count
            bytesRead += count
            return count
        }
    }
}
