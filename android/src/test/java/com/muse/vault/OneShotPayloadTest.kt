package com.muse.vault.ui.components

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class OneShotPayloadTest {
    @Test
    fun takeConsumesPayloadOnceWhenAllowed() {
        val slot = OneShotPayload<String>(ttlMs = 300_000L, clock = { 1_000L })
        slot.put("ciphertext-or-text")
        assertEquals("ciphertext-or-text", slot.take(allow = true))
        assertNull(slot.take(allow = true))
    }

    @Test
    fun lockedAppRefusesWriteAndDropsPayload() {
        val slot = OneShotPayload<String>(ttlMs = 300_000L, clock = { 1_000L })
        slot.put("sensitive export")
        // SAF 返回时已锁定：take 返回 null（拒绝写盘），且载荷被清空，解锁后也不能再取出。
        assertNull(slot.take(allow = false))
        assertNull(slot.take(allow = true))
    }

    @Test
    fun payloadExpiresAfterFiveMinutes() {
        var now = 10_000L
        val slot = OneShotPayload<String>(ttlMs = OneShotPayload.DEFAULT_TTL_MS, clock = { now })
        slot.put("sensitive export")
        now += OneShotPayload.DEFAULT_TTL_MS
        assertFalse(slot.isExpired())
        assertEquals("sensitive export", slot.take(allow = true))

        slot.put("second export")
        now += OneShotPayload.DEFAULT_TTL_MS + 1
        assertTrue(slot.isExpired())
        assertNull(slot.take(allow = true))
        // 过期清空后即使时间回拨也不再复活。
        assertNull(slot.take(allow = true))
    }

    @Test
    fun defaultTtlIsAtMostFiveMinutes() {
        assertTrue(OneShotPayload.DEFAULT_TTL_MS in 1..300_000L)
    }

    @Test
    fun clearRemovesPayloadImmediately() {
        val slot = OneShotPayload<ByteArray>(ttlMs = 1_000L, clock = { 0L })
        slot.put(byteArrayOf(1, 2, 3))
        slot.clear()
        assertNull(slot.take(allow = true))
        assertFalse(slot.isExpired())
    }
}
