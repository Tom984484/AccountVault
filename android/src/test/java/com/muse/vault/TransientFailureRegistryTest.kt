package com.muse.vault

import com.muse.vault.core.ApiException
import com.muse.vault.core.SessionTag
import com.muse.vault.core.TransientFailureDecision
import com.muse.vault.core.TransientFailureRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * AV-B01 的纯 JVM 并发回归：真实多线程同时 note/consume，覆盖旧实现单全局槽位的覆盖、误消费与全局清除。
 * 这里直接验证生产使用的 TransientFailureRegistry；Android SecureStore/MockWebServer 不在本模块离线测试依赖中。
 */
class TransientFailureRegistryTest {
    private val originA = "https://vault-a.example.com:443"
    private val originB = "https://vault-b.example.com:8443"
    private val epoch = 7L

    private fun tag(requestId: String, origin: String = originA, epoch: Long = this.epoch) =
        SessionTag(origin, epoch, requestId)

    private fun temporary(index: Int) = ApiException(
        message = "refresh temporarily failed #$index",
        status = if (index % 2 == 0) 429 else 503,
        code = "temporary_$index",
        retryAfterSeconds = if (index % 2 == 0) index + 1 else null,
    )

    private fun assertOwnedBy(decision: TransientFailureDecision, expected: ApiException) {
        assertTrue("expected own transient failure, was $decision", decision is TransientFailureDecision.Transient)
        assertSame(expected, (decision as TransientFailureDecision.Transient).error)
    }

    @Test
    fun AV_B01_concurrentRequestsEachNoteThenConsumeTheirOwnTransientFailure() {
        val registry = TransientFailureRegistry()
        val count = 16
        val tags = (0 until count).map { tag("concurrent-$it") }
        val errors = (0 until count).map { temporary(it) }
        val pool = Executors.newFixedThreadPool(count)
        val allNoted = CountDownLatch(count)
        val consumeTogether = CountDownLatch(1)
        try {
            val decisions = tags.mapIndexed { index, requestTag ->
                pool.submit<TransientFailureDecision> {
                    // 所有请求几乎同时写入各自的临时失败（同 origin/epoch，唯一 requestId 不同）。
                    assertTrue(registry.note(requestTag, errors[index], originA, epoch))
                    allNoted.countDown()
                    assertTrue("all notes must arrive before any consume", consumeTogether.await(5, TimeUnit.SECONDS))
                    // 随后所有请求同时进入 interceptor 的原子校验+消费。
                    registry.consume(requestTag, originA, originA, epoch)
                }
            }
            assertTrue("timed out waiting for concurrent notes", allNoted.await(5, TimeUnit.SECONDS))
            consumeTogether.countDown()
            decisions.forEachIndexed { index, future ->
                assertOwnedBy(future.get(10, TimeUnit.SECONDS), errors[index])
            }
            // 每个槽位恰好被自己的请求消费一次；不允许残留别人的标记。
            tags.forEach { requestTag ->
                assertEquals(
                    TransientFailureDecision.NotTransient,
                    registry.consume(requestTag, originA, originA, epoch),
                )
            }
        } finally {
            pool.shutdownNow()
        }
    }

    @Test
    fun AV_B01_requestCannotReadOrClearMarkerOwnedByAnotherRequest() {
        val registry = TransientFailureRegistry()
        val requestA = tag("request-A")
        val requestB = tag("request-B")
        val errorA = temporary(1)
        assertTrue(registry.note(requestA, errorA, originA, epoch))

        // B 的 consume 不能把 A 的错误返回给 B，也不能顺手清掉 A 的槽位。
        assertEquals(TransientFailureDecision.NotTransient, registry.consume(requestB, originA, originA, epoch))
        assertOwnedBy(registry.consume(requestA, originA, originA, epoch), errorA)
        assertEquals(TransientFailureDecision.NotTransient, registry.consume(requestA, originA, originA, epoch))
    }

    @Test
    fun AV_B01_latchedNoteConsumeInterleavingKeepsBothRequestsIsolated() {
        val registry = TransientFailureRegistry()
        val requestA = tag("latch-A")
        val requestB = tag("latch-B")
        val errorA = temporary(0)
        val errorB = temporary(1)
        val aNoted = CountDownLatch(1)
        val bCheckedBeforeItsNote = CountDownLatch(1)
        val pool = Executors.newFixedThreadPool(2)
        try {
            val a = pool.submit<TransientFailureDecision> {
                assertTrue(registry.note(requestA, errorA, originA, epoch))
                aNoted.countDown()
                assertTrue(bCheckedBeforeItsNote.await(5, TimeUnit.SECONDS))
                registry.consume(requestA, originA, originA, epoch)
            }
            val b = pool.submit<TransientFailureDecision> {
                assertTrue(aNoted.await(5, TimeUnit.SECONDS))
                // 在 B 自己的刷新失败尚未写入前，A 的标记已存在：B 必须看不到也拿不走 A 的错误。
                val beforeOwnNote = registry.consume(requestB, originA, originA, epoch)
                assertEquals(TransientFailureDecision.NotTransient, beforeOwnNote)
                bCheckedBeforeItsNote.countDown()
                assertTrue(registry.note(requestB, errorB, originA, epoch))
                val afterOwnNote = registry.consume(requestB, originA, originA, epoch)
                assertOwnedBy(afterOwnNote, errorB)
                afterOwnNote
            }
            assertOwnedBy(b.get(10, TimeUnit.SECONDS), errorB)
            assertOwnedBy(a.get(10, TimeUnit.SECONDS), errorA)
            assertEquals(TransientFailureDecision.NotTransient, registry.consume(requestA, originA, originA, epoch))
            assertEquals(TransientFailureDecision.NotTransient, registry.consume(requestB, originA, originA, epoch))
        } finally {
            pool.shutdownNow()
        }
    }

    @Test
    fun AV_B01_concurrentConsumersEachGetOnlyTheirOwnError() {
        val registry = TransientFailureRegistry()
        val requestA = tag("pair-A")
        val requestB = tag("pair-B")
        val errorA = temporary(2)
        val errorB = temporary(3)
        assertTrue(registry.note(requestA, errorA, originA, epoch))
        assertTrue(registry.note(requestB, errorB, originA, epoch))
        val ready = CountDownLatch(2)
        val start = CountDownLatch(1)
        val pool = Executors.newFixedThreadPool(2)
        try {
            fun consumeAsync(requestTag: SessionTag) = pool.submit<TransientFailureDecision> {
                ready.countDown()
                assertTrue(start.await(5, TimeUnit.SECONDS))
                registry.consume(requestTag, originA, originA, epoch)
            }
            val a = consumeAsync(requestA)
            val b = consumeAsync(requestB)
            assertTrue(ready.await(5, TimeUnit.SECONDS))
            start.countDown()
            val receivedA = a.get(10, TimeUnit.SECONDS)
            val receivedB = b.get(10, TimeUnit.SECONDS)
            assertOwnedBy(receivedA, errorA)
            assertOwnedBy(receivedB, errorB)
            assertNotSame((receivedA as TransientFailureDecision.Transient).error, (receivedB as TransientFailureDecision.Transient).error)
        } finally {
            pool.shutdownNow()
        }
    }

    @Test
    fun AV_B01_epochBumpClearsEverythingAndOldTagsCannotWriteOrReadAcrossEpoch() {
        val registry = TransientFailureRegistry()
        val oldA = tag("same-request")
        val oldB = tag("other-request")
        val errorOldA = temporary(4)
        val errorOldB = temporary(5)
        assertTrue(registry.note(oldA, errorOldA, originA, epoch))
        assertTrue(registry.note(oldB, errorOldB, originA, epoch))

        // bumpEpochAndCancel：递增代际并整体清空早先会话的全部标记。
        registry.clear()
        val newEpoch = epoch + 1
        assertEquals(TransientFailureDecision.SessionChanged, registry.consume(oldA, originA, originA, newEpoch))

        // 新代际即使沿用同一个 requestId，旧 tag 的迟到 note 也必须拒绝，不能覆盖新请求的标记。
        val fresh = tag("same-request", epoch = newEpoch)
        val errorFresh = temporary(6)
        assertTrue(registry.note(fresh, errorFresh, originA, newEpoch))
        assertFalse(registry.note(oldA, temporary(7), originA, newEpoch))
        // 旧 tag 的 consume 只能得到 SessionChanged，绝不能拿到新请求 errorFresh。
        assertEquals(TransientFailureDecision.SessionChanged, registry.consume(oldA, originA, originA, newEpoch))
        assertOwnedBy(registry.consume(fresh, originA, originA, newEpoch), errorFresh)

        // 整个旧代际都已被清除：不能因 epoch 参数回退而“复活”。
        assertEquals(TransientFailureDecision.NotTransient, registry.consume(oldB, originA, originA, epoch))
    }

    @Test
    fun AV_B01_originSwitchRejectsOldOriginWritesAndNeverReturnsNewOriginError() {
        val registry = TransientFailureRegistry()
        val oldOriginTag = tag("old-origin", origin = originA)
        val staleError = temporary(8)
        assertFalse("old origin note must not enter a session on another origin", registry.note(oldOriginTag, staleError, originB, epoch))
        assertEquals(TransientFailureDecision.SessionChanged, registry.consume(oldOriginTag, originA, originB, epoch))

        val newOriginTag = tag("new-origin", origin = originB)
        val newError = temporary(9)
        assertTrue(registry.note(newOriginTag, newError, originB, epoch))
        // 请求实际 origin 不符、tag.origin 不符或仍持旧 origin tag，都不得读到 B 的标记。
        assertEquals(TransientFailureDecision.SessionChanged, registry.consume(oldOriginTag, originA, originB, epoch))
        assertEquals(TransientFailureDecision.SessionChanged, registry.consume(newOriginTag, originA, originB, epoch))
        assertOwnedBy(registry.consume(newOriginTag, originB, originB, epoch), newError)
    }

    @Test
    fun AV_B01_blankRequestIdCannotCreateSharedMarker() {
        val registry = TransientFailureRegistry()
        val first = SessionTag(originA, epoch)
        val second = SessionTag(originA, epoch, "")
        val error = temporary(10)
        assertFalse(registry.note(first, error, originA, epoch))
        assertEquals(TransientFailureDecision.NotTransient, registry.consume(second, originA, originA, epoch))
    }
}
