package com.muse.vault

import com.muse.vault.core.TotpFetchPolicy
import com.muse.vault.core.ZkModeUi
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** L-8：legacy /api/totp 分批、去重与迟到响应代际判定纯策略测试。 */
class TotpFetchPolicyTest {
    @Test
    fun batchesAreTrimmedDeduplicatedAndCappedAtFortyByDefault() {
        val ids = (1..95).map { "id-$it" } + listOf(" id-1 ", "", "   ", "id-2", "id-1")
        val batches = TotpFetchPolicy.batches(ids)
        assertEquals(40, TotpFetchPolicy.LEGACY_BATCH_SIZE)
        assertEquals(50, TotpFetchPolicy.MAX_BATCH_SIZE)
        assertEquals(listOf(40, 40, 15), batches.map { it.size })
        assertEquals(95, batches.sumOf { it.size })
        assertEquals(95, batches.flatten().toSet().size)
        assertEquals("id-1", batches.first().first())
        assertTrue(batches.flatten().none { it != it.trim() || it.isEmpty() })
        assertTrue(TotpFetchPolicy.batches(emptyList()).isEmpty())
        assertTrue(TotpFetchPolicy.batches(listOf(" ", "")).isEmpty())
    }

    @Test
    fun batchSizeIsClampedToValidRange() {
        val ids = (1..60).map { "id-$it" }
        assertEquals(listOf(50, 10), TotpFetchPolicy.batches(ids, 500).map { it.size })
        assertEquals(60, TotpFetchPolicy.batches(ids, 0).size)
        assertEquals(60, TotpFetchPolicy.batches(ids, -9).size)
        assertEquals(listOf(1, 1), TotpFetchPolicy.batches(listOf("a", "b"), 0).map { it.size })
        assertEquals(listOf(17, 17, 17, 9), TotpFetchPolicy.batches(ids, 17).map { it.size })
    }

    @Test
    fun legacyResultOnlyValidWhileLoggedInForegroundSameGenerationAndMode() {
        val legacy = ZkModeUi.Legacy
        assertTrue(valid(currentMode = legacy, unlocked = false, loggedIn = true, foreground = true))
        assertFalse(valid(currentMode = legacy, unlocked = false, loggedIn = false, foreground = true))
        assertFalse(valid(currentMode = legacy, unlocked = false, loggedIn = true, foreground = false))
        assertFalse(valid(currentMode = legacy, unlocked = false, loggedIn = true, foreground = true, currentGeneration = 8))
        assertFalse(valid(currentMode = ZkModeUi.Active, unlocked = false, loggedIn = true, foreground = true))
    }

    @Test
    fun activeModeRequiresStillUnlockedAndUnknownOrMigratingNeverAccept() {
        val active = ZkModeUi.Active
        assertTrue(valid(expectedMode = active, currentMode = active, unlocked = true, loggedIn = true, foreground = true))
        assertFalse(valid(expectedMode = active, currentMode = active, unlocked = false, loggedIn = true, foreground = true))
        assertFalse(valid(expectedMode = active, currentMode = active, unlocked = true, loggedIn = true, foreground = false))
        assertFalse(valid(expectedMode = active, currentMode = active, unlocked = true, loggedIn = false, foreground = true))
        assertFalse(valid(expectedMode = active, currentMode = active, unlocked = true, loggedIn = true, foreground = true, currentGeneration = 99))
        for (mode in listOf(ZkModeUi.Unknown, ZkModeUi.Migrating, ZkModeUi.Legacy)) {
            assertFalse("mode $mode must not overwrite", valid(expectedMode = active, currentMode = mode, unlocked = true, loggedIn = true, foreground = true))
        }
        for (mode in listOf(ZkModeUi.Unknown, ZkModeUi.Migrating)) {
            assertFalse("mode $mode must not overwrite", valid(expectedMode = mode, currentMode = mode, unlocked = true, loggedIn = true, foreground = true))
        }
    }

    private fun valid(
        capturedGeneration: Int = 7,
        currentGeneration: Int = 7,
        loggedIn: Boolean = true,
        foreground: Boolean = true,
        expectedMode: ZkModeUi = ZkModeUi.Legacy,
        currentMode: ZkModeUi = ZkModeUi.Legacy,
        unlocked: Boolean = false,
    ): Boolean = TotpFetchPolicy.isStillCurrent(
        capturedGeneration, currentGeneration, loggedIn, foreground, expectedMode, currentMode, unlocked,
    )
}
