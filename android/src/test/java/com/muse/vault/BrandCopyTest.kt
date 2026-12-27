package com.muse.vault

import com.muse.vault.core.BrandCopy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BrandCopyTest {
    @Test
    fun brandIsExactlyTwoLinesWithNoFullwidthParentheses() {
        assertEquals(listOf("账号保险箱", "AccountVault"), BrandCopy.lines())
        assertEquals("账号保险箱", BrandCopy.lines()[0])
        assertEquals("AccountVault", BrandCopy.lines()[1])
        assertFalse(BrandCopy.TITLE.contains("（") || BrandCopy.TITLE.contains("）"))
        assertFalse(BrandCopy.SUBTITLE.contains("（") || BrandCopy.SUBTITLE.contains("）"))
        assertFalse(BrandCopy.ACCESSIBILITY.contains("（") || BrandCopy.ACCESSIBILITY.contains("）"))
        assertTrue(BrandCopy.ACCESSIBILITY.contains(BrandCopy.TITLE))
        assertTrue(BrandCopy.ACCESSIBILITY.contains(BrandCopy.SUBTITLE))
    }

    @Test
    fun brandLinesAreIndependentAndNeverCombined() {
        assertEquals(2, BrandCopy.lines().size)
        assertFalse(BrandCopy.TITLE.contains("AccountVault"))
        assertEquals("AccountVault", BrandCopy.lines()[1])
    }
}
