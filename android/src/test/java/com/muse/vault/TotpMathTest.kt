package com.muse.vault

import com.muse.vault.core.LiveTotp
import com.muse.vault.core.TotpConfig
import com.muse.vault.core.TotpMath
import com.muse.vault.core.TotpParseOutcome
import com.muse.vault.core.resolve
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TotpMathTest {
    private val rfcSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

    @Test
    fun rfc6238Sha1VectorsMatch() {
        val config = TotpConfig(secret = rfcSecret, algorithm = "SHA1", digits = 8, period = 30)
        assertEquals("94287082", TotpMath.generate(config, 59))
        assertEquals("07081804", TotpMath.generate(config, 1_111_111_109))
        assertEquals("14050471", TotpMath.generate(config, 1_111_111_111))
        assertEquals("89005924", TotpMath.generate(config, 1_234_567_890))
        assertEquals("69279037", TotpMath.generate(config, 2_000_000_000))
        assertEquals("65353130", TotpMath.generate(config, 20_000_000_000))
    }

    @Test
    fun sixDigitCodeUsesLastSixDigits() {
        val config = TotpConfig(secret = rfcSecret, algorithm = "SHA1", digits = 6, period = 30)
        assertEquals("287082", TotpMath.generate(config, 59))
        assertEquals("081804", TotpMath.generate(config, 1_111_111_109))
    }

    @Test
    fun parsesOtpAuthUriAndUsesExplicitParameters() {
        val uri = "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA256&digits=8&period=60"
        val parsed = TotpMath.parse(uri)
        assertTrue(parsed is TotpParseOutcome.Valid)
        val config = (parsed as TotpParseOutcome.Valid).config
        assertEquals("JBSWY3DPEHPK3PXP", config.secret)
        assertEquals("SHA256", config.algorithm)
        assertEquals(8, config.digits)
        assertEquals(60, config.period)
        assertEquals("alice", config.labelAccount)
    }

    @Test
    fun parsesRawBase32WithSpacesAndLowercase() {
        val parsed = TotpMath.parse("jbsw y3dp ehpk 3pxp")
        assertTrue(parsed is TotpParseOutcome.Valid)
        val config = (parsed as TotpParseOutcome.Valid).config
        assertEquals("JBSWY3DPEHPK3PXP", config.secret)
        assertEquals("SHA1", config.algorithm)
        assertEquals(6, config.digits)
        assertEquals(30, config.period)
    }

    @Test
    fun rejectsInvalidSeedsAndParameters() {
        assertTrue(TotpMath.parse("") is TotpParseOutcome.Invalid)
        assertTrue(TotpMath.parse("not-base32-0189") is TotpParseOutcome.Invalid)
        assertTrue(TotpMath.parse("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP") is TotpParseOutcome.Invalid)
        assertTrue(
            TotpMath.parse("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=7") is TotpParseOutcome.Invalid
        )
        assertTrue(
            TotpMath.parse("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=5") is TotpParseOutcome.Invalid
        )
    }

    @Test
    fun liveTotpUsesCalibratedServerClockAndPrefetchWindows() {
        val live = LiveTotp(
            window = 3L,
            period = 30,
            digits = 6,
            codes = listOf("111111", "222222", "333333", "444444"),
            serverNowMs = 90_000L,
            baseElapsedMs = 5_000L,
        )
        val atBase = live.resolve(5_000L)
        assertNotNull(atBase)
        assertEquals("111111", atBase!!.code)
        assertEquals(30, atBase.remainingSeconds)

        val oneSecondLater = live.resolve(6_000L)
        assertEquals("111111", oneSecondLater!!.code)
        assertEquals(29, oneSecondLater.remainingSeconds)

        // 到达下一个 30 秒窗口（服务器 120000ms）时取预取列表的第二项
        val nextWindow = live.resolve(35_000L)
        assertEquals("222222", nextWindow!!.code)
        assertEquals(30, nextWindow.remainingSeconds)

        // 预取耗尽后返回 null，由 ViewModel 触发下一次预取
        assertNull(live.resolve(125_000L))
    }
}
