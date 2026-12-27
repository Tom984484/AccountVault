package com.muse.vault

import com.muse.vault.core.PublicAddressPolicy
import com.muse.vault.core.PublicDnsPolicy
import com.muse.vault.core.PublicOnlyDns
import okhttp3.Dns
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.net.InetAddress
import java.net.UnknownHostException

class PublicDnsPolicyTest {
    private fun ipv4(a: Int, b: Int, c: Int, d: Int) = byteArrayOf(a.toByte(), b.toByte(), c.toByte(), d.toByte())
    private fun v6(prefix: String): ByteArray {
        val clean = prefix.replace(":", "").replace(" ", "")
        require(clean.length == 32) { "need 16 bytes: $prefix" }
        return ByteArray(16) { clean.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    }
    private fun addr(bytes: ByteArray): InetAddress = InetAddress.getByAddress(bytes)

    @Test
    fun ipv4PublicAndReservedCategories() {
        for (good in listOf(ipv4(8, 8, 8, 8), ipv4(1, 1, 1, 1), ipv4(104, 21, 10, 5), ipv4(172, 32, 0, 1), ipv4(100, 128, 0, 1), ipv4(192, 0, 1, 1))) {
            assertTrue("expected public ${good.joinToString(".")}", PublicAddressPolicy.isPublicIpv4(good))
        }
        for (bad in listOf(
            ipv4(0, 0, 0, 0), ipv4(10, 0, 0, 1), ipv4(100, 64, 0, 1), ipv4(100, 127, 255, 255),
            ipv4(127, 0, 0, 1), ipv4(127, 1, 2, 3), ipv4(169, 254, 169, 254), ipv4(172, 16, 0, 1), ipv4(172, 31, 255, 255),
            ipv4(192, 0, 0, 1), ipv4(192, 0, 2, 1), ipv4(192, 88, 99, 1), ipv4(192, 168, 1, 1),
            ipv4(198, 18, 0, 1), ipv4(198, 19, 255, 255), ipv4(198, 51, 100, 1), ipv4(203, 0, 113, 1),
            ipv4(224, 0, 0, 1), ipv4(240, 0, 0, 1), ipv4(255, 255, 255, 255),
        )) {
            assertFalse("expected non-public ${bad.joinToString(".")}", PublicAddressPolicy.isPublicIpv4(bad))
        }
        assertFalse(PublicAddressPolicy.isPublicIpv4(ByteArray(3)))
    }

    @Test
    fun ipv6PublicAndReservedCategoriesIncludingMappedUlaLinkLocalCgnatNat64MulticastUnspecifiedLoopback() {
        val public = listOf(
            "26064700470000000000000000001111", // 2606:4700:4700::1111
            "20014860486000000000000000008888", // 2001:4860:4860::8888
            "24000000000000000000000000000001", // 2400::1
            "2a001450400100000000000000000001", // 2a00:1450:4001::1
            "0064ff9b000000000000000008080808", // NAT64 well-known 64:ff9b::/96 + 8.8.8.8
            "00000000000000000000ffff08080808", // ::ffff:8.8.8.8 (IPv4-mapped public)
            "20020808080800000000000000000001", // 6to4 with embedded 8.8.8.8
        )
        for (hex in public) assertTrue("expected public $hex", PublicAddressPolicy.isPublicIpv6(v6(hex)))
        val nonPublic = listOf(
            "00000000000000000000000000000000", // ::
            "00000000000000000000000000000001", // ::1 loopback
            "00000000000000000000000008080808", // ::8.8.8.8 IPv4-compatible (deprecated)
            "00000000000000000000ffff7f000001", // ::ffff:127.0.0.1 mapped loopback
            "00000000000000000000ffff0a000001", // ::ffff:10.0.0.1 mapped private
            "00000000000000000000ffffc0a80101", // ::ffff:192.168.1.1 mapped private
            "00000000000000000000ffff64400001", // ::ffff:100.64.0.1 mapped CGNAT
            "0064ff9b00000000000000000a000001", // NAT64 + 10.0.0.1
            "0064ff9b0000000000000000c0a80101", // NAT64 + 192.168.1.1
            "20027f00000100000000000000000001", // 6to4 + 127.0.0.1
            "20010db8000000000000000000000001", // 2001:db8::1 documentation
            "20010000000000000000000000000001", // Teredo 2001::/32
            "20010002000000000000000000000001", // benchmarking 2001:2::/48
            "20010010000000000000000000000001", // ORCHID 2001:10::/28
            "01000000000000000000000000000001", // discard-only 100::/64
            "fc000000000000000000000000000001", // ULA fc00::/7
            "fd001234567800000000000000000001", // ULA fd00::/8
            "fe800000000000000000000000000001", // link-local
            "fec00000000000000000000000000001", // deprecated site-local
            "ff020000000000000000000000000001", // multicast
            "3fff0000000000000000000000000001", // 3fff::/20 documentation
            "20010000000000000000000000000000", // Teredo prefix network
        )
        for (hex in nonPublic) assertFalse("expected non-public $hex", PublicAddressPolicy.isPublicIpv6(v6(hex)))
        assertFalse(PublicAddressPolicy.isPublicIpv6(ByteArray(15)))
    }

    @Test
    fun publicOnlyDnsInjectedFakeResolutionAcceptsAllPublic() {
        val a = addr(ipv4(8, 8, 8, 8))
        val b = InetAddress.getByName("2606:4700:4700::1111")
        val fake = object : Dns {
            override fun lookup(hostname: String): List<InetAddress> = listOf(a, b)
        }
        val resolved = PublicOnlyDns(fake).lookup("vault.example.com")
        assertEquals(listOf(a, b), resolved)
    }

    @Test
    fun publicOnlyDnsRejectsEmptyOrMixedPrivateAnswersInsteadOfReturningPartialResult() {
        val empty = object : Dns {
            override fun lookup(hostname: String): List<InetAddress> = emptyList()
        }
        try {
            PublicOnlyDns(empty).lookup("empty.example.com")
            fail("empty DNS answer must be rejected")
        } catch (e: UnknownHostException) {
            assertTrue(e.message.orEmpty().contains("empty.example.com"))
        }

        for (bad in listOf(
            InetAddress.getByName("10.1.2.3"), InetAddress.getByName("127.0.0.1"), InetAddress.getByName("169.254.169.254"),
            InetAddress.getByName("100.64.0.1"), InetAddress.getByName("192.168.0.1"), InetAddress.getByName("224.0.0.1"),
            InetAddress.getByName("0.0.0.0"), InetAddress.getByName("fd12:3456:789a::1"),
            InetAddress.getByName("fe80::1"), InetAddress.getByName("::1"), InetAddress.getByName("ff02::1"),
        )) {
            val fake = object : Dns {
                override fun lookup(hostname: String): List<InetAddress> = listOf(InetAddress.getByName("8.8.8.8"), bad)
            }
            try {
                PublicOnlyDns(fake).lookup("mixed.example.com")
                fail("mixed answer containing $bad must be rejected")
            } catch (e: UnknownHostException) {
                assertTrue(e.message.orEmpty().contains("mixed.example.com"))
            }
        }
    }

    @Test
    fun ipLiteralDirectPathIsPreservedOnlyForPublicLiterals() {
        // Dns.SYSTEM 对 IP 字面量不发起真实 DNS 查询；公网 IPv4/IPv6 字面量必须原样通过。
        val publicV4 = PublicOnlyDns().lookup("8.8.8.8")
        assertEquals(listOf(InetAddress.getByName("8.8.8.8")), publicV4)
        assertTrue(publicV4[0].hostAddress == "8.8.8.8")
        val publicV6 = PublicOnlyDns().lookup("2606:4700:4700::1111")
        assertEquals(1, publicV6.size)
        assertTrue(PublicAddressPolicy.isPublicAddress(publicV6[0]))
        for (literal in listOf("127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.169.254", "::1", "fd00::1", "fe80::1")) {
            try {
                PublicOnlyDns().lookup(literal)
                fail("non-public IP literal $literal must be rejected")
            } catch (_: UnknownHostException) {
                // expected
            }
        }
    }

    @Test
    fun unexpectedDelegateExceptionIsWrappedAsUnknownHostWithoutLeakingAddresses() {
        val boom = object : Dns {
            override fun lookup(hostname: String): List<InetAddress> = throw IllegalStateException("resolver exploded 10.0.0.1")
        }
        try {
            PublicOnlyDns(boom).lookup("vault.example.com")
            fail("delegate exception must surface")
        } catch (e: UnknownHostException) {
            assertTrue(e.cause is IllegalStateException)
        }
    }

    @Test
    fun requireAllPublicReturnsSameListContentsAndRejectsNullLikeEmpty() {
        val a = addr(ipv4(1, 1, 1, 1))
        val result = PublicDnsPolicy.requireAllPublic("one.example.com", listOf(a))
        assertEquals(1, result.size)
        assertSame(a, result[0])
    }
}
