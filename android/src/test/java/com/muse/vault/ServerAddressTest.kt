package com.muse.vault

import com.muse.vault.core.ServerAddress
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class ServerAddressTest {
    @Test
    fun addsHttpsAndRemovesTrailingSlash() {
        assertEquals("https://vault.example.com", ServerAddress.normalize("vault.example.com/"))
        assertEquals("https://vault.example.com", ServerAddress.normalize("  vault.example.com  "))
        assertEquals("https://vault.example.com", ServerAddress.normalize("https://vault.example.com/"))
        assertEquals("https://vault.example.com:8443", ServerAddress.normalize("https://vault.example.com:8443/"))
        assertEquals("https://vault.example.com", ServerAddress.normalize("HTTPS://Vault.Example.COM/"))
    }

    @Test
    fun rejectsCleartextHttp() {
        assertThrows(IllegalArgumentException::class.java) {
            ServerAddress.normalize("http://vault.example.com")
        }
    }

    @Test
    fun rejectsPathsCredentialsQueriesAndFragments() {
        assertThrows(IllegalArgumentException::class.java) {
            ServerAddress.normalize("https://vault.example.com/api")
        }
        assertThrows(IllegalArgumentException::class.java) {
            ServerAddress.normalize("https://user:pass@vault.example.com")
        }
        assertThrows(IllegalArgumentException::class.java) {
            ServerAddress.normalize("https://vault.example.com/?x=1")
        }
        assertThrows(IllegalArgumentException::class.java) {
            ServerAddress.normalize("https://vault.example.com/#frag")
        }
        assertThrows(IllegalArgumentException::class.java) {
            ServerAddress.normalize("ftp://vault.example.com")
        }
        assertThrows(IllegalArgumentException::class.java) {
            ServerAddress.normalize("   ")
        }
    }

    @Test
    fun allowsOnlyPublicHttpsHosts() {
        assertEquals("https://vault.example.com", ServerAddress.normalize("vault.example.com"))
        assertEquals("https://my-vault.workers.dev", ServerAddress.normalize("my-vault.workers.dev"))
        assertEquals("https://vault.example.com:8443", ServerAddress.normalize("https://vault.example.com:8443/"))
        assertEquals("https://1.1.1.1", ServerAddress.normalize("https://1.1.1.1/"))
        assertEquals(
            "https://[2606:4700:4700::1111]",
            ServerAddress.normalize("https://[2606:4700:4700::1111]/"),
        )
    }

    @Test
    fun rejectsLoopbackPrivateLinkLocalAndReservedIpv4() {
        val blocked = listOf(
            "https://0.0.0.0",
            "https://10.0.0.5",
            "https://100.64.0.1",
            "https://127.0.0.1",
            "https://127.1.2.3",
            "https://169.254.169.254",
            "https://172.16.0.1",
            "https://172.31.255.254",
            "https://192.0.0.1",
            "https://192.0.2.1",
            "https://192.88.99.1",
            "https://192.168.1.10",
            "https://198.18.0.1",
            "https://198.51.100.1",
            "https://203.0.113.1",
            "https://224.0.0.1",
            "https://240.0.0.1",
            "https://255.255.255.255",
            // IP 简写形式由 OkHttp 规范化后再判断。
            "https://127.1",
            "https://2130706433",
            "https://0177.0.0.1",
            "https://0x7f000001",
            "https://0x7f.0.0.1",
            "https://127.0.0.1.",
        )
        for (url in blocked) {
            assertThrows(url, IllegalArgumentException::class.java) {
                ServerAddress.normalize(url)
            }
        }
    }

    @Test
    fun rejectsLocalDomainsAndSingleLabelHosts() {
        val blocked = listOf(
            "https://localhost",
            "https://localhost:8443",
            "https://vault.localhost",
            "https://vault.local",
            "https://printer.lan",
            "https://api.internal",
            "https://nas.home.arpa",
            "https://intranet",
            "https://vault.nip.io",
            "https://vault.sslip.io",
        )
        for (url in blocked) {
            assertThrows(url, IllegalArgumentException::class.java) {
                ServerAddress.normalize(url)
            }
        }
    }

    @Test
    fun rejectsNonPublicIpv6() {
        val blocked = listOf(
            "https://[::]",
            "https://[::1]",
            "https://[fe80::1]",
            "https://[fc00::1]",
            "https://[fd12:3456:789a::1]",
            "https://[ff02::1]",
            "https://[2001:db8::1]",
            "https://[2001::1]",
            "https://[100::1]",
            "https://[::ffff:127.0.0.1]",
            "https://[::ffff:10.0.0.1]",
            "https://[::ffff:192.168.1.1]",
            "https://[64:ff9b::7f00:1]",
            "https://[2002:7f00:1::]",
            "https://[2002:c0a8:101::]",
        )
        for (url in blocked) {
            assertThrows(url, IllegalArgumentException::class.java) {
                ServerAddress.normalize(url)
            }
        }
    }

    @Test
    fun classifiesLiteralHostsWithoutDnsLookup() {
        assertTrue(ServerAddress.isNonPublicHost("127.0.0.1"))
        assertTrue(ServerAddress.isNonPublicHost("10.1.2.3"))
        assertTrue(ServerAddress.isNonPublicHost("172.20.0.1"))
        assertTrue(ServerAddress.isNonPublicHost("192.168.0.1"))
        assertTrue(ServerAddress.isNonPublicHost("169.254.0.1"))
        assertTrue(ServerAddress.isNonPublicHost("::1"))
        assertTrue(ServerAddress.isNonPublicHost("[fd00::1]"))
        assertTrue(ServerAddress.isNonPublicHost("LOCALHOST."))
        assertFalse(ServerAddress.isNonPublicHost("vault.example.com"))
        assertFalse(ServerAddress.isNonPublicHost("my-vault.workers.dev"))
        assertFalse(ServerAddress.isNonPublicHost("1.1.1.1"))
        assertFalse(ServerAddress.isNonPublicHost("2606:4700:4700::1111"))
    }
}
