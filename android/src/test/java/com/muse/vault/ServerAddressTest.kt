package com.muse.vault

import com.muse.vault.core.ServerAddress
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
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
}
