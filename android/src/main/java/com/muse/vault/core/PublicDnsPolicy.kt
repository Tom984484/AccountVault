package com.muse.vault.core

import okhttp3.Dns
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.UnknownHostException

/**
 * 公网地址判定（纯 JVM，可单测）：只根据 InetAddress 的原始字节判断，不再触发任何 DNS 解析。
 * 覆盖 IPv4 私有/回环/链路本地/CGNAT/文档/保留/组播/未指定，以及 IPv6 回环、未指定、IPv4-compatible、
 * IPv4-mapped、NAT64、6to4、Teredo、discard、文档、ORCHID、ULA、链路本地、站点本地、组播和非全球单播。
 */
object PublicAddressPolicy {
    fun isPublicAddress(address: InetAddress): Boolean {
        val raw = address.address
        return when {
            address is Inet4Address && raw.size == 4 -> isPublicIpv4(raw)
            address is Inet6Address && raw.size == 16 -> isPublicIpv6(raw)
            raw.size == 4 -> isPublicIpv4(raw)
            raw.size == 16 -> isPublicIpv6(raw)
            else -> false
        }
    }

    fun isPublicIpv4(bytes: ByteArray): Boolean {
        if (bytes.size != 4) return false
        val a = bytes[0].toInt() and 0xFF
        val b = bytes[1].toInt() and 0xFF
        val c = bytes[2].toInt() and 0xFF
        return !(
            a == 0 ||                              // 0.0.0.0/8 unspecified/current network
                a == 10 ||                         // 10.0.0.0/8 private
                (a == 100 && b in 64..127) ||      // 100.64.0.0/10 CGNAT
                a == 127 ||                        // 127.0.0.0/8 loopback
                (a == 169 && b == 254) ||          // 169.254.0.0/16 link-local
                (a == 172 && b in 16..31) ||       // 172.16.0.0/12 private
                (a == 192 && b == 0 && c == 0) ||  // 192.0.0.0/24 IETF protocol assignments
                (a == 192 && b == 0 && c == 2) ||  // 192.0.2.0/24 TEST-NET-1
                (a == 192 && b == 88 && c == 99) || // 192.88.99.0/24 6to4 relay anycast (deprecated)
                (a == 192 && b == 168) ||          // 192.168.0.0/16 private
                (a == 198 && (b == 18 || b == 19)) || // 198.18.0.0/15 benchmarking
                (a == 198 && b == 51 && c == 100) || // 198.51.100.0/24 TEST-NET-2
                (a == 203 && b == 0 && c == 113) || // 203.0.113.0/24 TEST-NET-3
                a >= 224                            // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved/broadcast
            )
    }

    fun isPublicIpv6(bytes: ByteArray): Boolean {
        if (bytes.size != 16) return false
        val u = IntArray(16) { bytes[it].toInt() and 0xFF }

        // ::/96：未指定、回环、已弃用的 IPv4-compatible 地址全部拒绝（IPv4-mapped 在下面单独判定）。
        // 即使 IPv4-compatible 地址内嵌公网 IPv4（如 ::8.8.8.8），该前缀也已弃用且不是可路由公网目标，一律拒绝。
        if ((0..11).all { u[it] == 0 }) {
            if ((12..15).all { u[it] == 0 }) return false
            if ((12..14).all { u[it] == 0 } && u[15] == 1) return false
            return false
        }
        // ::ffff:a.b.c.d IPv4-mapped：按内嵌 IPv4 判定。
        if ((0..9).all { u[it] == 0 } && u[10] == 0xFF && u[11] == 0xFF) {
            return isPublicIpv4(byteArrayOf(u[12].toByte(), u[13].toByte(), u[14].toByte(), u[15].toByte()))
        }
        // 64:ff9b::/96 NAT64 知名前缀：按内嵌 IPv4 判定。
        if (u[0] == 0x00 && u[1] == 0x64 && u[2] == 0xFF && u[3] == 0x9B && (4..11).all { u[it] == 0 }) {
            return isPublicIpv4(byteArrayOf(u[12].toByte(), u[13].toByte(), u[14].toByte(), u[15].toByte()))
        }
        // 0100::/64 discard-only。
        if (u[0] == 0x01 && u[1] == 0x00 && (2..7).all { u[it] == 0 }) return false
        // 2001:db8::/32 文档地址。
        if (u[0] == 0x20 && u[1] == 0x01 && u[2] == 0x0D && u[3] == 0xB8) return false
        // 2001::/32 Teredo（包括 2001:0000::/32）。
        if (u[0] == 0x20 && u[1] == 0x01 && u[2] == 0x00 && u[3] == 0x00) return false
        // 2001:2::/48 性能测试地址。
        if (u[0] == 0x20 && u[1] == 0x01 && u[2] == 0x00 && u[3] == 0x02 && u[4] == 0 && u[5] == 0) return false
        // 2001:10::/28 ORCHID 与 2001:20::/28 ORCHIDv2：非路由的加密标识符，不是可连接公网主机。
        if (u[0] == 0x20 && u[1] == 0x01 && u[2] == 0x00 && (u[3] and 0xF0) == 0x10) return false
        if (u[0] == 0x20 && u[1] == 0x01 && u[2] == 0x00 && (u[3] and 0xF0) == 0x20) return false
        // 2002::/16 6to4：按内嵌 IPv4 判定。
        if (u[0] == 0x20 && u[1] == 0x02) {
            return isPublicIpv4(byteArrayOf(u[2].toByte(), u[3].toByte(), u[4].toByte(), u[5].toByte()))
        }
        // fc00::/7 唯一本地地址（ULA）。
        if ((u[0] and 0xFE) == 0xFC) return false
        // fe80::/10 链路本地；fec0::/10 已弃用的站点本地。
        if (u[0] == 0xFE && (u[1] and 0xC0) == 0x80) return false
        if (u[0] == 0xFE && (u[1] and 0xC0) == 0xC0) return false
        // ff00::/8 组播。
        if (u[0] == 0xFF) return false
        // 3fff::/20 文档前缀（RFC 9637）。
        if (u[0] == 0x3F && u[1] == 0xFF && (u[2] and 0xF0) == 0x00) return false
        // 只允许全球单播 2000::/3 的其余部分。
        return (u[0] and 0xE0) == 0x20
    }
}

/** 纯策略：DNS 解析结果的所有地址必须非空且全部为公网；否则抛 UnknownHostException，不返回部分结果。 */
object PublicDnsPolicy {
    @Throws(UnknownHostException::class)
    fun requireAllPublic(hostname: String, addresses: List<InetAddress>): List<InetAddress> {
        val safeHost = hostname.take(255)
        if (addresses.isEmpty()) throw UnknownHostException("$safeHost 未解析到任何地址")
        if (addresses.any { !PublicAddressPolicy.isPublicAddress(it) }) {
            throw UnknownHostException("$safeHost 解析到非公网或保留地址，已拒绝连接")
        }
        return addresses.toList()
    }
}

/**
 * 生产 OkHttp 自定义 Dns：先由系统解析（IP 字面量也由系统直接返回，保留公网 IP 直连路径），
 * 再要求所有 IPv4/IPv6 结果均为公网地址且非空；混入任一私网/回环/链路本地/CGNAT/组播/保留地址即拒绝。
 */
class PublicOnlyDns(private val delegate: Dns = Dns.SYSTEM) : Dns {
    override fun lookup(hostname: String): List<InetAddress> {
        val resolved: List<InetAddress> = try {
            delegate.lookup(hostname)
        } catch (e: UnknownHostException) {
            throw e
        } catch (e: Exception) {
            val failure = UnknownHostException("$hostname 解析失败")
            failure.initCause(e)
            throw failure
        }
        return PublicDnsPolicy.requireAllPublic(hostname, resolved)
    }
}
