package app.bastion.mobile.core

import java.math.BigInteger
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress

/** Immutable CIDR prefix with normalized network address bits. */
data class CidrPrefix(
    val address: BigInteger,
    val prefixLength: Int,
    val bitWidth: Int,
) {
    val start: BigInteger = maskToPrefix(address, prefixLength, bitWidth)
    val end: BigInteger = start + (BigInteger.ONE.shiftLeft(bitWidth - prefixLength) - BigInteger.ONE)

    fun formatAddress(): String {
        val raw = start.toByteArray()
        val byteLen = bitWidth / 8
        val padded = ByteArray(byteLen)
        val srcStart = maxOf(0, raw.size - byteLen)
        val copyLen = raw.size - srcStart
        System.arraycopy(raw, srcStart, padded, byteLen - copyLen, copyLen)
        return InetAddress.getByAddress(padded).hostAddress ?: error("invalid address bytes")
    }

    override fun toString(): String = "${formatAddress()}/$prefixLength"

    companion object {
        fun parse(cidr: String): CidrPrefix {
            val parts = cidr.trim().split('/')
            require(parts.size == 2) { "Invalid CIDR: $cidr" }
            val addr = parseIpLiteral(parts[0])
            val prefix = parts[1].toInt()
            val bitWidth = if (addr is Inet4Address) 32 else 128
            require(prefix in 0..bitWidth) { "Invalid prefix length: $cidr" }
            return CidrPrefix(toUnsignedBigInt(addr.address), prefix, bitWidth)
        }

        fun hostRoute(ip: String): CidrPrefix? = try {
            val addr = parseIpLiteral(ip.trim())
            val bitWidth = if (addr is Inet4Address) 32 else 128
            CidrPrefix(toUnsignedBigInt(addr.address), bitWidth, bitWidth)
        } catch (_: Throwable) {
            null
        }

        private fun maskToPrefix(value: BigInteger, prefixLength: Int, bitWidth: Int): BigInteger {
            val hostBits = bitWidth - prefixLength
            return if (hostBits == 0) value else value.shiftRight(hostBits).shiftLeft(hostBits)
        }

        private fun toUnsignedBigInt(bytes: ByteArray): BigInteger = BigInteger(1, bytes)

        /** Parses IPv4/IPv6 numeric literals without triggering DNS resolution. */
        fun parseIpLiteral(raw: String): InetAddress {
            val trimmed = raw.trim().substringBefore('%')
            require(trimmed.isNotEmpty()) { "Empty IP literal" }
            if ('.' in trimmed && ':' !in trimmed) {
                val parts = trimmed.split('.')
                require(parts.size == 4) { "Invalid IPv4 literal: $raw" }
                val bytes = ByteArray(4) { i ->
                    val octet = parts[i].toInt()
                    require(octet in 0..255) { "Invalid IPv4 octet: $raw" }
                    octet.toByte()
                }
                return Inet4Address.getByAddress(bytes)
            }
            require(':' in trimmed) { "Invalid IP literal: $raw" }
            val bytes = parseIpv6Bytes(trimmed)
            return Inet6Address.getByAddress(bytes)
        }

        private fun parseIpv6Bytes(raw: String): ByteArray {
            val sides = raw.split("::")
            require(sides.size <= 2) { "Invalid IPv6 literal: $raw" }
            val left = if (sides[0].isEmpty()) emptyList() else sides[0].split(':')
            val right = if (sides.size == 2 && sides[1].isNotEmpty()) sides[1].split(':') else emptyList()
            val groups = mutableListOf<Int>()
            for (g in left) {
                groups.add(g.toInt(16).also { require(it in 0..0xFFFF) })
            }
            if (sides.size == 2) {
                val missing = 8 - left.size - right.size
                require(missing >= 0) { "Too many IPv6 groups: $raw" }
                repeat(missing) { groups.add(0) }
            }
            for (g in right) {
                groups.add(g.toInt(16).also { require(it in 0..0xFFFF) })
            }
            require(groups.size == 8) { "Invalid IPv6 group count: $raw" }
            val bytes = ByteArray(16)
            for (i in 0 until 8) {
                bytes[i * 2] = ((groups[i] shr 8) and 0xFF).toByte()
                bytes[i * 2 + 1] = (groups[i] and 0xFF).toByte()
            }
            return bytes
        }
    }
}

/** Complete set of IPv4 and IPv6 routes to install on `VpnService.Builder`. */
data class VpnRoutePlan(
    val ipv4Routes: List<CidrPrefix>,
    val ipv6Routes: List<CidrPrefix>,
)

/**
 * Builds API 26–36 compatible VPN route sets by subtracting LAN/captive-portal ranges
 * from `0.0.0.0/0` and `::/0`, while explicitly adding `/32` and `/128` routes for
 * Bastion's virtual DNS endpoints and the active network's reported DNS servers.
 */
object CidrRouting {
    private val LAN_EXCLUSIONS_V4 = listOf(
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/4",
        "240.0.0.0/4",
    ).map(CidrPrefix::parse)

    private val LAN_EXCLUSIONS_V6 = listOf(
        "::/128",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    ).map(CidrPrefix::parse)

    fun buildRoutePlan(
        vpnDnsIpv4: String,
        vpnDnsIpv6: String,
        vpnClientIpv4: String,
        vpnClientIpv6: String,
        activeNetworkDnsServers: List<String>,
        dohIpv4: List<String>,
        dohIpv6: List<String>,
        bypassLan: Boolean,
    ): VpnRoutePlan {
        val baseV4 = if (bypassLan) {
            subtractCidrs(CidrPrefix.parse("0.0.0.0/0"), LAN_EXCLUSIONS_V4)
        } else {
            listOf(CidrPrefix.parse("0.0.0.0/0"))
        }
        val baseV6 = if (bypassLan) {
            subtractCidrs(CidrPrefix.parse("::/0"), LAN_EXCLUSIONS_V6)
        } else {
            listOf(CidrPrefix.parse("::/0"))
        }

        val explicitV4 = linkedSetOf<CidrPrefix>()
        val explicitV6 = linkedSetOf<CidrPrefix>()
        fun addHost(ip: String) {
            val host = CidrPrefix.hostRoute(ip) ?: return
            if (host.bitWidth == 32) explicitV4.add(host) else explicitV6.add(host)
        }

        addHost(vpnDnsIpv4)
        addHost(vpnClientIpv4)
        addHost(vpnDnsIpv6)
        addHost(vpnClientIpv6)
        // Always capture active network DNS even when it sits inside RFC1918 (e.g. 192.168.1.1, 10.0.2.3).
        activeNetworkDnsServers.forEach(::addHost)
        dohIpv4.forEach(::addHost)
        dohIpv6.forEach(::addHost)

        val v4Out = (baseV4 + explicitV4.filter { host -> baseV4.none { contains(it, host) } })
        val v6Out = (baseV6 + explicitV6.filter { host -> baseV6.none { contains(it, host) } })
        return VpnRoutePlan(ipv4Routes = v4Out, ipv6Routes = v6Out)
    }

    fun contains(parent: CidrPrefix, child: CidrPrefix): Boolean =
        parent.bitWidth == child.bitWidth && parent.start <= child.start && parent.end >= child.end

    fun isValidIpLiteral(raw: String): Boolean = try {
        CidrPrefix.parseIpLiteral(raw)
        true
    } catch (_: Throwable) {
        false
    }

    fun matchesAny(ip: String, routes: List<CidrPrefix>): Boolean {
        val host = CidrPrefix.hostRoute(ip) ?: return false
        return routes.any { contains(it, host) }
    }

    fun subtractCidrs(base: CidrPrefix, exclusions: List<CidrPrefix>): List<CidrPrefix> {
        var remaining = listOf(base)
        for (excl in exclusions) {
            if (excl.bitWidth != base.bitWidth) continue
            val next = mutableListOf<CidrPrefix>()
            for (item in remaining) {
                next.addAll(subtractOne(item, excl))
            }
            remaining = next
        }
        return remaining
    }

    private fun subtractOne(a: CidrPrefix, b: CidrPrefix): List<CidrPrefix> {
        if (b.end < a.start || b.start > a.end) return listOf(a)
        if (b.start <= a.start && b.end >= a.end) return emptyList()

        val results = mutableListOf<CidrPrefix>()
        val midPrefix = a.prefixLength + 1
        val half = BigInteger.ONE.shiftLeft(a.bitWidth - midPrefix)
        val left = CidrPrefix(a.start, midPrefix, a.bitWidth)
        val right = CidrPrefix(a.start + half, midPrefix, a.bitWidth)
        results.addAll(subtractOne(left, b))
        results.addAll(subtractOne(right, b))
        return results
    }
}
