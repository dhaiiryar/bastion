package app.bastion.mobile.core

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Covers BAST-12 intent: LAN bypass CIDR subtraction while capturing unlisted and active DNS. */
class CidrRoutingTest {
    @Test
    fun lanBypassExcludesPrivateHostsButCapturesPublicAndActiveDns() {
        val plan = CidrRouting.buildRoutePlan(
            vpnDnsIpv4 = "10.111.222.1",
            vpnDnsIpv6 = "fd00:b457:10::1",
            vpnClientIpv4 = "10.111.222.2",
            vpnClientIpv6 = "fd00:b457:10::2",
            activeNetworkDnsServers = listOf("192.168.1.1", "10.0.2.3", "fe80::1"),
            dohIpv4 = listOf("1.1.1.1", "8.8.8.8"),
            dohIpv6 = listOf("2606:4700:4700::1111"),
            bypassLan = true,
        )

        // Public IPv4 (including unlisted resolvers 4.2.2.1) and public IPv6 are routed through TUN.
        assertTrue(CidrRouting.matchesAny("4.2.2.1", plan.ipv4Routes))
        assertTrue(CidrRouting.matchesAny("1.1.1.1", plan.ipv4Routes))
        assertTrue(CidrRouting.matchesAny("93.184.216.34", plan.ipv4Routes))
        assertTrue(CidrRouting.matchesAny("2001:db8::1", plan.ipv6Routes))
        assertTrue(CidrRouting.matchesAny("2606:4700:4700::1111", plan.ipv6Routes))

        // Virtual DNS and active network DNS (even inside RFC1918/link-local) are captured.
        assertTrue(CidrRouting.matchesAny("10.111.222.1", plan.ipv4Routes))
        assertTrue(CidrRouting.matchesAny("10.0.2.3", plan.ipv4Routes))
        assertTrue(CidrRouting.matchesAny("192.168.1.1", plan.ipv4Routes))
        assertTrue(CidrRouting.matchesAny("fd00:b457:10::1", plan.ipv6Routes))
        assertTrue(CidrRouting.matchesAny("fe80::1", plan.ipv6Routes))

        // Ordinary LAN, captive-portal link-local, loopback, and multicast stay bypassed.
        assertFalse(CidrRouting.matchesAny("192.168.1.50", plan.ipv4Routes))
        assertFalse(CidrRouting.matchesAny("172.16.0.10", plan.ipv4Routes))
        assertFalse(CidrRouting.matchesAny("169.254.10.20", plan.ipv4Routes))
        assertFalse(CidrRouting.matchesAny("127.0.0.1", plan.ipv4Routes))
        assertFalse(CidrRouting.matchesAny("224.0.0.251", plan.ipv4Routes))
        assertFalse(CidrRouting.matchesAny("fe80::2", plan.ipv6Routes))
        assertFalse(CidrRouting.matchesAny("::1", plan.ipv6Routes))
        assertFalse(CidrRouting.matchesAny("ff02::1", plan.ipv6Routes))
    }

    @Test
    fun disablingLanBypassCapturesAllTraffic() {
        val plan = CidrRouting.buildRoutePlan(
            vpnDnsIpv4 = "10.111.222.1",
            vpnDnsIpv6 = "fd00:b457:10::1",
            vpnClientIpv4 = "10.111.222.2",
            vpnClientIpv6 = "fd00:b457:10::2",
            activeNetworkDnsServers = emptyList(),
            dohIpv4 = listOf("1.1.1.1"),
            dohIpv6 = listOf("2606:4700:4700::1111"),
            bypassLan = false,
        )
        assertTrue(CidrRouting.matchesAny("192.168.1.50", plan.ipv4Routes))
        assertTrue(CidrRouting.matchesAny("4.2.2.1", plan.ipv4Routes))
        assertTrue(CidrRouting.matchesAny("fe80::2", plan.ipv6Routes))

        assertTrue(CidrRouting.isValidIpLiteral("9.9.9.9"))
        assertTrue(CidrRouting.isValidIpLiteral("2620:fe::fe"))
        assertFalse(CidrRouting.isValidIpLiteral("dns.example.com"))
        assertFalse(CidrRouting.isValidIpLiteral(""))
    }
}
