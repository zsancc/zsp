package io.github.zsancc.zsp

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnRoutePlannerTest {
    @Test
    fun defaultPrivateAndEasyTierRangesExcludedWhileDnsAndFakeIpProtected() {
        val plan = VpnRoutePlanner.plan(emptyList())

        // 1. 局域网与 EasyTier / Tailscale 虚拟网段 (100.64.0.0/10) 必须完全绕过 VPN
        for (excluded in listOf(
            "127.0.0.1",
            "10.0.0.1",
            "10.255.255.254",
            "172.16.0.1",
            "172.19.0.10", // 同在 172.16/12 内的普通局域网主机仍应绕过
            "172.31.255.254",
            "192.168.1.1",
            "192.168.50.88",
            "169.254.1.1",
            "100.64.0.1",
            "100.88.88.1", // EasyTier 常见虚拟网段
            "100.127.255.254",
            "224.0.0.251",
            "255.255.255.255",
        )) {
            assertFalse("LAN/CGNAT $excluded must bypass VPN", VpnRoutePlanner.matchesAnyIpv4(plan.ipv4Routes, excluded))
        }

        // 2. ZSP TUN DNS (172.19.0.2) 与 Fake-IP (198.18.0.0/15) 与公网 IP 必须保留在 TUN 路由内
        for (included in listOf(
            "172.19.0.2",
            "198.18.0.1",
            "198.18.0.212",
            "198.19.255.254",
            "1.1.1.1",
            "8.8.8.8",
            "198.51.100.42",
            "142.250.82.127",
        )) {
            assertTrue("DNS/FakeIP/Public $included must stay in VPN", VpnRoutePlanner.matchesAnyIpv4(plan.ipv4Routes, included))
        }
    }

    @Test
    fun customBypassCidrsExcludedPreciselyAndDangerousInputsIgnored() {
        val plan = VpnRoutePlanner.plan(
            listOf(
                "203.0.113.10",       // 自定义单 IP（自动 /32）
                "198.51.100.42/24",   // 自定义网段（归一化 198.51.100.0/24）
                "0.0.0.0/0",          // 危险全网排除必须忽略
                "198.18.0.0/16",      // 与 Fake-IP 重叠必须忽略
                "198.18.0.212/32",    // 与 Fake-IP 重叠必须忽略
                "::/0",               // 危险 IPv6 全网排除必须忽略
                "240e:1234::/32",     // 自定义 IPv6 绕过段
            ),
        )

        // 自定义公网绕过精准生效
        assertFalse(VpnRoutePlanner.matchesAnyIpv4(plan.ipv4Routes, "203.0.113.10"))
        assertFalse(VpnRoutePlanner.matchesAnyIpv4(plan.ipv4Routes, "198.51.100.1"))
        assertFalse(VpnRoutePlanner.matchesAnyIpv4(plan.ipv4Routes, "198.51.100.42"))
        assertFalse(VpnRoutePlanner.matchesAnyIpv4(plan.ipv4Routes, "198.51.100.254"))

        // 相邻公网 IP、VPN DNS 与 Fake-IP 丝毫不受影响
        assertTrue(VpnRoutePlanner.matchesAnyIpv4(plan.ipv4Routes, "203.0.113.9"))
        assertTrue(VpnRoutePlanner.matchesAnyIpv4(plan.ipv4Routes, "203.0.113.11"))
        assertTrue(VpnRoutePlanner.matchesAnyIpv4(plan.ipv4Routes, "198.51.99.255"))
        assertTrue(VpnRoutePlanner.matchesAnyIpv4(plan.ipv4Routes, "198.51.101.1"))
        assertTrue(VpnRoutePlanner.matchesAnyIpv4(plan.ipv4Routes, "172.19.0.2"))
        assertTrue(VpnRoutePlanner.matchesAnyIpv4(plan.ipv4Routes, "198.18.0.212"))
        assertTrue(VpnRoutePlanner.matchesAnyIpv4(plan.ipv4Routes, "8.8.8.8"))

        // IPv6 局域网与自定义段排除、TUN 链路与公网 IPv6 保留
        assertFalse(VpnRoutePlanner.matchesAnyIpv6(plan.ipv6Routes, "::1"))
        assertFalse(VpnRoutePlanner.matchesAnyIpv6(plan.ipv6Routes, "fe80::1"))
        assertFalse(VpnRoutePlanner.matchesAnyIpv6(plan.ipv6Routes, "fc00::1"))
        assertFalse(VpnRoutePlanner.matchesAnyIpv6(plan.ipv6Routes, "240e:1234::abcd"))
        assertTrue(VpnRoutePlanner.matchesAnyIpv6(plan.ipv6Routes, "fdfe:dcba:9876::1"))
        assertTrue(VpnRoutePlanner.matchesAnyIpv6(plan.ipv6Routes, "fdfe:dcba:9876::2"))
        assertTrue(VpnRoutePlanner.matchesAnyIpv6(plan.ipv6Routes, "2001:4860:4860::8888"))
    }
}
