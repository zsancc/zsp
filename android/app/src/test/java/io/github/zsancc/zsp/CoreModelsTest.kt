package io.github.zsancc.zsp

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import io.github.zsancc.zsp.ui.resolveZspPalette

class CoreModelsTest {
    @Test
    fun parseCoreStateMatchesExactGoJsonSerializationContract() {
        // 严格模拟 Go encoding/json 序列化 clientcore.StatusSnapshot + NodeStatus + protocol.BillingSummary 的真实字段大小写
        val root = JSONObject().apply {
            put("ok", true)
            put("clientVersion", "2.1.6")
            put("effectiveTunMtu", 1360)
            put("effectiveTunBypassCidrs", JSONArray(listOf("100.64.0.0/10", "203.0.113.10/32", "198.51.100.0/24")))
            put("stagedApkPath", "/data/user/0/io.github.zsancc.zsp/files/zsp/updates/zsp-client-v2.1.6.apk")
            put("snapshot", JSONObject().apply {
                put("Authorized", true)
                put("Connected", true)
                put("UserName", "alice")
                put("Group", "vip")
                put("Mode", "global")
                put("SelectedNode", "hk-mieru-1")
                put("UpRate", 2048L)
                put("DownRate", 1048576L)
                put("ActiveMixedPort", 17890)
                put("ErrorText", JSONObject.NULL)
                put("Nodes", JSONArray().apply {
                    put(JSONObject().apply {
                        put("name", "hk-mieru-1")
                        put("delayMs", 58L)
                        put("testing", false)
                        put("upBytes", 1024L)
                        put("downBytes", 4096L)
                        put("selected", true)
                    })
                    put(JSONObject().apply {
                        put("name", "us-nat-9929")
                        put("delayMs", 162L)
                        put("testing", false)
                        put("upBytes", 0L)
                        put("downBytes", 0L)
                        put("selected", false)
                    })
                })
                put("Billing", JSONObject().apply {
                    put("state", "active")
                    put("cycleStart", "2026-12-01")
                    put("cycleEnd", "2027-01-01")
                    put("monthlyQuota", 10L * 1024 * 1024 * 1024)
                    put("usedBytes", 2L * 1024 * 1024 * 1024)
                    put("hardBlock", false)
                })
                put("Prefs", JSONObject().apply {
                    put("mode", "global")
                    put("mixedPort", 17890)
                    put("allowLan", true)
                    put("tunMtu", 1360)
                    put("disableQuic", true)
                    put("bypassCidrs", JSONArray(listOf("203.0.113.10/32")))
                    put("bypassApps", JSONArray(listOf("com.example.backup", "com.tencent.mm")))
                    put("theme", "midnight")
                })
            })
        }

        val st = CoreJsonParser.parseCoreState(root)
        assertTrue(st.ready)
        assertEquals("2.1.6", st.clientVersion)
        assertEquals(1360, st.effectiveTunMtu)
        assertEquals(listOf("100.64.0.0/10", "203.0.113.10/32", "198.51.100.0/24"), st.effectiveTunBypassCidrs)
        assertTrue(st.snapshot.connected)
        assertEquals("alice", st.snapshot.userName)
        assertEquals("global", st.snapshot.mode)
        assertEquals("", st.snapshot.errorText)
        assertEquals(2, st.snapshot.nodes.size)
        assertEquals("hk-mieru-1", st.snapshot.nodes[0].name)
        assertEquals(58L, st.snapshot.nodes[0].delayMs)
        assertTrue(st.snapshot.nodes[0].selected)
        assertEquals("us-nat-9929", st.snapshot.nodes[1].name)
        assertEquals(162L, st.snapshot.nodes[1].delayMs)
        assertFalse(st.snapshot.nodes[1].selected)

        val billing = st.snapshot.billing
        assertNotNull(billing)
        assertEquals(10L * 1024 * 1024 * 1024, billing!!.limitBytes)
        assertEquals(2L * 1024 * 1024 * 1024, billing.usedBytes)
        assertEquals(8L * 1024 * 1024 * 1024, billing.remainingBytes)

        assertEquals("midnight", st.snapshot.prefs.theme)
        assertTrue(st.snapshot.prefs.disableQuic)
        assertEquals(listOf("203.0.113.10/32"), st.snapshot.prefs.bypassCidrs)
        assertEquals(listOf("com.example.backup", "com.tencent.mm"), st.snapshot.prefs.bypassApps)
        val roundTrip = st.snapshot.prefs.toJson()
        assertEquals(2, roundTrip.getJSONArray("bypassApps").length())
        assertEquals("com.example.backup", roundTrip.getJSONArray("bypassApps").getString(0))
    }

    @Test
    fun formattersAndThemesWork() {
        assertEquals("0 B", formatBytes(0))
        assertEquals("1.0 KB/s", formatRate(1024))
        assertEquals("1.5 MB", formatBytes((1.5 * 1024 * 1024).toLong()))

        val dark = resolveZspPalette("midnight")
        assertTrue(dark.isDark)
        assertTrue(resolveZspPalette("obsidian").isDark)
        val fallback = resolveZspPalette("unknown-id")
        assertEquals("emerald", fallback.id)
        assertFalse(fallback.isDark)
    }
}
