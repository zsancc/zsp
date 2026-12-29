package io.github.zsancc.zsp

import org.json.JSONArray
import org.json.JSONObject
import java.util.Locale

data class NodeStatus(
    val name: String,
    val delayMs: Long = 0,
    val testing: Boolean = false,
    val upBytes: Long = 0,
    val downBytes: Long = 0,
    val selected: Boolean = false,
)

data class BillingSummary(
    val state: String = "",
    val mode: String = "",
    val cycleStart: String = "",
    val cycleEnd: String = "",
    val usedBytes: Long = 0,
    val limitBytes: Long = 0,
    val remainingBytes: Long = 0,
)

data class LocalPreferences(
    val mode: String = "rule",
    val selectedNode: String = "",
    val mixedPort: Int = 17890,
    val allowLan: Boolean = false,
    val tunStack: String = "",
    val tunMtu: Int = 0,
    val dnsMode: String = "",
    val disableQuic: Boolean = false,
    val realIpDomains: List<String> = emptyList(),
    val proxyDomains: List<String> = emptyList(),
    val directDomains: List<String> = emptyList(),
    val bypassCidrs: List<String> = emptyList(),
    val directProcesses: List<String> = emptyList(),
    val bypassApps: List<String> = emptyList(),
    val customYamlOverride: String = "",
    val autoConnect: Boolean = false,
    val theme: String = "emerald",
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("mode", if (mode == "global") "global" else "rule")
        put("selectedNode", selectedNode)
        put("mixedPort", mixedPort)
        put("allowLan", allowLan)
        put("tunStack", tunStack)
        put("tunMtu", tunMtu)
        put("dnsMode", dnsMode)
        put("disableQuic", disableQuic)
        put("realIpDomains", JSONArray(realIpDomains))
        put("proxyDomains", JSONArray(proxyDomains))
        put("directDomains", JSONArray(directDomains))
        put("bypassCidrs", JSONArray(bypassCidrs))
        put("directProcesses", JSONArray(directProcesses))
        put("bypassApps", JSONArray(bypassApps))
        put("customYamlOverride", customYamlOverride)
        put("autoConnect", autoConnect)
        put("theme", theme)
    }
}

data class StatusSnapshot(
    val authorized: Boolean = false,
    val connected: Boolean = false,
    val connecting: Boolean = false,
    val testingDelays: Boolean = false,
    val busyText: String = "",
    val errorText: String = "",
    val noticeText: String = "",
    val userName: String = "",
    val group: String = "",
    val mode: String = "rule",
    val selectedNode: String = "",
    val nodes: List<NodeStatus> = emptyList(),
    val upTotal: Long = 0,
    val downTotal: Long = 0,
    val upRate: Long = 0,
    val downRate: Long = 0,
    val billing: BillingSummary? = null,
    val activeServerUrl: String = "",
    val primaryServerUrl: String = BuildConfig.DEFAULT_SERVER_URL,
    val manualServerUrls: List<String> = emptyList(),
    val learnedServerUrls: List<String> = emptyList(),
    val coreVersion: String = "",
    val coreReady: Boolean = true,
    val activeMixedPort: Int = 17890,
    val clientUpdateVer: String = "",
    val clientUpdateNotes: String = "",
    val clientUpdateUrl: String = "",
    val clientUpdateState: String = "",
    val clientUpdatePercent: Int = 0,
    val clientUpdateError: String = "",
    val clientUpdateRequired: Boolean = false,
    val prefs: LocalPreferences = LocalPreferences(),
)

data class CoreState(
    val ready: Boolean = false,
    val starting: Boolean = true,
    val bootError: String = "",
    val clientVersion: String = BuildConfig.VERSION_NAME,
    val effectiveTunMtu: Int = 1360,
    val effectiveTunBypassCidrs: List<String> = emptyList(),
    val stagedApkPath: String = "",
    val snapshot: StatusSnapshot = StatusSnapshot(),
)

data class LogSnapshot(
    val totalBytes: Long = 0,
    val truncated: Boolean = false,
    val totalLines: Int = 0,
    val matchLines: Int = 0,
    val content: String = "",
)

object CoreJsonParser {
    private fun JSONObject.optCleanString(key: String, fallback: String = ""): String {
        if (isNull(key)) return fallback
        return optString(key, fallback)
    }

    private fun jsonArrayToStrings(arr: JSONArray?): List<String> {
        if (arr == null) return emptyList()
        val out = ArrayList<String>(arr.length())
        for (i in 0 until arr.length()) {
            if (arr.isNull(i)) continue
            val s = arr.optString(i, "").trim()
            if (s.isNotEmpty()) out.add(s)
        }
        return out
    }

    fun parseCoreState(root: JSONObject): CoreState {
        val snapObj = root.optJSONObject("snapshot") ?: JSONObject()
        val nodesArr = snapObj.optJSONArray("Nodes")
        val nodes = mutableListOf<NodeStatus>()
        if (nodesArr != null) {
            for (i in 0 until nodesArr.length()) {
                val n = nodesArr.optJSONObject(i) ?: continue
                // Go NodeStatus 带有小写 json tag（name/delayMs/testing/upBytes/downBytes/selected）
                val name = n.optCleanString("name").ifEmpty { n.optCleanString("Name") }
                if (name.isEmpty()) continue
                nodes.add(
                    NodeStatus(
                        name = name,
                        delayMs = if (n.has("delayMs")) n.optLong("delayMs", 0L) else n.optLong("DelayMS", 0L),
                        testing = if (n.has("testing")) n.optBoolean("testing", false) else n.optBoolean("Testing", false),
                        upBytes = if (n.has("upBytes")) n.optLong("upBytes", 0L) else n.optLong("UpBytes", 0L),
                        downBytes = if (n.has("downBytes")) n.optLong("downBytes", 0L) else n.optLong("DownBytes", 0L),
                        selected = if (n.has("selected")) n.optBoolean("selected", false) else n.optBoolean("Selected", false),
                    )
                )
            }
        }
        val billingObj = snapObj.optJSONObject("Billing")
        val billing = if (billingObj != null) {
            // Go protocol.BillingSummary 字段为 monthlyQuota / usedBytes / cycleStart / cycleEnd / state
            val used = billingObj.optLong("usedBytes", 0L).coerceAtLeast(0L)
            val limit = if (billingObj.has("monthlyQuota")) {
                billingObj.optLong("monthlyQuota", 0L)
            } else {
                billingObj.optLong("limitBytes", 0L)
            }.coerceAtLeast(0L)
            val remaining = if (billingObj.has("remainingBytes")) {
                billingObj.optLong("remainingBytes", 0L).coerceAtLeast(0L)
            } else {
                (limit - used).coerceAtLeast(0L)
            }
            BillingSummary(
                state = billingObj.optCleanString("state"),
                mode = billingObj.optCleanString("mode"),
                cycleStart = billingObj.optCleanString("cycleStart"),
                cycleEnd = billingObj.optCleanString("cycleEnd"),
                usedBytes = used,
                limitBytes = limit,
                remainingBytes = remaining,
            )
        } else null

        val pObj = snapObj.optJSONObject("Prefs") ?: JSONObject()
        val prefs = LocalPreferences(
            mode = pObj.optCleanString("mode", "rule").ifEmpty { "rule" },
            selectedNode = pObj.optCleanString("selectedNode"),
            mixedPort = pObj.optInt("mixedPort", 17890).let { if (it in 1..65535) it else 17890 },
            allowLan = pObj.optBoolean("allowLan", false),
            tunStack = pObj.optCleanString("tunStack"),
            tunMtu = pObj.optInt("tunMtu", 0),
            dnsMode = pObj.optCleanString("dnsMode"),
            disableQuic = pObj.optBoolean("disableQuic", false),
            realIpDomains = jsonArrayToStrings(pObj.optJSONArray("realIpDomains")),
            proxyDomains = jsonArrayToStrings(pObj.optJSONArray("proxyDomains")),
            directDomains = jsonArrayToStrings(pObj.optJSONArray("directDomains")),
            bypassCidrs = jsonArrayToStrings(pObj.optJSONArray("bypassCidrs")),
            directProcesses = jsonArrayToStrings(pObj.optJSONArray("directProcesses")),
            bypassApps = jsonArrayToStrings(pObj.optJSONArray("bypassApps")),
            customYamlOverride = pObj.optCleanString("customYamlOverride"),
            autoConnect = pObj.optBoolean("autoConnect", false),
            theme = pObj.optCleanString("theme", "emerald").ifEmpty { "emerald" },
        )

        val snap = StatusSnapshot(
            authorized = snapObj.optBoolean("Authorized", false),
            connected = snapObj.optBoolean("Connected", false),
            connecting = snapObj.optBoolean("Connecting", false),
            testingDelays = snapObj.optBoolean("TestingDelays", false),
            busyText = snapObj.optCleanString("BusyText"),
            errorText = snapObj.optCleanString("ErrorText"),
            noticeText = snapObj.optCleanString("NoticeText"),
            userName = snapObj.optCleanString("UserName"),
            group = snapObj.optCleanString("Group"),
            mode = snapObj.optCleanString("Mode", "rule").ifEmpty { "rule" },
            selectedNode = snapObj.optCleanString("SelectedNode"),
            nodes = nodes,
            upTotal = snapObj.optLong("UpTotal", 0L),
            downTotal = snapObj.optLong("DownTotal", 0L),
            upRate = snapObj.optLong("UpRate", 0L),
            downRate = snapObj.optLong("DownRate", 0L),
            billing = billing,
            activeServerUrl = snapObj.optCleanString("ActiveServerURL"),
            primaryServerUrl = snapObj.optCleanString("PrimaryServerURL", BuildConfig.DEFAULT_SERVER_URL)
                .ifEmpty { BuildConfig.DEFAULT_SERVER_URL },
            manualServerUrls = jsonArrayToStrings(snapObj.optJSONArray("ManualServerURLs")),
            learnedServerUrls = jsonArrayToStrings(snapObj.optJSONArray("LearnedServerURLs")),
            coreVersion = snapObj.optCleanString("CoreVersion"),
            coreReady = snapObj.optBoolean("CoreReady", true),
            activeMixedPort = snapObj.optInt("ActiveMixedPort", 17890),
            clientUpdateVer = snapObj.optCleanString("ClientUpdateVer"),
            clientUpdateNotes = snapObj.optCleanString("ClientUpdateNotes"),
            clientUpdateUrl = snapObj.optCleanString("ClientUpdateURL"),
            clientUpdateState = snapObj.optCleanString("ClientUpdateState"),
            clientUpdatePercent = snapObj.optInt("ClientUpdatePercent", 0),
            clientUpdateError = snapObj.optCleanString("ClientUpdateError"),
            clientUpdateRequired = snapObj.optBoolean("ClientUpdateRequired", false),
            prefs = prefs,
        )

        return CoreState(
            ready = true,
            starting = false,
            bootError = "",
            clientVersion = root.optCleanString("clientVersion", BuildConfig.VERSION_NAME),
            effectiveTunMtu = root.optInt("effectiveTunMtu", 1360).let { if (it in 1280..1500) it else 1360 },
            effectiveTunBypassCidrs = jsonArrayToStrings(root.optJSONArray("effectiveTunBypassCidrs")),
            stagedApkPath = root.optCleanString("stagedApkPath"),
            snapshot = snap,
        )
    }

    fun parseLogs(root: JSONObject): LogSnapshot = LogSnapshot(
        totalBytes = root.optLong("totalBytes", 0L),
        truncated = root.optBoolean("truncated", false),
        totalLines = root.optInt("totalLines", 0),
        matchLines = root.optInt("matchLines", 0),
        content = root.optCleanString("content"),
    )
}

fun formatBytes(bytes: Long): String {
    if (bytes <= 0L) return "0 B"
    val units = arrayOf("B", "KB", "MB", "GB", "TB")
    var v = bytes.toDouble()
    var idx = 0
    while (v >= 1024.0 && idx < units.lastIndex) {
        v /= 1024.0
        idx++
    }
    return if (idx == 0) "${bytes} B" else String.format(Locale.US, "%.1f %s", v, units[idx])
}

fun formatRate(bytesPerSec: Long): String = "${formatBytes(bytesPerSec)}/s"
