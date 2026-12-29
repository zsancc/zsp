package io.github.zsancc.zsp.ui

import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Logout
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.Save
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import io.github.zsancc.zsp.CoreState
import io.github.zsancc.zsp.VpnRoutePlanner
import io.github.zsancc.zsp.ZspRuntime

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SettingsTab(
    state: CoreState,
    onPreviewTheme: (String?) -> Unit,
    onRequestVpnRestart: () -> Unit,
    onRequestDisconnect: () -> Unit,
) {
    val pal = LocalZspPalette.current
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val snap = state.snapshot
    val prefs = snap.prefs

    var themeId by remember(prefs.theme) { mutableStateOf(prefs.theme.ifBlank { "emerald" }) }
    var primaryUrl by remember(snap.primaryServerUrl) { mutableStateOf(snap.primaryServerUrl) }
    var manualsText by remember(snap.manualServerUrls) { mutableStateOf(snap.manualServerUrls.joinToString("\n")) }
    var mixedPortText by remember(prefs.mixedPort) { mutableStateOf(prefs.mixedPort.toString()) }
    var allowLan by remember(prefs.allowLan) { mutableStateOf(prefs.allowLan) }
    var tunMtuText by remember(prefs.tunMtu) { mutableStateOf(if (prefs.tunMtu > 0) prefs.tunMtu.toString() else "") }
    var dnsMode by remember(prefs.dnsMode) { mutableStateOf(prefs.dnsMode) }
    var disableQuic by remember(prefs.disableQuic) { mutableStateOf(prefs.disableQuic) }
    var proxyDomainsText by remember(prefs.proxyDomains) { mutableStateOf(prefs.proxyDomains.joinToString("\n")) }
    var directDomainsText by remember(prefs.directDomains) { mutableStateOf(prefs.directDomains.joinToString("\n")) }
    var realIpDomainsText by remember(prefs.realIpDomains) { mutableStateOf(prefs.realIpDomains.joinToString("\n")) }
    var bypassCidrsText by remember(prefs.bypassCidrs) { mutableStateOf(prefs.bypassCidrs.joinToString("\n")) }
    var bypassApps by remember(prefs.bypassApps) { mutableStateOf(prefs.bypassApps) }
    var customYaml by remember(prefs.customYamlOverride) { mutableStateOf(prefs.customYamlOverride) }

    var showAdvancedRouting by remember { mutableStateOf(false) }
    var showAppPicker by remember { mutableStateOf(false) }
    var saving by remember { mutableStateOf(false) }
    var showLogoutDialog by remember { mutableStateOf(false) }

    fun splitLines(raw: String): List<String> =
        raw.replace(",", "\n")
            .lines()
            .map { it.trim() }
            .filter { it.isNotEmpty() }

    fun saveAll() {
        val port = mixedPortText.trim().toIntOrNull()?.takeIf { it in 1..65535 } ?: 17890
        val mtuRaw = tunMtuText.trim()
        val mtu = if (mtuRaw.isEmpty()) 0 else {
            val v = mtuRaw.toIntOrNull()
            if (v == null || v !in 1280..1500) {
                ZspRuntime.showToast("TUN MTU 须留空（继承 1360）或填写 1280~1500")
                return
            }
            v
        }
        val nextPrefs = prefs.copy(
            mixedPort = port,
            allowLan = allowLan,
            tunMtu = mtu,
            dnsMode = dnsMode,
            disableQuic = disableQuic,
            proxyDomains = splitLines(proxyDomainsText),
            directDomains = splitLines(directDomainsText),
            realIpDomains = splitLines(realIpDomainsText),
            bypassCidrs = splitLines(bypassCidrsText),
            bypassApps = bypassApps.map { it.trim() }.filter { it.isNotEmpty() }.distinct(),
            customYamlOverride = customYaml.replace("\r\n", "\n"),
            theme = themeId,
        )
        saving = true
        scope.launch {
            runCatching {
                ZspRuntime.core(ctx).saveOverrides(
                    primaryUrl = primaryUrl.trim(),
                    manuals = splitLines(manualsText),
                    prefs = nextPrefs,
                )
            }.onSuccess { (nextState, needsRestart) ->
                onPreviewTheme(null)
                ZspRuntime.updateState(nextState)
                if (needsRestart) {
                    ZspRuntime.showToast("已保存，正在平滑重建 VPN 以应用新绕过/MTU 设置...")
                    onRequestVpnRestart()
                } else {
                    ZspRuntime.showToast("设置已保存并热生效")
                }
            }.onFailure { err ->
                ZspRuntime.showToast(err.message ?: "保存失败")
            }
            saving = false
        }
    }

    if (showAppPicker) {
        BypassAppPickerDialog(
            initialSelected = bypassApps,
            onDismiss = { showAppPicker = false },
            onConfirm = { picked ->
                bypassApps = picked
                showAppPicker = false
            },
        )
    }

    if (showLogoutDialog) {
        AlertDialog(
            onDismissRequest = { showLogoutDialog = false },
            containerColor = pal.cardBg,
            titleContentColor = pal.textPrimary,
            textContentColor = pal.textSecondary,
            title = { Text("退出当前账号", fontWeight = FontWeight.Bold) },
            text = { Text("确定要断开连接并退出本机授权吗？即使当前无网络也会立即清理本地凭证。") },
            confirmButton = {
                TextButton(
                    onClick = {
                        showLogoutDialog = false
                        scope.launch {
                            onRequestDisconnect()
                            runCatching { ZspRuntime.core(ctx).logout() }
                                .onSuccess {
                                    onPreviewTheme(null)
                                    ZspRuntime.updateState(it)
                                    ZspRuntime.showToast("已退出账号")
                                }
                        }
                    },
                ) {
                    Text("确认退出", color = pal.danger, fontWeight = FontWeight.SemiBold)
                }
            },
            dismissButton = {
                TextButton(onClick = { showLogoutDialog = false }) {
                    Text("取消", color = pal.textSecondary)
                }
            },
        )
    }

    Column(modifier = Modifier.fillMaxSize()) {
        LazyColumn(
            modifier = Modifier.weight(1f),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            item {
                Text("偏好与网络设置", fontSize = 20.sp, fontWeight = FontWeight.Bold, color = pal.textPrimary)
                Spacer(Modifier.height(2.dp))
                Text("默认继承服务端黄金配置，修改后支持连接态无损热重载。", fontSize = 12.sp, color = pal.textMuted)
            }

            // 1. 颜色主题（与 Windows 5 套主题同步）
            item {
                SettingsSectionCard(title = "外观主题") {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        ZspPalettes.forEach { itemPal ->
                            val selected = itemPal.id == themeId
                            Column(
                                horizontalAlignment = Alignment.CenterHorizontally,
                                modifier = Modifier
                                    .clip(RoundedCornerShape(14.dp))
                                    .clickable {
                                        themeId = itemPal.id
                                        onPreviewTheme(itemPal.id)
                                    }
                                    .padding(horizontal = 4.dp, vertical = 6.dp),
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(38.dp)
                                        .clip(CircleShape)
                                        .background(if (itemPal.isDark) Color(0xFF0F172A) else itemPal.swatch)
                                        .border(
                                            width = if (selected) 2.5.dp else 1.dp,
                                            color = if (selected) pal.textPrimary else pal.cardBorder,
                                            shape = CircleShape,
                                        ),
                                    contentAlignment = Alignment.Center,
                                ) {
                                    if (selected) {
                                        Icon(Icons.Rounded.Check, contentDescription = null, tint = Color.White, modifier = Modifier.size(18.dp))
                                    } else if (itemPal.isDark) {
                                        Box(
                                            modifier = Modifier
                                                .size(12.dp)
                                                .clip(CircleShape)
                                                .background(itemPal.swatch),
                                        )
                                    }
                                }
                                Spacer(Modifier.height(5.dp))
                                Text(
                                    itemPal.label.take(2),
                                    fontSize = 11.sp,
                                    fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
                                    color = if (selected) pal.accent else pal.textMuted,
                                )
                            }
                        }
                    }
                }
            }

            // 2. 服务入口与本地代理端口
            item {
                SettingsSectionCard(title = "服务入口与代理端口") {
                    SettingsInputField(
                        label = "主服务地址",
                        value = primaryUrl,
                        onValueChange = { primaryUrl = it },
                        placeholder = "https://panel.example.com",
                    )
                    Spacer(Modifier.height(10.dp))
                    SettingsInputField(
                        label = "备用服务入口（每行一个，可选）",
                        value = manualsText,
                        onValueChange = { manualsText = it },
                        placeholder = "https://backup.example.com",
                        singleLine = false,
                        minLines = 2,
                    )
                    Spacer(Modifier.height(10.dp))
                    SettingsInputField(
                        label = "本地混合代理端口 (HTTP + SOCKS5)",
                        value = mixedPortText,
                        onValueChange = { mixedPortText = it.filter { ch -> ch.isDigit() } },
                        placeholder = "17890",
                        keyboardType = KeyboardType.Number,
                    )
                    Spacer(Modifier.height(10.dp))
                    SettingsToggleRow(
                        title = "允许局域网 / 热点共享代理",
                        subtitle = "开启后同局域网或热点设备可连接本机混合端口",
                        checked = allowLan,
                        onCheckedChange = { allowLan = it },
                    )
                }
            }

            // 3. TUN 与防封锁 DNS
            item {
                SettingsSectionCard(title = "TUN 与防封锁 DNS") {
                    SettingsInputField(
                        label = "TUN MTU（留空继承黄金默认 1360）",
                        value = tunMtuText,
                        onValueChange = { tunMtuText = it.filter { ch -> ch.isDigit() } },
                        placeholder = "1360（建议 1280~1500，Mieru/Hy2 推荐 1360）",
                        keyboardType = KeyboardType.Number,
                    )
                    Spacer(Modifier.height(12.dp))
                    Text("DNS 解析模式", fontSize = 12.sp, fontWeight = FontWeight.Medium, color = pal.textSecondary)
                    Spacer(Modifier.height(6.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        listOf("" to "继承默认", "fake-ip" to "Fake-IP", "redir-host" to "Real-IP").forEach { (id, txt) ->
                            val active = dnsMode == id
                            Surface(
                                onClick = { dnsMode = id },
                                modifier = Modifier.weight(1f),
                                shape = RoundedCornerShape(12.dp),
                                color = if (active) pal.accentSoft else pal.inputBg,
                                border = BorderStroke(1.dp, if (active) pal.accent else pal.cardBorder),
                            ) {
                                Box(
                                    modifier = Modifier.padding(vertical = 10.dp),
                                    contentAlignment = Alignment.Center,
                                ) {
                                    Text(
                                        txt,
                                        fontSize = 12.sp,
                                        fontWeight = if (active) FontWeight.SemiBold else FontWeight.Normal,
                                        color = if (active) pal.accent else pal.textSecondary,
                                    )
                                }
                            }
                        }
                    }
                    Spacer(Modifier.height(12.dp))
                    SettingsToggleRow(
                        title = "阻断 HTTP/3 QUIC (UDP 443)",
                        subtitle = "强制浏览器回退 TCP，显著改善 Cloudflare Turnstile 验证",
                        checked = disableQuic,
                        onCheckedChange = { disableQuic = it },
                    )
                }
            }

            // 3.5 绕过 VPN（局域网 / 相册备份 / EasyTier 组网打洞）
            item {
                val inheritedExtraCount = remember(state.effectiveTunBypassCidrs) {
                    val defaults = VpnRoutePlanner.DEFAULT_PRIVATE_EXCLUDES.toSet()
                    state.effectiveTunBypassCidrs.count { it !in defaults }
                }
                SettingsSectionCard(title = "绕过 VPN（备份 / 局域网 / 打洞）") {
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = pal.accentSoft,
                        border = BorderStroke(1.dp, pal.accent.copy(alpha = 0.25f)),
                    ) {
                        Text(
                            text = "已自动绕过全部局域网与 100.64.0.0/10（EasyTier / Tailscale 虚拟网段直通，局域网备份与访问 NAS 无需手动配置）",
                            fontSize = 11.sp,
                            lineHeight = 16.sp,
                            color = pal.accent,
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                        )
                    }
                    Spacer(Modifier.height(12.dp))

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("分应用绕过 VPN（应用直连）", fontSize = 14.sp, fontWeight = FontWeight.Medium, color = pal.textPrimary)
                            Text(
                                if (bypassApps.isEmpty()) "将 NAS/相册备份/网银/游戏等 App 直出物理网络，不进隧道"
                                else "已选择 ${bypassApps.size} 个应用直连（保存后自动重建 VPN 生效）",
                                fontSize = 11.sp,
                                color = pal.textMuted,
                            )
                        }
                        Spacer(Modifier.width(8.dp))
                        OutlinedButton(
                            onClick = { showAppPicker = true },
                            shape = RoundedCornerShape(12.dp),
                            border = BorderStroke(1.dp, pal.accent.copy(alpha = 0.55f)),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                        ) {
                            Icon(Icons.Rounded.Apps, contentDescription = null, tint = pal.accent, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("选择应用", fontSize = 12.sp, color = pal.accent, fontWeight = FontWeight.SemiBold)
                        }
                    }

                    if (bypassApps.isNotEmpty()) {
                        Spacer(Modifier.height(8.dp))
                        val pm = ctx.packageManager
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            bypassApps.forEach { pkg ->
                                val label = remember(pkg) {
                                    runCatching {
                                        pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString()
                                    }.getOrNull().orEmpty().ifBlank { pkg }
                                }
                                Surface(
                                    shape = RoundedCornerShape(999.dp),
                                    color = pal.inputBg,
                                    border = BorderStroke(1.dp, pal.cardBorder),
                                ) {
                                    Row(
                                        modifier = Modifier.padding(start = 10.dp, end = 6.dp, top = 4.dp, bottom = 4.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                    ) {
                                        Text(
                                            text = label,
                                            fontSize = 11.sp,
                                            color = pal.textPrimary,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                        Spacer(Modifier.width(4.dp))
                                        Icon(
                                            Icons.Rounded.Close,
                                            contentDescription = "移除",
                                            tint = pal.textMuted,
                                            modifier = Modifier
                                                .size(14.dp)
                                                .clickable { bypassApps = bypassApps.filterNot { it == pkg } },
                                        )
                                    }
                                }
                            }
                        }
                    }

                    Spacer(Modifier.height(12.dp))
                    SettingsInputField(
                        label = "绕过 TUN 路由网段 / IP（直出 Wi-Fi/5G，不改源端口）",
                        value = bypassCidrsText,
                        onValueChange = { bypassCidrsText = it },
                        placeholder = "203.0.113.10\n198.51.100.0/24",
                        singleLine = false,
                        minLines = 2,
                        monospace = true,
                    )
                    if (inheritedExtraCount > 0) {
                        Spacer(Modifier.height(4.dp))
                        Text(
                            "当前共生效 $inheritedExtraCount 条公网/自定义绕过网段（已自动合并服务端下发与本地配置）",
                            fontSize = 11.sp,
                            color = pal.textMuted,
                        )
                    }
                }
            }

            // 4. 分流覆盖与自定义 YAML（可折叠保持清爽）
            item {
                Surface(
                    shape = RoundedCornerShape(20.dp),
                    color = pal.cardBg,
                    border = BorderStroke(1.dp, pal.cardBorder),
                ) {
                    Column(modifier = Modifier.padding(16.dp)) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { showAdvancedRouting = !showAdvancedRouting },
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column {
                                Text("高级分流域名与自定义 YAML", fontSize = 15.sp, fontWeight = FontWeight.SemiBold, color = pal.textPrimary)
                                Text("本地强制代理 / 直连 / 真实 IP 域名及 YAML 覆盖", fontSize = 11.sp, color = pal.textMuted)
                            }
                            Icon(
                                if (showAdvancedRouting) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                                contentDescription = null,
                                tint = pal.textSecondary,
                            )
                        }
                        AnimatedVisibility(visible = showAdvancedRouting) {
                            Column {
                                Spacer(Modifier.height(12.dp))
                                SettingsInputField(
                                    label = "强制代理域名（每行一个）",
                                    value = proxyDomainsText,
                                    onValueChange = { proxyDomainsText = it },
                                    placeholder = "openai.com\nclaude.ai",
                                    singleLine = false,
                                    minLines = 2,
                                )
                                Spacer(Modifier.height(10.dp))
                                SettingsInputField(
                                    label = "强制直连域名（每行一个）",
                                    value = directDomainsText,
                                    onValueChange = { directDomainsText = it },
                                    placeholder = "example.edu.cn",
                                    singleLine = false,
                                    minLines = 2,
                                )
                                Spacer(Modifier.height(10.dp))
                                SettingsInputField(
                                    label = "真实 IP 域名 / Fake-IP 排除（每行一个）",
                                    value = realIpDomainsText,
                                    onValueChange = { realIpDomainsText = it },
                                    placeholder = "+.stun.*.*",
                                    singleLine = false,
                                    minLines = 2,
                                )
                                Spacer(Modifier.height(10.dp))
                                SettingsInputField(
                                    label = "自定义 YAML 覆盖片段（高级）",
                                    value = customYaml,
                                    onValueChange = { customYaml = it },
                                    placeholder = "ipv6: false\nlog-level: info",
                                    singleLine = false,
                                    minLines = 3,
                                    monospace = true,
                                )
                            }
                        }
                    }
                }
            }

            // 5. 账号信息与维护
            item {
                SettingsSectionCard(title = "会话与维护") {
                    InfoRow("当前用户", snap.userName.ifBlank { "-" })
                    InfoRow("所属分组", snap.group.ifBlank { "-" })
                    InfoRow("客户端版本", "v${state.clientVersion} (Android arm64)")
                    InfoRow("内嵌核心", snap.coreVersion.ifBlank { "Mihomo Meta (gVisor TUN)" })
                    Spacer(Modifier.height(12.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        OutlinedButton(
                            onClick = {
                                scope.launch {
                                    runCatching { ZspRuntime.core(ctx).resetStats() }
                                        .onSuccess {
                                            ZspRuntime.updateState(it)
                                            ZspRuntime.showToast("本地累计流量已清零")
                                        }
                                }
                            },
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(14.dp),
                            border = BorderStroke(1.dp, pal.cardBorder),
                        ) {
                            Icon(Icons.Rounded.DeleteOutline, contentDescription = null, modifier = Modifier.size(16.dp), tint = pal.textSecondary)
                            Spacer(Modifier.width(6.dp))
                            Text("清空统计", fontSize = 13.sp, color = pal.textPrimary)
                        }
                        OutlinedButton(
                            onClick = { showLogoutDialog = true },
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(14.dp),
                            border = BorderStroke(1.dp, pal.danger.copy(alpha = 0.45f)),
                        ) {
                            Icon(Icons.AutoMirrored.Rounded.Logout, contentDescription = null, modifier = Modifier.size(16.dp), tint = pal.danger)
                            Spacer(Modifier.width(6.dp))
                            Text("退出账号", fontSize = 13.sp, color = pal.danger)
                        }
                    }
                }
            }

            item { Spacer(Modifier.height(6.dp)) }
        }

        // 底部固定保存栏
        Surface(
            color = pal.cardBg,
            border = BorderStroke(1.dp, pal.cardBorder),
            shadowElevation = 4.dp,
        ) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 10.dp),
            ) {
                Button(
                    onClick = { saveAll() },
                    enabled = !saving,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp),
                    shape = RoundedCornerShape(14.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = pal.accent),
                ) {
                    if (saving) {
                        CircularProgressIndicator(color = Color.White, strokeWidth = 2.dp, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("正在应用...", color = Color.White, fontWeight = FontWeight.SemiBold)
                    } else {
                        Icon(Icons.Rounded.Save, contentDescription = null, tint = Color.White, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("保存并立即生效", color = Color.White, fontWeight = FontWeight.SemiBold)
                    }
                }
            }
        }
    }
}

@Composable
private fun SettingsSectionCard(
    title: String,
    content: @Composable () -> Unit,
) {
    val pal = LocalZspPalette.current
    Surface(
        shape = RoundedCornerShape(20.dp),
        color = pal.cardBg,
        border = BorderStroke(1.dp, pal.cardBorder),
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(title, fontSize = 15.sp, fontWeight = FontWeight.SemiBold, color = pal.textPrimary)
            Spacer(Modifier.height(12.dp))
            content()
        }
    }
}

@Composable
private fun SettingsInputField(
    label: String,
    value: String,
    onValueChange: (String) -> Unit,
    placeholder: String,
    singleLine: Boolean = true,
    minLines: Int = 1,
    keyboardType: KeyboardType = KeyboardType.Text,
    monospace: Boolean = false,
) {
    val pal = LocalZspPalette.current
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        label = { Text(label, fontSize = 12.sp) },
        placeholder = { Text(placeholder, fontSize = 12.sp, color = pal.textMuted) },
        singleLine = singleLine,
        minLines = minLines,
        maxLines = if (singleLine) 1 else 6,
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        keyboardOptions = KeyboardOptions(keyboardType = keyboardType),
        textStyle = androidx.compose.ui.text.TextStyle(
            fontSize = 13.sp,
            fontFamily = if (monospace) FontFamily.Monospace else FontFamily.Default,
            color = pal.textPrimary,
        ),
        colors = OutlinedTextFieldDefaults.colors(
            focusedContainerColor = pal.inputBg,
            unfocusedContainerColor = pal.inputBg,
            focusedBorderColor = pal.accent,
            unfocusedBorderColor = pal.cardBorder,
        ),
    )
}

@Composable
private fun SettingsToggleRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
) {
    val pal = LocalZspPalette.current
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(title, fontSize = 14.sp, fontWeight = FontWeight.Medium, color = pal.textPrimary)
            Text(subtitle, fontSize = 11.sp, color = pal.textMuted)
        }
        Spacer(Modifier.width(12.dp))
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            colors = SwitchDefaults.colors(
                checkedThumbColor = Color.White,
                checkedTrackColor = pal.accent,
            ),
        )
    }
}

@Composable
private fun InfoRow(label: String, value: String) {
    val pal = LocalZspPalette.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(label, fontSize = 13.sp, color = pal.textMuted)
        Text(value, fontSize = 13.sp, fontFamily = FontFamily.Monospace, color = pal.textPrimary)
    }
}

private data class InstalledAppItem(
    val packageName: String,
    val label: String,
    val isSystem: Boolean,
)

@Composable
private fun BypassAppPickerDialog(
    initialSelected: List<String>,
    onDismiss: () -> Unit,
    onConfirm: (List<String>) -> Unit,
) {
    val pal = LocalZspPalette.current
    val ctx = LocalContext.current
    var selected by remember { mutableStateOf(initialSelected.toSet()) }
    var search by remember { mutableStateOf("") }
    var showSystem by remember { mutableStateOf(false) }
    var manualPkg by remember { mutableStateOf("") }
    var loading by remember { mutableStateOf(true) }
    var allApps by remember { mutableStateOf<List<InstalledAppItem>>(emptyList()) }

    LaunchedEffect(Unit) {
        val loaded = withContext(Dispatchers.IO) {
            val pm = ctx.packageManager
            val selfPkg = ctx.packageName
            val rawList = runCatching {
                pm.getInstalledApplications(PackageManager.GET_META_DATA)
            }.getOrDefault(emptyList())
            val seen = HashSet<String>(rawList.size)
            val out = ArrayList<InstalledAppItem>(rawList.size)
            for (info in rawList) {
                val pkg = info.packageName ?: continue
                if (pkg == selfPkg || !seen.add(pkg)) continue
                val isSys = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0 &&
                    (info.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0
                val lbl = runCatching { pm.getApplicationLabel(info)?.toString().orEmpty() }
                    .getOrDefault("")
                    .ifBlank { pkg }
                out.add(InstalledAppItem(packageName = pkg, label = lbl, isSystem = isSys))
            }
            out
        }
        allApps = loaded
        loading = false
    }

    val filtered = remember(allApps, selected, search, showSystem) {
        val q = search.trim().lowercase()
        val byPkg = allApps.associateBy { it.packageName }
        val merged = ArrayList<InstalledAppItem>(allApps.size + selected.size)
        merged.addAll(allApps)
        // 已选但未出现在列表中的包名（如手填包名）仍保留显示方便取消勾选
        for (pkg in selected) {
            if (pkg !in byPkg) {
                merged.add(InstalledAppItem(packageName = pkg, label = pkg, isSystem = false))
            }
        }
        merged.filter { item ->
            val passSys = showSystem || !item.isSystem || item.packageName in selected
            val passQ = q.isEmpty() ||
                item.label.lowercase().contains(q) ||
                item.packageName.lowercase().contains(q)
            passSys && passQ
        }.sortedWith(
            compareByDescending<InstalledAppItem> { it.packageName in selected }
                .thenBy { it.label.lowercase() },
        )
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = pal.cardBg,
        titleContentColor = pal.textPrimary,
        textContentColor = pal.textSecondary,
        title = {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("选择绕过 VPN 的应用", fontWeight = FontWeight.Bold, fontSize = 16.sp)
                Text("已选 ${selected.size}", fontSize = 12.sp, color = pal.accent, fontWeight = FontWeight.SemiBold)
            }
        },
        text = {
            Column(modifier = Modifier.fillMaxWidth()) {
                OutlinedTextField(
                    value = search,
                    onValueChange = { search = it },
                    placeholder = { Text("搜索应用名或包名（如 备份 / 微信）", fontSize = 12.sp, color = pal.textMuted) },
                    leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null, modifier = Modifier.size(18.dp), tint = pal.textMuted) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(12.dp),
                    textStyle = androidx.compose.ui.text.TextStyle(fontSize = 13.sp, color = pal.textPrimary),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedContainerColor = pal.inputBg,
                        unfocusedContainerColor = pal.inputBg,
                        focusedBorderColor = pal.accent,
                        unfocusedBorderColor = pal.cardBorder,
                    ),
                )
                Spacer(Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    OutlinedTextField(
                        value = manualPkg,
                        onValueChange = { manualPkg = it },
                        placeholder = { Text("手动添加包名 (可选)", fontSize = 11.sp, color = pal.textMuted) },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(12.dp),
                        textStyle = androidx.compose.ui.text.TextStyle(fontSize = 12.sp, fontFamily = FontFamily.Monospace, color = pal.textPrimary),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedContainerColor = pal.inputBg,
                            unfocusedContainerColor = pal.inputBg,
                            focusedBorderColor = pal.accent,
                            unfocusedBorderColor = pal.cardBorder,
                        ),
                    )
                    OutlinedButton(
                        onClick = {
                            val pkg = manualPkg.trim()
                            if (pkg.isNotEmpty() && !pkg.contains(' ')) {
                                selected = selected + pkg
                                manualPkg = ""
                            }
                        },
                        shape = RoundedCornerShape(12.dp),
                        border = BorderStroke(1.dp, pal.accent.copy(alpha = 0.5f)),
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                    ) {
                        Icon(Icons.Rounded.Add, contentDescription = null, tint = pal.accent, modifier = Modifier.size(16.dp))
                    }
                }
                Spacer(Modifier.height(6.dp))
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { showSystem = !showSystem }
                        .padding(vertical = 2.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("显示系统内置应用", fontSize = 12.sp, color = pal.textSecondary)
                    Switch(
                        checked = showSystem,
                        onCheckedChange = { showSystem = it },
                        colors = SwitchDefaults.colors(checkedThumbColor = Color.White, checkedTrackColor = pal.accent),
                    )
                }
                Spacer(Modifier.height(6.dp))
                if (loading) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(220.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        CircularProgressIndicator(color = pal.accent, strokeWidth = 2.5.dp)
                    }
                } else if (filtered.isEmpty()) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(140.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        Text("未找到匹配应用，可在上方手动输入包名添加", fontSize = 12.sp, color = pal.textMuted)
                    }
                } else {
                    LazyColumn(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 160.dp, max = 300.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        itemsIndexed(filtered, key = { idx, item -> "${idx}_${item.packageName}" }) { _, item ->
                            val checked = item.packageName in selected
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(10.dp))
                                    .background(if (checked) pal.accentSoft else Color.Transparent)
                                    .clickable {
                                        selected = if (checked) selected - item.packageName else selected + item.packageName
                                    }
                                    .padding(horizontal = 6.dp, vertical = 6.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Checkbox(
                                    checked = checked,
                                    onCheckedChange = { isChecked ->
                                        selected = if (isChecked) selected + item.packageName else selected - item.packageName
                                    },
                                    colors = CheckboxDefaults.colors(checkedColor = pal.accent),
                                )
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = item.label,
                                        fontSize = 13.sp,
                                        fontWeight = if (checked) FontWeight.SemiBold else FontWeight.Normal,
                                        color = pal.textPrimary,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                    Text(
                                        text = item.packageName,
                                        fontSize = 11.sp,
                                        fontFamily = FontFamily.Monospace,
                                        color = pal.textMuted,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = { onConfirm(selected.sorted()) }) {
                Text("确定 (${selected.size})", color = pal.accent, fontWeight = FontWeight.SemiBold)
            }
        },
        dismissButton = {
            Row {
                if (selected.isNotEmpty()) {
                    TextButton(onClick = { selected = emptySet() }) {
                        Text("清空", color = pal.danger)
                    }
                }
                TextButton(onClick = onDismiss) {
                    Text("取消", color = pal.textSecondary)
                }
            }
        },
    )
}
