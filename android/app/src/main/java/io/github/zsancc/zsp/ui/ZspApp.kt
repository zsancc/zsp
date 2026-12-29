package io.github.zsancc.zsp.ui

import android.os.Build
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ArrowDownward
import androidx.compose.material.icons.rounded.ArrowUpward
import androidx.compose.material.icons.rounded.Bolt
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ContentPaste
import androidx.compose.material.icons.rounded.Home
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Public
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Speed
import androidx.compose.material.icons.rounded.SystemUpdate
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.launch
import io.github.zsancc.zsp.BuildConfig
import io.github.zsancc.zsp.CoreState
import io.github.zsancc.zsp.NodeStatus
import io.github.zsancc.zsp.ZspRuntime
import io.github.zsancc.zsp.formatBytes
import io.github.zsancc.zsp.formatRate

@Composable
fun ZspAppRoot(
    onRequestConnect: () -> Unit,
    onRequestDisconnect: () -> Unit,
    onRequestVpnRestart: () -> Unit,
    onInstallApk: (String) -> Unit,
    onPaletteChanged: (ZspPalette) -> Unit,
) {
    val state by ZspRuntime.state.collectAsState()
    val toastMsg by ZspRuntime.toast.collectAsState()
    var previewThemeId by remember { mutableStateOf<String?>(null) }
    val activePalette = resolveZspPalette(previewThemeId ?: state.snapshot.prefs.theme)

    LaunchedEffect(activePalette.id) {
        onPaletteChanged(activePalette)
    }

    ZspTheme(palette = activePalette) {
        val snackbarHostState = remember { SnackbarHostState() }
        LaunchedEffect(toastMsg) {
            val msg = toastMsg
            if (!msg.isNullOrEmpty()) {
                ZspRuntime.consumeToast()
                snackbarHostState.showSnackbar(msg)
            }
        }

        val bgBrush = Brush.verticalGradient(listOf(activePalette.canvasTop, activePalette.canvasBottom))
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(bgBrush),
        ) {
            when {
                state.starting && !state.ready -> BootingView(error = state.bootError)
                !state.ready && state.bootError.isNotEmpty() -> BootingView(error = state.bootError)
                !state.snapshot.authorized -> OnboardingScreen(
                    state = state,
                    snackbarHostState = snackbarHostState,
                )
                else -> MainSignedInScreen(
                    state = state,
                    snackbarHostState = snackbarHostState,
                    onRequestConnect = onRequestConnect,
                    onRequestDisconnect = onRequestDisconnect,
                    onRequestVpnRestart = onRequestVpnRestart,
                    onInstallApk = onInstallApk,
                    onPreviewTheme = { previewThemeId = it },
                )
            }
        }
    }
}

@Composable
private fun BootingView(error: String) {
    val pal = LocalZspPalette.current
    val ctx = LocalContext.current
    Box(
        modifier = Modifier
            .fillMaxSize()
            .statusBarsPadding()
            .navigationBarsPadding()
            .padding(28.dp),
        contentAlignment = Alignment.Center,
    ) {
        Surface(
            shape = RoundedCornerShape(24.dp),
            color = pal.cardBg,
            border = BorderStroke(1.dp, pal.cardBorder),
            shadowElevation = 2.dp,
        ) {
            Column(
                modifier = Modifier.padding(horizontal = 28.dp, vertical = 32.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Box(
                    modifier = Modifier
                        .size(64.dp)
                        .clip(RoundedCornerShape(20.dp))
                        .background(Brush.linearGradient(listOf(pal.heroConnectedStart, pal.heroConnectedEnd))),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(Icons.Rounded.Shield, contentDescription = null, tint = Color.White, modifier = Modifier.size(34.dp))
                }
                Spacer(Modifier.height(18.dp))
                Text("ZSP", fontSize = 22.sp, fontWeight = FontWeight.Bold, color = pal.textPrimary)
                Spacer(Modifier.height(8.dp))
                if (error.isEmpty()) {
                    Text("正在启动本地安全核心...", fontSize = 13.sp, color = pal.textSecondary)
                    Spacer(Modifier.height(20.dp))
                    CircularProgressIndicator(color = pal.accent, strokeWidth = 3.dp, modifier = Modifier.size(28.dp))
                } else {
                    Text(error, fontSize = 13.sp, color = pal.danger)
                    Spacer(Modifier.height(16.dp))
                    Button(
                        onClick = { ZspRuntime.retryBoot(ctx) },
                        shape = RoundedCornerShape(14.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = pal.accent),
                    ) {
                        Text("重新启动核心", color = Color.White)
                    }
                }
            }
        }
    }
}

@Composable
private fun OnboardingScreen(
    state: CoreState,
    snackbarHostState: SnackbarHostState,
) {
    val pal = LocalZspPalette.current
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val clipboard = LocalClipboardManager.current
    val focusManager = LocalFocusManager.current

    var serverUrl by remember(state.snapshot.primaryServerUrl) {
        mutableStateOf(state.snapshot.primaryServerUrl.ifBlank { BuildConfig.DEFAULT_SERVER_URL })
    }
    var accessCode by remember { mutableStateOf("") }
    var showServerField by remember {
        mutableStateOf(state.snapshot.primaryServerUrl.isBlank() && BuildConfig.DEFAULT_SERVER_URL.isBlank())
    }
    var submitting by remember { mutableStateOf(false) }
    var localError by remember { mutableStateOf("") }

    fun submit() {
        val code = accessCode.trim()
        if (code.isEmpty()) {
            localError = "请输入授权码"
            return
        }
        focusManager.clearFocus()
        submitting = true
        localError = ""
        scope.launch {
            runCatching {
                val device = "${Build.MANUFACTURER} ${Build.MODEL}".trim().ifEmpty { "Android" }
                ZspRuntime.core(ctx).authorize(serverUrl.trim(), code, device)
            }.onSuccess { next ->
                ZspRuntime.updateState(next)
                ZspRuntime.showToast("授权激活成功，节点已同步")
            }.onFailure { err ->
                localError = err.message ?: "授权验证失败"
            }
            submitting = false
        }
    }

    Scaffold(
        containerColor = Color.Transparent,
        snackbarHost = { SnackbarHost(snackbarHostState) },
    ) { innerPadding ->
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
            contentPadding = PaddingValues(horizontal = 20.dp, vertical = 24.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            item {
                Spacer(Modifier.height(18.dp))
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(26.dp))
                        .background(Brush.linearGradient(listOf(pal.heroConnectedStart, pal.heroConnectedEnd)))
                        .padding(24.dp),
                ) {
                    Column {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Box(
                                modifier = Modifier
                                    .size(46.dp)
                                    .clip(RoundedCornerShape(14.dp))
                                    .background(Color.White.copy(alpha = 0.18f)),
                                contentAlignment = Alignment.Center,
                            ) {
                                Icon(Icons.Rounded.Shield, contentDescription = null, tint = Color.White, modifier = Modifier.size(26.dp))
                            }
                            Spacer(Modifier.width(12.dp))
                            Column {
                                Text("ZSP", fontSize = 24.sp, fontWeight = FontWeight.Bold, color = Color.White)
                                Text("v${state.clientVersion} · Android 原生版", fontSize = 12.sp, color = Color.White.copy(alpha = 0.82f))
                            }
                        }
                        Spacer(Modifier.height(18.dp))
                        Text(
                            "输入专属授权码，即刻启用加密 TUN 隧道与智能分流。",
                            fontSize = 14.sp,
                            lineHeight = 20.sp,
                            color = Color.White.copy(alpha = 0.94f),
                        )
                    }
                }
            }

            item {
                Surface(
                    shape = RoundedCornerShape(24.dp),
                    color = pal.cardBg,
                    border = BorderStroke(1.dp, pal.cardBorder),
                    shadowElevation = 2.dp,
                ) {
                    Column(modifier = Modifier.padding(20.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text("设备授权码", fontSize = 15.sp, fontWeight = FontWeight.SemiBold, color = pal.textPrimary)
                            TextButton(
                                onClick = {
                                    clipboard.getText()?.text?.trim()?.let {
                                        if (it.isNotEmpty()) accessCode = it
                                    }
                                },
                                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                            ) {
                                Icon(Icons.Rounded.ContentPaste, contentDescription = null, modifier = Modifier.size(16.dp), tint = pal.accent)
                                Spacer(Modifier.width(4.dp))
                                Text("粘贴", fontSize = 13.sp, color = pal.accent)
                            }
                        }

                        OutlinedTextField(
                            value = accessCode,
                            onValueChange = {
                                accessCode = it
                                if (localError.isNotEmpty()) localError = ""
                            },
                            placeholder = { Text("例如 A1B2C3D4", color = pal.textMuted) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(16.dp),
                            textStyle = androidx.compose.ui.text.TextStyle(
                                fontFamily = FontFamily.Monospace,
                                fontSize = 18.sp,
                                fontWeight = FontWeight.SemiBold,
                                letterSpacing = 1.5.sp,
                                color = pal.textPrimary,
                            ),
                            keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
                            keyboardActions = KeyboardActions(onDone = { submit() }),
                            colors = OutlinedTextFieldDefaults.colors(
                                focusedContainerColor = pal.inputBg,
                                unfocusedContainerColor = pal.inputBg,
                                focusedBorderColor = pal.accent,
                                unfocusedBorderColor = pal.cardBorder,
                            ),
                        )

                        Spacer(Modifier.height(10.dp))
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(12.dp))
                                .clickable { showServerField = !showServerField }
                                .padding(vertical = 6.dp, horizontal = 4.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text("服务入口：${serverUrl.ifBlank { "未配置（请先填写）" }}", fontSize = 12.sp, color = pal.textMuted, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                            Text(if (showServerField) "收起" else "修改地址", fontSize = 12.sp, fontWeight = FontWeight.Medium, color = pal.accent)
                        }

                        AnimatedVisibility(visible = showServerField) {
                            Column {
                                Spacer(Modifier.height(6.dp))
                                OutlinedTextField(
                                    value = serverUrl,
                                    onValueChange = { serverUrl = it },
                                    label = { Text("服务端地址") },
                                    placeholder = { Text("https://panel.example.com", color = pal.textMuted) },
                                    singleLine = true,
                                    modifier = Modifier.fillMaxWidth(),
                                    shape = RoundedCornerShape(14.dp),
                                    colors = OutlinedTextFieldDefaults.colors(
                                        focusedContainerColor = pal.inputBg,
                                        unfocusedContainerColor = pal.inputBg,
                                        focusedBorderColor = pal.accent,
                                        unfocusedBorderColor = pal.cardBorder,
                                    ),
                                )
                            }
                        }

                        val displayErr = localError.ifBlank { state.snapshot.errorText }
                        if (displayErr.isNotBlank()) {
                            Spacer(Modifier.height(12.dp))
                            Surface(
                                shape = RoundedCornerShape(14.dp),
                                color = pal.dangerSoft,
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(12.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Icon(Icons.Rounded.WarningAmber, contentDescription = null, tint = pal.danger, modifier = Modifier.size(18.dp))
                                    Spacer(Modifier.width(8.dp))
                                    Text(displayErr, fontSize = 12.sp, color = pal.danger)
                                }
                            }
                        }

                        Spacer(Modifier.height(18.dp))
                        Button(
                            onClick = { submit() },
                            enabled = !submitting,
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(52.dp),
                            shape = RoundedCornerShape(16.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = pal.accent),
                        ) {
                            if (submitting) {
                                CircularProgressIndicator(color = Color.White, strokeWidth = 2.5.dp, modifier = Modifier.size(20.dp))
                                Spacer(Modifier.width(10.dp))
                                Text(state.snapshot.busyText.ifBlank { "正在验证并同步..." }, fontSize = 15.sp, fontWeight = FontWeight.SemiBold, color = Color.White)
                            } else {
                                Text("激活并登录", fontSize = 15.sp, fontWeight = FontWeight.SemiBold, color = Color.White)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun MainSignedInScreen(
    state: CoreState,
    snackbarHostState: SnackbarHostState,
    onRequestConnect: () -> Unit,
    onRequestDisconnect: () -> Unit,
    onRequestVpnRestart: () -> Unit,
    onInstallApk: (String) -> Unit,
    onPreviewTheme: (String?) -> Unit,
) {
    val pal = LocalZspPalette.current
    var selectedTab by remember { mutableIntStateOf(0) }

    Scaffold(
        containerColor = Color.Transparent,
        snackbarHost = { SnackbarHost(snackbarHostState) },
        bottomBar = {
            Surface(
                color = pal.navBg,
                border = BorderStroke(1.dp, pal.cardBorder.copy(alpha = 0.7f)),
                shadowElevation = 6.dp,
            ) {
                NavigationBar(
                    containerColor = Color.Transparent,
                    tonalElevation = 0.dp,
                ) {
                    NavigationBarItem(
                        selected = selectedTab == 0,
                        onClick = {
                            onPreviewTheme(null)
                            selectedTab = 0
                        },
                        icon = { Icon(Icons.Rounded.Home, contentDescription = "首页") },
                        label = { Text("首页", fontSize = 12.sp) },
                        colors = NavigationBarItemDefaults.colors(
                            selectedIconColor = pal.accent,
                            selectedTextColor = pal.accent,
                            indicatorColor = pal.accentSoft,
                            unselectedIconColor = pal.textMuted,
                            unselectedTextColor = pal.textMuted,
                        ),
                    )
                    NavigationBarItem(
                        selected = selectedTab == 1,
                        onClick = { selectedTab = 1 },
                        icon = { Icon(Icons.Rounded.Settings, contentDescription = "设置") },
                        label = { Text("设置", fontSize = 12.sp) },
                        colors = NavigationBarItemDefaults.colors(
                            selectedIconColor = pal.accent,
                            selectedTextColor = pal.accent,
                            indicatorColor = pal.accentSoft,
                            unselectedIconColor = pal.textMuted,
                            unselectedTextColor = pal.textMuted,
                        ),
                    )
                    NavigationBarItem(
                        selected = selectedTab == 2,
                        onClick = {
                            onPreviewTheme(null)
                            selectedTab = 2
                        },
                        icon = { Icon(Icons.Rounded.Terminal, contentDescription = "日志") },
                        label = { Text("日志", fontSize = 12.sp) },
                        colors = NavigationBarItemDefaults.colors(
                            selectedIconColor = pal.accent,
                            selectedTextColor = pal.accent,
                            indicatorColor = pal.accentSoft,
                            unselectedIconColor = pal.textMuted,
                            unselectedTextColor = pal.textMuted,
                        ),
                    )
                }
            }
        },
    ) { innerPadding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
        ) {
            when (selectedTab) {
                0 -> DashboardTab(
                    state = state,
                    onRequestConnect = onRequestConnect,
                    onRequestDisconnect = onRequestDisconnect,
                    onInstallApk = onInstallApk,
                )
                1 -> SettingsTab(
                    state = state,
                    onPreviewTheme = onPreviewTheme,
                    onRequestVpnRestart = onRequestVpnRestart,
                    onRequestDisconnect = onRequestDisconnect,
                )
                else -> LogsTab()
            }
        }
    }
}

@Composable
private fun DashboardTab(
    state: CoreState,
    onRequestConnect: () -> Unit,
    onRequestDisconnect: () -> Unit,
    onInstallApk: (String) -> Unit,
) {
    val pal = LocalZspPalette.current
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val snap = state.snapshot

    val heroStart by animateColorAsState(
        targetValue = when {
            snap.connecting -> pal.heroConnectingStart
            snap.connected -> pal.heroConnectedStart
            else -> pal.heroIdleStart
        },
        animationSpec = tween(420),
        label = "heroStart",
    )
    val heroEnd by animateColorAsState(
        targetValue = when {
            snap.connecting -> pal.heroConnectingEnd
            snap.connected -> pal.heroConnectedEnd
            else -> pal.heroIdleEnd
        },
        animationSpec = tween(420),
        label = "heroEnd",
    )

    val pulse = rememberInfiniteTransition(label = "orbPulse")
    val haloScale by pulse.animateFloat(
        initialValue = 1.0f,
        targetValue = if (snap.connected || snap.connecting) 1.14f else 1.0f,
        animationSpec = infiniteRepeatable(
            animation = tween(1400, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse,
        ),
        label = "haloScale",
    )

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        // 顶部品牌与用户栏
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        modifier = Modifier
                            .size(36.dp)
                            .clip(RoundedCornerShape(12.dp))
                            .background(Brush.linearGradient(listOf(pal.heroConnectedStart, pal.heroConnectedEnd))),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(Icons.Rounded.Shield, contentDescription = null, tint = Color.White, modifier = Modifier.size(20.dp))
                    }
                    Spacer(Modifier.width(10.dp))
                    Column {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text("ZSP", fontSize = 18.sp, fontWeight = FontWeight.Bold, color = pal.textPrimary)
                            Spacer(Modifier.width(6.dp))
                            Surface(
                                shape = RoundedCornerShape(99.dp),
                                color = pal.accentSoft,
                            ) {
                                Text(
                                    "v${state.clientVersion}",
                                    fontSize = 10.sp,
                                    fontFamily = FontFamily.Monospace,
                                    fontWeight = FontWeight.SemiBold,
                                    color = pal.accent,
                                    modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp),
                                )
                            }
                        }
                        val sub = listOfNotNull(
                            snap.userName.takeIf { it.isNotBlank() },
                            snap.group.takeIf { it.isNotBlank() },
                        ).joinToString(" · ")
                        if (sub.isNotEmpty()) {
                            Text(sub, fontSize = 12.sp, color = pal.textMuted, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                    }
                }

                IconButton(
                    onClick = {
                        scope.launch {
                            runCatching { ZspRuntime.core(ctx).syncNow() }
                                .onSuccess {
                                    ZspRuntime.updateState(it)
                                    ZspRuntime.showToast("配置与节点已同步")
                                }
                                .onFailure { ZspRuntime.showToast(it.message ?: "同步失败") }
                        }
                    },
                ) {
                    Icon(Icons.Rounded.Refresh, contentDescription = "同步配置", tint = pal.textSecondary)
                }
            }
        }

        // 客户端 APK 自动更新横幅（不强行断开当前连接）
        if (snap.clientUpdateVer.isNotBlank() && snap.clientUpdateState.isNotBlank()) {
            item {
                UpdateBannerCard(
                    state = state,
                    onInstallApk = onInstallApk,
                    onRetry = {
                        scope.launch {
                            runCatching { ZspRuntime.core(ctx).retryUpdate() }
                                .onSuccess { ZspRuntime.updateState(it) }
                        }
                    },
                )
            }
        }

        // 主控 Hero 连接大卡片
        item {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(26.dp))
                    .background(Brush.linearGradient(listOf(heroStart, heroEnd)))
                    .padding(20.dp),
            ) {
                Column {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Surface(
                                shape = RoundedCornerShape(99.dp),
                                color = Color.White.copy(alpha = 0.16f),
                            ) {
                                Text(
                                    text = when {
                                        snap.connecting -> "TUN 隧道启动中"
                                        snap.connected -> "TUN 隧道加密保护中"
                                        else -> "点击右侧按钮一键连接"
                                    },
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.Medium,
                                    color = Color.White,
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                                )
                            }
                            Spacer(Modifier.height(10.dp))
                            Text(
                                text = when {
                                    snap.connecting -> "正在连接..."
                                    snap.connected -> "已连接"
                                    else -> "未连接"
                                },
                                fontSize = 28.sp,
                                fontWeight = FontWeight.Bold,
                                color = Color.White,
                            )
                            Spacer(Modifier.height(4.dp))
                            Text(
                                text = snap.busyText.ifBlank {
                                    snap.selectedNode.ifBlank { "未选择节点" }
                                },
                                fontSize = 13.sp,
                                color = Color.White.copy(alpha = 0.88f),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }

                        Spacer(Modifier.width(12.dp))

                        // 带脉冲光环的电源球
                        Box(contentAlignment = Alignment.Center) {
                            if (snap.connected || snap.connecting) {
                                Box(
                                    modifier = Modifier
                                        .size(76.dp)
                                        .scale(haloScale)
                                        .clip(CircleShape)
                                        .background(Color.White.copy(alpha = 0.18f)),
                                )
                            }
                            Surface(
                                onClick = {
                                    if (snap.connected || snap.connecting) onRequestDisconnect() else onRequestConnect()
                                },
                                shape = CircleShape,
                                color = Color.White,
                                shadowElevation = 6.dp,
                                modifier = Modifier.size(68.dp),
                            ) {
                                Box(contentAlignment = Alignment.Center) {
                                    if (snap.connecting) {
                                        CircularProgressIndicator(
                                            color = heroStart,
                                            strokeWidth = 3.dp,
                                            modifier = Modifier.size(28.dp),
                                        )
                                    } else {
                                        Icon(
                                            Icons.Rounded.PowerSettingsNew,
                                            contentDescription = if (snap.connected) "断开连接" else "开启连接",
                                            tint = if (snap.connected) pal.danger else pal.accent,
                                            modifier = Modifier.size(32.dp),
                                        )
                                    }
                                }
                            }
                        }
                    }

                    Spacer(Modifier.height(18.dp))

                    // 内嵌模式切换胶囊（绕过大陆 / 全局代理）
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(16.dp))
                            .background(Color.Black.copy(alpha = 0.18f))
                            .padding(4.dp),
                        horizontalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        val isGlobal = snap.mode == "global"
                        ModeSegmentPill(
                            label = "绕过大陆",
                            icon = Icons.Rounded.Tune,
                            selected = !isGlobal,
                            modifier = Modifier.weight(1f),
                            onClick = {
                                if (isGlobal) {
                                    scope.launch {
                                        runCatching { ZspRuntime.core(ctx).setMode("rule") }
                                            .onSuccess { ZspRuntime.updateState(it) }
                                            .onFailure { ZspRuntime.showToast(it.message ?: "切换模式失败") }
                                    }
                                }
                            },
                        )
                        ModeSegmentPill(
                            label = "全局代理",
                            icon = Icons.Rounded.Public,
                            selected = isGlobal,
                            modifier = Modifier.weight(1f),
                            onClick = {
                                if (!isGlobal) {
                                    scope.launch {
                                        runCatching { ZspRuntime.core(ctx).setMode("global") }
                                            .onSuccess { ZspRuntime.updateState(it) }
                                            .onFailure { ZspRuntime.showToast(it.message ?: "切换模式失败") }
                                    }
                                }
                            },
                        )
                    }
                }
            }
        }

        // 错误或配额提醒提示条
        if (snap.errorText.isNotBlank() || snap.noticeText.isNotBlank()) {
            item {
                val isErr = snap.errorText.isNotBlank()
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = if (isErr) pal.dangerSoft else pal.warnSoft,
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 14.dp, vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(
                            Icons.Rounded.WarningAmber,
                            contentDescription = null,
                            tint = if (isErr) pal.danger else pal.warn,
                            modifier = Modifier.size(18.dp),
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = if (isErr) snap.errorText else snap.noticeText,
                            fontSize = 12.sp,
                            color = if (isErr) pal.danger else pal.warn,
                        )
                    }
                }
            }
        }

        // 双列 Bento 遥测仪表卡（实时速率 + 配额/端口）
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Surface(
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(20.dp),
                    color = pal.cardBg,
                    border = BorderStroke(1.dp, pal.cardBorder),
                ) {
                    Column(modifier = Modifier.padding(14.dp)) {
                        Text("实时速率", fontSize = 11.sp, color = pal.textMuted, fontWeight = FontWeight.Medium)
                        Spacer(Modifier.height(8.dp))
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Rounded.ArrowDownward, contentDescription = null, tint = pal.accent, modifier = Modifier.size(14.dp))
                            Spacer(Modifier.width(4.dp))
                            Text(
                                formatRate(snap.downRate),
                                fontSize = 14.sp,
                                fontWeight = FontWeight.Bold,
                                fontFamily = FontFamily.Monospace,
                                color = pal.textPrimary,
                                maxLines = 1,
                            )
                        }
                        Spacer(Modifier.height(4.dp))
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Rounded.ArrowUpward, contentDescription = null, tint = pal.textMuted, modifier = Modifier.size(14.dp))
                            Spacer(Modifier.width(4.dp))
                            Text(
                                formatRate(snap.upRate),
                                fontSize = 12.sp,
                                fontFamily = FontFamily.Monospace,
                                color = pal.textSecondary,
                                maxLines = 1,
                            )
                        }
                        Spacer(Modifier.height(6.dp))
                        Text(
                            "累计 ${formatBytes(snap.upTotal + snap.downTotal)}",
                            fontSize = 11.sp,
                            color = pal.textMuted,
                        )
                    }
                }

                Surface(
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(20.dp),
                    color = pal.cardBg,
                    border = BorderStroke(1.dp, pal.cardBorder),
                ) {
                    val billing = snap.billing
                    Column(modifier = Modifier.padding(14.dp)) {
                        if (billing != null && billing.limitBytes > 0L) {
                            val ratio = (billing.usedBytes.toFloat() / billing.limitBytes.toFloat()).coerceIn(0f, 1f)
                            Text("套餐配额", fontSize = 11.sp, color = pal.textMuted, fontWeight = FontWeight.Medium)
                            Spacer(Modifier.height(8.dp))
                            Text(
                                "余 ${formatBytes(billing.remainingBytes)}",
                                fontSize = 14.sp,
                                fontWeight = FontWeight.Bold,
                                fontFamily = FontFamily.Monospace,
                                color = if (ratio > 0.9f) pal.danger else pal.textPrimary,
                                maxLines = 1,
                            )
                            Spacer(Modifier.height(6.dp))
                            LinearProgressIndicator(
                                progress = { ratio },
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(6.dp)
                                    .clip(RoundedCornerShape(99.dp)),
                                color = if (ratio > 0.9f) pal.danger else pal.accent,
                                trackColor = pal.accentSoft,
                            )
                            Spacer(Modifier.height(6.dp))
                            Text(
                                "${formatBytes(billing.usedBytes)} / ${formatBytes(billing.limitBytes)}",
                                fontSize = 11.sp,
                                color = pal.textMuted,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        } else {
                            Text("网络状态", fontSize = 11.sp, color = pal.textMuted, fontWeight = FontWeight.Medium)
                            Spacer(Modifier.height(8.dp))
                            Text(
                                "MTU ${state.effectiveTunMtu}",
                                fontSize = 14.sp,
                                fontWeight = FontWeight.Bold,
                                fontFamily = FontFamily.Monospace,
                                color = pal.textPrimary,
                            )
                            Spacer(Modifier.height(4.dp))
                            Text(
                                "混合端口 :${snap.activeMixedPort}",
                                fontSize = 12.sp,
                                fontFamily = FontFamily.Monospace,
                                color = pal.textSecondary,
                            )
                            Spacer(Modifier.height(6.dp))
                            Text(
                                if (snap.prefs.allowLan) "局域网共享已开" else "仅本机回环监听",
                                fontSize = 11.sp,
                                color = pal.textMuted,
                            )
                        }
                    }
                }
            }
        }

        // 节点区标题 + 一键全测速
        item {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 2.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("线路节点", fontSize = 16.sp, fontWeight = FontWeight.Bold, color = pal.textPrimary)
                    Spacer(Modifier.width(8.dp))
                    Surface(shape = RoundedCornerShape(99.dp), color = pal.accentSoft) {
                        Text(
                            "${snap.nodes.size}",
                            fontSize = 11.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = pal.accent,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                        )
                    }
                }

                Surface(
                    onClick = {
                        if (!snap.testingDelays) {
                            scope.launch {
                                runCatching { ZspRuntime.core(ctx).testDelayAll() }
                                    .onSuccess { ZspRuntime.updateState(it) }
                                    .onFailure { ZspRuntime.showToast(it.message ?: "测速失败") }
                            }
                        }
                    },
                    shape = RoundedCornerShape(99.dp),
                    color = pal.cardBg,
                    border = BorderStroke(1.dp, pal.cardBorder),
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        if (snap.testingDelays) {
                            CircularProgressIndicator(color = pal.accent, strokeWidth = 2.dp, modifier = Modifier.size(14.dp))
                        } else {
                            Icon(Icons.Rounded.Speed, contentDescription = null, tint = pal.accent, modifier = Modifier.size(15.dp))
                        }
                        Spacer(Modifier.width(6.dp))
                        Text(if (snap.testingDelays) "测速中..." else "全部测速", fontSize = 12.sp, fontWeight = FontWeight.Medium, color = pal.textPrimary)
                    }
                }
            }
        }

        if (snap.nodes.isEmpty()) {
            item {
                Surface(
                    shape = RoundedCornerShape(20.dp),
                    color = pal.cardBg,
                    border = BorderStroke(1.dp, pal.cardBorder),
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(24.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Text("暂无可用节点", fontSize = 14.sp, fontWeight = FontWeight.SemiBold, color = pal.textPrimary)
                        Spacer(Modifier.height(6.dp))
                        Text("点击右上角刷新按钮从服务端拉取最新分组节点", fontSize = 12.sp, color = pal.textMuted)
                    }
                }
            }
        } else {
            itemsIndexed(snap.nodes, key = { idx, node -> "${idx}_${node.name}" }) { _, node ->
                NodeItemCard(
                    node = node,
                    onSelect = {
                        scope.launch {
                            runCatching { ZspRuntime.core(ctx).selectNode(node.name) }
                                .onSuccess {
                                    ZspRuntime.updateState(it)
                                    ZspRuntime.showToast("已切换至 ${node.name}")
                                }
                                .onFailure { ZspRuntime.showToast(it.message ?: "切换节点失败") }
                        }
                    },
                    onTestDelay = {
                        scope.launch {
                            runCatching { ZspRuntime.core(ctx).testDelayOne(node.name) }
                                .onSuccess { ZspRuntime.updateState(it) }
                                .onFailure { ZspRuntime.showToast(it.message ?: "单节点测速失败") }
                        }
                    },
                )
            }
        }

        item { Spacer(Modifier.height(10.dp)) }
    }
}

@Composable
private fun ModeSegmentPill(
    label: String,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    selected: Boolean,
    modifier: Modifier = Modifier,
    onClick: () -> Unit,
) {
    Surface(
        onClick = onClick,
        modifier = modifier.height(38.dp),
        shape = RoundedCornerShape(12.dp),
        color = if (selected) Color.White else Color.Transparent,
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.Center,
        ) {
            Icon(
                icon,
                contentDescription = null,
                tint = if (selected) Color(0xFF0F172A) else Color.White.copy(alpha = 0.85f),
                modifier = Modifier.size(16.dp),
            )
            Spacer(Modifier.width(6.dp))
            Text(
                label,
                fontSize = 13.sp,
                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                color = if (selected) Color(0xFF0F172A) else Color.White.copy(alpha = 0.90f),
            )
        }
    }
}

@Composable
private fun NodeItemCard(
    node: NodeStatus,
    onSelect: () -> Unit,
    onTestDelay: () -> Unit,
) {
    val pal = LocalZspPalette.current
    val borderColor = if (node.selected) pal.accent else pal.cardBorder
    val bgColor = if (node.selected) pal.cardElevated else pal.cardBg

    Surface(
        onClick = onSelect,
        shape = RoundedCornerShape(18.dp),
        color = bgColor,
        border = BorderStroke(if (node.selected) 1.5.dp else 1.dp, borderColor),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 13.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            if (node.selected) {
                Icon(Icons.Rounded.CheckCircle, contentDescription = null, tint = pal.accent, modifier = Modifier.size(20.dp))
            } else {
                Box(
                    modifier = Modifier
                        .size(20.dp)
                        .border(1.5.dp, pal.textMuted.copy(alpha = 0.45f), CircleShape),
                )
            }
            Spacer(Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = node.name,
                    fontSize = 14.sp,
                    fontWeight = if (node.selected) FontWeight.SemiBold else FontWeight.Medium,
                    color = pal.textPrimary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                val nodeBytes = node.upBytes + node.downBytes
                if (nodeBytes > 0L) {
                    Spacer(Modifier.height(2.dp))
                    Text(
                        text = "↑ ${formatBytes(node.upBytes)} · ↓ ${formatBytes(node.downBytes)}",
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                        color = pal.textMuted,
                    )
                }
            }
            Spacer(Modifier.width(10.dp))

            val (pillText, pillFg, pillBg) = when {
                node.testing -> Triple("...", pal.accent, pal.accentSoft)
                node.delayMs < 0L -> Triple("超时", pal.danger, pal.dangerSoft)
                node.delayMs == 0L -> Triple("测速", pal.textMuted, pal.inputBg)
                node.delayMs < 130L -> Triple("${node.delayMs} ms", pal.ok, pal.okSoft)
                node.delayMs < 280L -> Triple("${node.delayMs} ms", pal.warn, pal.warnSoft)
                else -> Triple("${node.delayMs} ms", pal.danger, pal.dangerSoft)
            }
            Surface(
                onClick = onTestDelay,
                shape = RoundedCornerShape(99.dp),
                color = pillBg,
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    if (node.testing) {
                        CircularProgressIndicator(color = pillFg, strokeWidth = 1.8.dp, modifier = Modifier.size(12.dp))
                    } else {
                        Icon(Icons.Rounded.Bolt, contentDescription = null, tint = pillFg, modifier = Modifier.size(13.dp))
                        Spacer(Modifier.width(2.dp))
                        Text(pillText, fontSize = 11.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.SemiBold, color = pillFg)
                    }
                }
            }
        }
    }
}

@Composable
private fun UpdateBannerCard(
    state: CoreState,
    onInstallApk: (String) -> Unit,
    onRetry: () -> Unit,
) {
    val pal = LocalZspPalette.current
    val snap = state.snapshot
    Surface(
        shape = RoundedCornerShape(20.dp),
        color = pal.cardBg,
        border = BorderStroke(1.2.dp, pal.accent.copy(alpha = 0.55f)),
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Rounded.SystemUpdate, contentDescription = null, tint = pal.accent, modifier = Modifier.size(20.dp))
                Spacer(Modifier.width(8.dp))
                Text(
                    text = when (snap.clientUpdateState) {
                        "downloading" -> "正在后台下载新版 v${snap.clientUpdateVer} (${snap.clientUpdatePercent}%)"
                        "ready" -> "新版本 v${snap.clientUpdateVer} 已下载校验就绪"
                        "error" -> "新版本 v${snap.clientUpdateVer} 下载失败"
                        else -> "发现新版本 v${snap.clientUpdateVer}"
                    },
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = pal.textPrimary,
                    modifier = Modifier.weight(1f),
                )
            }
            if (snap.clientUpdateNotes.isNotBlank()) {
                Spacer(Modifier.height(4.dp))
                Text(snap.clientUpdateNotes, fontSize = 12.sp, color = pal.textSecondary)
            }
            if (snap.clientUpdateState == "downloading") {
                Spacer(Modifier.height(8.dp))
                LinearProgressIndicator(
                    progress = { (snap.clientUpdatePercent / 100f).coerceIn(0f, 1f) },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(6.dp)
                        .clip(RoundedCornerShape(99.dp)),
                    color = pal.accent,
                    trackColor = pal.accentSoft,
                )
            } else if (snap.clientUpdateState == "ready" && state.stagedApkPath.isNotBlank()) {
                Spacer(Modifier.height(10.dp))
                Button(
                    onClick = { onInstallApk(state.stagedApkPath) },
                    shape = RoundedCornerShape(12.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = pal.accent),
                    contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp),
                ) {
                    Text("立即安装升级", fontSize = 13.sp, color = Color.White, fontWeight = FontWeight.SemiBold)
                }
            } else if (snap.clientUpdateState == "error") {
                Spacer(Modifier.height(6.dp))
                if (snap.clientUpdateError.isNotBlank()) {
                    Text(snap.clientUpdateError, fontSize = 11.sp, color = pal.danger)
                }
                TextButton(onClick = onRetry) {
                    Text("重试下载", color = pal.accent)
                }
            }
        }
    }
}
