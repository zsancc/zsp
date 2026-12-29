package io.github.zsancc.zsp

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

class ZspVpnService : VpnService() {
    companion object {
        const val ACTION_CONNECT = "io.github.zsancc.zsp.ACTION_CONNECT"
        const val ACTION_DISCONNECT = "io.github.zsancc.zsp.ACTION_DISCONNECT"
        const val ACTION_RESTART = "io.github.zsancc.zsp.ACTION_RESTART"
        private const val CHANNEL_ID = "zsp_vpn_channel"
        private const val NOTIF_ID = 1007
    }

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val opMutex = Mutex()
    private var tunPfd: ParcelFileDescriptor? = null
    private var notifJob: Job? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    override fun onCreate() {
        super.onCreate()
        ensureNotificationChannel()
        ZspRuntime.init(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                serviceScope.launch {
                    opMutex.withLock { stopTunnelInternal() }
                }
            }
            ACTION_RESTART -> {
                startForeground(NOTIF_ID, buildNotification("正在应用新网络参数...", "", false))
                serviceScope.launch {
                    opMutex.withLock {
                        teardownTunnelOnly()
                        startTunnelInternal()
                    }
                }
            }
            else -> {
                startForeground(NOTIF_ID, buildNotification("正在建立安全隧道...", "", false))
                serviceScope.launch {
                    opMutex.withLock { startTunnelInternal() }
                }
            }
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        serviceScope.launch {
            opMutex.withLock { stopTunnelInternal() }
        }
        super.onRevoke()
    }

    override fun onDestroy() {
        unregisterNetworkMonitor()
        notifJob?.cancel()
        closeTunPfd()
        serviceScope.cancel()
        ZspRuntime.setVpnActive(false)
        super.onDestroy()
    }

    private suspend fun startTunnelInternal() {
        val core = ZspRuntime.core(this)
        ZspRuntime.setVpnActive(true)
        try {
            updateNotification("正在检查节点配置与分流规则...", "", false)
            val preState = core.prepareConnect()
            ZspRuntime.updateState(preState)

            val mtu = preState.effectiveTunMtu.coerceIn(1280, 1500)
            updateNotification("正在建立系统 TUN 网卡 (MTU $mtu)...", "", false)

            closeTunPfd()
            val routePlan = VpnRoutePlanner.plan(preState.effectiveTunBypassCidrs)
            val builder = Builder()
                .setSession("ZSP")
                .setMtu(mtu)
                .addAddress("172.19.0.1", 30)
                .addDnsServer("172.19.0.2")
                .addAddress("fdfe:dcba:9876::1", 126)

            // 精确写入扣除局域网 / 100.64.0.0/10 (EasyTier/Tailscale) 与服务端/本地 BypassCIDRs 后的路由表，
            // 保留 172.19.0.2/32 DNS 与 198.18.0.0/15 Fake-IP 始终进 TUN，兼容 Android 8~16 全部机型
            for (r in routePlan.ipv4Routes) {
                runCatching { builder.addRoute(r.address, r.prefixLength) }
            }
            for (r in routePlan.ipv6Routes) {
                runCatching { builder.addRoute(r.address, r.prefixLength) }
            }

            // 关键防回环：排除本 App（包含同 UID 的 libzspcore.so 与内嵌 Mihomo 子进程），确保代理出站与控制面永远直连物理网络
            runCatching { builder.addDisallowedApplication(packageName) }
            // 分应用绕过 VPN：所选 App（如 NAS/相册备份/网银/组网/游戏）流量 100% 直出 Wi-Fi/5G，不进 TUN 且不重写源端口
            for (pkg in preState.snapshot.prefs.bypassApps) {
                val cleanPkg = pkg.trim()
                if (cleanPkg.isNotEmpty() && cleanPkg != packageName) {
                    runCatching { builder.addDisallowedApplication(cleanPkg) }
                }
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false)
            }

            val pfd = builder.establish()
                ?: error("系统未授予 VPN 连接权限或创建 TUN 接口失败")
            tunPfd = pfd

            core.sendTunFd(pfd)
            val connectedState = core.connectWithTun(mtu)
            ZspRuntime.updateState(connectedState)

            registerNetworkMonitor()
            startNotificationTicker()
        } catch (e: Throwable) {
            closeTunPfd()
            runCatching { core.disconnect() }
            runCatching { ZspRuntime.updateState(core.status()) }
            ZspRuntime.showToast(e.message ?: "建立连接失败")
            ZspRuntime.setVpnActive(false)
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    private suspend fun teardownTunnelOnly() {
        unregisterNetworkMonitor()
        notifJob?.cancel()
        notifJob = null
        val core = ZspRuntime.core(this)
        runCatching { core.disconnect() }
        closeTunPfd()
    }

    private suspend fun stopTunnelInternal() {
        teardownTunnelOnly()
        val core = ZspRuntime.core(this)
        runCatching { ZspRuntime.updateState(core.status()) }
        ZspRuntime.setVpnActive(false)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun closeTunPfd() {
        val p = tunPfd
        tunPfd = null
        if (p != null) {
            runCatching { p.close() }
        }
    }

    private fun startNotificationTicker() {
        notifJob?.cancel()
        notifJob = serviceScope.launch {
            while (isActive) {
                val st = ZspRuntime.state.value.snapshot
                if (!st.connected && !st.connecting) {
                    // 核心子进程意外退出时及时关闭系统 TUN 避免黑洞
                    opMutex.withLock {
                        if (tunPfd != null) {
                            closeTunPfd()
                            unregisterNetworkMonitor()
                            ZspRuntime.setVpnActive(false)
                            stopForeground(STOP_FOREGROUND_REMOVE)
                            stopSelf()
                        }
                    }
                    break
                }
                val modeLabel = if (st.mode == "global") "全局代理" else "绕过大陆"
                val nodeLabel = st.selectedNode.ifEmpty { "自动选择" }
                val title = "ZSP · $modeLabel · $nodeLabel"
                val sub = "↑ ${formatRate(st.upRate)}   ↓ ${formatRate(st.downRate)}"
                updateNotification(title, sub, true)
                delay(1_500L)
            }
        }
    }

    private fun registerNetworkMonitor() {
        unregisterNetworkMonitor()
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        var lastNetId: Long = -1L
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP_MR1) {
                    runCatching { setUnderlyingNetworks(arrayOf(network)) }
                }
                val netId = network.networkHandle
                if (lastNetId != -1L && lastNetId != netId) {
                    // Wi-Fi <-> 5G 切换：同步更新系统 DNS 并清空旧网络存量公网连接秒级自愈
                    val dns = cm.getLinkProperties(network)?.dnsServers
                        ?.mapNotNull { it.hostAddress?.trim() }
                        ?.filter { it.isNotEmpty() }
                        .orEmpty()
                    serviceScope.launch {
                        ZspRuntime.core(this@ZspVpnService).notifyNetworkChanged(dns)
                    }
                }
                lastNetId = netId
            }

            override fun onLost(network: Network) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP_MR1) {
                    runCatching { setUnderlyingNetworks(null) }
                }
            }
        }
        runCatching {
            cm.registerNetworkCallback(req, cb)
            networkCallback = cb
        }
    }

    private fun unregisterNetworkMonitor() {
        val cb = networkCallback ?: return
        networkCallback = null
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        runCatching { cm.unregisterNetworkCallback(cb) }
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val ch = NotificationChannel(CHANNEL_ID, "ZSP 隧道服务", NotificationManager.IMPORTANCE_LOW).apply {
                description = "显示 ZSP 当前连接节点与实时速率"
                setShowBadge(false)
            }
            nm.createNotificationChannel(ch)
        }
    }

    private fun updateNotification(title: String, content: String, showDisconnect: Boolean) {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(NOTIF_ID, buildNotification(title, content, showDisconnect))
    }

    private fun buildNotification(title: String, content: String, showDisconnect: Boolean): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        builder
            .setSmallIcon(R.drawable.ic_zsp_stat)
            .setContentTitle(title)
            .setContentText(content.ifEmpty { "点击打开主界面" })
            .setContentIntent(openIntent)
            .setOngoing(true)
            .setOnlyAlertOnce(true)

        if (showDisconnect) {
            val stopIntent = PendingIntent.getService(
                this,
                1,
                Intent(this, ZspVpnService::class.java).apply { action = ACTION_DISCONNECT },
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            builder.addAction(
                Notification.Action.Builder(null, "断开连接", stopIntent).build()
            )
        }
        return builder.build()
    }
}
