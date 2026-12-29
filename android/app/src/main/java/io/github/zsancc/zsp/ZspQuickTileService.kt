package io.github.zsancc.zsp

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService

/**
 * Android 下拉状态栏快捷开关磁贴：一键开启/断开 ZSP 隧道。
 */
class ZspQuickTileService : TileService() {
    companion object {
        fun requestRefresh(context: Context) {
            runCatching {
                requestListeningState(context, ComponentName(context, ZspQuickTileService::class.java))
            }
        }
    }

    override fun onStartListening() {
        super.onStartListening()
        syncTileVisual()
    }

    override fun onClick() {
        super.onClick()
        val snap = ZspRuntime.state.value.snapshot
        if (snap.connected || snap.connecting) {
            ZspRuntime.startVpnDisconnect(this)
            syncTileVisual()
            return
        }
        if (!snap.authorized || VpnService.prepare(this) != null) {
            // 未登录或首次未授 VPN 权限时拉起主界面
            val launch = Intent(this, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                putExtra("auto_connect_request", snap.authorized)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                val pi = android.app.PendingIntent.getActivity(
                    this,
                    2,
                    launch,
                    android.app.PendingIntent.FLAG_UPDATE_CURRENT or android.app.PendingIntent.FLAG_IMMUTABLE,
                )
                startActivityAndCollapse(pi)
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(launch)
            }
            return
        }
        ZspRuntime.startVpnConnect(this)
        syncTileVisual()
    }

    private fun syncTileVisual() {
        val tile = qsTile ?: return
        val snap = ZspRuntime.state.value.snapshot
        tile.label = "ZSP"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = when {
                snap.connecting -> "连接中..."
                snap.connected -> snap.selectedNode.ifEmpty { if (snap.mode == "global") "全局代理" else "绕过大陆" }
                !snap.authorized -> "未登录"
                else -> "未连接"
            }
        }
        tile.state = when {
            !snap.authorized -> Tile.STATE_UNAVAILABLE
            snap.connected || snap.connecting -> Tile.STATE_ACTIVE
            else -> Tile.STATE_INACTIVE
        }
        tile.updateTile()
    }
}
