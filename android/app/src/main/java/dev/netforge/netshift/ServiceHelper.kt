package dev.netforge.netshift

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.os.Build
import android.service.quicksettings.TileService
import android.content.ComponentName
import java.net.Inet6Address

object ServiceHelper {
    const val CHANNEL_ID = "netshift_engine_channel"
    const val NOTIF_ID = 1053
    const val ACTION_START = "dev.netforge.netshift.ACTION_START"
    const val ACTION_STOP = "dev.netforge.netshift.ACTION_STOP"
    const val EXTRA_PROFILE = "extra_profile"

    fun ensureNotificationChannel(ctx: Context) {
        val mgr = ctx.getSystemService(NotificationManager::class.java)
        if (mgr.getNotificationChannel(CHANNEL_ID) == null) {
            val ch = NotificationChannel(
                CHANNEL_ID,
                "NetShift DNS Engine",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Active encrypted DNS, Split-DNS & Adblock background engine"
                setShowBadge(false)
            }
            mgr.createNotificationChannel(ch)
        }
    }

    fun buildNotification(ctx: Context, title: String, body: String, stopActionIntent: Intent): Notification {
        ensureNotificationChannel(ctx)
        val openIntent = PendingIntent.getActivity(
            ctx,
            0,
            Intent(ctx, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopPending = PendingIntent.getService(
            ctx,
            1,
            stopActionIntent.setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return Notification.Builder(ctx, CHANNEL_ID)
            .setContentTitle(title)
            .setContentText(body)
            .setSmallIcon(R.drawable.ic_tile_netshift)
            .setOngoing(true)
            .setContentIntent(openIntent)
            .addAction(Notification.Action.Builder(null as android.graphics.drawable.Icon?, "Stop", stopPending).build())
            .build()
    }

    private fun linkPropsHaveIpv6(lp: LinkProperties?): Boolean {
        return lp?.linkAddresses?.any { la ->
            val addr = la.address
            addr is Inet6Address && !addr.isLinkLocalAddress && !addr.isLoopbackAddress
        } ?: false
    }

    fun hasActiveIpv6Route(ctx: Context): Boolean {
        return try {
            val cm = ctx.getSystemService(ConnectivityManager::class.java)
            val net = cm.activeNetwork ?: return false
            linkPropsHaveIpv6(cm.getLinkProperties(net))
        } catch (_: Throwable) {
            false
        }
    }

    fun registerNetworkCallback(ctx: Context): ConnectivityManager.NetworkCallback? {
        return try {
            val cm = ctx.getSystemService(ConnectivityManager::class.java)
            var lastV6 = hasActiveIpv6Route(ctx)
            var lastNetId: Long? = null
            val cb = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: android.net.Network) {
                    val v6 = hasActiveIpv6Route(ctx)
                    val netId = network.networkHandle
                    if (lastNetId != netId || lastV6 != v6) {
                        lastNetId = netId
                        lastV6 = v6
                        NativeBridge.onNetworkChange(v6)
                    }
                }

                override fun onLinkPropertiesChanged(
                    network: android.net.Network,
                    lp: LinkProperties
                ) {
                    val v6 = linkPropsHaveIpv6(lp)
                    val netId = network.networkHandle
                    if (lastNetId != netId || lastV6 != v6) {
                        lastNetId = netId
                        lastV6 = v6
                        NativeBridge.onNetworkChange(v6)
                    }
                }
            }
            cm.registerDefaultNetworkCallback(cb)
            cb
        } catch (_: Throwable) {
            null
        }
    }

    fun unregisterNetworkCallback(ctx: Context, cb: ConnectivityManager.NetworkCallback?) {
        if (cb == null) return
        try {
            ctx.getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(cb)
        } catch (_: Throwable) {
        }
    }

    fun requestTileRefresh(ctx: Context) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            try {
                TileService.requestListeningState(
                    ctx,
                    ComponentName(ctx, NetShiftTileService::class.java)
                )
            } catch (_: Throwable) {
            }
        }
    }

    fun startSelectedMode(ctx: Context, profileName: String) {
        NativeBridge.init(ctx.filesDir.absolutePath)
        val useVpn = EnginePreferences.isUseVpnService(ctx)
        if (useVpn) {
            ctx.stopService(Intent(ctx, LocalDnsForegroundService::class.java))
            val intent = Intent(ctx, NetShiftVpnService::class.java).apply {
                action = ACTION_START
                putExtra(EXTRA_PROFILE, profileName)
            }
            ctx.startForegroundService(intent)
        } else {
            ctx.stopService(Intent(ctx, NetShiftVpnService::class.java))
            val intent = Intent(ctx, LocalDnsForegroundService::class.java).apply {
                action = ACTION_START
                putExtra(EXTRA_PROFILE, profileName)
            }
            ctx.startForegroundService(intent)
        }
    }

    fun stopAll(ctx: Context) {
        NetShiftVpnService.activeInstance?.forceStopNow()
        ctx.stopService(Intent(ctx, NetShiftVpnService::class.java))
        ctx.stopService(Intent(ctx, LocalDnsForegroundService::class.java))
        NativeBridge.stopEngine()
        requestTileRefresh(ctx)
    }
}