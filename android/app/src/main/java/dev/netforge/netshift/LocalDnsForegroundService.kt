package dev.netforge.netshift

import android.app.Service
import android.content.Intent
import android.os.IBinder

/**
 * Runs NetShift's Rust Pure-Async DNS server strictly on 127.0.0.1:<port> WITHOUT creating a VpnService.
 * Lets users keep external TUN VPN apps (e.g. v2rayNG, NekoBox, WireGuard) active and point them to 127.0.0.1:1053.
 */
class LocalDnsForegroundService : Service() {
    override fun onBind(intent: Intent?): IBinder? = null
    private var networkCallback: android.net.ConnectivityManager.NetworkCallback? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ServiceHelper.ACTION_STOP) {
            NativeBridge.stopEngine()
            ServiceHelper.unregisterNetworkCallback(this, networkCallback)
            networkCallback = null
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            ServiceHelper.requestTileRefresh(this)
            return START_NOT_STICKY
        }

        NativeBridge.init(filesDir.absolutePath)
        val profile = intent?.getStringExtra(ServiceHelper.EXTRA_PROFILE)
            ?: EnginePreferences.getSelectedProfile(this)
        val port = EnginePreferences.getLocalPort(this)
        val hasV6 = ServiceHelper.hasActiveIpv6Route(this)

        NativeBridge.startLocalListener(profile, port, hasV6)
        if (networkCallback == null) {
            networkCallback = ServiceHelper.registerNetworkCallback(this)
        }
        val label = if (profile.isBlank()) "Hosts / Adblock" else profile
        val notif = ServiceHelper.buildNotification(
            this,
            "NetShift Local Listener · $label",
            "Listening on 127.0.0.1:$port (VPN Service OFF — ready for external apps)",
            Intent(this, LocalDnsForegroundService::class.java)
        )
        startForeground(ServiceHelper.NOTIF_ID, notif)
        ServiceHelper.requestTileRefresh(this)
        return START_STICKY
    }

    override fun onDestroy() {
        NativeBridge.stopEngine()
        ServiceHelper.unregisterNetworkCallback(this, networkCallback)
        networkCallback = null
        stopForeground(STOP_FOREGROUND_REMOVE)
        ServiceHelper.requestTileRefresh(this)
        super.onDestroy()
    }
}