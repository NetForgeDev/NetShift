package dev.netforge.netshift

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor

class NetShiftVpnService : VpnService() {
    companion object {
        @Volatile
        var activeInstance: NetShiftVpnService? = null
    }

    private var tunPfd: ParcelFileDescriptor? = null
    private var networkCallback: android.net.ConnectivityManager.NetworkCallback? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ServiceHelper.ACTION_STOP) {
            forceStopNow()
            return START_NOT_STICKY
        }
        activeInstance = this

        NativeBridge.init(filesDir.absolutePath)
        val profile = intent?.getStringExtra(ServiceHelper.EXTRA_PROFILE)
            ?: EnginePreferences.getSelectedProfile(this)
        val port = EnginePreferences.getLocalPort(this)
        val hasV6 = ServiceHelper.hasActiveIpv6Route(this)

        // Start core DNS server & establish DNS-only TUN interface
        NativeBridge.startLocalListener(profile, port, hasV6)
        establishTun(hasV6)
        if (networkCallback == null) {
            networkCallback = ServiceHelper.registerNetworkCallback(this)
        }

        val label = if (profile.isBlank()) "Hosts / Adblock" else profile
        val notif = ServiceHelper.buildNotification(
            this,
            "NetShift VPN Active · $label",
            "Intercepting DNS (10.53.53.1) · Loopback 127.0.0.1:$port",
            Intent(this, NetShiftVpnService::class.java)
        )
        startForeground(ServiceHelper.NOTIF_ID, notif)
        ServiceHelper.requestTileRefresh(this)
        return START_NOT_STICKY
    }

    private fun establishTun(hasIpv6: Boolean) {
        NativeBridge.detachTunFd()
        try {
            tunPfd?.close()
        } catch (_: Throwable) {
        }
        tunPfd = null

        val builder = Builder()
            .setSession("NetShift DNS")
            .setMtu(1500)
            .addAddress("10.53.53.2", 32)
            .addDnsServer("10.53.53.1")
            .addRoute("10.53.53.1", 32)

        if (hasIpv6) {
            try {
                builder
                    .addAddress("fd53:53::2", 128)
                    .addDnsServer("fd53:53::1")
                    .addRoute("fd53:53::1", 128)
            } catch (_: Throwable) {
            }
        }

        // Exempt NetShift itself + user-selected Per-App Bypass apps to prevent any routing loop
        try {
            builder.addDisallowedApplication(packageName)
        } catch (_: Throwable) {
        }
        for (pkg in EnginePreferences.getBypassApps(this)) {
            try {
                builder.addDisallowedApplication(pkg)
            } catch (_: Throwable) {
            }
        }

        val pfd = builder.establish() ?: return
        tunPfd = pfd
        NativeBridge.attachTunFd(pfd.fd)
    }

    fun forceStopNow() {
        activeInstance = null
        ServiceHelper.unregisterNetworkCallback(this, networkCallback)
        networkCallback = null
        // 1. Detach & close Rust's duped TUN FD synchronously first
        NativeBridge.stopEngine()
        // 2. Close Android's original ParcelFileDescriptor so kernel tears down tun0 immediately
        try {
            tunPfd?.close()
        } catch (_: Throwable) {
        }
        tunPfd = null
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
        ServiceHelper.requestTileRefresh(this)
    }

    override fun onRevoke() {
        forceStopNow()
        super.onRevoke()
    }

    override fun onDestroy() {
        forceStopNow()
        super.onDestroy()
    }
}