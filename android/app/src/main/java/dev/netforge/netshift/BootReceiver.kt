package dev.netforge.netshift

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != Intent.ACTION_BOOT_COMPLETED) return
        if (!EnginePreferences.isAutoStartOnBoot(context)) return
        val useVpn = EnginePreferences.isUseVpnService(context)
        if (useVpn && VpnService.prepare(context) != null) return
        ServiceHelper.startSelectedMode(context, EnginePreferences.getSelectedProfile(context))
    }
}