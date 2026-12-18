package dev.netforge.netshift

import android.content.Context
import android.content.SharedPreferences

object EnginePreferences {
    private const val PREF_NAME = "netshift_android_prefs"
    private const val KEY_USE_VPN = "use_vpn_service"
    private const val KEY_PORT = "local_dns_port"
    private const val KEY_AUTOSTART = "auto_start_boot"
    private const val KEY_SELECTED_PROFILE = "selected_profile"
    private const val KEY_BYPASS_APPS = "bypass_apps"

    private fun prefs(ctx: Context): SharedPreferences =
        ctx.applicationContext.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)

    fun isUseVpnService(ctx: Context): Boolean = prefs(ctx).getBoolean(KEY_USE_VPN, true)
    fun setUseVpnService(ctx: Context, v: Boolean) {
        prefs(ctx).edit().putBoolean(KEY_USE_VPN, v).apply()
    }

    fun getLocalPort(ctx: Context): Int = prefs(ctx).getInt(KEY_PORT, 1053).coerceIn(1024, 65535)
    fun setLocalPort(ctx: Context, port: Int) {
        prefs(ctx).edit().putInt(KEY_PORT, port.coerceIn(1024, 65535)).apply()
    }

    fun isAutoStartOnBoot(ctx: Context): Boolean = prefs(ctx).getBoolean(KEY_AUTOSTART, false)
    fun setAutoStartOnBoot(ctx: Context, v: Boolean) {
        prefs(ctx).edit().putBoolean(KEY_AUTOSTART, v).apply()
    }

    fun getSelectedProfile(ctx: Context): String =
        prefs(ctx).getString(KEY_SELECTED_PROFILE, "") ?: ""

    fun setSelectedProfile(ctx: Context, name: String) {
        prefs(ctx).edit().putString(KEY_SELECTED_PROFILE, name).apply()
    }

    fun getBypassApps(ctx: Context): Set<String> =
        prefs(ctx).getStringSet(KEY_BYPASS_APPS, emptySet())?.toSet() ?: emptySet()

    fun setBypassApps(ctx: Context, pkgs: Set<String>) {
        prefs(ctx).edit().putStringSet(KEY_BYPASS_APPS, pkgs).apply()
    }
}