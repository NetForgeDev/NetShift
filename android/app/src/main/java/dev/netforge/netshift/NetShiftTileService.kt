package dev.netforge.netshift

import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import org.json.JSONObject

class NetShiftTileService : TileService() {
    override fun onStartListening() {
        super.onStartListening()
        syncTileState()
    }

    override fun onClick() {
        super.onClick()
        NativeBridge.init(filesDir.absolutePath)
        val running = JSONObject(NativeBridge.getStatusJson()).optBoolean("running", false)
        if (running) {
            ServiceHelper.stopAll(this)
        } else {
            val useVpn = EnginePreferences.isUseVpnService(this)
            if (useVpn && VpnService.prepare(this) != null) {
                val open = Intent(this, MainActivity::class.java).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    val pi = PendingIntent.getActivity(
                        this,
                        10,
                        open,
                        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
                    )
                    startActivityAndCollapse(pi)
                } else {
                    @Suppress("DEPRECATION")
                    startActivityAndCollapse(open)
                }
                return
            }
            ServiceHelper.startSelectedMode(this, EnginePreferences.getSelectedProfile(this))
        }
        syncTileState()
    }

    private fun syncTileState() {
        val tile = qsTile ?: return
        NativeBridge.init(filesDir.absolutePath)
        val status = JSONObject(NativeBridge.getStatusJson())
        val running = status.optBoolean("running", false)
        val prof = status.optString("active_profile", "")
        tile.state = if (running) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.subtitle = if (running) {
            if (prof.isNotEmpty()) prof else "Active"
        } else {
            "Off"
        }
        tile.updateTile()
    }
}