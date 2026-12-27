package app.bastion.mobile.service

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import app.bastion.mobile.core.PermissionHealthInspector
import app.bastion.mobile.ui.MainActivity

/** Quick Settings tile toggling Bastion's local VPN enforcement cleanly. */
class BastionTileService : TileService() {
    companion object {
        fun requestUpdate(context: Context) {
            try {
                requestListeningState(context, ComponentName(context, BastionTileService::class.java))
            } catch (_: Throwable) {
            }
        }
    }

    override fun onStartListening() {
        super.onStartListening()
        syncTile()
    }

    override fun onClick() {
        super.onClick()
        if (BastionVpnState.running.get()) {
            startService(Intent(this, BastionVpnService::class.java).apply { action = BastionVpnService.ACTION_STOP })
        } else if (PermissionHealthInspector.isOtherVpnActive(this, false)) {
            // Opening the dashboard shows the conflict warning; the user must explicitly choose to switch.
            openMainActivity(promptVpn = false)
        } else if (!PermissionHealthInspector.hasVpnConsent(this)) {
            openMainActivity(promptVpn = true)
        } else {
            startForegroundService(
                Intent(this, BastionVpnService::class.java).apply { action = BastionVpnService.ACTION_START },
            )
        }
        syncTile()
    }

    private fun openMainActivity(promptVpn: Boolean) {
        val launch = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
            if (promptVpn) putExtra(MainActivity.EXTRA_PROMPT_VPN, true)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startActivityAndCollapse(
                android.app.PendingIntent.getActivity(
                    this,
                    9,
                    launch,
                    android.app.PendingIntent.FLAG_UPDATE_CURRENT or android.app.PendingIntent.FLAG_IMMUTABLE,
                ),
            )
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(launch)
        }
    }

    private fun syncTile() {
        val tile = qsTile ?: return
        val running = BastionVpnState.running.get()
        tile.state = if (running) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = "Bastion"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = if (running) "Guarding" else "Stopped"
        }
        tile.updateTile()
    }
}
