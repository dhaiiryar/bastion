package app.bastion.mobile.service

import android.annotation.SuppressLint
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import app.bastion.mobile.core.PermissionHealthInspector
import app.bastion.mobile.ui.MainActivity

internal data class TileDisplayState(
    val active: Boolean,
    val subtitle: String,
)

internal data class TileTransition(
    val targetRunning: Boolean,
    val errorBaseline: String?,
    val deadlineElapsedMs: Long,
)

internal object TileStateLogic {
    const val TRANSITION_TIMEOUT_MS = 5_000L

    fun reconcileTransition(
        transition: TileTransition?,
        vpnRunning: Boolean,
        lastError: String?,
        nowElapsedMs: Long,
    ): TileTransition? {
        if (transition == null) return null
        if (vpnRunning == transition.targetRunning) return null
        if (lastError != null && lastError != transition.errorBaseline) return null
        if (nowElapsedMs >= transition.deadlineElapsedMs) return null
        return transition
    }

    fun resolveDisplay(
        vpnRunning: Boolean,
        transition: TileTransition?,
    ): TileDisplayState = when {
        transition?.targetRunning == true -> TileDisplayState(active = false, subtitle = "Starting...")
        transition?.targetRunning == false -> TileDisplayState(active = true, subtitle = "Stopping...")
        vpnRunning -> TileDisplayState(active = true, subtitle = "Guarding")
        else -> TileDisplayState(active = false, subtitle = "Stopped")
    }
}

/** Quick Settings tile toggling Bastion's local VPN enforcement cleanly. */
class BastionTileService : TileService() {
    companion object {
        private const val POLL_INTERVAL_MS = 150L
        private val mainHandler = Handler(Looper.getMainLooper())

        @Volatile
        private var listeningInstance: BastionTileService? = null
        private var pendingTransition: TileTransition? = null

        fun requestUpdate(context: Context) {
            mainHandler.post {
                listeningInstance?.syncTile()
            }
            try {
                requestListeningState(context, ComponentName(context, BastionTileService::class.java))
            } catch (_: Throwable) {
            }
        }
    }

    private var listening = false
    private val pollRunnable = object : Runnable {
        override fun run() {
            if (!listening) return
            syncTile()
            if (pendingTransition != null) {
                mainHandler.postDelayed(this, POLL_INTERVAL_MS)
            }
        }
    }

    override fun onStartListening() {
        super.onStartListening()
        listening = true
        listeningInstance = this
        syncTile()
        if (pendingTransition != null) {
            schedulePoll()
        }
    }

    override fun onStopListening() {
        listening = false
        mainHandler.removeCallbacks(pollRunnable)
        if (listeningInstance === this) {
            listeningInstance = null
        }
        super.onStopListening()
    }

    override fun onDestroy() {
        listening = false
        mainHandler.removeCallbacks(pollRunnable)
        if (listeningInstance === this) {
            listeningInstance = null
        }
        super.onDestroy()
    }

    override fun onClick() {
        super.onClick()
        val now = SystemClock.elapsedRealtime()
        val running = BastionVpnState.running.get()
        val activeTransition = TileStateLogic.reconcileTransition(
            transition = pendingTransition,
            vpnRunning = running,
            lastError = BastionVpnState.lastError.get(),
            nowElapsedMs = now,
        )
        pendingTransition = activeTransition
        // Ignore duplicate taps while a start/stop transition is already in flight so a second
        // start intent cannot tear down the tunnel mid-establishment.
        if (activeTransition != null) {
            syncTile()
            return
        }

        if (running) {
            pendingTransition = TileTransition(
                targetRunning = false,
                errorBaseline = BastionVpnState.lastError.get(),
                deadlineElapsedMs = now + TileStateLogic.TRANSITION_TIMEOUT_MS,
            )
            startService(Intent(this, BastionVpnService::class.java).apply { action = BastionVpnService.ACTION_STOP })
            schedulePoll()
        } else if (PermissionHealthInspector.isOtherVpnActive(this, false)) {
            // Opening the dashboard shows the conflict warning; the user must explicitly choose to switch.
            openMainActivity(promptVpn = false)
        } else if (!PermissionHealthInspector.hasVpnConsent(this)) {
            openMainActivity(promptVpn = true)
        } else {
            pendingTransition = TileTransition(
                targetRunning = true,
                errorBaseline = BastionVpnState.lastError.get(),
                deadlineElapsedMs = now + TileStateLogic.TRANSITION_TIMEOUT_MS,
            )
            startForegroundService(
                Intent(this, BastionVpnService::class.java).apply { action = BastionVpnService.ACTION_START },
            )
            schedulePoll()
        }
        syncTile()
    }

    private fun schedulePoll() {
        mainHandler.removeCallbacks(pollRunnable)
        if (listening) {
            mainHandler.postDelayed(pollRunnable, POLL_INTERVAL_MS)
        }
    }

    // API 34+ must use the PendingIntent overload; the deprecated Intent overload only runs on
    // API < 34 where it is still the supported form.
    @SuppressLint("StartActivityAndCollapseDeprecated")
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
        pendingTransition = TileStateLogic.reconcileTransition(
            transition = pendingTransition,
            vpnRunning = running,
            lastError = BastionVpnState.lastError.get(),
            nowElapsedMs = SystemClock.elapsedRealtime(),
        )
        val display = TileStateLogic.resolveDisplay(vpnRunning = running, transition = pendingTransition)
        tile.state = if (display.active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = "Bastion"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = display.subtitle
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            tile.stateDescription = display.subtitle
        }
        tile.updateTile()
    }
}
