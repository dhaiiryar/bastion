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
import app.bastion.mobile.BastionApplication
import app.bastion.mobile.core.PermissionHealthInspector
import app.bastion.mobile.core.ProtectionRoute
import app.bastion.mobile.core.ProtectionRoutingPolicy
import app.bastion.mobile.ui.MainActivity
import kotlinx.coroutines.runBlocking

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
        appGuardRunning: Boolean = false,
    ): TileTransition? {
        if (transition == null) return null
        if ((vpnRunning || appGuardRunning) == transition.targetRunning) return null
        if (lastError != null && lastError != transition.errorBaseline) return null
        if (nowElapsedMs >= transition.deadlineElapsedMs) return null
        return transition
    }

    fun resolveDisplay(
        vpnRunning: Boolean,
        transition: TileTransition?,
        appGuardRunning: Boolean = false,
    ): TileDisplayState = when {
        transition?.targetRunning == true -> TileDisplayState(active = false, subtitle = "Starting...")
        transition?.targetRunning == false -> TileDisplayState(active = true, subtitle = "Stopping...")
        vpnRunning || appGuardRunning -> TileDisplayState(active = true, subtitle = "Guarding")
        else -> TileDisplayState(active = false, subtitle = "Stopped")
    }
}

/** Quick Settings tile toggling Bastion's local VPN or app-only guard cleanly. */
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
        val vpnRunning = BastionVpnState.running.get()
        val guardRunning = BastionEnforcementService.running.get()
        val activeTransition = TileStateLogic.reconcileTransition(
            transition = pendingTransition,
            vpnRunning = vpnRunning,
            lastError = BastionVpnState.lastError.get(),
            nowElapsedMs = now,
            appGuardRunning = guardRunning,
        )
        pendingTransition = activeTransition
        // Ignore duplicate taps while a start/stop transition is already in flight so a second
        // start intent cannot tear down the tunnel mid-establishment.
        if (activeTransition != null) {
            syncTile()
            return
        }

        if (vpnRunning) {
            pendingTransition = TileTransition(
                targetRunning = false,
                errorBaseline = BastionVpnState.lastError.get(),
                deadlineElapsedMs = now + TileStateLogic.TRANSITION_TIMEOUT_MS,
            )
            startService(Intent(this, BastionVpnService::class.java).apply { action = BastionVpnService.ACTION_STOP })
            schedulePoll()
        } else if (guardRunning) {
            pendingTransition = TileTransition(
                targetRunning = false,
                errorBaseline = BastionVpnState.lastError.get(),
                deadlineElapsedMs = now + TileStateLogic.TRANSITION_TIMEOUT_MS,
            )
            stopAppGuardFromTile()
            schedulePoll()
        } else {
            pendingTransition = TileTransition(
                targetRunning = true,
                errorBaseline = BastionVpnState.lastError.get(),
                deadlineElapsedMs = now + TileStateLogic.TRANSITION_TIMEOUT_MS,
            )
            routeStartFromTile()
            schedulePoll()
        }
        syncTile()
    }

    private fun routeStartFromTile() {
        val transition = pendingTransition ?: return
        Thread {
            val app = applicationContext as BastionApplication
            val bundle = try {
                runBlocking { app.repository.loadRuntimeBundle() }
            } catch (_: Throwable) {
                null
            }
            mainHandler.post {
                if (pendingTransition !== transition) return@post
                if (bundle == null) {
                    pendingTransition = null
                    syncTile()
                    return@post
                }
                when (ProtectionRoutingPolicy.routeFor(bundle.hasWebRules, bundle.hasAppRules)) {
                    ProtectionRoute.VPN -> {
                        if (PermissionHealthInspector.isOtherVpnActive(this, false)) {
                            // Opening the dashboard shows the conflict warning; the user must explicitly choose to switch.
                            pendingTransition = null
                            openMainActivity(promptVpn = false)
                        } else if (!PermissionHealthInspector.hasVpnConsent(this)) {
                            pendingTransition = null
                            openMainActivity(promptVpn = true)
                        } else {
                            try {
                                startForegroundService(
                                    Intent(this, BastionVpnService::class.java).apply {
                                        action = BastionVpnService.ACTION_START
                                    },
                                )
                            } catch (_: Throwable) {
                                pendingTransition = null
                            }
                        }
                        syncTile()
                    }
                    ProtectionRoute.APP_GUARD -> {
                        Thread {
                            try {
                                runBlocking {
                                    app.repository.updatePreferences {
                                        it.copy(vpnDesiredEnabled = false, appBlockingDesiredEnabled = true)
                                    }
                                }
                            } catch (_: Throwable) {
                            }
                            mainHandler.post {
                                if (pendingTransition === transition) {
                                    try {
                                        startForegroundService(
                                            Intent(this, BastionEnforcementService::class.java).apply {
                                                action = BastionEnforcementService.ACTION_START
                                            },
                                        )
                                    } catch (_: Throwable) {
                                        pendingTransition = null
                                    }
                                    syncTile()
                                }
                            }
                        }.start()
                    }
                    ProtectionRoute.NONE -> {
                        pendingTransition = null
                        openMainActivity(promptVpn = false)
                        syncTile()
                    }
                }
            }
        }.start()
    }

    private fun stopAppGuardFromTile() {
        val app = applicationContext as BastionApplication
        Thread {
            try {
                runBlocking {
                    app.repository.updatePreferences { it.copy(appBlockingDesiredEnabled = false) }
                }
            } catch (_: Throwable) {
            }
            mainHandler.post {
                try {
                    startService(
                        Intent(this, BastionEnforcementService::class.java).apply {
                            action = BastionEnforcementService.ACTION_STOP
                        },
                    )
                } catch (_: Throwable) {
                }
                syncTile()
            }
        }.start()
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
        val vpnRunning = BastionVpnState.running.get()
        val guardRunning = BastionEnforcementService.running.get()
        pendingTransition = TileStateLogic.reconcileTransition(
            transition = pendingTransition,
            vpnRunning = vpnRunning,
            lastError = BastionVpnState.lastError.get(),
            nowElapsedMs = SystemClock.elapsedRealtime(),
            appGuardRunning = guardRunning,
        )
        val display = TileStateLogic.resolveDisplay(
            vpnRunning = vpnRunning,
            transition = pendingTransition,
            appGuardRunning = guardRunning,
        )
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
