package app.bastion.mobile.service

import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import app.bastion.mobile.BastionApplication
import app.bastion.mobile.core.AppEnforcementPolicy
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Fallback `specialUse` foreground service running `UsageStatsManager` app blocking,
 * allowances, and Pomodoro cycles when VPN enforcement is not active.
 */
class BastionEnforcementService : Service() {
    companion object {
        const val ACTION_START = "app.bastion.mobile.START_ENFORCEMENT"
        const val ACTION_STOP = "app.bastion.mobile.STOP_ENFORCEMENT"
        val running = AtomicBoolean(false)
    }

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val startAttemptSeq = AtomicInteger(0)

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val attemptId = startAttemptSeq.incrementAndGet()
        if (intent?.action == ACTION_STOP) {
            running.set(false)
            EnforcementCoordinator.stopIfIdle(this)
            stopSelf(startId)
            return START_NOT_STICKY
        }

        // Enter foreground before any async preference read so Android 12+ never throws
        // ForegroundServiceDidNotStartInTimeException when a start is quickly superseded.
        val notification = NotificationHelper.buildServiceNotification(
            this,
            "Bastion app guard active",
            "Monitoring foreground app rules and allowances locally",
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NotificationHelper.NOTIF_ID_ENFORCEMENT,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(NotificationHelper.NOTIF_ID_ENFORCEMENT, notification)
        }

        val isSystemRestart = intent == null
        if (BastionVpnState.running.get()) {
            running.set(false)
            EnforcementCoordinator.stopIfIdle(this)
            stopSelf(startId)
            return START_NOT_STICKY
        }

        if (isSystemRestart) {
            val app = application as BastionApplication
            serviceScope.launch {
                val desired = try {
                    app.repository.getPreferences().appBlockingDesiredEnabled
                } catch (_: Throwable) {
                    false
                }
                if (startAttemptSeq.get() != attemptId) return@launch
                if (AppEnforcementPolicy.shouldStopServiceOnStart(
                        isSystemRestart = true,
                        appBlockingDesiredEnabled = desired,
                        vpnRunning = BastionVpnState.running.get(),
                    )
                ) {
                    running.set(false)
                    EnforcementCoordinator.stopIfIdle(this@BastionEnforcementService)
                    stopSelf(startId)
                } else {
                    running.set(true)
                    EnforcementCoordinator.ensureStarted(this@BastionEnforcementService)
                }
            }
            return START_STICKY
        }

        running.set(true)
        EnforcementCoordinator.ensureStarted(this)
        return START_STICKY
    }

    override fun onDestroy() {
        running.set(false)
        serviceScope.cancel()
        EnforcementCoordinator.stopIfIdle(this)
        super.onDestroy()
    }
}
