package app.bastion.mobile.service

import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import java.util.concurrent.atomic.AtomicBoolean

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

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            running.set(false)
            EnforcementCoordinator.stopIfIdle(this)
            stopSelf()
            return START_NOT_STICKY
        }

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
        running.set(true)
        EnforcementCoordinator.ensureStarted(this)
        return START_STICKY
    }

    override fun onDestroy() {
        running.set(false)
        EnforcementCoordinator.stopIfIdle(this)
        super.onDestroy()
    }
}
