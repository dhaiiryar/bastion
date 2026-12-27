package app.bastion.mobile.service

import android.app.AlarmManager
import android.app.ForegroundServiceStartNotAllowedException
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build
import app.bastion.mobile.BastionApplication
import app.bastion.mobile.core.PermissionHealthInspector
import kotlinx.coroutines.runBlocking

/**
 * Reschedules block-start alarms and restarts `specialUse` enforcement safely after reboot,
 * package upgrade, clock/timezone changes, or exact-alarm permission changes.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val intentAction = intent.action ?: return
        val interesting = setOf(
            Intent.ACTION_BOOT_COMPLETED,
            Intent.ACTION_MY_PACKAGE_REPLACED,
            Intent.ACTION_TIME_CHANGED,
            Intent.ACTION_TIMEZONE_CHANGED,
            AlarmManager.ACTION_SCHEDULE_EXACT_ALARM_PERMISSION_STATE_CHANGED,
        )
        if (intentAction !in interesting) return

        val app = context.applicationContext as BastionApplication
        val pending = goAsync()
        Thread {
            try {
                runBlocking {
                    app.awaitClockGuard().effectiveNowSecs()
                    app.repository.persistClockAnchor()
                    app.repository.rescheduleReminders()
                    val prefs = app.repository.getPreferences()
                    if (intentAction == Intent.ACTION_BOOT_COMPLETED || intentAction == Intent.ACTION_MY_PACKAGE_REPLACED) {
                        if (
                            prefs.vpnDesiredEnabled &&
                            PermissionHealthInspector.hasVpnConsent(app) &&
                            !PermissionHealthInspector.isOtherVpnActive(app, false)
                        ) {
                            safeStartForeground(
                                app,
                                Intent(app, BastionVpnService::class.java).apply { action = BastionVpnService.ACTION_START },
                            )
                        } else if (prefs.appBlockingDesiredEnabled) {
                            safeStartForeground(
                                app,
                                Intent(app, BastionEnforcementService::class.java).apply {
                                    action = BastionEnforcementService.ACTION_START
                                },
                            )
                        }
                    }
                }
            } catch (_: Throwable) {
            } finally {
                pending.finish()
            }
        }.start()
    }

    private fun safeStartForeground(context: Context, intent: Intent) {
        try {
            context.startForegroundService(intent)
        } catch (e: Throwable) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && e is ForegroundServiceStartNotAllowedException) {
                NotificationHelper.postAlert(
                    context,
                    NotificationHelper.NOTIF_ID_BOOT_FALLBACK,
                    "Open Bastion to resume protection",
                    "Android paused background start after reboot. Tap to resume enforcement.",
                )
            }
        }
    }
}
