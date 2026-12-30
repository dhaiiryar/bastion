package app.bastion.mobile.service

import android.app.AlarmManager
import android.app.ForegroundServiceStartNotAllowedException
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build
import android.provider.Settings
import android.util.Log
import app.bastion.mobile.BastionApplication
import app.bastion.mobile.core.PermissionHealthInspector
import app.bastion.mobile.core.ProtectionRoutingPolicy
import app.bastion.mobile.core.VpnStartTrigger
import app.bastion.mobile.core.VpnStartupPolicy
import kotlinx.coroutines.runBlocking

/**
 * Reschedules block-start alarms and restarts `specialUse` enforcement safely after reboot,
 * package upgrade, clock/timezone changes, or exact-alarm permission changes.
 */
class BootReceiver : BroadcastReceiver() {
    companion object {
        private const val TAG = "BastionBootReceiver"
    }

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
            var vpnDesired: Boolean? = null
            try {
                runBlocking {
                    try {
                        app.awaitClockGuard().effectiveNowSecs()
                        app.repository.persistClockAnchor()
                        app.repository.rescheduleReminders()
                    } catch (t: Throwable) {
                        Log.e(TAG, "Reminder reschedule failed during $intentAction", t)
                    }
                    val bundle = app.repository.loadRuntimeBundle()
                    var prefs = app.repository.getPreferences()
                    if (ProtectionRoutingPolicy.shouldMigrateFromVpnPrefs(prefs.vpnDesiredEnabled, bundle.hasWebRules)) {
                        prefs = app.repository.updatePreferences { current ->
                            if (!ProtectionRoutingPolicy.shouldMigrateFromVpnPrefs(current.vpnDesiredEnabled, bundle.hasWebRules)) {
                                current
                            } else {
                                current.copy(
                                    vpnDesiredEnabled = false,
                                    appBlockingDesiredEnabled = ProtectionRoutingPolicy.appBlockingDesiredAfterWebRuleRemoval(
                                        currentAppBlockingDesired = current.appBlockingDesiredEnabled,
                                        protectionRequested = current.vpnDesiredEnabled,
                                        hasAppRules = bundle.hasAppRules,
                                    ),
                                )
                            }
                        }
                    }
                    vpnDesired = prefs.vpnDesiredEnabled
                    if (intentAction == Intent.ACTION_BOOT_COMPLETED || intentAction == Intent.ACTION_MY_PACKAGE_REPLACED) {
                        val isPackageReplaced = intentAction == Intent.ACTION_MY_PACKAGE_REPLACED
                        val trigger = if (isPackageReplaced) {
                            VpnStartTrigger.PACKAGE_REPLACED
                        } else {
                            VpnStartTrigger.BOOT
                        }
                        val alwaysOnPackage = try {
                            Settings.Secure.getString(
                                app.contentResolver,
                                "always_on_vpn_app",
                            )
                        } catch (_: Throwable) {
                            null
                        }
                        val handledByOsAlwaysOn = VpnStartupPolicy.shouldDeferBootVpnToOsAlwaysOn(
                            isBootCompleted = intentAction == Intent.ACTION_BOOT_COMPLETED,
                            packageName = app.packageName,
                            alwaysOnVpnPackage = alwaysOnPackage,
                            vpnDesiredEnabled = prefs.vpnDesiredEnabled,
                            hasWebRules = bundle.hasWebRules,
                        )
                        val plan = VpnStartupPolicy.evaluateBootStart(
                            vpnDesiredEnabled = prefs.vpnDesiredEnabled,
                            appBlockingDesiredEnabled = prefs.appBlockingDesiredEnabled,
                            hasVpnConsent = PermissionHealthInspector.hasVpnConsent(app),
                            otherVpnActive = if (handledByOsAlwaysOn) {
                                false
                            } else {
                                PermissionHealthInspector.isOtherVpnActive(app, BastionVpnState.running.get())
                            },
                            isPackageReplaced = isPackageReplaced,
                            hasWebRules = bundle.hasWebRules,
                            hasAppRules = bundle.hasAppRules,
                        )
                        Log.i(
                            TAG,
                            "Boot start decision action=$intentAction alwaysOnPkg=$alwaysOnPackage " +
                                "handledByOs=$handledByOsAlwaysOn vpnWanted=${plan.startVpn} " +
                                "vpnDesired=${prefs.vpnDesiredEnabled} webRules=${bundle.hasWebRules}",
                        )
                        if (plan.startVpn) {
                            if (handledByOsAlwaysOn) {
                                Log.i(TAG, "Deferring VPN auto-start on $intentAction to OS Always-on VPN")
                            } else if (BastionVpnService.hasActiveInstance()) {
                                Log.i(TAG, "Skipping VPN auto-start on $intentAction because BastionVpnService is already active")
                            } else {
                                safeStartForeground(
                                    app = app,
                                    intent = Intent(app, BastionVpnService::class.java).apply {
                                        action = BastionVpnService.ACTION_START
                                        putExtra(BastionVpnService.EXTRA_START_TRIGGER, trigger.name)
                                    },
                                    trigger = trigger,
                                    persistVpnFailure = true,
                                )
                            }
                        } else {
                            if (plan.failureMessage != null && plan.alertTitle != null) {
                                Log.w(TAG, "Skipping VPN auto-start on $intentAction: ${plan.logReason}")
                                recordFailureSafely(app, plan.failureMessage)
                                NotificationHelper.postAlert(
                                    app,
                                    NotificationHelper.NOTIF_ID_BOOT_FALLBACK,
                                    plan.alertTitle,
                                    plan.failureMessage,
                                )
                            }
                            if (plan.startAppEnforcement) {
                                safeStartForeground(
                                    app = app,
                                    intent = Intent(app, BastionEnforcementService::class.java).apply {
                                        action = BastionEnforcementService.ACTION_START
                                    },
                                    trigger = trigger,
                                    persistVpnFailure = false,
                                )
                            }
                        }
                    }
                }
            } catch (t: Throwable) {
                Log.e(TAG, "BootReceiver failed for $intentAction", t)
                if (
                    (intentAction == Intent.ACTION_BOOT_COMPLETED || intentAction == Intent.ACTION_MY_PACKAGE_REPLACED) &&
                    vpnDesired != false
                ) {
                    val trigger = if (intentAction == Intent.ACTION_MY_PACKAGE_REPLACED) {
                        VpnStartTrigger.PACKAGE_REPLACED
                    } else {
                        VpnStartTrigger.BOOT
                    }
                    val message = VpnStartupPolicy.formatStartupFailureMessage(trigger, t)
                    runBlocking { recordFailureSafely(app, message) }
                    NotificationHelper.postAlert(
                        app,
                        NotificationHelper.NOTIF_ID_BOOT_FALLBACK,
                        VpnStartupPolicy.startupAlertTitle(trigger),
                        message,
                    )
                }
            } finally {
                pending.finish()
            }
        }.start()
    }

    private suspend fun safeStartForeground(
        app: BastionApplication,
        intent: Intent,
        trigger: VpnStartTrigger,
        persistVpnFailure: Boolean,
    ) {
        try {
            app.startForegroundService(intent)
        } catch (e: Throwable) {
            Log.e(TAG, "Failed to start foreground service ${intent.action} on $trigger", e)
            val message = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && e is ForegroundServiceStartNotAllowedException) {
                val contextLabel = if (trigger == VpnStartTrigger.PACKAGE_REPLACED) "after an app update" else "after your phone restarted"
                "Website blocking did not start $contextLabel because Android paused background apps. Open Bastion and tap Start protection."
            } else {
                VpnStartupPolicy.formatStartupFailureMessage(trigger, e)
            }
            if (persistVpnFailure) {
                recordFailureSafely(app, message)
            }
            NotificationHelper.postAlert(
                app,
                NotificationHelper.NOTIF_ID_BOOT_FALLBACK,
                VpnStartupPolicy.startupAlertTitle(trigger),
                message,
            )
        }
    }

    private suspend fun recordFailureSafely(app: BastionApplication, message: String) {
        try {
            app.repository.recordVpnStartupFailure(message, app.clockGuard.effectiveNowSecs())
        } catch (t: Throwable) {
            Log.e(TAG, "Failed to persist VPN startup failure", t)
        }
    }
}
