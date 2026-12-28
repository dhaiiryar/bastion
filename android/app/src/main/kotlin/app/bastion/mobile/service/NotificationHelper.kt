package app.bastion.mobile.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import app.bastion.mobile.R
import app.bastion.mobile.core.PermissionHealthInspector
import app.bastion.mobile.ui.MainActivity

object NotificationHelper {
    const val CHANNEL_ENFORCEMENT = "bastion_enforcement"
    const val CHANNEL_REMINDERS = "bastion_reminders"
    const val CHANNEL_ALLOWANCES = "bastion_allowances"
    const val CHANNEL_ALERTS = "bastion_alerts"

    const val NOTIF_ID_VPN = 1001
    const val NOTIF_ID_ENFORCEMENT = 1002
    const val NOTIF_ID_REVOKED = 1003
    const val NOTIF_ID_BOOT_FALLBACK = 1004

    fun ensureChannels(context: Context) {
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL_ENFORCEMENT, "Enforcement service", NotificationManager.IMPORTANCE_LOW).apply {
                description = "Persistent status while Bastion enforces active blocks."
            },
        )
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL_REMINDERS, "Block reminders", NotificationManager.IMPORTANCE_DEFAULT).apply {
                description = "Alerts before scheduled blocks start and when Pomodoro phases switch."
            },
        )
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL_ALLOWANCES, "Allowance warnings", NotificationManager.IMPORTANCE_DEFAULT).apply {
                description = "Warnings when a block's remaining time allowance runs low."
            },
        )
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL_ALERTS, "Protection alerts", NotificationManager.IMPORTANCE_HIGH).apply {
                description = "Notices when VPN consent is revoked or background restart needs attention."
            },
        )
    }

    fun mainActivityPendingIntent(context: Context): PendingIntent {
        val intent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP
        }
        return PendingIntent.getActivity(
            context,
            0,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
    }

    fun buildServiceNotification(context: Context, title: String, text: String): Notification {
        ensureChannels(context)
        return Notification.Builder(context, CHANNEL_ENFORCEMENT)
            .setContentTitle(title)
            .setContentText(text)
            .setSmallIcon(R.drawable.ic_stat_bastion)
            .setContentIntent(mainActivityPendingIntent(context))
            .setOngoing(true)
            .build()
    }

    fun postReminder(context: Context, notifId: Int, title: String, body: String) {
        postSimple(context, CHANNEL_REMINDERS, notifId, title, body)
    }

    fun postAllowanceWarning(context: Context, notifId: Int, title: String, body: String) {
        postSimple(context, CHANNEL_ALLOWANCES, notifId, title, body)
    }

    fun postAlert(context: Context, notifId: Int, title: String, body: String) {
        postSimple(context, CHANNEL_ALERTS, notifId, title, body)
    }

    fun cancelAlert(context: Context, notifId: Int) {
        context.getSystemService(NotificationManager::class.java)?.cancel(notifId)
    }

    fun postBlockedAppAlert(
        context: Context,
        notifId: Int,
        title: String,
        body: String,
        tapIntent: PendingIntent,
    ) {
        if (!PermissionHealthInspector.hasNotificationsPermission(context)) return
        ensureChannels(context)
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        val notif = Notification.Builder(context, CHANNEL_ALERTS)
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(Notification.BigTextStyle().bigText(body))
            .setSmallIcon(R.drawable.ic_stat_bastion)
            .setContentIntent(tapIntent)
            .setAutoCancel(true)
            .setOnlyAlertOnce(true)
            .build()
        manager.notify(notifId, notif)
    }

    private fun postSimple(context: Context, channelId: String, notifId: Int, title: String, body: String) {
        if (!PermissionHealthInspector.hasNotificationsPermission(context)) return
        ensureChannels(context)
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        val notif = Notification.Builder(context, channelId)
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(Notification.BigTextStyle().bigText(body))
            .setSmallIcon(R.drawable.ic_stat_bastion)
            .setContentIntent(mainActivityPendingIntent(context))
            .setAutoCancel(true)
            .build()
        manager.notify(notifId, notif)
    }
}
