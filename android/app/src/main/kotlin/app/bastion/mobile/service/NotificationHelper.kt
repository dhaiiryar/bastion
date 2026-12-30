package app.bastion.mobile.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import app.bastion.mobile.R
import app.bastion.mobile.core.ManagedBlock
import app.bastion.mobile.core.PermissionHealthInspector
import app.bastion.mobile.core.ServiceNotificationCopy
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
            NotificationChannel(CHANNEL_ENFORCEMENT, "Bastion status", NotificationManager.IMPORTANCE_LOW).apply {
                description = "Shows while Bastion is blocking on this phone."
            },
        )
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL_REMINDERS, "Block reminders", NotificationManager.IMPORTANCE_DEFAULT).apply {
                description = "Reminds you before a block starts and when a break starts or ends."
            },
        )
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL_ALLOWANCES, "Time limit warnings", NotificationManager.IMPORTANCE_DEFAULT).apply {
                description = "Warns you when a block's time limit is almost up."
            },
        )
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL_ALERTS, "Block alerts", NotificationManager.IMPORTANCE_HIGH).apply {
                description = "Tells you when blocking stops and needs your attention."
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

    fun buildServiceNotification(
        context: Context,
        title: String = ServiceNotificationCopy.TITLE,
        text: String = ServiceNotificationCopy.statusLine(0, 0),
    ): Notification {
        ensureChannels(context)
        return Notification.Builder(context, CHANNEL_ENFORCEMENT)
            .setContentTitle(title)
            .setContentText(text)
            .setSmallIcon(R.drawable.ic_stat_bastion)
            .setContentIntent(mainActivityPendingIntent(context))
            .setOngoing(true)
            .build()
    }

    fun updateServiceNotification(context: Context, notifId: Int, blocks: List<ManagedBlock>) {
        val (title, text) = ServiceNotificationCopy.forBlocks(blocks)
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        manager.notify(notifId, buildServiceNotification(context, title, text))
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
