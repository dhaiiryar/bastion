package app.bastion.mobile.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import app.bastion.mobile.BastionApplication
import app.bastion.mobile.core.ReminderPlanner
import app.bastion.mobile.core.ReminderScheduler
import kotlinx.coroutines.runBlocking

/** Dispatches deduplicated block-start reminders and chains the next alarm. */
class ReminderReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != ReminderScheduler.ACTION_BLOCK_REMINDER) return
        val blockId = intent.getStringExtra(ReminderScheduler.EXTRA_BLOCK_ID) ?: return
        val blockName = intent.getStringExtra(ReminderScheduler.EXTRA_BLOCK_NAME) ?: "Block"
        val startEpochSecs = intent.getLongExtra(ReminderScheduler.EXTRA_START_EPOCH_SECS, 0L)
        if (startEpochSecs <= 0L) return

        val app = context.applicationContext as BastionApplication
        val pending = goAsync()
        Thread {
            try {
                runBlocking {
                    val now = app.clockGuard.effectiveNowSecs()
                    if (now < startEpochSecs && app.repository.tryClaimReminderFire(blockId, startEpochSecs)) {
                        val (title, body) = ReminderPlanner.formatReminderCopy(blockName, startEpochSecs, now)
                        NotificationHelper.postReminder(app, (blockId + startEpochSecs).hashCode(), title, body)
                    }
                    app.repository.rescheduleReminders()
                }
            } catch (_: Throwable) {
            } finally {
                pending.finish()
            }
        }.start()
    }
}
