package app.bastion.mobile.core

import android.app.AlarmManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import app.bastion.mobile.service.ReminderReceiver
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import uniffi.bastion_mobile_ffi.scheduleNextStartWithin
import java.util.TimeZone

/** Pure reminder scheduling plan computed from `bastion-core` schedules. */
data class ScheduledReminder(
    val blockId: String,
    val blockName: String,
    val startEpochSecs: Long,
    val fireAtEpochSecs: Long,
    val leadMinutes: Int,
)

/** Computes the next reminder trigger time using `bastion-core::Schedule::next_start_within`. */
object ReminderPlanner {
    private const val ONE_WEEK_SECS = 7L * 86_400L

    fun nextReminder(
        blocks: List<ManagedBlock>,
        enabled: Boolean,
        leadMinutes: Int,
        nowEpochSecs: Long,
        tzId: String,
        firedKeys: Set<Pair<String, Long>> = emptySet(),
        nextStartFn: (scheduleJson: String, nowSecs: Long, tz: String, leadSecs: ULong) -> Long? =
            { json, now, tz, lead -> scheduleNextStartWithin(json, now, tz, lead) },
    ): ScheduledReminder? {
        if (!enabled || leadMinutes !in ReminderBounds.MIN_LEAD_MINUTES..ReminderBounds.MAX_LEAD_MINUTES) {
            return null
        }
        val leadSecs = leadMinutes.toLong() * 60L
        val horizonEnd = nowEpochSecs + ONE_WEEK_SECS
        var earliest: ScheduledReminder? = null
        val json = Json { encodeDefaults = true }
        for (managed in blocks) {
            if (!managed.enabled || managed.block.settings.schedule.kind == "always") continue
            val schedJson = json.encodeToString(managed.block.settings.schedule)
            var scanFrom = nowEpochSecs
            var startSecs: Long? = null
            // Skip occurrences that already fired so alarms never loop every second inside the lead window.
            for (attempt in 0 until 16) {
                val remaining = horizonEnd - scanFrom
                if (remaining <= 0L) break
                val found = try {
                    nextStartFn(schedJson, scanFrom, tzId, remaining.toULong())
                } catch (_: Throwable) {
                    null
                }
                if (found == null || found <= scanFrom) break
                if ((managed.id to found) in firedKeys) {
                    scanFrom = found
                } else {
                    startSecs = found
                    break
                }
            }
            val unfiredStart = startSecs ?: continue
            val fireAt = (unfiredStart - leadSecs).coerceAtLeast(nowEpochSecs + 1L)
            val candidate = ScheduledReminder(
                blockId = managed.id,
                blockName = managed.name,
                startEpochSecs = unfiredStart,
                fireAtEpochSecs = fireAt,
                leadMinutes = leadMinutes,
            )
            if (earliest == null || candidate.fireAtEpochSecs < earliest.fireAtEpochSecs) {
                earliest = candidate
            }
        }
        return earliest
    }

    fun formatReminderCopy(blockName: String, startEpochSecs: Long, nowEpochSecs: Long): Pair<String, String> {
        val remainingSecs = (startEpochSecs - nowEpochSecs).coerceAtLeast(1L)
        val mins = ((remainingSecs + 59L) / 60L).coerceAtLeast(1L)
        val title = "Bastion: $blockName starts in $mins min"
        val body = "Scheduled block is starting soon."
        return title to body
    }
}

/**
 * Schedules block-start reminders via `SCHEDULE_EXACT_ALARM` when permitted,
 * gracefully falling back to inexact `setAndAllowWhileIdle` otherwise.
 * Never requests or uses `USE_EXACT_ALARM`.
 */
object ReminderScheduler {
    const val ACTION_BLOCK_REMINDER = "app.bastion.mobile.ACTION_BLOCK_REMINDER"
    const val EXTRA_BLOCK_ID = "block_id"
    const val EXTRA_BLOCK_NAME = "block_name"
    const val EXTRA_START_EPOCH_SECS = "start_epoch_secs"
    private const val REQUEST_CODE = 4201

    /** Returns true if exact alarm scheduling was used, false if inexact fallback was used. */
    fun scheduleNext(context: Context, reminder: ScheduledReminder?): Boolean {
        val alarmManager = context.getSystemService(AlarmManager::class.java) ?: return false
        cancel(context)
        if (reminder == null) return false

        val intent = Intent(context, ReminderReceiver::class.java).apply {
            action = ACTION_BLOCK_REMINDER
            putExtra(EXTRA_BLOCK_ID, reminder.blockId)
            putExtra(EXTRA_BLOCK_NAME, reminder.blockName)
            putExtra(EXTRA_START_EPOCH_SECS, reminder.startEpochSecs)
        }
        val pi = PendingIntent.getBroadcast(
            context,
            REQUEST_CODE,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val triggerMs = reminder.fireAtEpochSecs * 1000L
        val canExact = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            alarmManager.canScheduleExactAlarms()
        } else {
            true
        }
        return scheduleReminderAlarm(
            canScheduleExact = canExact,
            scheduleExact = { alarmManager.setExactAndAllowWhileIdle(AlarmManager.RTC_WAKEUP, triggerMs, pi) },
            scheduleInexact = { alarmManager.setAndAllowWhileIdle(AlarmManager.RTC_WAKEUP, triggerMs, pi) },
        )
    }

    fun cancel(context: Context) {
        val alarmManager = context.getSystemService(AlarmManager::class.java) ?: return
        val intent = Intent(context, ReminderReceiver::class.java).apply { action = ACTION_BLOCK_REMINDER }
        val pi = PendingIntent.getBroadcast(
            context,
            REQUEST_CODE,
            intent,
            PendingIntent.FLAG_NO_CREATE or PendingIntent.FLAG_IMMUTABLE,
        ) ?: return
        alarmManager.cancel(pi)
        pi.cancel()
    }

    fun defaultTimezoneId(): String = TimeZone.getDefault().id
}

/** Chooses exact scheduling when allowed, falling back to inexact if denied or revoked mid-call. */
internal fun scheduleReminderAlarm(
    canScheduleExact: Boolean,
    scheduleExact: () -> Unit,
    scheduleInexact: () -> Unit,
): Boolean {
    if (canScheduleExact) {
        try {
            scheduleExact()
            return true
        } catch (_: SecurityException) {
            // Permission can be revoked between canScheduleExactAlarms() and setExactAndAllowWhileIdle().
        }
    }
    scheduleInexact()
    return false
}
