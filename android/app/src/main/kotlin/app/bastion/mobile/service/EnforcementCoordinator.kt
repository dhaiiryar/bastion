package app.bastion.mobile.service

import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.PowerManager
import app.bastion.mobile.BastionApplication
import app.bastion.mobile.core.PermissionHealthInspector
import app.bastion.mobile.core.SafeRecovery
import app.bastion.mobile.core.formatDurationShort
import app.bastion.mobile.ui.BlockedAppActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import uniffi.bastion_mobile_ffi.inspectAndroidAppPolicy
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/** Shared foreground app monitoring, allowance accounting, and Pomodoro transition coordinator. */
object EnforcementCoordinator {
    private val running = AtomicBoolean(false)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var loopJob: Job? = null
    private var screenReceiverRegistered = false
    private val screenInteractive = AtomicBoolean(true)
    private val currentForegroundPkg = AtomicReference<String?>(null)
    private val lastTickMs = AtomicLong(0L)
    private val lastBlockLaunchMs = AtomicLong(0L)
    private val lastBreakPhases = mutableMapOf<String, String>()
    private var lastAnchorPersistSecs = 0L

    private val screenReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            when (intent?.action) {
                Intent.ACTION_SCREEN_OFF -> screenInteractive.set(false)
                Intent.ACTION_SCREEN_ON -> screenInteractive.set(true)
            }
        }
    }

    fun ensureStarted(context: Context) {
        val app = context.applicationContext as BastionApplication
        if (!screenReceiverRegistered) {
            val pm = app.getSystemService(PowerManager::class.java)
            screenInteractive.set(pm?.isInteractive ?: true)
            val filter = IntentFilter().apply {
                addAction(Intent.ACTION_SCREEN_OFF)
                addAction(Intent.ACTION_SCREEN_ON)
            }
            app.registerReceiver(screenReceiver, filter)
            screenReceiverRegistered = true
        }
        if (!running.compareAndSet(false, true)) return

        lastTickMs.set(System.currentTimeMillis())
        loopJob = scope.launch {
            while (isActive && running.get()) {
                try {
                    if (screenInteractive.get()) {
                        tick(app)
                    }
                } catch (_: Throwable) {
                }
                delay(1000L)
            }
        }
    }

    fun stop(context: Context) {
        running.set(false)
        loopJob?.cancel()
        loopJob = null
        if (screenReceiverRegistered) {
            try {
                context.applicationContext.unregisterReceiver(screenReceiver)
            } catch (_: Throwable) {
            }
            screenReceiverRegistered = false
        }
    }

    private suspend fun tick(app: BastionApplication) {
        val nowMs = System.currentTimeMillis()
        val prevMs = lastTickMs.getAndSet(nowMs).coerceAtLeast(nowMs - 60_000L)
        val deltaSecs = ((nowMs - prevMs) / 1000L).coerceIn(1L, 60L)

        val bundle = app.repository.loadRuntimeBundle()
        val prefs = app.repository.getPreferences()
        val homePackages = SafeRecovery.resolveHomePackages(app)

        if (bundle.nowEpochSecs - lastAnchorPersistSecs >= 30L) {
            app.repository.persistClockAnchor()
            lastAnchorPersistSecs = bundle.nowEpochSecs
        }

        // Notify on Pomodoro Work <-> Break transitions.
        for (block in bundle.managedBlocks) {
            val phase = block.breakPhase ?: continue
            val prev = lastBreakPhases.put(block.id, phase)
            if (prev != null && prev != phase) {
                val (title, body) = if (phase == "break") {
                    "Break started: ${block.name}" to "Rules are paused during your break."
                } else {
                    "Focus resumed: ${block.name}" to "Break ended; blocking is active again."
                }
                NotificationHelper.postReminder(app, block.id.hashCode(), title, body)
                BastionVpnService.requestPolicyRefresh(app)
            }
        }

        if (!PermissionHealthInspector.hasUsageStatsAccess(app)) return

        val fgPkg = queryForegroundPackage(app, prevMs - 5000L, nowMs) ?: currentForegroundPkg.get()
        if (!fgPkg.isNullOrBlank()) {
            currentForegroundPkg.set(fgPkg)
            app.repository.recordForegroundUsage(fgPkg, deltaSecs)

            // Refresh warnings after incrementing usage.
            val updatedBundle = app.repository.loadRuntimeBundle()
            for (block in updatedBundle.managedBlocks) {
                if (block.block.settings.appRules.none { it == "android:$fgPkg" }) continue
                val due = app.repository.claimDueAllowanceWarnings(block, prefs)
                for (threshold in due) {
                    NotificationHelper.postAllowanceWarning(
                        app,
                        (block.id + threshold).hashCode(),
                        "Allowance running low: ${block.name}",
                        "${formatDurationShort(threshold)} remaining before blocking engages.",
                    )
                }
            }

            if (updatedBundle.allowanceRemainingIds != bundle.allowanceRemainingIds ||
                updatedBundle.onBreakIds != bundle.onBreakIds
            ) {
                BastionVpnService.requestPolicyRefresh(app)
            }

            if (!SafeRecovery.isExemptPackage(fgPkg, homePackages)) {
                val match = inspectAndroidAppPolicy(
                    blocksJson = updatedBundle.blocksJson,
                    packageName = fgPkg,
                    allowanceRemainingIds = updatedBundle.allowanceRemainingIds,
                    onBreakIds = updatedBundle.onBreakIds,
                    nowEpochSecs = updatedBundle.nowEpochSecs,
                    tzId = updatedBundle.tzId,
                )
                if (match.blocked && nowMs - lastBlockLaunchMs.get() >= 1200L) {
                    lastBlockLaunchMs.set(nowMs)
                    val appLabel = try {
                        val ai = app.packageManager.getApplicationInfo(fgPkg, 0)
                        app.packageManager.getApplicationLabel(ai).toString()
                    } catch (_: Throwable) {
                        fgPkg
                    }
                    val blockIntent = Intent(app, BlockedAppActivity::class.java).apply {
                        flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP
                        putExtra(BlockedAppActivity.EXTRA_PACKAGE_NAME, fgPkg)
                        putExtra(BlockedAppActivity.EXTRA_APP_LABEL, appLabel)
                        putStringArrayListExtra(
                            BlockedAppActivity.EXTRA_BLOCK_NAMES,
                            ArrayList(match.matchedBlockNames),
                        )
                    }
                    app.startActivity(blockIntent)
                }
            }
        }
    }

    private fun queryForegroundPackage(context: Context, startMs: Long, endMs: Long): String? {
        val usm = context.getSystemService(UsageStatsManager::class.java) ?: return null
        val events = usm.queryEvents(startMs.coerceAtLeast(0L), endMs)
        val event = UsageEvents.Event()
        var latestPkg: String? = null
        var latestTime = 0L
        while (events.hasNextEvent()) {
            events.getNextEvent(event)
            if (event.eventType == UsageEvents.Event.ACTIVITY_RESUMED && event.timeStamp >= latestTime) {
                latestTime = event.timeStamp
                latestPkg = event.packageName
            }
        }
        return latestPkg
    }
}
