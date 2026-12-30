package app.bastion.mobile.service

import android.app.KeyguardManager
import android.app.PendingIntent
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.PowerManager
import android.os.SystemClock
import app.bastion.mobile.BastionApplication
import app.bastion.mobile.core.BlockedAlertCoordinator
import app.bastion.mobile.core.blockCauseForMatched
import app.bastion.mobile.core.blockCauseWire
import app.bastion.mobile.core.BlockedAppPresenter
import app.bastion.mobile.core.BlockedAppRequest
import app.bastion.mobile.core.PermissionHealthInspector
import app.bastion.mobile.core.SafeRecovery
import app.bastion.mobile.core.ServiceNotificationCopy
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
    private const val FALLBACK_NOTIFICATION_DELAY_MS = 700L

    private val running = AtomicBoolean(false)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var loopJob: Job? = null
    private var screenReceiverRegistered = false
    private val screenInteractive = AtomicBoolean(true)
    private val currentForegroundPkg = AtomicReference<String?>(null)
    private val lastTickElapsedMs = AtomicLong(0L)
    private val lastTickWallMs = AtomicLong(0L)
    private val lastBlockLaunchElapsedMs = AtomicLong(0L)
    private val lastBreakPhases = mutableMapOf<String, String>()
    private val lastActiveBlockIds = AtomicReference<Set<String>?>(null)
    private val lastServiceNotificationKey = AtomicReference<String?>(null)
    private var lastAnchorPersistElapsedMs = 0L

    private val screenReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            when (intent?.action) {
                Intent.ACTION_SCREEN_OFF -> {
                    screenInteractive.set(false)
                    updateForegroundPackage(null)
                    lastTickElapsedMs.set(0L)
                }
                Intent.ACTION_SCREEN_ON, Intent.ACTION_USER_PRESENT -> {
                    screenInteractive.set(true)
                    lastTickElapsedMs.set(SystemClock.elapsedRealtime())
                    lastTickWallMs.set(System.currentTimeMillis())
                }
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
                addAction(Intent.ACTION_USER_PRESENT)
            }
            app.registerReceiver(screenReceiver, filter)
            screenReceiverRegistered = true
        }
        if (!running.compareAndSet(false, true)) return

        lastTickElapsedMs.set(SystemClock.elapsedRealtime())
        lastTickWallMs.set(System.currentTimeMillis())
        loopJob = scope.launch {
            while (isActive && running.get()) {
                try {
                    if (isDeviceUnlockedAndAwake(app)) {
                        tick(app)
                    } else {
                        updateForegroundPackage(null)
                        lastTickElapsedMs.set(0L)
                    }
                } catch (_: Throwable) {
                }
                delay(1000L)
            }
        }
    }

    fun stopIfIdle(context: Context) {
        if (!BastionVpnState.running.get() && !BastionEnforcementService.running.get()) {
            stop(context)
        }
    }

    fun stop(context: Context) {
        running.set(false)
        updateForegroundPackage(null)
        lastActiveBlockIds.set(null)
        lastServiceNotificationKey.set(null)
        lastTickElapsedMs.set(0L)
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

    /** Tracks foreground changes and clears the departed package's shared alert debounce. */
    private fun updateForegroundPackage(newPackage: String?) {
        val previous = currentForegroundPkg.getAndSet(newPackage)
        if (previous != newPackage) {
            lastBlockLaunchElapsedMs.set(0L)
        }
        if (previous != null && previous != newPackage) {
            BlockedAlertCoordinator.clearAlertKey(BlockedAlertCoordinator.appAlertKey(previous))
        }
    }

    private fun isDeviceUnlockedAndAwake(context: Context): Boolean {
        if (!screenInteractive.get()) return false
        val pm = context.getSystemService(PowerManager::class.java)
        if (pm != null && !pm.isInteractive) return false
        val km = context.getSystemService(KeyguardManager::class.java)
        return km == null || !km.isKeyguardLocked
    }

    private suspend fun tick(app: BastionApplication) {
        val nowElapsedMs = SystemClock.elapsedRealtime()
        val prevElapsedMs = lastTickElapsedMs.getAndSet(nowElapsedMs)
        val nowWallMs = System.currentTimeMillis()
        val prevWallMs = lastTickWallMs.getAndSet(nowWallMs)
        // Skip charging usage on the first tick after wake or unlock.
        val deltaSecs = if (prevElapsedMs <= 0L) 0L else ((nowElapsedMs - prevElapsedMs) / 1000L).coerceIn(0L, 5L)

        val bundle = app.repository.loadRuntimeBundle()
        if (BastionEnforcementService.running.get()) {
            val (serviceTitle, serviceLine) = ServiceNotificationCopy.forBlocks(bundle.managedBlocks)
            val serviceKey = serviceTitle + "\u0000" + serviceLine
            if (lastServiceNotificationKey.getAndSet(serviceKey) != serviceKey) {
                NotificationHelper.updateServiceNotification(
                    app,
                    NotificationHelper.NOTIF_ID_ENFORCEMENT,
                    bundle.managedBlocks,
                )
            }
        }
        notifyIfActiveBlocksChanged(app, bundle.managedBlocks.filter { it.activeNow }.map { it.id }.toSet())
        val prefs = app.repository.getPreferences()
        val homePackages = SafeRecovery.resolveHomePackages(app)

        if (nowElapsedMs - lastAnchorPersistElapsedMs >= 30_000L) {
            app.repository.persistClockAnchor()
            lastAnchorPersistElapsedMs = nowElapsedMs
        }

        // Notify on Pomodoro Work <-> Break transitions.
        for (block in bundle.managedBlocks) {
            val phase = block.breakPhase ?: continue
            val prev = lastBreakPhases.put(block.id, phase)
            if (prev != null && prev != phase) {
                val (title, body) = if (phase == "break") {
                    "Break time for ${block.name}" to "Blocking is paused during your break."
                } else {
                    "Break over for ${block.name}" to "Blocking is back on."
                }
                NotificationHelper.postReminder(app, block.id.hashCode(), title, body)
            }
        }

        if (!PermissionHealthInspector.hasUsageStatsAccess(app)) return

        val trackedPackages = bundle.managedBlocks
            .filter { it.enabled }
            .flatMap { it.block.settings.appRules }
            .filter { it.startsWith("android:") }
            .map { it.removePrefix("android:") }
            .toSet()
        if (trackedPackages.isEmpty()) return

        val queryStartMs = (if (prevWallMs > 0L) prevWallMs else nowWallMs) - 5000L
        val fgPkg = queryForegroundPackage(app, queryStartMs, nowWallMs) ?: currentForegroundPkg.get()
        if (fgPkg.isNullOrBlank()) return
        updateForegroundPackage(fgPkg)

        // Only write SQLite usage rows for packages referenced by enabled blocks.
        if (fgPkg in trackedPackages && deltaSecs > 0L) {
            app.repository.recordForegroundUsage(fgPkg, deltaSecs)
        }
        if (fgPkg !in trackedPackages) {
            return
        }

        val updatedBundle = app.repository.loadRuntimeBundle()
        for (block in updatedBundle.managedBlocks) {
            if (block.block.settings.appRules.none { it == "android:$fgPkg" }) continue
            val due = app.repository.claimDueAllowanceWarnings(block, prefs)
            for (threshold in due) {
                NotificationHelper.postAllowanceWarning(
                    app,
                    (block.id + threshold).hashCode(),
                    "Time limit almost up: ${block.name}",
                    "${formatDurationShort(threshold)} left before blocking starts.",
                )
            }
        }

        notifyIfActiveBlocksChanged(
            app,
            updatedBundle.managedBlocks.filter { it.activeNow }.map { it.id }.toSet(),
        )

        if (!SafeRecovery.isExemptPackage(fgPkg, homePackages)) {
            val match = inspectAndroidAppPolicy(
                blocksJson = updatedBundle.blocksJson,
                packageName = fgPkg,
                allowanceRemainingIds = updatedBundle.allowanceRemainingIds,
                onBreakIds = updatedBundle.onBreakIds,
                nowEpochSecs = updatedBundle.nowEpochSecs,
                tzId = updatedBundle.tzId,
            )
            val lastLaunch = lastBlockLaunchElapsedMs.get()
            if (match.blocked && (lastLaunch == 0L || nowElapsedMs - lastLaunch >= 1200L)) {
                lastBlockLaunchElapsedMs.set(nowElapsedMs)
                val appLabel = try {
                    val ai = app.packageManager.getApplicationInfo(fgPkg, 0)
                    app.packageManager.getApplicationLabel(ai).toString()
                } catch (_: Throwable) {
                    fgPkg
                }
                presentBlockedApp(
                    app = app,
                    request = BlockedAppRequest(
                        packageName = fgPkg,
                        appLabel = appLabel,
                        blockNames = match.matchedBlockNames,
                        cause = blockCauseWire(
                            blockCauseForMatched(match.matchedBlockNames, updatedBundle.managedBlocks),
                        ),
                    ),
                )
            } else if (!match.blocked) {
                BlockedAlertCoordinator.clearAlertKey(BlockedAlertCoordinator.appAlertKey(fgPkg))
            }
        }
    }

    private fun presentBlockedApp(app: BastionApplication, request: BlockedAppRequest) {
        val presenter = BlockedAppPresenter(
            isOverlayShowing = { pkg -> BlockedAppActivity.isShowingFor(pkg) },
            isAccessibilityConnected = { BastionAccessibilityService.isConnected() },
            showViaAccessibility = { req ->
                BastionAccessibilityService.requestBlockedAppOverlay(
                    packageName = req.packageName,
                    label = req.appLabel,
                    blockNames = req.blockNames,
                    cause = req.cause,
                )
            },
            showDirect = { req ->
                try {
                    app.startActivity(buildBlockedAppIntent(app, req))
                } catch (_: Throwable) {
                }
            },
            postFallbackNotification = { req -> postBlockedAppFallbackNotification(app, req) },
            sendHome = { BastionAccessibilityService.leaveBlockedApp() },
            scheduleFallbackNotificationCheck = { check ->
                scope.launch {
                    delay(FALLBACK_NOTIFICATION_DELAY_MS)
                    try {
                        check(request.packageName)
                    } catch (_: Throwable) {
                    }
                }
            },
        )
        presenter.present(request)
    }

    private fun buildBlockedAppIntent(app: BastionApplication, request: BlockedAppRequest): Intent =
        Intent(app, BlockedAppActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP
            putExtra(BlockedAppActivity.EXTRA_PACKAGE_NAME, request.packageName)
            putExtra(BlockedAppActivity.EXTRA_APP_LABEL, request.appLabel)
            putStringArrayListExtra(
                BlockedAppActivity.EXTRA_BLOCK_NAMES,
                ArrayList(request.blockNames),
            )
            putExtra(BlockedAppActivity.EXTRA_BLOCK_CAUSE, request.cause)
        }

    private fun postBlockedAppFallbackNotification(app: BastionApplication, request: BlockedAppRequest) {
        val alertKey = BlockedAlertCoordinator.appAlertKey(request.packageName)
        if (!BlockedAlertCoordinator.shouldPostAlert(alertKey, SystemClock.elapsedRealtime())) return
        val blockIntent = buildBlockedAppIntent(app, request)
        val tapPendingIntent = PendingIntent.getActivity(
            app,
            request.packageName.hashCode(),
            blockIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val blocksLabel = request.blockNames.joinToString(", ")
        NotificationHelper.postBlockedAppAlert(
            context = app,
            notifId = BlockedAlertCoordinator.enforcementAppNotificationId(request.packageName),
            title = "${request.appLabel} is blocked",
            body = "Blocked by $blocksLabel. Tap to view details.",
            tapIntent = tapPendingIntent,
        )
    }

    private fun notifyIfActiveBlocksChanged(app: BastionApplication, activeBlockIds: Set<String>) {
        if (lastActiveBlockIds.getAndSet(activeBlockIds) != activeBlockIds) {
            app.notifyPolicyChanged()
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
