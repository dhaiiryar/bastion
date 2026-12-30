package app.bastion.mobile.service

import android.accessibilityservice.AccessibilityService
import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import app.bastion.mobile.BastionApplication
import app.bastion.mobile.core.AccessibilityConsentState
import app.bastion.mobile.core.AccessibilityRuntimeState
import app.bastion.mobile.core.BlockedAlertCoordinator
import app.bastion.mobile.core.BlockedPresentationPolicy
import app.bastion.mobile.core.BrowserUrlInspector
import app.bastion.mobile.core.SafeRecovery
import app.bastion.mobile.core.SupportedBrowser
import app.bastion.mobile.core.blockCauseForMatched
import app.bastion.mobile.core.blockCauseWire
import app.bastion.mobile.core.UrlNodeSnapshot
import app.bastion.mobile.data.AppPreferencesEntity
import app.bastion.mobile.data.RuntimePolicyBundle
import app.bastion.mobile.ui.BlockedAppActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import uniffi.bastion_mobile_ffi.inspectAndroidAppPolicy
import uniffi.bastion_mobile_ffi.inspectUrlPolicy
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * Optional, non-disability `AccessibilityService` (`isAccessibilityTool="false"`) providing
 * instant foreground app-launch blocking and best-effort on-device address-bar URL/path matching
 * for Chrome, Brave, Edge, and Firefox.
 *
 * Privacy invariant: URLs and raw node text are evaluated strictly in memory and are never logged,
 * persisted, uploaded, or forwarded inside `BlockedAppActivity` extras.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class BastionAccessibilityService : AccessibilityService() {
    companion object {
        private const val CONTENT_THROTTLE_MS = 250L
        private const val NON_BROWSER_WINDOW_THROTTLE_MS = 300L
        private const val APP_BLOCK_DEBOUNCE_MS = 700L
        private const val URL_BLOCK_DEBOUNCE_MS = 1500L
        private const val MAX_TRAVERSAL_NODES = 160
        private const val MAX_TRAVERSAL_DEPTH = 12

        @Volatile
        private var activeInstance: BastionAccessibilityService? = null

        fun isConnected(): Boolean = activeInstance != null

        fun notifyPolicyChanged() {
            activeInstance?.refreshCacheAsync()
        }

        /**
         * Lets `EnforcementCoordinator` reuse the AccessibilityService's background-activity
         * exemption so allowance exhaustion can show the block screen over the foreground app.
         */
        fun requestBlockedAppOverlay(
            packageName: String,
            label: String,
            blockNames: List<String>,
            cause: String = "schedule",
        ): Boolean {
            val service = activeInstance ?: return false
            return service.mainHandler.post {
                if (activeInstance === service) {
                    service.presentBlockedScreen(
                        packageName = packageName,
                        label = label,
                        blockNames = blockNames,
                        reason = null,
                        cause = cause,
                        notifKey = BlockedAlertCoordinator.appAlertKey(packageName),
                        notifId = BlockedAlertCoordinator.accessibilityAppNotificationId(packageName),
                        nowElapsed = SystemClock.elapsedRealtime(),
                    )
                }
            }
        }

        /** Sends the user home when a blocked app cannot be covered by the block screen. */
        fun leaveBlockedApp(): Boolean {
            val service = activeInstance ?: return false
            return service.mainHandler.post {
                if (activeInstance === service) {
                    service.performGlobalAction(GLOBAL_ACTION_HOME)
                }
            }
        }

        /** Re-arms immediate re-entry blocking after the block screen leaves the foreground. */
        fun resetBlockDebounce() {
            activeInstance?.let { service ->
                service.lastBlockTarget.set(null)
                service.lastBlockMs.set(0L)
            }
        }
    }

    private sealed interface NodeCollectionResult {
        data class Matched(
            val nodes: List<UrlNodeSnapshot>,
            val populated: Boolean = true,
        ) : NodeCollectionResult

        data object WindowMismatch : NodeCollectionResult
    }

    private data class PendingEvaluation(
        val packageName: String,
        val bundle: RuntimePolicyBundle,
        val consent: AccessibilityConsentState,
        val homePackages: Set<String>,
        val inspectUrls: Boolean,
        val isWindowChange: Boolean,
        val isBrowser: Boolean,
        val nowElapsed: Long,
    )

    private val mainHandler = Handler(Looper.getMainLooper())
    private val ioScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val evalScope = CoroutineScope(SupervisorJob() + Dispatchers.Default.limitedParallelism(1))
    private val evalLock = Any()
    private var evaluationInFlight = false
    private var pendingEvaluation: PendingEvaluation? = null
    private var periodicJob: Job? = null
    private val cachedBundle = AtomicReference<RuntimePolicyBundle?>(null)
    private val cachedPrefs = AtomicReference(AppPreferencesEntity())
    private val cachedHomePackages = AtomicReference<Set<String>>(emptySet())
    private val lastContentScanMs = AtomicLong(0L)
    private val lastNonBrowserPkg = AtomicReference<String?>(null)
    private val lastNonBrowserMs = AtomicLong(0L)
    private val lastBlockTarget = AtomicReference<String?>(null)
    private val lastBlockMs = AtomicLong(0L)

    override fun onServiceConnected() {
        super.onServiceConnected()
        activeInstance = this
        AccessibilityRuntimeState.setConnected(true)
        cachedHomePackages.set(SafeRecovery.resolveHomePackages(this))
        refreshCacheAsync()
        periodicJob?.cancel()
        periodicJob = ioScope.launch {
            while (isActive) {
                delay(10_000L)
                refreshCache()
            }
        }
    }

    override fun onUnbind(intent: Intent?): Boolean {
        teardown()
        return super.onUnbind(intent)
    }

    override fun onDestroy() {
        teardown()
        evalScope.cancel()
        ioScope.cancel()
        super.onDestroy()
    }

    override fun onInterrupt() {
        // Nothing stateful to flush; no URLs are buffered or persisted.
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        event ?: return
        val pkg = event.packageName?.toString() ?: return
        val eventType = event.eventType
        val isWindowChange = eventType == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED
        val isContentChange = eventType == AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED ||
            eventType == AccessibilityEvent.TYPE_WINDOWS_CHANGED

        if (!isWindowChange && !isContentChange) return

        val prefs = cachedPrefs.get()
        if (!prefs.accessibilityOptInEnabled) return
        val bundle = cachedBundle.get() ?: return

        val isBrowser = SupportedBrowser.fromPackage(pkg) != null
        val nowElapsed = SystemClock.elapsedRealtime()

        if (!isWindowChange) {
            if (!isBrowser || !prefs.accessibilityUrlInspectionEnabled || !bundle.hasWebRules) return
            val prev = lastContentScanMs.get()
            if (prev > 0L && nowElapsed - prev < CONTENT_THROTTLE_MS) return
        } else if (!isBrowser) {
            if (!bundle.hasAppRules) return
            val prevPkg = lastNonBrowserPkg.get()
            val prevMs = lastNonBrowserMs.get()
            if (prevPkg == pkg && prevMs > 0L && nowElapsed - prevMs < NON_BROWSER_WINDOW_THROTTLE_MS) return
        } else if (!bundle.hasAppRules && (!prefs.accessibilityUrlInspectionEnabled || !bundle.hasWebRules)) {
            return
        }

        val homePackages = cachedHomePackages.get()
        val consent = AccessibilityConsentState(
            disclosureAccepted = prefs.accessibilityDisclosureAccepted,
            acceptedVersion = prefs.accessibilityDisclosureVersion,
            acceptedAtEpochSecs = prefs.accessibilityDisclosureAcceptedAtSecs,
        )
        submitEvaluation(
            PendingEvaluation(
                packageName = pkg,
                bundle = bundle,
                consent = consent,
                homePackages = homePackages,
                inspectUrls = prefs.accessibilityUrlInspectionEnabled && bundle.hasWebRules,
                isWindowChange = isWindowChange,
                isBrowser = isBrowser,
                nowElapsed = nowElapsed,
            ),
        )
    }

    private fun submitEvaluation(pending: PendingEvaluation) {
        synchronized(evalLock) {
            if (evaluationInFlight) {
                // Conflate waiting bursts to the newest event so callbacks are not dropped outright.
                pendingEvaluation = pending
                return
            }
            evaluationInFlight = true
        }
        startEvaluation(pending)
    }

    private fun startEvaluation(pending: PendingEvaluation) {
        if (!pending.isWindowChange) {
            lastContentScanMs.set(pending.nowElapsed)
        } else if (!pending.isBrowser) {
            lastNonBrowserPkg.set(pending.packageName)
            lastNonBrowserMs.set(pending.nowElapsed)
        }
        evalScope.launch {
            try {
                processEventOffMain(
                    pkg = pending.packageName,
                    bundle = pending.bundle,
                    consent = pending.consent,
                    homePackages = pending.homePackages,
                    inspectUrls = pending.inspectUrls,
                    nowElapsed = pending.nowElapsed,
                )
            } finally {
                val next = synchronized(evalLock) {
                    val queued = pendingEvaluation
                    pendingEvaluation = null
                    if (queued == null) {
                        evaluationInFlight = false
                    }
                    queued
                }
                if (next != null) {
                    startEvaluation(next)
                }
            }
        }
    }

    private fun processEventOffMain(
        pkg: String,
        bundle: RuntimePolicyBundle,
        consent: AccessibilityConsentState,
        homePackages: Set<String>,
        inspectUrls: Boolean,
        nowElapsed: Long,
    ) {
        val nowSecs = bundle.nowEpochSecs
        var windowMismatch = false
        var populatedTree = false

        val decision = AccessibilityPolicyEvaluator.evaluateEvent(
            consent = consent,
            packageName = pkg,
            homePackages = homePackages,
            urlInspectionEnabled = inspectUrls,
            nodesProvider = {
                when (val collected = collectUrlNodesSafely(pkg)) {
                    is NodeCollectionResult.Matched -> {
                        populatedTree = collected.populated
                        collected.nodes
                    }
                    NodeCollectionResult.WindowMismatch -> {
                        windowMismatch = true
                        populatedTree = false
                        emptyList()
                    }
                }
            },
            checkAppBlocked = { candidatePkg ->
                if (!bundle.hasAppRules) {
                    PolicyCheckResult(false, emptyList())
                } else {
                    try {
                        val res = inspectAndroidAppPolicy(
                            blocksJson = bundle.blocksJson,
                            packageName = candidatePkg,
                            allowanceRemainingIds = bundle.allowanceRemainingIds,
                            onBreakIds = bundle.onBreakIds,
                            nowEpochSecs = bundle.nowEpochSecs,
                            tzId = bundle.tzId,
                        )
                        PolicyCheckResult(res.blocked, res.matchedBlockNames)
                    } catch (_: Throwable) {
                        PolicyCheckResult(false, emptyList())
                    }
                }
            },
            checkUrlBlocked = { candidateUrl ->
                try {
                    val res = inspectUrlPolicy(
                        blocksJson = bundle.blocksJson,
                        url = candidateUrl,
                        allowanceRemainingIds = bundle.allowanceRemainingIds,
                        onBreakIds = bundle.onBreakIds,
                        nowEpochSecs = bundle.nowEpochSecs,
                        tzId = bundle.tzId,
                    )
                    PolicyCheckResult(res.blocked, res.matchedBlockNames)
                } catch (_: Throwable) {
                    PolicyCheckResult(false, emptyList())
                }
            },
            populatedTreeProvider = { populatedTree },
        )

        if (windowMismatch && decision is AccessibilityDecision.TransientUnavailable) {
            return
        }

        when (decision) {
            AccessibilityDecision.Ignore -> Unit
            AccessibilityDecision.ConsentRequired ->
                AccessibilityRuntimeState.recordStatus(AccessibilityRuntimeState.STATUS_CONSENT_REQUIRED, nowSecs)
            AccessibilityDecision.Allowed -> {
                BlockedAlertCoordinator.clearAlertKey(BlockedAlertCoordinator.appAlertKey(pkg))
                AccessibilityRuntimeState.recordStatus(AccessibilityRuntimeState.STATUS_ALLOWED, nowSecs)
            }
            is AccessibilityDecision.BrowserAllowed -> {
                BlockedAlertCoordinator.clearAlertKey(BlockedAlertCoordinator.appAlertKey(pkg))
                BlockedAlertCoordinator.clearAlertKey(BlockedAlertCoordinator.urlAlertKey(pkg))
                AccessibilityRuntimeState.recordBrowserUrlOk(decision.browser.displayName, nowSecs)
            }
            AccessibilityDecision.OmniboxFocused ->
                AccessibilityRuntimeState.recordStatus(AccessibilityRuntimeState.STATUS_OMNIBOX_FOCUSED, nowSecs)
            is AccessibilityDecision.TransientUnavailable -> Unit
            is AccessibilityDecision.Degraded ->
                AccessibilityRuntimeState.recordBrowserNodeMiss(decision.browser.displayName, decision.reason, nowSecs)
            is AccessibilityDecision.BlockApp -> {
                val key = BlockedAlertCoordinator.appAlertKey(decision.packageName)
                if (shouldEmitBlock(key, nowElapsed, APP_BLOCK_DEBOUNCE_MS)) {
                    AccessibilityRuntimeState.incrementInstantBlock(nowSecs)
                    presentBlockedScreen(
                        packageName = decision.packageName,
                        label = resolveAppLabel(decision.packageName),
                        blockNames = decision.matchedBlockNames,
                        reason = null,
                        cause = blockCauseWire(
                            blockCauseForMatched(decision.matchedBlockNames, bundle.managedBlocks),
                        ),
                        notifKey = key,
                        notifId = BlockedAlertCoordinator.accessibilityAppNotificationId(decision.packageName),
                        nowElapsed = nowElapsed,
                    )
                }
            }
            is AccessibilityDecision.BlockUrl -> {
                // Intentionally never include the URL in keys, intents, notifications, or state.
                val key = BlockedAlertCoordinator.urlAlertKey(decision.browserPackage)
                if (shouldEmitBlock(key, nowElapsed, URL_BLOCK_DEBOUNCE_MS)) {
                    AccessibilityRuntimeState.incrementUrlBlock(nowSecs, decision.browserName)
                    presentBlockedScreen(
                        packageName = decision.browserPackage,
                        label = decision.browserName,
                        blockNames = decision.matchedBlockNames,
                        reason = "Matched a blocked URL rule in ${decision.browserName}.",
                        cause = "url",
                        notifKey = key,
                        notifId = BlockedAlertCoordinator.accessibilityUrlNotificationId(decision.browserPackage),
                        nowElapsed = nowElapsed,
                    )
                }
            }
        }
    }

    private fun shouldEmitBlock(key: String, nowElapsed: Long, debounceMs: Long): Boolean {
        val lastKey = lastBlockTarget.get()
        val lastTime = lastBlockMs.get()
        if (lastKey == key && lastTime > 0L && nowElapsed - lastTime < debounceMs) {
            return false
        }
        lastBlockTarget.set(key)
        lastBlockMs.set(nowElapsed)
        return true
    }

    private fun presentBlockedScreen(
        packageName: String,
        label: String,
        blockNames: List<String>,
        reason: String?,
        cause: String,
        notifKey: String,
        notifId: Int,
        nowElapsed: Long,
    ) {
        val intent = Intent(this, BlockedAppActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP
            putExtra(BlockedAppActivity.EXTRA_PACKAGE_NAME, packageName)
            putExtra(BlockedAppActivity.EXTRA_APP_LABEL, label)
            putStringArrayListExtra(BlockedAppActivity.EXTRA_BLOCK_NAMES, ArrayList(blockNames))
            putExtra(BlockedAppActivity.EXTRA_BLOCK_CAUSE, cause)
            if (reason != null) {
                putExtra(BlockedAppActivity.EXTRA_BLOCK_REASON, reason)
            }
        }

        val overlayStarted = try {
            startActivity(intent)
            true
        } catch (_: Throwable) {
            false
        }
        if (BlockedPresentationPolicy.shouldPostFallbackNotification(overlayStarted) &&
            BlockedAlertCoordinator.shouldPostAlert(notifKey, nowElapsed)
        ) {
            val tapIntent = PendingIntent.getActivity(
                this,
                notifId,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            val body = reason ?: "Blocked by ${blockNames.joinToString(", ")}. Tap to view details."
            NotificationHelper.postBlockedAppAlert(
                context = this,
                notifId = notifId,
                title = if (reason != null) "Blocked page in $label" else "$label is blocked",
                body = body,
                tapIntent = tapIntent,
            )
        }
    }

    /**
     * Selects the window whose `root.packageName` actually matches `packageName` so overlays,
     * split-screen panes, or window transitions never inspect the wrong app or trigger false
     * degraded notices.
     */
    private fun findWindowRootForPackage(packageName: String): AccessibilityNodeInfo? {
        val active = try {
            rootInActiveWindow
        } catch (_: Throwable) {
            null
        }
        if (active != null) {
            if (active.packageName?.toString() == packageName) {
                return active
            }
            recycleIfLegacy(active)
        }

        val interactiveWindows = try {
            windows
        } catch (_: Throwable) {
            return null
        } ?: return null

        var bestMatch: AccessibilityNodeInfo? = null
        var bestScore = -1
        for (window in interactiveWindows) {
            val root = try {
                window.root
            } catch (_: Throwable) {
                null
            } ?: continue
            val matchesPkg = root.packageName?.toString() == packageName
            if (!matchesPkg) {
                recycleIfLegacy(root)
                continue
            }
            val score = (if (window.isActive) 2 else 0) + (if (window.isFocused) 1 else 0)
            if (score > bestScore) {
                bestMatch?.let { recycleIfLegacy(it) }
                bestMatch = root
                bestScore = score
            } else {
                recycleIfLegacy(root)
            }
        }
        return bestMatch
    }

    private fun collectUrlNodesSafely(packageName: String): NodeCollectionResult {
        val browser = SupportedBrowser.fromPackage(packageName)
            ?: return NodeCollectionResult.Matched(emptyList(), populated = false)
        val root = findWindowRootForPackage(packageName)
            ?: return NodeCollectionResult.WindowMismatch

        val snapshots = mutableListOf<UrlNodeSnapshot>()
        var visited = 0
        try {
            // Fast path: query known address-bar resource IDs directly.
            for (viewId in browser.knownViewIdsFor(packageName)) {
                val matches = try {
                    root.findAccessibilityNodeInfosByViewId(viewId)
                } catch (_: Throwable) {
                    null
                } ?: continue
                for (node in matches) {
                    try {
                        snapshots.add(node.toSnapshot())
                    } finally {
                        recycleIfLegacy(node)
                    }
                }
            }
            if (snapshots.isNotEmpty()) return NodeCollectionResult.Matched(snapshots)

            // Graceful fallback when browser resource IDs change: bounded traversal skipping WebViews.
            val queue = ArrayDeque<Pair<AccessibilityNodeInfo, Int>>()
            queue.add(root to 0)
            while (queue.isNotEmpty() && visited < MAX_TRAVERSAL_NODES) {
                val (node, depth) = queue.removeFirst()
                visited++
                val cls = node.className?.toString()
                if (cls != null && cls.contains("WebView", ignoreCase = true)) {
                    if (node !== root) recycleIfLegacy(node)
                    continue
                }
                val viewId = node.viewIdResourceName
                if (browser.matchesKnownViewId(viewId) ||
                    (viewId != null && BrowserUrlInspector.isFallbackToolbarNodeId(viewId))
                ) {
                    snapshots.add(node.toSnapshot())
                }
                if (depth < MAX_TRAVERSAL_DEPTH) {
                    val count = node.childCount
                    for (i in 0 until count) {
                        val child = try {
                            node.getChild(i)
                        } catch (_: Throwable) {
                            null
                        } ?: continue
                        queue.add(child to (depth + 1))
                    }
                }
                if (node !== root) recycleIfLegacy(node)
            }
            while (queue.isNotEmpty()) {
                val (leftover, _) = queue.removeFirst()
                if (leftover !== root) recycleIfLegacy(leftover)
            }
        } finally {
            recycleIfLegacy(root)
        }
        return NodeCollectionResult.Matched(snapshots, populated = visited > 1)
    }

    private fun AccessibilityNodeInfo.toSnapshot(): UrlNodeSnapshot = UrlNodeSnapshot(
        viewIdResourceName = viewIdResourceName,
        text = text?.toString(),
        isEditable = isEditable,
        isFocused = isFocused,
        isPassword = isPassword,
        className = className?.toString(),
    )

    @Suppress("DEPRECATION")
    private fun recycleIfLegacy(node: AccessibilityNodeInfo) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            try {
                node.recycle()
            } catch (_: Throwable) {
            }
        }
    }

    private fun resolveAppLabel(pkg: String): String = try {
        val ai = packageManager.getApplicationInfo(pkg, 0)
        packageManager.getApplicationLabel(ai).toString()
    } catch (_: Throwable) {
        pkg
    }

    private fun refreshCacheAsync() {
        ioScope.launch { refreshCache() }
    }

    private suspend fun refreshCache() {
        try {
            val app = application as BastionApplication
            val prefs = app.repository.getPreferences()
            cachedPrefs.set(prefs)
            cachedBundle.set(app.repository.loadRuntimeBundle())
            cachedHomePackages.set(SafeRecovery.resolveHomePackages(this))
        } catch (_: Throwable) {
        }
    }

    private fun teardown() {
        periodicJob?.cancel()
        periodicJob = null
        synchronized(evalLock) {
            pendingEvaluation = null
            evaluationInFlight = false
        }
        AccessibilityRuntimeState.setConnected(false)
        if (activeInstance === this) {
            activeInstance = null
        }
    }
}
