package app.bastion.mobile.service

import android.accessibilityservice.AccessibilityService
import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.os.SystemClock
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import app.bastion.mobile.BastionApplication
import app.bastion.mobile.core.AccessibilityConsentState
import app.bastion.mobile.core.AccessibilityRuntimeState
import app.bastion.mobile.core.SafeRecovery
import app.bastion.mobile.core.SupportedBrowser
import app.bastion.mobile.core.UrlNodeSnapshot
import app.bastion.mobile.data.AppPreferencesEntity
import app.bastion.mobile.data.RuntimePolicyBundle
import app.bastion.mobile.ui.BlockedAppActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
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
class BastionAccessibilityService : AccessibilityService() {
    companion object {
        private const val CONTENT_THROTTLE_MS = 250L
        private const val APP_BLOCK_DEBOUNCE_MS = 700L
        private const val URL_BLOCK_DEBOUNCE_MS = 1500L
        private const val NOTIF_DEBOUNCE_MS = 15_000L
        private const val MAX_TRAVERSAL_NODES = 160
        private const val MAX_TRAVERSAL_DEPTH = 12

        @Volatile
        private var activeInstance: BastionAccessibilityService? = null

        fun notifyPolicyChanged() {
            activeInstance?.refreshCacheAsync()
        }
    }

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var periodicJob: Job? = null
    private val cachedBundle = AtomicReference<RuntimePolicyBundle?>(null)
    private val cachedPrefs = AtomicReference(AppPreferencesEntity())
    private val cachedHomePackages = AtomicReference<Set<String>>(emptySet())
    private val lastContentScanMs = AtomicLong(0L)
    private val lastBlockTarget = AtomicReference<String?>(null)
    private val lastBlockMs = AtomicLong(0L)
    private val lastNotifKey = AtomicReference<String?>(null)
    private val lastNotifMs = AtomicLong(0L)

    override fun onServiceConnected() {
        super.onServiceConnected()
        activeInstance = this
        AccessibilityRuntimeState.setConnected(true)
        cachedHomePackages.set(SafeRecovery.resolveHomePackages(this))
        refreshCacheAsync()
        periodicJob?.cancel()
        periodicJob = serviceScope.launch {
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
        serviceScope.cancel()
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

        val nowElapsed = SystemClock.elapsedRealtime()
        val isBrowser = SupportedBrowser.fromPackage(pkg) != null
        if (!isWindowChange) {
            if (!isBrowser || !prefs.accessibilityUrlInspectionEnabled) return
            val prev = lastContentScanMs.get()
            if (prev > 0L && nowElapsed - prev < CONTENT_THROTTLE_MS) return
            lastContentScanMs.set(nowElapsed)
        }

        val bundle = cachedBundle.get() ?: return
        val nowSecs = bundle.nowEpochSecs
        val consent = AccessibilityConsentState(
            disclosureAccepted = prefs.accessibilityDisclosureAccepted,
            acceptedVersion = prefs.accessibilityDisclosureVersion,
            acceptedAtEpochSecs = prefs.accessibilityDisclosureAcceptedAtSecs,
        )

        val decision = AccessibilityPolicyEvaluator.evaluateEvent(
            consent = consent,
            packageName = pkg,
            homePackages = cachedHomePackages.get(),
            urlInspectionEnabled = prefs.accessibilityUrlInspectionEnabled,
            nodesProvider = { collectUrlNodesSafely(pkg) },
            checkAppBlocked = { candidatePkg ->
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
        )

        when (decision) {
            AccessibilityDecision.Ignore -> Unit
            AccessibilityDecision.ConsentRequired ->
                AccessibilityRuntimeState.recordStatus(AccessibilityRuntimeState.STATUS_CONSENT_REQUIRED, nowSecs)
            AccessibilityDecision.Allowed ->
                AccessibilityRuntimeState.recordStatus(AccessibilityRuntimeState.STATUS_ALLOWED, nowSecs)
            AccessibilityDecision.OmniboxFocused ->
                AccessibilityRuntimeState.recordStatus(AccessibilityRuntimeState.STATUS_OMNIBOX_FOCUSED, nowSecs)
            is AccessibilityDecision.Degraded ->
                AccessibilityRuntimeState.recordDegraded(decision.browser.displayName, decision.reason, nowSecs)
            is AccessibilityDecision.BlockApp -> {
                if (shouldEmitBlock("app:${decision.packageName}", nowElapsed, APP_BLOCK_DEBOUNCE_MS)) {
                    AccessibilityRuntimeState.incrementInstantBlock(nowSecs)
                    presentBlockedScreen(
                        packageName = decision.packageName,
                        label = resolveAppLabel(decision.packageName),
                        blockNames = decision.matchedBlockNames,
                        reason = null,
                        notifKey = "app:${decision.packageName}",
                        nowElapsed = nowElapsed,
                    )
                }
            }
            is AccessibilityDecision.BlockUrl -> {
                // Intentionally never include the URL in keys, intents, notifications, or state.
                val key = "url:${decision.browserPackage}"
                if (shouldEmitBlock(key, nowElapsed, URL_BLOCK_DEBOUNCE_MS)) {
                    AccessibilityRuntimeState.incrementUrlBlock(nowSecs)
                    presentBlockedScreen(
                        packageName = decision.browserPackage,
                        label = decision.browserName,
                        blockNames = decision.matchedBlockNames,
                        reason = "Matched a blocked URL rule in ${decision.browserName}.",
                        notifKey = key,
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
        notifKey: String,
        nowElapsed: Long,
    ) {
        val intent = Intent(this, BlockedAppActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP
            putExtra(BlockedAppActivity.EXTRA_PACKAGE_NAME, packageName)
            putExtra(BlockedAppActivity.EXTRA_APP_LABEL, label)
            putStringArrayListExtra(BlockedAppActivity.EXTRA_BLOCK_NAMES, ArrayList(blockNames))
            if (reason != null) {
                putExtra(BlockedAppActivity.EXTRA_BLOCK_REASON, reason)
            }
        }

        val prevKey = lastNotifKey.get()
        val prevMs = lastNotifMs.get()
        if (prevKey != notifKey || prevMs == 0L || nowElapsed - prevMs >= NOTIF_DEBOUNCE_MS) {
            lastNotifKey.set(notifKey)
            lastNotifMs.set(nowElapsed)
            val tapIntent = PendingIntent.getActivity(
                this,
                notifKey.hashCode(),
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            val body = reason ?: "Blocked by ${blockNames.joinToString(", ")}. Tap to view details."
            NotificationHelper.postBlockedAppAlert(
                context = this,
                notifId = 3000 + (notifKey.hashCode() and 0x0FFF),
                title = if (reason != null) "Blocked page in $label" else "$label is blocked",
                body = body,
                tapIntent = tapIntent,
            )
        }

        try {
            startActivity(intent)
        } catch (_: Throwable) {
        }
    }

    private fun collectUrlNodesSafely(packageName: String): List<UrlNodeSnapshot> {
        val browser = SupportedBrowser.fromPackage(packageName) ?: return emptyList()
        val root = try {
            rootInActiveWindow
        } catch (_: Throwable) {
            return emptyList()
        } ?: return emptyList()

        val snapshots = mutableListOf<UrlNodeSnapshot>()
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
            if (snapshots.isNotEmpty()) return snapshots

            // Graceful fallback when browser resource IDs change: bounded traversal skipping WebViews.
            val queue = ArrayDeque<Pair<AccessibilityNodeInfo, Int>>()
            queue.add(root to 0)
            var visited = 0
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
                    (viewId != null && app.bastion.mobile.core.BrowserUrlInspector.isFallbackToolbarNodeId(viewId))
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
        return snapshots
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
        serviceScope.launch { refreshCache() }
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
        AccessibilityRuntimeState.setConnected(false)
        if (activeInstance === this) {
            activeInstance = null
        }
    }
}
