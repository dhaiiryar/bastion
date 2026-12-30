package app.bastion.mobile.core

import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * Snapshot of live Accessibility enforcement state.
 *
 * Privacy invariant: no URL, path, hostname, or raw accessibility node text is stored here.
 */
data class AccessibilityRuntimeSnapshot(
    val serviceConnected: Boolean,
    val lastInspectionStatus: String,
    val degradedBrowserFamily: String?,
    val lastDegradedReason: String?,
    val instantBlocksCount: Long,
    val urlBlocksCount: Long,
    val lastEventEpochSecs: Long?,
)

object AccessibilityRuntimeState {
    const val STATUS_IDLE = "idle"
    const val STATUS_ALLOWED = "allowed"
    const val STATUS_MATCHED_APP = "matched_app"
    const val STATUS_MATCHED_URL = "matched_url"
    const val STATUS_DEGRADED = "degraded"
    const val STATUS_OMNIBOX_FOCUSED = "omnibox_focused"
    const val STATUS_CONSENT_REQUIRED = "consent_required"
    const val DEGRADED_MISS_THRESHOLD = 3

    private val connected = AtomicBoolean(false)
    private val lastStatus = AtomicReference(STATUS_IDLE)
    private val degradedBrowser = AtomicReference<String?>(null)
    private val degradedReason = AtomicReference<String?>(null)
    private val missCountsByBrowser = ConcurrentHashMap<String, Int>()
    private val instantBlocks = AtomicLong(0L)
    private val urlBlocks = AtomicLong(0L)
    private val lastEventSecs = AtomicReference<Long?>(null)

    fun setConnected(isConnected: Boolean) {
        connected.set(isConnected)
        if (!isConnected) {
            lastStatus.set(STATUS_IDLE)
        }
    }

    /** Updates status without disturbing any browser's degraded notice (used for non-browser apps). */
    fun recordStatus(status: String, nowEpochSecs: Long) {
        lastStatus.set(status)
        lastEventSecs.set(nowEpochSecs)
    }

    /** Clears miss count and degraded state for the given browser after a successful URL read. */
    fun recordBrowserUrlOk(browserDisplayName: String, nowEpochSecs: Long) {
        missCountsByBrowser.remove(browserDisplayName)
        if (degradedBrowser.get() == browserDisplayName) {
            degradedBrowser.set(null)
            degradedReason.set(null)
        }
        lastStatus.set(STATUS_ALLOWED)
        lastEventSecs.set(nowEpochSecs)
    }

    /**
     * Records a missing-node-ID observation for a matched browser window. Only escalates to
     * `degradedBrowserFamily` after `threshold` consecutive misses so transient transitions do not
     * produce false degraded notices.
     */
    fun recordBrowserNodeMiss(
        browserDisplayName: String,
        reason: String,
        nowEpochSecs: Long,
        threshold: Int = DEGRADED_MISS_THRESHOLD,
    ) {
        val count = missCountsByBrowser.merge(browserDisplayName, 1) { old, inc -> old + inc } ?: 1
        lastEventSecs.set(nowEpochSecs)
        if (count >= threshold) {
            lastStatus.set(STATUS_DEGRADED)
            degradedBrowser.set(browserDisplayName)
            degradedReason.set(reason)
        }
    }

    fun incrementInstantBlock(nowEpochSecs: Long) {
        instantBlocks.incrementAndGet()
        lastStatus.set(STATUS_MATCHED_APP)
        lastEventSecs.set(nowEpochSecs)
    }

    fun incrementUrlBlock(nowEpochSecs: Long, browserDisplayName: String? = null) {
        urlBlocks.incrementAndGet()
        lastStatus.set(STATUS_MATCHED_URL)
        lastEventSecs.set(nowEpochSecs)
        if (browserDisplayName != null) {
            missCountsByBrowser.remove(browserDisplayName)
            if (degradedBrowser.get() == browserDisplayName) {
                degradedBrowser.set(null)
                degradedReason.set(null)
            }
        }
    }

    fun clearDegraded() {
        missCountsByBrowser.clear()
        degradedBrowser.set(null)
        degradedReason.set(null)
    }

    fun reset() {
        connected.set(false)
        lastStatus.set(STATUS_IDLE)
        clearDegraded()
        instantBlocks.set(0L)
        urlBlocks.set(0L)
        lastEventSecs.set(null)
    }

    fun snapshot(): AccessibilityRuntimeSnapshot = AccessibilityRuntimeSnapshot(
        serviceConnected = connected.get(),
        lastInspectionStatus = lastStatus.get(),
        degradedBrowserFamily = degradedBrowser.get(),
        lastDegradedReason = degradedReason.get(),
        instantBlocksCount = instantBlocks.get(),
        urlBlocksCount = urlBlocks.get(),
        lastEventEpochSecs = lastEventSecs.get(),
    )
}
