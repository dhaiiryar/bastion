package app.bastion.mobile.core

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

    private val connected = AtomicBoolean(false)
    private val lastStatus = AtomicReference(STATUS_IDLE)
    private val degradedBrowser = AtomicReference<String?>(null)
    private val degradedReason = AtomicReference<String?>(null)
    private val instantBlocks = AtomicLong(0L)
    private val urlBlocks = AtomicLong(0L)
    private val lastEventSecs = AtomicReference<Long?>(null)

    fun setConnected(isConnected: Boolean) {
        connected.set(isConnected)
        if (!isConnected) {
            lastStatus.set(STATUS_IDLE)
        }
    }

    fun recordStatus(status: String, nowEpochSecs: Long) {
        lastStatus.set(status)
        lastEventSecs.set(nowEpochSecs)
        if (status == STATUS_ALLOWED || status == STATUS_MATCHED_URL) {
            degradedBrowser.set(null)
            degradedReason.set(null)
        }
    }

    fun recordDegraded(browserDisplayName: String, reason: String, nowEpochSecs: Long) {
        lastStatus.set(STATUS_DEGRADED)
        degradedBrowser.set(browserDisplayName)
        degradedReason.set(reason)
        lastEventSecs.set(nowEpochSecs)
    }

    fun incrementInstantBlock(nowEpochSecs: Long) {
        instantBlocks.incrementAndGet()
        lastStatus.set(STATUS_MATCHED_APP)
        lastEventSecs.set(nowEpochSecs)
    }

    fun incrementUrlBlock(nowEpochSecs: Long) {
        urlBlocks.incrementAndGet()
        lastStatus.set(STATUS_MATCHED_URL)
        degradedBrowser.set(null)
        degradedReason.set(null)
        lastEventSecs.set(nowEpochSecs)
    }

    fun clearDegraded() {
        degradedBrowser.set(null)
        degradedReason.set(null)
    }

    fun reset() {
        connected.set(false)
        lastStatus.set(STATUS_IDLE)
        degradedBrowser.set(null)
        degradedReason.set(null)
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
