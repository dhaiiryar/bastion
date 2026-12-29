package app.bastion.mobile.core

import java.util.concurrent.ConcurrentHashMap

/**
 * Shared notification ID allocator and debounce coordinator across `EnforcementCoordinator`
 * and `BastionAccessibilityService` so blocked-app alerts never collide or duplicate.
 */
object BlockedAlertCoordinator {
    const val DEFAULT_ALERT_DEBOUNCE_MS = 15_000L

    private const val ENFORCEMENT_APP_BASE = 2000
    private const val ACCESSIBILITY_APP_BASE = 4100
    private const val ACCESSIBILITY_URL_BASE = 6200
    private const val RANGE_MASK = 0x07FF // 2048 distinct IDs per non-overlapping range

    private val lastAlertMsByKey = ConcurrentHashMap<String, Long>()

    /** Disjoint ID range 2000..4047 for `EnforcementCoordinator` app alerts. */
    fun enforcementAppNotificationId(packageName: String): Int =
        ENFORCEMENT_APP_BASE + (packageName.hashCode() and RANGE_MASK)

    /** Disjoint ID range 4100..6147 for `BastionAccessibilityService` instant app alerts. */
    fun accessibilityAppNotificationId(packageName: String): Int =
        ACCESSIBILITY_APP_BASE + (packageName.hashCode() and RANGE_MASK)

    /** Disjoint ID range 6200..8247 for `BastionAccessibilityService` browser URL alerts. */
    fun accessibilityUrlNotificationId(browserPackage: String): Int =
        ACCESSIBILITY_URL_BASE + (browserPackage.hashCode() and RANGE_MASK)

    fun appAlertKey(packageName: String): String = "app:$packageName"

    fun urlAlertKey(browserPackage: String): String = "url:$browserPackage"

    /** Returns true once per debounce window across both services for the same logical key. */
    fun shouldPostAlert(
        key: String,
        nowElapsedMs: Long,
        debounceMs: Long = DEFAULT_ALERT_DEBOUNCE_MS,
    ): Boolean {
        while (true) {
            val prev = lastAlertMsByKey[key]
            if (prev != null && prev > 0L && nowElapsedMs - prev < debounceMs) {
                return false
            }
            val replaced = if (prev == null) {
                lastAlertMsByKey.putIfAbsent(key, nowElapsedMs) == null
            } else {
                lastAlertMsByKey.replace(key, prev, nowElapsedMs)
            }
            if (replaced) return true
        }
    }

    fun clearAlertKey(key: String) {
        lastAlertMsByKey.remove(key)
    }

    fun clearAll() {
        lastAlertMsByKey.clear()
    }
}
