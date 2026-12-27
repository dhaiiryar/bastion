package app.bastion.mobile.core

/** Persisted clock anchor snapshot stored in Room SQLite. */
data class PersistedClockAnchor(
    val bootCount: Int,
    val wallAnchorSecs: Long,
    val elapsedAnchorSecs: Long,
    val highWaterWallSecs: Long,
)

/** Health status reported by [ClockGuard]. */
data class ClockGuardStatus(
    val tamperDetected: Boolean,
    val clockJumpCount: Long,
    val clockSkewSecs: Long,
    val effectiveNowSecs: Long,
    val bootCount: Int,
)

/** Abstraction over Android wall-clock, monotonic elapsedRealtime, and BOOT_COUNT. */
interface ClockSource {
    fun wallNowSecs(): Long
    fun elapsedRealtimeSecs(): Long
    fun bootCount(): Int
}

/**
 * Monotonic clock anchor guarding locks, schedules, and allowances against wall-clock jumps.
 *
 * Mirrors `crates/daemon/src/clock.rs`: uses `SystemClock.elapsedRealtime()` (which advances
 * across deep sleep like Linux `CLOCK_BOOTTIME`) paired with `Settings.Global.BOOT_COUNT`.
 * Clearing app data resets the persisted SQLite anchor on non-root phones.
 */
class ClockGuard(
    private val source: ClockSource,
    persisted: PersistedClockAnchor?,
    driftToleranceSecs: Long = DEFAULT_DRIFT_TOLERANCE_SECS,
) {
    companion object {
        const val DEFAULT_DRIFT_TOLERANCE_SECS = 120L
    }

    private val lock = Any()
    private val toleranceSecs = driftToleranceSecs.coerceAtLeast(0L)
    private val currentBootCount: Int = source.bootCount()
    private var wallAnchorSecs: Long
    private var elapsedAnchorSecs: Long
    private var highWaterWallSecs: Long
    private var lastSkewSecs: Long = 0L
    private var jumpCount: Long = 0L
    private var tamperDetected: Boolean

    init {
        val wallNow = source.wallNowSecs()
        val elapsedNow = source.elapsedRealtimeSecs()
        when {
            persisted != null && persisted.bootCount == currentBootCount -> {
                wallAnchorSecs = persisted.wallAnchorSecs
                elapsedAnchorSecs = persisted.elapsedAnchorSecs
                highWaterWallSecs = persisted.highWaterWallSecs
                tamperDetected = false
            }
            persisted != null && wallNow < persisted.highWaterWallSecs - toleranceSecs -> {
                wallAnchorSecs = persisted.highWaterWallSecs
                elapsedAnchorSecs = elapsedNow
                highWaterWallSecs = persisted.highWaterWallSecs
                lastSkewSecs = wallNow - persisted.highWaterWallSecs
                jumpCount = 1L
                tamperDetected = true
            }
            else -> {
                wallAnchorSecs = wallNow
                elapsedAnchorSecs = elapsedNow
                highWaterWallSecs = wallNow
                tamperDetected = false
            }
        }
    }

    fun effectiveNowSecs(): Long = synchronized(lock) {
        evaluateLocked()
    }

    fun status(): ClockGuardStatus = synchronized(lock) {
        val effective = evaluateLocked()
        ClockGuardStatus(
            tamperDetected = tamperDetected,
            clockJumpCount = jumpCount,
            clockSkewSecs = lastSkewSecs,
            effectiveNowSecs = effective,
            bootCount = currentBootCount,
        )
    }

    fun persistedAnchor(): PersistedClockAnchor = synchronized(lock) {
        PersistedClockAnchor(
            bootCount = currentBootCount,
            wallAnchorSecs = wallAnchorSecs,
            elapsedAnchorSecs = elapsedAnchorSecs,
            highWaterWallSecs = highWaterWallSecs,
        )
    }

    private fun evaluateLocked(): Long {
        val wallNow = source.wallNowSecs()
        val elapsedNow = source.elapsedRealtimeSecs()
        val delta = (elapsedNow - elapsedAnchorSecs).coerceAtLeast(0L)
        val monotonicNow = safeAdd(wallAnchorSecs, delta)
        val skew = wallNow - monotonicNow
        lastSkewSecs = skew

        if (kotlin.math.abs(skew) > toleranceSecs) {
            if (!tamperDetected) {
                jumpCount += 1L
            }
            tamperDetected = true
        }

        val effective = if (tamperDetected) maxOf(monotonicNow, highWaterWallSecs) else wallNow
        highWaterWallSecs = maxOf(highWaterWallSecs, effective)
        return effective
    }

    private fun safeAdd(a: Long, b: Long): Long =
        if (b > 0 && a > Long.MAX_VALUE - b) Long.MAX_VALUE else a + b
}
