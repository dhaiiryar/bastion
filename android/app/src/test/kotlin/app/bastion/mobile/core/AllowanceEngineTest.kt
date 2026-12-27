package app.bastion.mobile.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Covers BAST-12 intent: daily, weekly, rolling-window, per-session allowances and warning dedupe. */
class AllowanceEngineTest {
    private val samples = listOf(
        UsageBucketSample("android:com.a", "2026-12-27", "week:2026-12-21", 10_000L, 400L),
        UsageBucketSample("android:com.a", "2026-12-26", "week:2026-12-21", 9_000L, 300L),
        UsageBucketSample("android:com.a", "2026-12-19", "week:2026-12-14", 5_000L, 900L),
    )

    @Test
    fun dailyWeeklyRollingAndSessionPeriodsAggregateAccurately() {
        val daily = AllowanceEngine.evaluate(
            "b1", "Social", "daily", 600L, "2026-12-27", "week:2026-12-21", null, null, 10_100L, samples,
        )
        assertEquals(400L, daily.usedSecs)
        assertEquals(200L, daily.remainingSecs)
        assertFalse(daily.exhausted)

        val weekly = AllowanceEngine.evaluate(
            "b1", "Social", "weekly", 600L, "2026-12-27", "week:2026-12-21", null, null, 10_100L, samples,
        )
        assertEquals(700L, weekly.usedSecs)
        assertTrue(weekly.exhausted)

        val rolling = AllowanceEngine.evaluate(
            "b1", "Social", "rolling_window", 500L, "2026-12-27", "week:2026-12-21", 1500L, null, 10_100L, samples,
        )
        assertEquals(700L, rolling.usedSecs)
        assertTrue(rolling.exhausted)

        val session = AllowanceEngine.evaluate(
            "b1", "Social", "per_block_session", 500L, "2026-12-27", "week:2026-12-21", null, 9_500L, 10_100L, samples,
        )
        assertEquals(400L, session.usedSecs)
        assertEquals(100L, session.remainingSecs)
        assertFalse(session.exhausted)
    }

    @Test
    fun warningThresholdsFireOnceInDescendingOrderAndSkipWhenExhausted() {
        val state = ComputedAllowanceState("b1", "Social", "2026-12-27", 600L, 550L, 50L, false)
        assertEquals(
            listOf(300L, 60L),
            AllowanceEngine.dueWarningThresholds(state, listOf(300L, 60L), emptySet()),
        )
        assertEquals(
            listOf(60L),
            AllowanceEngine.dueWarningThresholds(state, listOf(300L, 60L), setOf(300L)),
        )
        assertEquals(
            emptyList<Long>(),
            AllowanceEngine.dueWarningThresholds(state.copy(remainingSecs = 0L, exhausted = true), listOf(300L, 60L), emptySet()),
        )
    }
}
