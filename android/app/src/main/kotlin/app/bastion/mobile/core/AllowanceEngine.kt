package app.bastion.mobile.core

import kotlinx.serialization.Serializable

/** Canonical refill periods matching `bastion_core::stats::RefillPeriod`. */
@Serializable
data class AllowanceRefillSpec(
    val kind: String = "daily",
    val windowSecs: Long? = null,
)

/** One persisted foreground usage sample bucket (per-block-target + epoch second). */
data class UsageBucketSample(
    val target: String,
    val dateKey: String,
    val weekKey: String,
    val bucketEpochSecs: Long,
    val durationSecs: Long,
)

/** Computed allowance state for a block. */
data class ComputedAllowanceState(
    val blockId: String,
    val blockName: String,
    val periodKey: String,
    val limitSecs: Long,
    val usedSecs: Long,
    val remainingSecs: Long,
    val exhausted: Boolean,
)

/** Pure allowance calculation and threshold-warning deduplication logic. */
object AllowanceEngine {
    val DEFAULT_WARNING_THRESHOLDS_SECS = listOf(300L, 60L)

    fun periodKeyFor(
        refillKind: String,
        dateKey: String,
        weekKey: String,
        rollingWindowSecs: Long?,
        sessionStartEpochSecs: Long?,
    ): String = when (refillKind) {
        "weekly" -> weekKey
        "rolling_window" -> "rolling:${rollingWindowSecs ?: 86400L}"
        "per_block_session" -> "session:${sessionStartEpochSecs ?: 0L}"
        else -> dateKey
    }

    fun computeUsedSecs(
        refillKind: String,
        dateKey: String,
        weekKey: String,
        rollingWindowSecs: Long?,
        sessionStartEpochSecs: Long?,
        nowEpochSecs: Long,
        matchingSamples: List<UsageBucketSample>,
    ): Long = when (refillKind) {
        "weekly" -> matchingSamples.filter { it.weekKey == weekKey }.sumOf { it.durationSecs }
        "rolling_window" -> {
            val window = (rollingWindowSecs ?: 86400L).coerceAtLeast(1L)
            val cutoff = nowEpochSecs - window
            matchingSamples.filter { it.bucketEpochSecs >= cutoff && it.bucketEpochSecs <= nowEpochSecs }
                .sumOf { it.durationSecs }
        }
        "per_block_session" -> {
            val start = sessionStartEpochSecs ?: return 0L
            matchingSamples.filter { it.bucketEpochSecs >= start && it.bucketEpochSecs <= nowEpochSecs }
                .sumOf { it.durationSecs }
        }
        else -> matchingSamples.filter { it.dateKey == dateKey }.sumOf { it.durationSecs }
    }

    fun evaluate(
        blockId: String,
        blockName: String,
        refillKind: String,
        limitSecs: Long,
        dateKey: String,
        weekKey: String,
        rollingWindowSecs: Long?,
        sessionStartEpochSecs: Long?,
        nowEpochSecs: Long,
        matchingSamples: List<UsageBucketSample>,
    ): ComputedAllowanceState {
        val periodKey = periodKeyFor(refillKind, dateKey, weekKey, rollingWindowSecs, sessionStartEpochSecs)
        val used = computeUsedSecs(
            refillKind = refillKind,
            dateKey = dateKey,
            weekKey = weekKey,
            rollingWindowSecs = rollingWindowSecs,
            sessionStartEpochSecs = sessionStartEpochSecs,
            nowEpochSecs = nowEpochSecs,
            matchingSamples = matchingSamples,
        )
        val remaining = (limitSecs - used).coerceAtLeast(0L)
        return ComputedAllowanceState(
            blockId = blockId,
            blockName = blockName,
            periodKey = periodKey,
            limitSecs = limitSecs,
            usedSecs = used,
            remainingSecs = remaining,
            exhausted = used >= limitSecs,
        )
    }

    /**
     * Returns newly crossed warning thresholds (descending order) that have not fired yet
     * for `(blockId, periodKey)`. Skips thresholds >= limit so tiny budgets only warn sensibly.
     */
    fun dueWarningThresholds(
        state: ComputedAllowanceState,
        thresholdsSecs: List<Long>,
        alreadyFired: Set<Long>,
    ): List<Long> {
        if (state.exhausted) return emptyList()
        return thresholdsSecs
            .filter { it > 0L && it < state.limitSecs }
            .sortedDescending()
            .filter { state.remainingSecs <= it && it !in alreadyFired }
    }
}
