package app.bastion.mobile.core

import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import uniffi.bastion_mobile_ffi.scheduleNextStartWithin

/** Earliest upcoming start of any enabled scheduled block. */
data class NextBlockStart(
    val blockId: String,
    val blockName: String,
    val startsAtEpochSecs: Long,
)

private val homeScheduleJson = Json { ignoreUnknownKeys = true; encodeDefaults = true }

/**
 * Finds the next schedule start within one week across enabled blocks.
 * The FFI lookup is injectable so the selection logic is unit-testable without native code.
 */
fun nextBlockStart(
    blocks: List<ManagedBlock>,
    nowEpochSecs: Long,
    tzId: String,
    nextStartFn: (scheduleJson: String, nowSecs: Long, tzId: String, leadSecs: ULong) -> Long? =
        { json, now, tz, lead -> scheduleNextStartWithin(json, now, tz, lead) },
): NextBlockStart? {
    var best: NextBlockStart? = null
    for (block in blocks) {
        if (!block.enabled) continue
        val schedule = block.block.settings.schedule
        if (schedule.kind == "always") continue
        val startsAt = try {
            nextStartFn(
                homeScheduleJson.encodeToString(CoreSchedule.serializer(), schedule),
                nowEpochSecs,
                tzId,
                7UL * 86_400UL,
            )
        } catch (_: Throwable) {
            null
        } ?: continue
        if (best == null || startsAt < best.startsAtEpochSecs) {
            best = NextBlockStart(
                blockId = block.id,
                blockName = block.name,
                startsAtEpochSecs = startsAt,
            )
        }
    }
    return best
}

/**
 * Keeps only health notices that stop or weaken an enabled block from doing its job.
 * Reminder, battery and Firefox notices stay inside Settings instead of crowding Home.
 */
fun blockingAttentionIssues(
    issues: List<HealthIssue>,
    hasWebRules: Boolean,
    hasAppRules: Boolean,
): List<HealthIssue> = issues.filter { issue ->
    when (issue.id) {
        "vpn_conflict", "vpn_revoked", "vpn_consent", "private_dns_strict" -> hasWebRules
        "usage_access" -> hasAppRules
        "accessibility_restricted", "accessibility_disabled", "accessibility_disconnected" -> hasAppRules || hasWebRules
        "accessibility_url_degraded" -> hasWebRules
        else -> false
    }
}
