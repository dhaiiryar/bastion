package app.bastion.mobile.core

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/** Canonical wire shapes matching `bastion-core` serde JSON directly. */
@Serializable
data class CoreBlock(
    val id: String,
    val settings: CoreBlockSettings,
    val lock: CoreLock = CoreLock(kind = "none"),
)

@Serializable
data class CoreBlockSettings(
    val name: String,
    val mode: String = "blocklist",
    @SerialName("web_rules") val webRules: List<String> = emptyList(),
    @SerialName("app_rules") val appRules: List<String> = emptyList(),
    val enabled: Boolean = true,
    val schedule: CoreSchedule = CoreSchedule(kind = "always"),
    @SerialName("schedule_lock") val scheduleLock: Boolean = false,
    val allowance: CoreAllowance? = null,
    val breaks: CoreBreakConfig? = null,
)

@Serializable
data class CoreSchedule(
    val kind: String = "always",
    val slots: List<CoreTimeSlot>? = null,
)

@Serializable
data class CoreTimeSlot(
    val day: String,
    val start: Int,
    val end: Int,
) {
    fun crossesMidnight(): Boolean = end <= start

    fun formatLabel(): String = "${day.replaceFirstChar { it.uppercase() }} ${formatMinute(start)}–${formatMinute(end)}"

    companion object {
        val WEEKDAYS = listOf("mon", "tue", "wed", "thu", "fri", "sat", "sun")
        val WEEKDAY_LABELS = listOf("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")

        fun formatMinute(minute: Int): String {
            val h = minute / 60
            val m = minute % 60
            return "%02d:%02d".format(h, m)
        }
    }
}

@Serializable
data class CoreRefillPeriod(
    val kind: String = "daily",
    @SerialName("window_secs") val windowSecs: Long? = null,
) {
    fun displayLabel(): String = when (kind) {
        "weekly" -> "Weekly"
        "rolling_window" -> {
            val secs = windowSecs ?: 86_400L
            if (secs % 3600L == 0L) "Rolling ${secs / 3600L}h" else "Rolling ${secs / 60L}m"
        }
        "per_block_session" -> "Per session"
        else -> "Daily"
    }
}

@Serializable
data class CoreAllowance(
    @SerialName("daily_limit_secs") val dailyLimitSecs: Long,
    @SerialName("count_background") val countBackground: Boolean = false,
    @SerialName("refill_period") val refillPeriod: CoreRefillPeriod = CoreRefillPeriod(),
)

@Serializable
data class CoreBreakConfig(
    @SerialName("work_secs") val workSecs: Long,
    @SerialName("break_secs") val breakSecs: Long,
)

@Serializable
data class CoreLock(
    val kind: String = "none",
    val end: String? = null,
    val length: Int? = null,
    @SerialName("boot_id") val bootId: String? = null,
    val hash: String? = null,
) {
    fun label(): String = when (kind) {
        "until" -> "Timer lock"
        "random_text" -> "Random text (${length ?: 8})"
        "restart" -> "Until restart"
        "password" -> "Password"
        else -> "Unlocked"
    }
}

/** UI-hydrated representation of a block plus local runtime metadata. */
data class ManagedBlock(
    val block: CoreBlock,
    val createdAtSecs: Long,
    val updatedAtSecs: Long,
    val breakAnchorEpochSecs: Long?,
    val sessionStartEpochSecs: Long?,
    val activeNow: Boolean = false,
    val lockedNow: Boolean = false,
    val allowance: ComputedAllowanceState? = null,
    val breakPhase: String? = null,
    val breakRemainingSecs: Long? = null,
) {
    val id: String get() = block.id
    val name: String get() = block.settings.name
    val enabled: Boolean get() = block.settings.enabled
}

/** Reminder lead bounds matching `crates/gui/src/settings.rs`. */
object ReminderBounds {
    const val MIN_LEAD_MINUTES = 1
    const val MAX_LEAD_MINUTES = 1440
    const val DEFAULT_LEAD_MINUTES = 5
    val PRESET_MINUTES = listOf(5, 15, 30, 60)

    fun parseLeadMinutes(raw: String): Result<Int> {
        val trimmed = raw.trim()
        val invalid = IllegalArgumentException("Enter a whole number of minutes from 1 to 1440.")
        if (trimmed.isEmpty() || !trimmed.all { it in '0'..'9' }) return Result.failure(invalid)
        val parsed = trimmed.toIntOrNull() ?: return Result.failure(invalid)
        return if (parsed in MIN_LEAD_MINUTES..MAX_LEAD_MINUTES) {
            Result.success(parsed)
        } else {
            Result.failure(invalid)
        }
    }
}

fun formatDurationShort(totalSecs: Long): String {
    val secs = totalSecs.coerceAtLeast(0L)
    val h = secs / 3600L
    val m = (secs % 3600L) / 60L
    val s = secs % 60L
    return when {
        h > 0L -> "${h}h ${m}m"
        m > 0L -> "${m}m ${s}s"
        else -> "${s}s"
    }
}

fun formatCountdownClock(totalSecs: Long): String {
    val secs = totalSecs.coerceAtLeast(0L)
    val h = secs / 3600L
    val m = (secs % 3600L) / 60L
    val s = secs % 60L
    return if (h > 0L) "%d:%02d:%02d".format(h, m, s) else "%02d:%02d".format(m, s)
}

fun pluralize(count: Int, singular: String, plural: String = "${singular}s"): String =
    "$count ${if (count == 1) singular else plural}"

fun sentenceCaseMessage(message: String): String =
    message.replaceFirstChar { if (it.isLowerCase()) it.titlecase() else it.toString() }

fun summarizeSchedule(schedule: CoreSchedule): String = when {
    schedule.kind == "always" -> "Always active"
    schedule.slots.isNullOrEmpty() -> "No time slots"
    schedule.slots.size == 1 -> schedule.slots.first().formatLabel()
    schedule.slots.size <= 2 -> schedule.slots.joinToString(", ") { it.formatLabel() }
    else -> "${schedule.slots.first().formatLabel()} +${schedule.slots.size - 1} more"
}

/** Mode controlling how imported blocks combine with existing blocks. */
enum class ImportMode(val wireValue: String, val label: String) {
    MERGE("merge", "Merge"),
    REPLACE("replace", "Replace"),
}

/** Strategy for imported blocks matching an existing block by ID or unique name. */
enum class DuplicateStrategy(val wireValue: String, val label: String) {
    SKIP("skip", "Skip"),
    UPDATE("update", "Update"),
    RENAME("rename", "Keep both"),
}

@Serializable
data class ImportItemSummary(
    val action: String,
    @SerialName("block_id") val blockId: String? = null,
    @SerialName("existing_id") val existingId: String? = null,
    val name: String,
    @SerialName("target_name") val targetName: String? = null,
    @SerialName("web_rule_count") val webRuleCount: Int = 0,
    @SerialName("app_rule_count") val appRuleCount: Int = 0,
    @SerialName("lock_label") val lockLabel: String = "Unlocked",
    val reason: String? = null,
    val warning: String? = null,
)

@Serializable
data class ImportPreview(
    val mode: String,
    @SerialName("duplicate_strategy") val duplicateStrategy: String,
    @SerialName("total_in_file") val totalInFile: Int,
    @SerialName("create_count") val createCount: Int,
    @SerialName("update_count") val updateCount: Int,
    @SerialName("rename_count") val renameCount: Int,
    @SerialName("skip_count") val skipCount: Int,
    @SerialName("delete_count") val deleteCount: Int,
    @SerialName("rejected_count") val rejectedCount: Int,
    @SerialName("can_apply") val canApply: Boolean,
    val warnings: List<String> = emptyList(),
    val items: List<ImportItemSummary> = emptyList(),
)

@Serializable
data class ImportItemActionDto(
    val kind: String,
    val block: CoreBlock? = null,
    @SerialName("block_id") val blockId: String? = null,
    @SerialName("existing_id") val existingId: String? = null,
    val name: String? = null,
    val reason: String? = null,
)

@Serializable
data class ImportPlanDto(
    val preview: ImportPreview,
    val actions: List<ImportItemActionDto> = emptyList(),
)

const val ANDROID_APP_RULE_PREFIX = "android:"

/** Splits block app rules into editable Android packages and read-only non-Android rules. */
data class PartitionedAppRules(
    val androidPackages: Set<String>,
    val otherRules: List<String>,
) {
    /** Recombines selected Android packages with preserved non-Android rules verbatim. */
    fun mergeWith(selectedPackages: Set<String>): List<String> =
        selectedPackages.sorted().map { "$ANDROID_APP_RULE_PREFIX$it" } + otherRules
}

fun partitionAppRules(appRules: List<String>): PartitionedAppRules {
    val androidPackages = mutableSetOf<String>()
    val otherRules = mutableListOf<String>()
    for (rule in appRules) {
        if (rule.startsWith(ANDROID_APP_RULE_PREFIX)) {
            androidPackages.add(rule.removePrefix(ANDROID_APP_RULE_PREFIX))
        } else {
            otherRules.add(rule)
        }
    }
    return PartitionedAppRules(androidPackages = androidPackages, otherRules = otherRules)
}

const val MAX_IMPORT_JSON_BYTES = 5 * 1024 * 1024
