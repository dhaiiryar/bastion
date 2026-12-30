package app.bastion.mobile.core

/** Formats seconds as everyday words, such as "30 minutes" or "1 hour 30 minutes". */
fun formatDurationPlain(totalSecs: Long): String {
    val secs = totalSecs.coerceAtLeast(0L)
    val hours = secs / 3600L
    val minutes = (secs % 3600L) / 60L
    val seconds = secs % 60L
    return when {
        hours > 0L && minutes > 0L -> "${pluralize(hours.toInt(), "hour")} ${pluralize(minutes.toInt(), "minute")}"
        hours > 0L -> {
            val displayHours = if (seconds > 0L || totalSecs % 3600L != 0L) hours + 1 else hours
            pluralize(displayHours.toInt(), "hour")
        }
        minutes > 0L && seconds > 0L -> "${minutes + 1} minutes"
        minutes > 0L -> "${minutes} minutes"
        else -> "less than 1 minute"
    }
}

/** Compact duration for badges and summary lines, such as "30 min" or "1 hr 30 min". */
fun formatDurationCompact(totalSecs: Long): String {
    val secs = totalSecs.coerceAtLeast(0L)
    val hours = secs / 3600L
    val minutes = (secs % 3600L) / 60L
    val seconds = secs % 60L
    return when {
        hours > 0L && minutes > 0L -> "${hours} hr ${minutes} min"
        hours > 0L -> "${hours} hr"
        minutes > 0L -> {
            val displayMinutes = if (seconds > 0L && totalSecs > minutes * 60L) minutes + 1 else minutes
            "$displayMinutes min"
        }
        else -> "${seconds.coerceAtLeast(1L)} sec"
    }
}

/** Formats a local minute-of-day value as 12-hour time, such as "9:00 AM". */
fun formatMinuteOfDay12h(minuteOfDay: Int): String {
    val normalized = ((minuteOfDay % 1440) + 1440) % 1440
    val hour24 = normalized / 60
    val minute = normalized % 60
    val suffix = if (hour24 < 12) "AM" else "PM"
    val hour12 = when (val h = hour24 % 12) {
        0 -> 12
        else -> h
    }
    return "%d:%02d %s".format(hour12, minute, suffix)
}

/** Plain one-line summary of what a block covers and its time limit. */
fun blockPlainSummary(settings: CoreBlockSettings): String {
    val parts = mutableListOf<String>()
    if (settings.appRules.isNotEmpty()) {
        parts += pluralize(settings.appRules.size, "app")
    }
    if (settings.webRules.isNotEmpty()) {
        val websitePart = if (settings.mode == "allowlist") {
            "${pluralize(settings.webRules.size, "website")} allowed"
        } else {
            pluralize(settings.webRules.size, "website")
        }
        parts += websitePart
    }
    if (settings.mode == "allowlist" && settings.webRules.isEmpty()) {
        parts += "websites allowed list empty"
    }
    settings.allowance?.let { allowance ->
        val period = when (allowance.refillPeriod.kind) {
            "weekly" -> "a week"
            "rolling_window" -> {
                val hours = (allowance.refillPeriod.windowSecs ?: 86_400L) / 3600L
                "in any $hours hours"
            }
            "per_block_session" -> "each session"
            else -> "a day"
        }
        parts += "${formatDurationCompact(allowance.dailyLimitSecs)} $period"
    }
    return if (parts.isEmpty()) "Nothing picked yet" else parts.joinToString(" · ")
}

/** Plain status line for Home describing every enabled block together. */
fun enabledBlocksSummary(blocks: List<ManagedBlock>): String {
    val enabled = blocks.filter { it.enabled }
    val apps = enabled.flatMap { it.block.settings.appRules }.toSet().size
    val websites = enabled.flatMap { it.block.settings.webRules }.toSet().size
    if (apps == 0 && websites == 0) return "No apps or websites are turned on yet"
    val parts = mutableListOf<String>()
    if (apps > 0) parts += pluralize(apps, "app")
    if (websites > 0) parts += pluralize(websites, "website")
    return "Blocking ${joinPlain(parts)}"
}

private fun joinPlain(parts: List<String>): String = when (parts.size) {
    0 -> ""
    1 -> parts[0]
    2 -> "${parts[0]} and ${parts[1]}"
    else -> parts.dropLast(1).joinToString(", ") + " and " + parts.last()
}

/** Plain sentence describing the reset period of a time limit. */
fun allowancePeriodLabel(kind: String, windowSecs: Long? = null): String = when (kind) {
    "weekly" -> "Each week"
    "rolling_window" -> {
        val hours = (windowSecs ?: 86_400L) / 3600L
        "In any $hours hours"
    }
    "per_block_session" -> "Each session"
    else -> "Each day"
}

fun allowanceResetText(kind: String, windowSecs: Long? = null): String = when (kind) {
    "weekly" -> "Resets each week"
    "rolling_window" -> {
        val hours = (windowSecs ?: 86_400L) / 3600L
        "Resets $hours hours after use starts"
    }
    "per_block_session" -> "Resets each session"
    else -> "Resets at midnight"
}

fun allowanceUsedPeriodWords(kind: String): String = when (kind) {
    "weekly" -> "this week"
    "rolling_window" -> "in this time window"
    "per_block_session" -> "for this session"
    else -> "today"
}

/** Standard time-of-day presets offered inside each block. */
enum class SchedulePreset(val label: String, val description: String) {
    ALWAYS("Always", "Block all day"),
    WEEKDAYS_9_TO_5("Weekdays, 9 AM to 5 PM", "Mon to Fri"),
    BEDTIME_10_TO_7("Bedtime, 10 PM to 7 AM", "Every day"),
    CUSTOM("Custom times", "Pick days and times"),
}

/** One custom time range with the days it applies to (0 = Monday ... 6 = Sunday). */
data class CustomTimeRule(
    val days: Set<Int>,
    val startMinute: Int,
    val endMinute: Int,
)

object SchedulePresets {
    private const val DAY_MINUTES = 1440
    const val DEFAULT_CUSTOM_START = 9 * 60
    const val DEFAULT_CUSTOM_END = 17 * 60

    fun detect(schedule: CoreSchedule): SchedulePreset {
        if (schedule.kind == "always") return SchedulePreset.ALWAYS
        val slots = schedule.slots.orEmpty()
        if (slots.isEmpty()) return SchedulePreset.CUSTOM
        if (slots.size == 5 && slots.all { it.start == 9 * 60 && it.end == 17 * 60 } &&
            slots.map { it.day }.toSet() == CoreTimeSlot.WEEKDAYS.take(5).toSet()
        ) {
            return SchedulePreset.WEEKDAYS_9_TO_5
        }
        if (slots.size == 7 && slots.all { it.start == 22 * 60 && it.end == 7 * 60 } &&
            slots.map { it.day }.toSet() == CoreTimeSlot.WEEKDAYS.toSet()
        ) {
            return SchedulePreset.BEDTIME_10_TO_7
        }
        return SchedulePreset.CUSTOM
    }

    fun forPreset(preset: SchedulePreset): CoreSchedule = when (preset) {
        SchedulePreset.ALWAYS -> CoreSchedule(kind = "always")
        SchedulePreset.WEEKDAYS_9_TO_5 -> CoreSchedule(
            kind = "weekly",
            slots = CoreTimeSlot.WEEKDAYS.take(5).map { day ->
                CoreTimeSlot(day = day, start = 9 * 60, end = 17 * 60)
            },
        )
        SchedulePreset.BEDTIME_10_TO_7 -> CoreSchedule(
            kind = "weekly",
            slots = CoreTimeSlot.WEEKDAYS.map { day ->
                CoreTimeSlot(day = day, start = 22 * 60, end = 7 * 60)
            },
        )
        SchedulePreset.CUSTOM -> CoreSchedule(kind = "weekly", slots = emptyList())
    }

    /** Groups stored slots with identical start and end times into editable day-chip rules. */
    fun rulesFrom(schedule: CoreSchedule): List<CustomTimeRule> {
        if (schedule.kind != "weekly") return emptyList()
        val grouped = LinkedHashMap<Pair<Int, Int>, MutableSet<Int>>()
        for (slot in schedule.slots.orEmpty()) {
            val dayIndex = CoreTimeSlot.WEEKDAYS.indexOf(slot.day)
            if (dayIndex < 0) continue
            grouped.getOrPut(slot.start to slot.end) { mutableSetOf() }.add(dayIndex)
        }
        return grouped.map { (time, days) ->
            CustomTimeRule(days = days.toSet(), startMinute = time.first, endMinute = time.second)
        }
    }

    /** Expands day-chip rules back into individual weekly slots, preserving weekday order. */
    fun fromRules(rules: List<CustomTimeRule>): CoreSchedule {
        val slots = mutableListOf<CoreTimeSlot>()
        for (dayIndex in 0..6) {
            val day = CoreTimeSlot.WEEKDAYS[dayIndex]
            for (rule in rules) {
                if (dayIndex in rule.days) {
                    slots += CoreTimeSlot(day = day, start = rule.startMinute, end = rule.endMinute)
                }
            }
        }
        return CoreSchedule(kind = "weekly", slots = slots)
    }

    fun defaultCustomRule(): CustomTimeRule = CustomTimeRule(
        days = (0..4).toSet(),
        startMinute = DEFAULT_CUSTOM_START,
        endMinute = DEFAULT_CUSTOM_END,
    )
}

/** Plain-language schedule description used on cards and reason panels. */
fun describeSchedulePlain(schedule: CoreSchedule): String {
    if (schedule.kind == "always") return "all day"
    return when (SchedulePresets.detect(schedule)) {
        SchedulePreset.ALWAYS -> "all day"
        SchedulePreset.WEEKDAYS_9_TO_5 -> "weekdays, 9:00 AM to 5:00 PM"
        SchedulePreset.BEDTIME_10_TO_7 -> "every day, 10:00 PM to 7:00 AM"
        SchedulePreset.CUSTOM -> {
            val slots = schedule.slots.orEmpty()
            if (slots.isEmpty()) {
                "no times set"
            } else {
                val labels = slots.take(2).map { slot ->
                    val day = slot.day.replaceFirstChar { it.uppercase() }
                    val overnight = if (slot.crossesMidnight()) " (overnight)" else ""
                    "$day ${formatMinuteOfDay12h(slot.start)} to ${formatMinuteOfDay12h(slot.end)}$overnight"
                }
                if (slots.size > 2) labels.joinToString("; ") + " and ${slots.size - 2} more" else labels.joinToString("; ")
            }
        }
    }
}

/** Why the block screen appeared, used to choose a plain cause-based heading. */
enum class BlockCause {
    ALLOWANCE,
    SCHEDULE,
    URL,
}

object BlockScreenCopy {
    fun heading(appLabel: String, cause: BlockCause): String = when (cause) {
        BlockCause.ALLOWANCE -> "Time's up for $appLabel"
        BlockCause.URL -> "This page is blocked in $appLabel"
        BlockCause.SCHEDULE -> "$appLabel is blocked"
    }

    fun allowanceBody(limitSecs: Long, refillKind: String?, windowSecs: Long? = null): List<String> {
        val periodWords = allowanceUsedPeriodWords(refillKind ?: "daily")
        val used = "You've used your ${formatDurationPlain(limitSecs)} for $periodWords."
        return listOf(used, allowanceResetText(refillKind ?: "daily", windowSecs))
    }

    fun attribution(blockNames: List<String>): String? {
        val names = blockNames.filter { it.isNotBlank() }
        return when (names.size) {
            0 -> null
            1 -> "Blocked by your “${names.first()}” block."
            else -> "Blocked by your ${names.joinToString(", ") { "“$it”" }} blocks."
        }
    }

    fun scheduleLine(schedule: CoreSchedule?): String = when {
        schedule == null -> "It is on right now."
        schedule.kind == "always" -> "It is on all day."
        else -> "It is on ${describeSchedulePlain(schedule)}."
    }

    fun lines(
        cause: BlockCause,
        blockNames: List<String>,
        allowanceLimitSecs: Long? = null,
        refillKind: String? = null,
        windowSecs: Long? = null,
        schedule: CoreSchedule? = null,
    ): List<String> {
        val out = mutableListOf<String>()
        if (cause == BlockCause.ALLOWANCE && allowanceLimitSecs != null) {
            out += allowanceBody(allowanceLimitSecs, refillKind, windowSecs)
        } else {
            attribution(blockNames)?.let { out += it }
            out += scheduleLine(schedule)
        }
        if (cause == BlockCause.ALLOWANCE) {
            attribution(blockNames)?.let { out += it }
        }
        return out
    }
}

/** Picks whether a "Website or link" entry should be checked as a URL or a bare hostname. */
fun isWebsiteLinkInput(input: String): Boolean {
    val trimmed = input.trim()
    return trimmed.contains("/") || trimmed.contains("://")
}

/** Plain explanation for why a matched block applies, used by Check a site or app. */
fun matchReasonSentence(
    matchedNames: List<String>,
    matchedBlocks: List<ManagedBlock>,
): String? {
    val name = matchedNames.firstOrNull() ?: return null
    val block = matchedBlocks.firstOrNull { it.name == name }
    if (block != null) {
        val allowance = block.allowance
        if (allowance != null && allowance.exhausted) {
            val kind = block.block.settings.allowance?.refillPeriod?.kind ?: "daily"
            return "By your “$name” block. Its time limit is used up. ${allowanceResetText(kind, block.block.settings.allowance?.refillPeriod?.windowSecs)}."
        }
        val schedule = block.block.settings.schedule
        if (schedule.kind != "always") {
            return "By your “$name” block. It is on ${describeSchedulePlain(schedule)}."
        }
        return "By your “$name” block. It is on all day."
    }
    return "By your “$name” block."
}


/** Picks why a block screen should appear from the blocks that matched. */
fun blockCauseForMatched(
    blockNames: List<String>,
    blocks: List<ManagedBlock>,
    isUrl: Boolean = false,
): BlockCause = when {
    isUrl -> BlockCause.URL
    blocks.any { it.name in blockNames && it.allowance?.exhausted == true } -> BlockCause.ALLOWANCE
    else -> BlockCause.SCHEDULE
}

fun blockCauseWire(cause: BlockCause): String = when (cause) {
    BlockCause.ALLOWANCE -> "allowance"
    BlockCause.URL -> "url"
    BlockCause.SCHEDULE -> "schedule"
}

fun blockCauseFromWire(raw: String?): BlockCause = when (raw) {
    "allowance" -> BlockCause.ALLOWANCE
    "url" -> BlockCause.URL
    else -> BlockCause.SCHEDULE
}
