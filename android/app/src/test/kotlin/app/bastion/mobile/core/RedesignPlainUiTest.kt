package app.bastion.mobile.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Covers BAST-59 intent: plain Home and block screens, schedule presets inside a block,
 * and Check a site or app explanations.
 */
class RedesignPlainUiTest {
    private fun managedBlock(
        id: String,
        name: String,
        settings: CoreBlockSettings = CoreBlockSettings(name = name),
        allowance: ComputedAllowanceState? = null,
    ) = ManagedBlock(
        block = CoreBlock(id = id, settings = settings),
        createdAtSecs = 0L,
        updatedAtSecs = 0L,
        breakAnchorEpochSecs = null,
        sessionStartEpochSecs = null,
        allowance = allowance,
    )

    @Test
    fun schedulePresetsBuildAndRoundTripWeeklySlots() {
        assertEquals(SchedulePreset.ALWAYS, SchedulePresets.detect(SchedulePresets.forPreset(SchedulePreset.ALWAYS)))
        val weekdays = SchedulePresets.forPreset(SchedulePreset.WEEKDAYS_9_TO_5)
        assertEquals("weekly", weekdays.kind)
        assertEquals(5, weekdays.slots.orEmpty().size)
        assertTrue(weekdays.slots.orEmpty().all { it.start == 9 * 60 && it.end == 17 * 60 })
        assertEquals(SchedulePreset.WEEKDAYS_9_TO_5, SchedulePresets.detect(weekdays))

        val bedtime = SchedulePresets.forPreset(SchedulePreset.BEDTIME_10_TO_7)
        assertEquals(7, bedtime.slots.orEmpty().size)
        assertTrue(bedtime.slots.orEmpty().all { it.start == 22 * 60 && it.end == 7 * 60 })
        assertEquals(SchedulePreset.BEDTIME_10_TO_7, SchedulePresets.detect(bedtime))

        // Custom day chips group identical times into one editable rule and expand back to slots.
        val custom = SchedulePresets.fromRules(
            listOf(
                CustomTimeRule(days = setOf(0, 2, 4), startMinute = 18 * 60, endMinute = 21 * 60),
                CustomTimeRule(days = setOf(5, 6), startMinute = 10 * 60, endMinute = 14 * 60),
            ),
        )
        assertEquals(SchedulePreset.CUSTOM, SchedulePresets.detect(custom))
        assertEquals(
            listOf(
                "mon 18:00-21:00",
                "wed 18:00-21:00",
                "fri 18:00-21:00",
                "sat 10:00-14:00",
                "sun 10:00-14:00",
            ),
            custom.slots.orEmpty().map { "${it.day} ${CoreTimeSlot.formatMinute(it.start)}-${CoreTimeSlot.formatMinute(it.end)}" },
        )
        val rules = SchedulePresets.rulesFrom(custom)
        assertEquals(custom.slots.orEmpty().size, SchedulePresets.fromRules(rules).slots.orEmpty().size)
        assertEquals(setOf("mon", "wed", "fri"), rules.first { it.startMinute == 18 * 60 }.days.map { CoreTimeSlot.WEEKDAYS[it] }.toSet())
    }

    @Test
    fun scheduleDescriptionAndDurationsReadAsDaylightWords() {
        assertEquals("all day", describeSchedulePlain(SchedulePresets.forPreset(SchedulePreset.ALWAYS)))
        assertEquals("weekdays, 9:00 AM to 5:00 PM", describeSchedulePlain(SchedulePresets.forPreset(SchedulePreset.WEEKDAYS_9_TO_5)))
        assertEquals("every day, 10:00 PM to 7:00 AM", describeSchedulePlain(SchedulePresets.forPreset(SchedulePreset.BEDTIME_10_TO_7)))
        assertEquals("9:00 AM", formatMinuteOfDay12h(9 * 60))
        assertEquals("12:00 AM", formatMinuteOfDay12h(0))
        assertEquals("12:30 PM", formatMinuteOfDay12h(12 * 60 + 30))
        assertEquals("30 minutes", formatDurationPlain(30 * 60L))
        assertEquals("1 hour 30 minutes", formatDurationPlain(90 * 60))
        assertEquals("30 min", formatDurationCompact(30 * 60L))
        assertEquals("1 hr 30 min", formatDurationCompact(90 * 60))
    }

    @Test
    fun blockScreenCopyUsesCauseBasedHeadingsAndPlainReasons() {
        assertEquals("Time's up for Instagram", BlockScreenCopy.heading("Instagram", BlockCause.ALLOWANCE))
        assertEquals("Instagram is blocked", BlockScreenCopy.heading("Instagram", BlockCause.SCHEDULE))
        assertEquals("This page is blocked in Chrome", BlockScreenCopy.heading("Chrome", BlockCause.URL))

        val allowanceLines = BlockScreenCopy.lines(
            cause = BlockCause.ALLOWANCE,
            blockNames = listOf("Social"),
            allowanceLimitSecs = 30 * 60L,
            refillKind = "daily",
        )
        assertEquals(
            listOf(
                "You've used your 30 minutes for today.",
                "Resets at midnight",
                "Blocked by your “Social” block.",
            ),
            allowanceLines,
        )

        val scheduleLines = BlockScreenCopy.lines(
            cause = BlockCause.SCHEDULE,
            blockNames = listOf("Social"),
            schedule = SchedulePresets.forPreset(SchedulePreset.BEDTIME_10_TO_7),
        )
        assertEquals(
            listOf(
                "Blocked by your “Social” block.",
                "It is on every day, 10:00 PM to 7:00 AM.",
            ),
            scheduleLines,
        )
        val urlLines = BlockScreenCopy.lines(
            cause = BlockCause.URL,
            blockNames = listOf("Social"),
            schedule = CoreSchedule(kind = "always"),
        )
        assertEquals(listOf("Blocked by your “Social” block.", "It is on all day."), urlLines)

        val exhausted = ComputedAllowanceState(
            blockId = "social",
            blockName = "Social",
            periodKey = "2026-12-30",
            limitSecs = 30 * 60L,
            usedSecs = 30 * 60L,
            remainingSecs = 0L,
            exhausted = true,
        )
        val social = managedBlock(
            id = "social",
            name = "Social",
            settings = CoreBlockSettings(name = "Social", appRules = listOf("android:com.instagram.android")),
            allowance = exhausted,
        )
        val available = managedBlock(id = "focus", name = "Focus")
        assertEquals(BlockCause.ALLOWANCE, blockCauseForMatched(listOf("Social"), listOf(social, available)))
        assertEquals(BlockCause.URL, blockCauseForMatched(listOf("Social"), listOf(social, available), isUrl = true))
        assertEquals(BlockCause.SCHEDULE, blockCauseForMatched(listOf("Focus"), listOf(social, available)))
        assertEquals(BlockCause.ALLOWANCE, blockCauseFromWire(blockCauseWire(BlockCause.ALLOWANCE)))
        assertEquals(BlockCause.URL, blockCauseFromWire("url"))
        assertEquals(BlockCause.SCHEDULE, blockCauseFromWire(null))
    }

    @Test
    fun nextBlockStartPicksEarliestEnabledScheduledBlock() {
        val disabled = managedBlock(
            id = "disabled",
            name = "Disabled",
            settings = CoreBlockSettings(
                name = "Disabled",
                enabled = false,
                schedule = SchedulePresets.forPreset(SchedulePreset.WEEKDAYS_9_TO_5),
            ),
        )
        val always = managedBlock(
            id = "always",
            name = "Always",
            settings = CoreBlockSettings(
                name = "Always",
                schedule = CoreSchedule(kind = "always"),
            ),
        )
        val later = managedBlock(
            id = "later",
            name = "Bedtime",
            settings = CoreBlockSettings(
                name = "Bedtime",
                schedule = SchedulePresets.forPreset(SchedulePreset.BEDTIME_10_TO_7),
            ),
        )
        val sooner = managedBlock(
            id = "sooner",
            name = "Work",
            settings = CoreBlockSettings(
                name = "Work",
                schedule = SchedulePresets.forPreset(SchedulePreset.WEEKDAYS_9_TO_5),
            ),
        )
        val queried = mutableListOf<String>()
        val next = nextBlockStart(
            blocks = listOf(disabled, always, later, sooner),
            nowEpochSecs = 1_800_000_000L,
            tzId = "Asia/Kolkata",
            nextStartFn = { json, _, _, lead ->
                queried += json
                assertTrue(lead > 6UL * 86_400UL)
                when {
                    json.contains("1320") -> 1_800_010_000L
                    json.contains("540") -> 1_800_005_000L
                    else -> null
                }
            },
        )
        assertEquals("Work", next?.blockName)
        assertEquals(1_800_005_000L, next?.startsAtEpochSecs)
        assertEquals("sooner", next?.blockId)
        assertEquals(2, queried.size)

        assertNull(
            nextBlockStart(
                blocks = listOf(always, disabled),
                nowEpochSecs = 1_800_000_000L,
                tzId = "Asia/Kolkata",
                nextStartFn = { _, _, _, _ -> error("always and disabled blocks must not be queried") },
            ),
        )
    }

    @Test
    fun attentionIssuesOnlyIncludeProblemsThatStopEnabledBlocks() {
        val issues = listOf(
            HealthIssue("vpn_consent", "Allow VPN", "Needed for website blocks.", HealthSeverity.WARN, "Enable VPN"),
            HealthIssue("private_dns_strict", "Private DNS strict", "Can bypass blocking.", HealthSeverity.WARN),
            HealthIssue("usage_access", "Usage access", "Needed for app blocks.", HealthSeverity.WARN, "Allow Usage access"),
            HealthIssue("accessibility_disabled", "Accessibility off", "Needed for instant blocks.", HealthSeverity.WARN),
            HealthIssue("reminders", "Reminders off", "No reminders.", HealthSeverity.WARN),
            HealthIssue("battery_optimization", "Battery", "May pause.", HealthSeverity.WARN),
            HealthIssue("firefox_bridge", "Firefox", "Not paired.", HealthSeverity.OK),
        )
        assertEquals(
            listOf("vpn_consent", "private_dns_strict", "accessibility_disabled"),
            blockingAttentionIssues(issues, hasWebRules = true, hasAppRules = false).map { it.id },
        )
        assertEquals(
            listOf("usage_access", "accessibility_disabled"),
            blockingAttentionIssues(issues, hasWebRules = false, hasAppRules = true).map { it.id },
        )
        assertTrue(blockingAttentionIssues(issues, hasWebRules = false, hasAppRules = false).isEmpty())
    }

    @Test
    fun checkSiteOrAppExplainsMatchesAndKeepsWebsiteLinksWhole() {
        assertTrue(isWebsiteLinkInput("https://www.youtube.com/watch?v=1"))
        assertTrue(isWebsiteLinkInput("example.com/path"))
        assertEquals(false, isWebsiteLinkInput("example.com"))
        assertEquals(false, isWebsiteLinkInput("  example.com  "))

        val block = managedBlock(
            id = "social",
            name = "Social",
            settings = CoreBlockSettings(
                name = "Social",
                schedule = SchedulePresets.forPreset(SchedulePreset.BEDTIME_10_TO_7),
            ),
        )
        assertEquals(
            "By your “Social” block. It is on every day, 10:00 PM to 7:00 AM.",
            matchReasonSentence(listOf("Social"), listOf(block)),
        )
        assertNull(matchReasonSentence(emptyList(), listOf(block)))
        assertEquals(
            "2 apps · 1 website · 30 min a day",
            blockPlainSummary(
                CoreBlockSettings(
                    name = "Social",
                    appRules = listOf("android:com.instagram.android", "android:com.example.chat"),
                    webRules = listOf("instagram.com"),
                    allowance = CoreAllowance(dailyLimitSecs = 30 * 60L),
                ),
            ),
        )
    }
}
