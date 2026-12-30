package app.bastion.mobile.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Covers BAST-12 intent: reminder lead bounds, planning, and Private DNS / safe-recovery checks. */
class ReminderAndHealthTest {
    @Test
    fun reminderLeadValidationMatchesDesktopBounds() {
        assertEquals(1, ReminderBounds.parseLeadMinutes("1").getOrNull())
        assertEquals(5, ReminderBounds.parseLeadMinutes(" 5 ").getOrNull())
        assertEquals(1440, ReminderBounds.parseLeadMinutes("1440").getOrNull())
        assertTrue(ReminderBounds.parseLeadMinutes("0").isFailure)
        assertTrue(ReminderBounds.parseLeadMinutes("1441").isFailure)
        assertTrue(ReminderBounds.parseLeadMinutes("-3").isFailure)
        assertTrue(ReminderBounds.parseLeadMinutes("abc").isFailure)
    }

    @Test
    fun reminderPlannerSelectsEarliestEnabledWeeklyBlock() {
        val always = ManagedBlock(
            block = CoreBlock("1", CoreBlockSettings("Always", enabled = true, schedule = CoreSchedule("always"))),
            createdAtSecs = 0, updatedAtSecs = 0, breakAnchorEpochSecs = null, sessionStartEpochSecs = null,
        )
        val disabled = ManagedBlock(
            block = CoreBlock("2", CoreBlockSettings("Off", enabled = false, schedule = CoreSchedule("weekly", listOf(CoreTimeSlot("mon", 540, 600))))),
            createdAtSecs = 0, updatedAtSecs = 0, breakAnchorEpochSecs = null, sessionStartEpochSecs = null,
        )
        val later = ManagedBlock(
            block = CoreBlock("3", CoreBlockSettings("Later", enabled = true, schedule = CoreSchedule("weekly", listOf(CoreTimeSlot("mon", 600, 660))))),
            createdAtSecs = 0, updatedAtSecs = 0, breakAnchorEpochSecs = null, sessionStartEpochSecs = null,
        )
        val sooner = ManagedBlock(
            block = CoreBlock("4", CoreBlockSettings("Sooner", enabled = true, schedule = CoreSchedule("weekly", listOf(CoreTimeSlot("mon", 540, 600))))),
            createdAtSecs = 0, updatedAtSecs = 0, breakAnchorEpochSecs = null, sessionStartEpochSecs = null,
        )

        val next = ReminderPlanner.nextReminder(
            blocks = listOf(always, disabled, later, sooner),
            enabled = true,
            leadMinutes = 5,
            nowEpochSecs = 1000L,
            tzId = "UTC",
        ) { json, _, _, _ -> if (json.contains("\"start\":600")) 2000L else 1500L }

        assertNotNull(next)
        assertEquals("4", next?.blockId)
        assertEquals(1500L, next?.startEpochSecs)
        assertEquals(1200L, next?.fireAtEpochSecs)

        assertNull(
            ReminderPlanner.nextReminder(listOf(sooner), enabled = false, leadMinutes = 5, nowEpochSecs = 1000L, tzId = "UTC") { _, _, _, _ -> 1500L },
        )

        // Already-fired occurrence is skipped instead of re-arming every second.
        val afterFired = ReminderPlanner.nextReminder(
            blocks = listOf(sooner, later),
            enabled = true,
            leadMinutes = 5,
            nowEpochSecs = 1200L,
            tzId = "UTC",
            firedKeys = setOf("4" to 1500L),
        ) { json, scanFrom, _, _ ->
            when {
                json.contains("\"start\":540") && scanFrom < 1500L -> 1500L
                json.contains("\"start\":600") && scanFrom < 2000L -> 2000L
                else -> null
            }
        }
        assertEquals("3", afterFired?.blockId)
        assertEquals(2000L, afterFired?.startEpochSecs)
    }

    @Test
    fun ownVpnTransportIsNotCountedAsAnotherVpn() {
        val ownUid = 10209
        val systemVpnUid = 1000
        assertFalse(
            PermissionHealthInspector.isOtherVpnCapability(
                hasVpnTransport = true,
                ownerUid = ownUid,
                ownUid = ownUid,
                sdkInt = 29,
            ),
        )
        assertTrue(
            PermissionHealthInspector.isOtherVpnCapability(
                hasVpnTransport = true,
                ownerUid = systemVpnUid,
                ownUid = ownUid,
                sdkInt = 29,
            ),
        )
        assertFalse(
            PermissionHealthInspector.isOtherVpnCapability(
                hasVpnTransport = false,
                ownerUid = systemVpnUid,
                ownUid = ownUid,
                sdkInt = 29,
            ),
        )
        assertTrue(
            PermissionHealthInspector.isOtherVpnCapability(
                hasVpnTransport = true,
                ownerUid = ownUid,
                ownUid = ownUid,
                sdkInt = 28,
            ),
        )
    }

    @Test
    fun reminderPlannerStopsScanningAfterFirstUnfiredStart() {
        val block = ManagedBlock(
            block = CoreBlock("4", CoreBlockSettings("Sooner", enabled = true, schedule = CoreSchedule("weekly", listOf(CoreTimeSlot("mon", 540, 600))))),
            createdAtSecs = 0, updatedAtSecs = 0, breakAnchorEpochSecs = null, sessionStartEpochSecs = null,
        )
        var calls = 0
        val next = ReminderPlanner.nextReminder(
            blocks = listOf(block),
            enabled = true,
            leadMinutes = 5,
            nowEpochSecs = 1000L,
            tzId = "UTC",
        ) { _, _, _, _ ->
            calls++
            1500L
        }
        assertEquals("4", next?.blockId)
        assertEquals(1500L, next?.startEpochSecs)
        assertEquals(1, calls)
    }

    @Test
    fun reminderCopyUsesPlainBlockNameAndTime() {
        val (title, body) = ReminderPlanner.formatReminderCopy(
            blockName = "Social media",
            startEpochSecs = 1_300L,
            nowEpochSecs = 1_000L,
        )
        assertEquals("Social media starts in 5 min", title)
        assertEquals("Your block starts soon.", body)
    }

    @Test
    fun reminderSchedulerChoosesExactWhenAllowedAndFallsBackToInexactWhenDeniedOrRevoked() {
        val calls = mutableListOf<String>()
        val exact = scheduleReminderAlarm(
            canScheduleExact = true,
            scheduleExact = { calls += "exact" },
            scheduleInexact = { calls += "inexact" },
        )
        assertTrue(exact)
        assertEquals(listOf("exact"), calls)

        calls.clear()
        val denied = scheduleReminderAlarm(
            canScheduleExact = false,
            scheduleExact = { calls += "exact" },
            scheduleInexact = { calls += "inexact" },
        )
        assertEquals(false, denied)
        assertEquals(listOf("inexact"), calls)

        calls.clear()
        val revoked = scheduleReminderAlarm(
            canScheduleExact = true,
            scheduleExact = {
                calls += "exact"
                throw SecurityException("SCHEDULE_EXACT_ALARM revoked")
            },
            scheduleInexact = { calls += "inexact" },
        )
        assertEquals(false, revoked)
        assertEquals(listOf("exact", "inexact"), calls)
    }

    @Test
    fun privateDnsDetectorFlagsStrictAndAutomaticModesAndSafeRecoveryProtectsCoreApps() {
        val strict = PrivateDnsDetector.evaluate("hostname", "dns.example.com")
        assertEquals(HealthSeverity.CRITICAL, strict?.severity)
        assertEquals("Private DNS may skip Bastion", strict?.title)
        assertTrue(strict?.detail?.contains("website blocking") == true)
        assertTrue(strict?.detail?.contains("Off") == true)

        val auto = PrivateDnsDetector.evaluate("opportunistic", null)
        assertEquals(HealthSeverity.WARN, auto?.severity)
        assertEquals("Private DNS may skip Bastion", auto?.title)

        assertNull(PrivateDnsDetector.evaluate("off", null))

        assertTrue(SafeRecovery.isExemptPackage("app.bastion.mobile"))
        assertTrue(SafeRecovery.isExemptPackage("com.android.settings"))
        assertTrue(SafeRecovery.isExemptPackage("com.example.launcher", setOf("com.example.launcher")))
        assertEquals(false, SafeRecovery.isExemptPackage("com.social.app", setOf("com.example.launcher")))
    }
}
