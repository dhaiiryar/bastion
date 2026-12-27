package app.bastion.mobile.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Covers BAST-12 intent: monotonic elapsedRealtime + BOOT_COUNT clock guard. */
class ClockGuardTest {
    private class FakeClock(
        var wall: Long,
        var elapsed: Long,
        var boot: Int = 1,
    ) : ClockSource {
        override fun wallNowSecs(): Long = wall
        override fun elapsedRealtimeSecs(): Long = elapsed
        override fun bootCount(): Int = boot
    }

    @Test
    fun normalProgressionAndSmallDriftStayUntampered() {
        val clock = FakeClock(wall = 1_800_000_000L, elapsed = 100L)
        val guard = ClockGuard(clock, persisted = null)
        assertEquals(1_800_000_000L, guard.effectiveNowSecs())

        clock.wall += 60L
        clock.elapsed += 10L // 50s drift inside 120s tolerance
        assertEquals(1_800_000_060L, guard.effectiveNowSecs())
        assertFalse(guard.status().tamperDetected)
    }

    @Test
    fun forwardAndBackwardJumpsEngageMonotonicAnchor() {
        val clock = FakeClock(wall = 1_800_000_000L, elapsed = 100L)
        val guard = ClockGuard(clock, persisted = null)
        guard.effectiveNowSecs()

        clock.wall += 7200L
        assertEquals(1_800_000_000L, guard.effectiveNowSecs())
        assertTrue(guard.status().tamperDetected)
        assertEquals(7200L, guard.status().clockSkewSecs)

        clock.elapsed += 45L
        assertEquals(1_800_000_045L, guard.effectiveNowSecs())

        val clockBack = FakeClock(wall = 1_800_000_000L, elapsed = 200L)
        val guardBack = ClockGuard(clockBack, persisted = null)
        guardBack.effectiveNowSecs()
        clockBack.wall -= 3600L
        assertEquals(1_800_000_000L, guardBack.effectiveNowSecs())
        assertTrue(guardBack.status().tamperDetected)
        assertEquals(-3600L, guardBack.status().clockSkewSecs)
    }

    @Test
    fun sameBootReloadAndRebootBackwardRtcClampProperly() {
        val clock1 = FakeClock(wall = 1_800_000_000L, elapsed = 500L, boot = 7)
        val guard1 = ClockGuard(clock1, persisted = null)
        clock1.wall += 30L
        clock1.elapsed += 30L
        guard1.effectiveNowSecs()
        val persisted = guard1.persistedAnchor()

        val clock2 = FakeClock(wall = 1_800_003_640L, elapsed = 540L, boot = 7)
        val guard2 = ClockGuard(clock2, persisted = persisted)
        assertEquals(1_800_000_040L, guard2.effectiveNowSecs())
        assertTrue(guard2.status().tamperDetected)

        val rebootClock = FakeClock(wall = 1_799_990_000L, elapsed = 10L, boot = 8)
        val rebootGuard = ClockGuard(rebootClock, persisted = persisted)
        assertEquals(1_800_000_030L, rebootGuard.effectiveNowSecs())
        assertTrue(rebootGuard.status().tamperDetected)
    }
}
