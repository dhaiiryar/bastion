package app.bastion.mobile.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AppEnforcementPolicyTest {
    @Test
    fun shouldRunStandaloneServiceOnlyWhenDesiredAndVpnStopped() {
        assertFalse(AppEnforcementPolicy.shouldRunStandaloneService(appBlockingDesiredEnabled = false, vpnRunning = false))
        assertFalse(AppEnforcementPolicy.shouldRunStandaloneService(appBlockingDesiredEnabled = false, vpnRunning = true))
        assertFalse(AppEnforcementPolicy.shouldRunStandaloneService(appBlockingDesiredEnabled = true, vpnRunning = true))
        assertTrue(AppEnforcementPolicy.shouldRunStandaloneService(appBlockingDesiredEnabled = true, vpnRunning = false))
    }

    @Test
    fun shouldStopServiceOnStartHandlesVpnActiveAndSystemRestart() {
        assertTrue(
            AppEnforcementPolicy.shouldStopServiceOnStart(
                isSystemRestart = false,
                appBlockingDesiredEnabled = true,
                vpnRunning = true,
            ),
        )
        assertTrue(
            AppEnforcementPolicy.shouldStopServiceOnStart(
                isSystemRestart = true,
                appBlockingDesiredEnabled = false,
                vpnRunning = false,
            ),
        )
        assertFalse(
            AppEnforcementPolicy.shouldStopServiceOnStart(
                isSystemRestart = true,
                appBlockingDesiredEnabled = true,
                vpnRunning = false,
            ),
        )
        assertFalse(
            AppEnforcementPolicy.shouldStopServiceOnStart(
                isSystemRestart = false,
                appBlockingDesiredEnabled = false,
                vpnRunning = false,
            ),
        )
    }

    @Test
    fun resolveStatusCoversEveryCombination() {
        assertEquals(
            AppGuardStatus.OFF,
            AppEnforcementPolicy.resolveStatus(
                appBlockingDesiredEnabled = false,
                appGuardRunning = false,
                vpnRunning = false,
                usageStatsGranted = true,
            ),
        )
        assertEquals(
            AppGuardStatus.OFF,
            AppEnforcementPolicy.resolveStatus(
                appBlockingDesiredEnabled = false,
                appGuardRunning = false,
                vpnRunning = true,
                usageStatsGranted = true,
            ),
        )
        assertEquals(
            AppGuardStatus.PAUSED_FOR_VPN,
            AppEnforcementPolicy.resolveStatus(
                appBlockingDesiredEnabled = true,
                appGuardRunning = false,
                vpnRunning = true,
                usageStatsGranted = false,
            ),
        )
        assertEquals(
            AppGuardStatus.NEEDS_USAGE_ACCESS,
            AppEnforcementPolicy.resolveStatus(
                appBlockingDesiredEnabled = true,
                appGuardRunning = true,
                vpnRunning = false,
                usageStatsGranted = false,
            ),
        )
        assertEquals(
            AppGuardStatus.ACTIVE,
            AppEnforcementPolicy.resolveStatus(
                appBlockingDesiredEnabled = true,
                appGuardRunning = true,
                vpnRunning = false,
                usageStatsGranted = true,
            ),
        )
        assertEquals(
            AppGuardStatus.STARTING,
            AppEnforcementPolicy.resolveStatus(
                appBlockingDesiredEnabled = true,
                appGuardRunning = false,
                vpnRunning = false,
                usageStatsGranted = true,
            ),
        )
        assertEquals(
            AppGuardStatus.ACTIVE,
            AppEnforcementPolicy.resolveStatus(
                appBlockingDesiredEnabled = false,
                appGuardRunning = true,
                vpnRunning = false,
                usageStatsGranted = true,
            ),
        )
    }
}
