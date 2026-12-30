package app.bastion.mobile.core

/** Display status for the standalone app guard service (when local VPN is off). */
enum class AppGuardStatus {
    OFF,
    STARTING,
    ACTIVE,
    PAUSED_FOR_VPN,
    NEEDS_USAGE_ACCESS,
}

/**
 * Pure lifecycle and UI status rules for standalone `BastionEnforcementService`.
 * When `BastionVpnService` is running, VPN owns `EnforcementCoordinator` so both
 * services never duplicate work or post two ongoing notifications.
 */
object AppEnforcementPolicy {
    fun shouldRunStandaloneService(
        appBlockingDesiredEnabled: Boolean,
        vpnRunning: Boolean,
    ): Boolean = appBlockingDesiredEnabled && !vpnRunning

    fun shouldStopServiceOnStart(
        isSystemRestart: Boolean,
        appBlockingDesiredEnabled: Boolean,
        vpnRunning: Boolean,
    ): Boolean {
        if (vpnRunning) return true
        return isSystemRestart && !appBlockingDesiredEnabled
    }

    fun resolveStatus(
        appBlockingDesiredEnabled: Boolean,
        appGuardRunning: Boolean,
        vpnRunning: Boolean,
        usageStatsGranted: Boolean,
    ): AppGuardStatus = when {
        vpnRunning && appBlockingDesiredEnabled -> AppGuardStatus.PAUSED_FOR_VPN
        vpnRunning -> AppGuardStatus.OFF
        appBlockingDesiredEnabled && !usageStatsGranted -> AppGuardStatus.NEEDS_USAGE_ACCESS
        appGuardRunning -> AppGuardStatus.ACTIVE
        appBlockingDesiredEnabled -> AppGuardStatus.STARTING
        else -> AppGuardStatus.OFF
    }
}
