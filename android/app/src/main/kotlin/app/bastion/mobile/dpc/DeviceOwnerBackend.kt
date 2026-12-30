package app.bastion.mobile.dpc

import android.app.Activity
import android.content.Context
import app.bastion.mobile.core.deviceowner.DeviceOwnerApplyResult
import app.bastion.mobile.core.deviceowner.DeviceOwnerDesiredPolicies
import app.bastion.mobile.core.deviceowner.DeviceOwnerReleaseResult
import app.bastion.mobile.core.deviceowner.LockEngagement
import app.bastion.mobile.data.AppPreferencesEntity

/** Helper converting persisted Room preferences into pure Device Owner desired policies. */
fun AppPreferencesEntity.toDeviceOwnerDesiredPolicies(): DeviceOwnerDesiredPolicies =
    DeviceOwnerDesiredPolicies(
        optedIn = deviceOwnerOptInEnabled,
        blockBastionUninstall = deviceOwnerBlockUninstall,
        disallowUninstallApps = deviceOwnerDisallowUninstallApps,
        disallowSafeBoot = deviceOwnerDisallowSafeBoot,
        disallowConfigDateTime = deviceOwnerDisallowConfigDateTime,
        suspendBlockedApps = deviceOwnerSuspendBlockedApps,
        alwaysOnVpnLockdown = deviceOwnerAlwaysOnVpnLockdown,
        lockTaskEnabled = deviceOwnerLockTaskEnabled,
        lockTaskAllowlist = app.bastion.mobile.core.deviceowner.DeviceOwnerPolicyPlanner
            .parseCsvPackages(deviceOwnerLockTaskAllowlistCsv),
    )

/**
 * Flavor-isolated bridge to DevicePolicyManager.
 * `standard` supplies a no-op backend with zero BIND_DEVICE_ADMIN surface;
 * `deviceOwner` supplies the real DevicePolicyManager implementation.
 */
interface DeviceOwnerBackend {
    val flavorSupported: Boolean

    fun isDeviceOwnerActive(context: Context): Boolean

    fun applyPolicies(
        context: Context,
        prefs: AppPreferencesEntity,
        blockedPackages: Set<String>,
        homePackages: Set<String>,
        clearPreviousWhenInactive: Boolean = true,
    ): DeviceOwnerApplyResult

    fun releaseDeviceOwner(
        context: Context,
        prefs: AppPreferencesEntity,
        engagedLocks: List<LockEngagement>,
        verifiedLockIds: Set<String>,
        userConfirmedRelease: Boolean,
        blockedPackages: Set<String>,
    ): DeviceOwnerReleaseResult

    fun startLockTaskIfAllowed(activity: Activity): Result<Unit>

    fun stopLockTaskIfActive(activity: Activity): Result<Unit>
}
