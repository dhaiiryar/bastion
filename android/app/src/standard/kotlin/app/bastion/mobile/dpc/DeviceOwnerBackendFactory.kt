package app.bastion.mobile.dpc

import android.app.Activity
import android.content.Context
import app.bastion.mobile.core.deviceowner.DeviceOwnerApplyResult
import app.bastion.mobile.core.deviceowner.DeviceOwnerReleaseResult
import app.bastion.mobile.core.deviceowner.EscapeHatchDecision
import app.bastion.mobile.core.deviceowner.LockEngagement
import app.bastion.mobile.data.AppPreferencesEntity

/** Standard (Play / F-Droid) flavor stub with no DevicePolicyManager or BIND_DEVICE_ADMIN usage. */
object DeviceOwnerBackendFactory {
    private val noOpBackend = object : DeviceOwnerBackend {
        override val flavorSupported: Boolean = false

        override fun isDeviceOwnerActive(context: Context): Boolean = false

        override fun applyPolicies(
            context: Context,
            prefs: AppPreferencesEntity,
            blockedPackages: Set<String>,
            homePackages: Set<String>,
            clearPreviousWhenInactive: Boolean,
        ): DeviceOwnerApplyResult = DeviceOwnerApplyResult(
            applied = false,
            activeDeviceOwner = false,
            suspendedPackages = emptySet(),
            errors = emptyList(),
        )

        override fun releaseDeviceOwner(
            context: Context,
            prefs: AppPreferencesEntity,
            engagedLocks: List<LockEngagement>,
            verifiedLockIds: Set<String>,
            userConfirmedRelease: Boolean,
            blockedPackages: Set<String>,
        ): DeviceOwnerReleaseResult = DeviceOwnerReleaseResult.Blocked(
            EscapeHatchDecision.Unavailable(
                "This build flavor does not include Device Owner support.",
            ),
        )

        override fun startLockTaskIfAllowed(activity: Activity): Result<Unit> =
            Result.failure(UnsupportedOperationException("Device Owner is unavailable in this build."))

        override fun stopLockTaskIfActive(activity: Activity): Result<Unit> = Result.success(Unit)
    }

    fun get(): DeviceOwnerBackend = noOpBackend
}
