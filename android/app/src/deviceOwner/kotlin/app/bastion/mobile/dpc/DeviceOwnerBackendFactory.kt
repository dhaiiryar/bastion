package app.bastion.mobile.dpc

import android.app.Activity
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import app.bastion.mobile.core.deviceowner.DeviceOwnerApplyResult
import app.bastion.mobile.core.deviceowner.DeviceOwnerGateway
import app.bastion.mobile.core.deviceowner.DeviceOwnerPolicyController
import app.bastion.mobile.core.deviceowner.DeviceOwnerPolicyPlanner
import app.bastion.mobile.core.deviceowner.DeviceOwnerReleaseResult
import app.bastion.mobile.core.deviceowner.LockEngagement
import app.bastion.mobile.data.AppPreferencesEntity

/** Real DevicePolicyManager gateway compiled only into the `deviceOwner` product flavor. */
internal class AndroidDeviceOwnerGateway(
    private val dpm: DevicePolicyManager,
    private val adminComponent: ComponentName,
    private val packageName: String,
) : DeviceOwnerGateway {
    private fun requireOwner(): Result<Unit> =
        if (dpm.isDeviceOwnerApp(packageName)) {
            Result.success(Unit)
        } else {
            Result.failure(SecurityException("Bastion is not active as Device Owner."))
        }

    override fun isDeviceOwnerApp(): Boolean = try {
        dpm.isDeviceOwnerApp(packageName)
    } catch (_: Throwable) {
        false
    }

    override fun setUninstallBlocked(packageName: String, blocked: Boolean): Result<Unit> =
        requireOwner().mapCatching {
            dpm.setUninstallBlocked(adminComponent, packageName, blocked)
        }

    override fun addUserRestriction(key: String): Result<Unit> =
        requireOwner().mapCatching {
            dpm.addUserRestriction(adminComponent, key)
        }

    override fun clearUserRestriction(key: String): Result<Unit> =
        requireOwner().mapCatching {
            dpm.clearUserRestriction(adminComponent, key)
        }

    override fun setPackagesSuspended(packages: Array<String>, suspended: Boolean): Result<Array<String>> =
        requireOwner().mapCatching {
            dpm.setPackagesSuspended(adminComponent, packages, suspended)
        }

    override fun setAlwaysOnVpnPackage(vpnPackage: String?, lockdownEnabled: Boolean): Result<Unit> =
        requireOwner().mapCatching {
            dpm.setAlwaysOnVpnPackage(adminComponent, vpnPackage, lockdownEnabled)
        }

    override fun setLockTaskPackages(packages: Array<String>): Result<Unit> =
        requireOwner().mapCatching {
            dpm.setLockTaskPackages(adminComponent, packages)
        }

    @Suppress("DEPRECATION")
    override fun clearDeviceOwnerApp(): Result<Unit> =
        requireOwner().mapCatching {
            dpm.clearDeviceOwnerApp(packageName)
        }
}

/** Real Device Owner backend factory compiled only into the `deviceOwner` product flavor. */
object DeviceOwnerBackendFactory {
    private val realBackend = object : DeviceOwnerBackend {
        override val flavorSupported: Boolean = true

        override fun isDeviceOwnerActive(context: Context): Boolean {
            val dpm = context.getSystemService(DevicePolicyManager::class.java) ?: return false
            return try {
                dpm.isDeviceOwnerApp(context.packageName)
            } catch (_: Throwable) {
                false
            }
        }

        private fun controller(context: Context): DeviceOwnerPolicyController? {
            val dpm = context.getSystemService(DevicePolicyManager::class.java) ?: return null
            val admin = ComponentName(context, BastionDeviceAdminReceiver::class.java)
            return DeviceOwnerPolicyController(
                gateway = AndroidDeviceOwnerGateway(dpm, admin, context.packageName),
                flavorSupported = true,
            )
        }

        override fun applyPolicies(
            context: Context,
            prefs: AppPreferencesEntity,
            blockedPackages: Set<String>,
            homePackages: Set<String>,
            clearPreviousWhenInactive: Boolean,
        ): DeviceOwnerApplyResult {
            val ctrl = controller(context) ?: return DeviceOwnerApplyResult(
                applied = false,
                activeDeviceOwner = false,
                suspendedPackages = emptySet(),
                errors = emptyList(),
            )
            return ctrl.applyPolicies(
                desired = prefs.toDeviceOwnerDesiredPolicies(),
                blockedPackages = blockedPackages,
                homePackages = homePackages,
                previouslySuspended = DeviceOwnerPolicyPlanner.parseCsvPackages(
                    prefs.deviceOwnerSuspendedPackagesCsv,
                ),
                clearPreviousWhenInactive = clearPreviousWhenInactive,
            )
        }

        override fun releaseDeviceOwner(
            context: Context,
            prefs: AppPreferencesEntity,
            engagedLocks: List<LockEngagement>,
            verifiedLockIds: Set<String>,
            userConfirmedRelease: Boolean,
            blockedPackages: Set<String>,
        ): DeviceOwnerReleaseResult {
            val ctrl = controller(context) ?: return DeviceOwnerReleaseResult.Blocked(
                app.bastion.mobile.core.deviceowner.EscapeHatchDecision.Unavailable(
                    "DevicePolicyManager is unavailable on this device.",
                ),
            )
            return ctrl.releaseDeviceOwner(
                engagedLocks = engagedLocks,
                verifiedLockIds = verifiedLockIds,
                userConfirmedRelease = userConfirmedRelease,
                trackedSuspendedPackages = DeviceOwnerPolicyPlanner.parseCsvPackages(
                    prefs.deviceOwnerSuspendedPackagesCsv,
                ),
                blockedPackages = blockedPackages,
            )
        }

        override fun startLockTaskIfAllowed(activity: Activity): Result<Unit> = runCatching {
            val dpm = activity.getSystemService(DevicePolicyManager::class.java)
                ?: error("DevicePolicyManager is unavailable.")
            check(dpm.isDeviceOwnerApp(activity.packageName)) {
                "Bastion is not active as Device Owner."
            }
            check(dpm.isLockTaskPermitted(activity.packageName)) {
                "Enable LockTask kiosk mode before starting pinned mode."
            }
            activity.startLockTask()
        }

        override fun stopLockTaskIfActive(activity: Activity): Result<Unit> = runCatching {
            activity.stopLockTask()
        }
    }

    fun get(): DeviceOwnerBackend = realBackend
}
