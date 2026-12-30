package app.bastion.mobile.core.deviceowner

import app.bastion.mobile.core.ManagedBlock
import app.bastion.mobile.core.SafeRecovery

/** Shared identifiers and Android UserManager restriction keys for Bastion Device Owner mode. */
object DeviceOwnerConstants {
    const val PACKAGE_NAME = "app.bastion.mobile"
    const val COMPONENT_NAME = "$PACKAGE_NAME/.dpc.BastionDeviceAdminReceiver"
    const val SCHEDULE_LOCK_KIND = "schedule_lock"

    const val DISALLOW_UNINSTALL_APPS = "no_uninstall_apps"
    const val DISALLOW_SAFE_BOOT = "no_safe_boot"
    const val DISALLOW_CONFIG_DATE_TIME = "no_config_date_time"

    // Matches android.app.admin.DevicePolicyManager.PROVISIONING_MODE_FULLY_MANAGED_DEVICE.
    const val PROVISIONING_MODE_FULLY_MANAGED_DEVICE = 1

    const val EXTRA_ADMIN_OPT_IN = "bastion_opt_in"
    const val ADB_SET_DEVICE_OWNER_COMMAND =
        "adb shell dpm set-device-owner $COMPONENT_NAME"
}

/** User-opted-in managed policy flags. Every enforcement flag defaults to false. */
data class DeviceOwnerDesiredPolicies(
    val optedIn: Boolean = false,
    val blockBastionUninstall: Boolean = false,
    val disallowUninstallApps: Boolean = false,
    val disallowSafeBoot: Boolean = false,
    val disallowConfigDateTime: Boolean = false,
    val suspendBlockedApps: Boolean = false,
    val alwaysOnVpnLockdown: Boolean = false,
    val lockTaskEnabled: Boolean = false,
    val lockTaskAllowlist: Set<String> = emptySet(),
)

/** Concrete policy mutations computed only after verifying flavor, Device Owner, and opt-in gates. */
data class DeviceOwnerPlan(
    val shouldApply: Boolean,
    val blockBastionUninstall: Boolean,
    val disallowUninstallApps: Boolean,
    val disallowSafeBoot: Boolean,
    val disallowConfigDateTime: Boolean,
    val packagesToSuspend: Set<String>,
    val packagesToUnsuspend: Set<String>,
    val alwaysOnVpnLockdown: Boolean,
    val lockTaskPackages: Set<String>,
)

/** Abstraction over DevicePolicyManager so policy gating and release rollback are JVM-testable. */
interface DeviceOwnerGateway {
    fun isDeviceOwnerApp(): Boolean
    fun setUninstallBlocked(packageName: String, blocked: Boolean): Result<Unit>
    fun addUserRestriction(key: String): Result<Unit>
    fun clearUserRestriction(key: String): Result<Unit>
    fun setPackagesSuspended(packages: Array<String>, suspended: Boolean): Result<Array<String>>
    fun setAlwaysOnVpnPackage(vpnPackage: String?, lockdownEnabled: Boolean): Result<Unit>
    fun setLockTaskPackages(packages: Array<String>): Result<Unit>
    fun clearDeviceOwnerApp(): Result<Unit>
}

data class DeviceOwnerStepError(
    val step: String,
    val message: String,
)

data class DeviceOwnerApplyResult(
    val applied: Boolean,
    val activeDeviceOwner: Boolean,
    val suspendedPackages: Set<String>,
    val errors: List<DeviceOwnerStepError>,
)

sealed interface DeviceOwnerReleaseResult {
    data object Released : DeviceOwnerReleaseResult
    data class Blocked(val decision: EscapeHatchDecision) : DeviceOwnerReleaseResult
    data class RollbackFailed(val errors: List<DeviceOwnerStepError>) : DeviceOwnerReleaseResult
}

/** Pure policy gating, SafeRecovery filtering, and provisioning-mode resolution logic. */
object DeviceOwnerPolicyPlanner {
    fun isActionAllowed(
        flavorSupported: Boolean,
        isDeviceOwner: Boolean,
        optedIn: Boolean,
    ): Boolean = flavorSupported && isDeviceOwner && optedIn

    fun parseCsvPackages(raw: String): Set<String> =
        raw.split(',')
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .toSet()

    fun formatCsvPackages(packages: Set<String>): String =
        packages.map { it.trim() }
            .filter { it.isNotEmpty() }
            .toSortedSet()
            .joinToString(",")

    fun filterSuspendablePackages(
        blockedPackages: Set<String>,
        homePackages: Set<String> = emptySet(),
    ): Set<String> = blockedPackages
        .map { it.trim() }
        .filter { pkg ->
            pkg.isNotEmpty() &&
                pkg != DeviceOwnerConstants.PACKAGE_NAME &&
                !SafeRecovery.isExemptPackage(pkg, homePackages)
        }
        .toSet()

    fun computePlan(
        flavorSupported: Boolean,
        isDeviceOwner: Boolean,
        desired: DeviceOwnerDesiredPolicies,
        blockedPackages: Set<String>,
        homePackages: Set<String> = emptySet(),
        previouslySuspended: Set<String> = emptySet(),
    ): DeviceOwnerPlan {
        val allowed = isActionAllowed(flavorSupported, isDeviceOwner, desired.optedIn)
        if (!allowed) {
            return DeviceOwnerPlan(
                shouldApply = false,
                blockBastionUninstall = false,
                disallowUninstallApps = false,
                disallowSafeBoot = false,
                disallowConfigDateTime = false,
                packagesToSuspend = emptySet(),
                packagesToUnsuspend = previouslySuspended.filter { it.isNotBlank() }.toSet(),
                alwaysOnVpnLockdown = false,
                lockTaskPackages = emptySet(),
            )
        }

        val targetSuspended = if (desired.suspendBlockedApps) {
            filterSuspendablePackages(blockedPackages, homePackages)
        } else {
            emptySet()
        }
        val toUnsuspend = previouslySuspended
            .map { it.trim() }
            .filter { it.isNotEmpty() && it !in targetSuspended }
            .toSet()

        val lockTaskPackages = if (desired.lockTaskEnabled) {
            val cleanedAllowlist = desired.lockTaskAllowlist
                .map { it.trim() }
                .filter { it.isNotEmpty() && it !in targetSuspended }
            (cleanedAllowlist + DeviceOwnerConstants.PACKAGE_NAME).toSet()
        } else {
            emptySet()
        }

        return DeviceOwnerPlan(
            shouldApply = true,
            blockBastionUninstall = desired.blockBastionUninstall,
            disallowUninstallApps = desired.disallowUninstallApps,
            disallowSafeBoot = desired.disallowSafeBoot,
            disallowConfigDateTime = desired.disallowConfigDateTime,
            packagesToSuspend = targetSuspended,
            packagesToUnsuspend = toUnsuspend,
            alwaysOnVpnLockdown = desired.alwaysOnVpnLockdown,
            lockTaskPackages = lockTaskPackages,
        )
    }

    /**
     * Maps a block to its escape-hatch lock. An active schedule slot takes precedence because the
     * core rejects weakening edits for schedule-locked blocks until the slot ends, with no proof.
     */
    fun engagedLockFor(managed: ManagedBlock, scheduleSlotActive: Boolean): LockEngagement? {
        if (managed.block.settings.scheduleLock && scheduleSlotActive) {
            return LockEngagement(
                blockId = managed.id,
                blockName = managed.name,
                lockKind = DeviceOwnerConstants.SCHEDULE_LOCK_KIND,
                engaged = true,
                lockLength = null,
            )
        }
        if (managed.lockedNow && managed.block.lock.kind != "none") {
            return LockEngagement(
                blockId = managed.id,
                blockName = managed.name,
                lockKind = managed.block.lock.kind,
                engaged = true,
                lockLength = managed.block.lock.length,
            )
        }
        return null
    }

    /** Selects fully managed Device Owner mode only when offered by ManagedProvisioning. */
    fun resolveProvisioningMode(allowedModes: List<Int>?): Result<Int> {
        if (allowedModes.isNullOrEmpty()) {
            return Result.failure(
                IllegalArgumentException("Provisioning request omitted allowed provisioning modes."),
            )
        }
        return if (DeviceOwnerConstants.PROVISIONING_MODE_FULLY_MANAGED_DEVICE in allowedModes) {
            Result.success(DeviceOwnerConstants.PROVISIONING_MODE_FULLY_MANAGED_DEVICE)
        } else {
            Result.failure(
                IllegalStateException(
                    "Fully managed Device Owner mode is not offered in allowed modes: $allowedModes",
                ),
            )
        }
    }
}

/** Coordinates guarded policy application and safe, lock-gated Device Owner release. */
class DeviceOwnerPolicyController(
    private val gateway: DeviceOwnerGateway,
    private val flavorSupported: Boolean,
) {
    fun applyPolicies(
        desired: DeviceOwnerDesiredPolicies,
        blockedPackages: Set<String>,
        homePackages: Set<String> = emptySet(),
        previouslySuspended: Set<String> = emptySet(),
        clearPreviousWhenInactive: Boolean = true,
    ): DeviceOwnerApplyResult {
        if (!flavorSupported) {
            return DeviceOwnerApplyResult(
                applied = false,
                activeDeviceOwner = false,
                suspendedPackages = emptySet(),
                errors = emptyList(),
            )
        }
        val activeOwner = gateway.isDeviceOwnerApp()
        if (!activeOwner) {
            return DeviceOwnerApplyResult(
                applied = false,
                activeDeviceOwner = false,
                suspendedPackages = emptySet(),
                errors = emptyList(),
            )
        }

        val plan = DeviceOwnerPolicyPlanner.computePlan(
            flavorSupported = flavorSupported,
            isDeviceOwner = true,
            desired = desired,
            blockedPackages = blockedPackages,
            homePackages = homePackages,
            previouslySuspended = previouslySuspended,
        )
        val errors = mutableListOf<DeviceOwnerStepError>()

        if (!plan.shouldApply && !clearPreviousWhenInactive) {
            return DeviceOwnerApplyResult(
                applied = false,
                activeDeviceOwner = true,
                suspendedPackages = previouslySuspended,
                errors = emptyList(),
            )
        }

        recordFailure(errors, "setUninstallBlocked") {
            gateway.setUninstallBlocked(DeviceOwnerConstants.PACKAGE_NAME, plan.blockBastionUninstall)
        }
        applyRestriction(errors, DeviceOwnerConstants.DISALLOW_UNINSTALL_APPS, plan.disallowUninstallApps)
        applyRestriction(errors, DeviceOwnerConstants.DISALLOW_SAFE_BOOT, plan.disallowSafeBoot)
        applyRestriction(errors, DeviceOwnerConstants.DISALLOW_CONFIG_DATE_TIME, plan.disallowConfigDateTime)

        val remainingSuspended = applySuspensions(errors, plan.packagesToSuspend, plan.packagesToUnsuspend)

        recordFailure(errors, "setAlwaysOnVpnPackage") {
            if (plan.alwaysOnVpnLockdown) {
                gateway.setAlwaysOnVpnPackage(DeviceOwnerConstants.PACKAGE_NAME, true)
            } else {
                gateway.setAlwaysOnVpnPackage(null, false)
            }
        }

        recordFailure(errors, "setLockTaskPackages") {
            gateway.setLockTaskPackages(plan.lockTaskPackages.sorted().toTypedArray())
        }

        return DeviceOwnerApplyResult(
            applied = true,
            activeDeviceOwner = true,
            suspendedPackages = remainingSuspended,
            errors = errors,
        )
    }

    /**
     * Releases Device Owner ownership only after confirming lock-gate clearance, clearing every
     * managed restriction, unsuspending apps, removing Always-on VPN lockdown, and exiting LockTask.
     * Refuses to call `clearDeviceOwnerApp()` if any teardown step fails so the user is never stranded.
     */
    fun releaseDeviceOwner(
        engagedLocks: List<LockEngagement>,
        verifiedLockIds: Set<String>,
        userConfirmedRelease: Boolean,
        trackedSuspendedPackages: Set<String>,
        blockedPackages: Set<String> = emptySet(),
    ): DeviceOwnerReleaseResult {
        val activeOwner = flavorSupported && gateway.isDeviceOwnerApp()
        val decision = EscapeHatchEvaluator.evaluate(
            EscapeHatchRequest(
                flavorSupported = flavorSupported,
                isDeviceOwner = activeOwner,
                engagedLocks = engagedLocks,
                verifiedLockIds = verifiedLockIds,
                userConfirmedRelease = userConfirmedRelease,
            ),
        )
        if (decision != EscapeHatchDecision.Allowed) {
            return DeviceOwnerReleaseResult.Blocked(decision)
        }

        val errors = mutableListOf<DeviceOwnerStepError>()
        // Teardown order matters: drop kiosk mode and VPN lockdown first, then unsuspend apps,
        // clear user restrictions and uninstall blocks, and relinquish Device Owner last.
        recordFailure(errors, "clearLockTaskPackages") {
            gateway.setLockTaskPackages(emptyArray())
        }
        recordFailure(errors, "clearAlwaysOnVpn") {
            gateway.setAlwaysOnVpnPackage(null, false)
        }

        val toUnsuspend = (trackedSuspendedPackages + blockedPackages)
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .toSortedSet()
        if (toUnsuspend.isNotEmpty()) {
            val res = gateway.setPackagesSuspended(toUnsuspend.toTypedArray(), false)
            res.onSuccess { failed ->
                if (failed.isNotEmpty()) {
                    errors.add(
                        DeviceOwnerStepError(
                            step = "unsuspendPackages",
                            message = "Failed to unsuspend packages: ${failed.joinToString(", ")}",
                        ),
                    )
                }
            }.onFailure { err ->
                errors.add(
                    DeviceOwnerStepError(
                        step = "unsuspendPackages",
                        message = err.message ?: err::class.java.simpleName,
                    ),
                )
            }
        }

        recordFailure(errors, "clear_${DeviceOwnerConstants.DISALLOW_SAFE_BOOT}") {
            gateway.clearUserRestriction(DeviceOwnerConstants.DISALLOW_SAFE_BOOT)
        }
        recordFailure(errors, "clear_${DeviceOwnerConstants.DISALLOW_CONFIG_DATE_TIME}") {
            gateway.clearUserRestriction(DeviceOwnerConstants.DISALLOW_CONFIG_DATE_TIME)
        }
        recordFailure(errors, "clear_${DeviceOwnerConstants.DISALLOW_UNINSTALL_APPS}") {
            gateway.clearUserRestriction(DeviceOwnerConstants.DISALLOW_UNINSTALL_APPS)
        }
        recordFailure(errors, "clearUninstallBlocked") {
            gateway.setUninstallBlocked(DeviceOwnerConstants.PACKAGE_NAME, false)
        }

        if (errors.isNotEmpty()) {
            return DeviceOwnerReleaseResult.RollbackFailed(errors)
        }

        val clearRes = gateway.clearDeviceOwnerApp()
        clearRes.onFailure { err ->
            return DeviceOwnerReleaseResult.RollbackFailed(
                listOf(
                    DeviceOwnerStepError(
                        step = "clearDeviceOwnerApp",
                        message = err.message ?: err::class.java.simpleName,
                    ),
                ),
            )
        }
        return DeviceOwnerReleaseResult.Released
    }

    private fun applyRestriction(
        errors: MutableList<DeviceOwnerStepError>,
        key: String,
        enabled: Boolean,
    ) {
        recordFailure(errors, if (enabled) "add_$key" else "clear_$key") {
            if (enabled) gateway.addUserRestriction(key) else gateway.clearUserRestriction(key)
        }
    }

    private fun applySuspensions(
        errors: MutableList<DeviceOwnerStepError>,
        toSuspend: Set<String>,
        toUnsuspend: Set<String>,
    ): Set<String> {
        val currentlySuspended = mutableSetOf<String>()
        if (toUnsuspend.isNotEmpty()) {
            val sortedUnsuspend = toUnsuspend.toSortedSet()
            gateway.setPackagesSuspended(sortedUnsuspend.toTypedArray(), false)
                .onSuccess { failed ->
                    if (failed.isNotEmpty()) {
                        currentlySuspended.addAll(failed)
                        errors.add(
                            DeviceOwnerStepError(
                                step = "unsuspendPackages",
                                message = "Failed to unsuspend packages: ${failed.joinToString(", ")}",
                            ),
                        )
                    }
                }
                .onFailure { err ->
                    currentlySuspended.addAll(sortedUnsuspend)
                    errors.add(
                        DeviceOwnerStepError(
                            step = "unsuspendPackages",
                            message = err.message ?: err::class.java.simpleName,
                        ),
                    )
                }
        }
        if (toSuspend.isNotEmpty()) {
            val sortedSuspend = toSuspend.toSortedSet()
            gateway.setPackagesSuspended(sortedSuspend.toTypedArray(), true)
                .onSuccess { failed ->
                    val failedSet = failed.toSet()
                    currentlySuspended.addAll(sortedSuspend.filter { it !in failedSet })
                    if (failed.isNotEmpty()) {
                        errors.add(
                            DeviceOwnerStepError(
                                step = "suspendPackages",
                                message = "Failed to suspend packages: ${failed.joinToString(", ")}",
                            ),
                        )
                    }
                }
                .onFailure { err ->
                    errors.add(
                        DeviceOwnerStepError(
                            step = "suspendPackages",
                            message = err.message ?: err::class.java.simpleName,
                        ),
                    )
                }
        }
        return currentlySuspended
    }

    private fun recordFailure(
        errors: MutableList<DeviceOwnerStepError>,
        step: String,
        action: () -> Result<Unit>,
    ) {
        action().onFailure { err ->
            errors.add(
                DeviceOwnerStepError(
                    step = step,
                    message = err.message ?: err::class.java.simpleName,
                ),
            )
        }
    }
}
