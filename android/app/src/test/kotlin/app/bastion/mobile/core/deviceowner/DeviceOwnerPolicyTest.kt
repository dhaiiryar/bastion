package app.bastion.mobile.core.deviceowner

import app.bastion.mobile.core.CoreBlock
import app.bastion.mobile.core.CoreBlockSettings
import app.bastion.mobile.core.CoreLock
import app.bastion.mobile.core.ManagedBlock
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream

/** Covers BAST-32 intent: Device Owner policy gating, SafeRecovery exemptions, escape-hatch state rules, provisioning mode, and QR checksum JSON generation. */
class DeviceOwnerPolicyTest {
    private class RecordingGateway(
        var isOwner: Boolean = true,
        var failStep: String? = null,
        var failSuspendPackages: Array<String> = emptyArray(),
        var failUnsuspendPackages: Array<String> = emptyArray(),
    ) : DeviceOwnerGateway {
        val calls = mutableListOf<String>()

        override fun isDeviceOwnerApp(): Boolean = isOwner

        override fun setUninstallBlocked(packageName: String, blocked: Boolean): Result<Unit> {
            calls.add("setUninstallBlocked:$packageName:$blocked")
            return maybeFail("setUninstallBlocked:$blocked")
        }

        override fun addUserRestriction(key: String): Result<Unit> {
            calls.add("addUserRestriction:$key")
            return maybeFail("addUserRestriction:$key")
        }

        override fun clearUserRestriction(key: String): Result<Unit> {
            calls.add("clearUserRestriction:$key")
            return maybeFail("clearUserRestriction:$key")
        }

        override fun setPackagesSuspended(packages: Array<String>, suspended: Boolean): Result<Array<String>> {
            calls.add("setPackagesSuspended:${packages.sorted().joinToString(",")}:$suspended")
            val step = if (suspended) "suspend" else "unsuspend"
            if (failStep == step) return Result.failure(IllegalStateException("Simulated $step failure"))
            return Result.success(if (suspended) failSuspendPackages else failUnsuspendPackages)
        }

        override fun setAlwaysOnVpnPackage(vpnPackage: String?, lockdownEnabled: Boolean): Result<Unit> {
            calls.add("setAlwaysOnVpnPackage:${vpnPackage ?: "null"}:$lockdownEnabled")
            return maybeFail("setAlwaysOnVpnPackage:$lockdownEnabled")
        }

        override fun setLockTaskPackages(packages: Array<String>): Result<Unit> {
            calls.add("setLockTaskPackages:${packages.sorted().joinToString(",")}")
            return maybeFail("setLockTaskPackages:${packages.isNotEmpty()}")
        }

        override fun clearDeviceOwnerApp(): Result<Unit> {
            calls.add("clearDeviceOwnerApp")
            return maybeFail("clearDeviceOwnerApp")
        }

        private fun maybeFail(tag: String): Result<Unit> =
            if (failStep == tag) Result.failure(IllegalStateException("Simulated failure on $tag")) else Result.success(Unit)
    }

    @Test
    fun policyGatingBlocksAllDpmCallsWhenInactiveOrUnsupported() {
        val allEnabled = DeviceOwnerDesiredPolicies(
            optedIn = true,
            blockBastionUninstall = true,
            disallowUninstallApps = true,
            disallowSafeBoot = true,
            disallowConfigDateTime = true,
            suspendBlockedApps = true,
            alwaysOnVpnLockdown = true,
            lockTaskEnabled = true,
            lockTaskAllowlist = setOf("com.example.calculator"),
        )

        val unsupportedGateway = RecordingGateway(isOwner = true)
        val unsupported = DeviceOwnerPolicyController(unsupportedGateway, flavorSupported = false)
            .applyPolicies(allEnabled, setOf("com.example.social"))
        assertFalse(unsupported.applied)
        assertFalse(unsupported.activeDeviceOwner)
        assertTrue(unsupportedGateway.calls.isEmpty())

        val notOwnerGateway = RecordingGateway(isOwner = false)
        val notOwner = DeviceOwnerPolicyController(notOwnerGateway, flavorSupported = true)
            .applyPolicies(allEnabled, setOf("com.example.social"))
        assertFalse(notOwner.applied)
        assertFalse(notOwner.activeDeviceOwner)
        assertTrue(notOwnerGateway.calls.isEmpty())

        val optedOutPlan = DeviceOwnerPolicyPlanner.computePlan(
            flavorSupported = true,
            isDeviceOwner = true,
            desired = allEnabled.copy(optedIn = false),
            blockedPackages = setOf("com.example.social"),
            previouslySuspended = setOf("com.example.social"),
        )
        assertFalse(optedOutPlan.shouldApply)
        assertFalse(optedOutPlan.blockBastionUninstall)
        assertFalse(optedOutPlan.disallowUninstallApps)
        assertFalse(optedOutPlan.disallowSafeBoot)
        assertFalse(optedOutPlan.disallowConfigDateTime)
        assertFalse(optedOutPlan.alwaysOnVpnLockdown)
        assertTrue(optedOutPlan.packagesToSuspend.isEmpty())
        assertEquals(setOf("com.example.social"), optedOutPlan.packagesToUnsuspend)
        assertTrue(optedOutPlan.lockTaskPackages.isEmpty())
    }

    @Test
    fun safeRecoveryAndHomePackagesAreNeverSuspendedAndNeverBlockedFromExit() {
        val blocked = setOf(
            "app.bastion.mobile",
            "com.android.settings",
            "com.android.systemui",
            "com.google.android.packageinstaller",
            "com.example.launcher",
            "com.example.video",
            "com.example.social",
            "   ",
        )
        val plan = DeviceOwnerPolicyPlanner.computePlan(
            flavorSupported = true,
            isDeviceOwner = true,
            desired = DeviceOwnerDesiredPolicies(
                optedIn = true,
                suspendBlockedApps = true,
                lockTaskEnabled = true,
                lockTaskAllowlist = setOf("com.example.notes", "com.example.video"),
            ),
            blockedPackages = blocked,
            homePackages = setOf("com.example.launcher"),
            previouslySuspended = setOf("com.example.old"),
        )
        assertEquals(setOf("com.example.social", "com.example.video"), plan.packagesToSuspend)
        assertEquals(setOf("com.example.old"), plan.packagesToUnsuspend)
        // Always retains Bastion in LockTask allowlist and excludes suspended packages.
        assertEquals(setOf("app.bastion.mobile", "com.example.notes"), plan.lockTaskPackages)
    }

    @Test
    fun applyPoliciesInvokesAllActiveTogglesAndTracksFailedSuspensions() {
        val gateway = RecordingGateway(
            isOwner = true,
            failSuspendPackages = arrayOf("com.example.stubborn"),
        )
        val ctrl = DeviceOwnerPolicyController(gateway, flavorSupported = true)
        val res = ctrl.applyPolicies(
            desired = DeviceOwnerDesiredPolicies(
                optedIn = true,
                blockBastionUninstall = true,
                disallowUninstallApps = true,
                disallowSafeBoot = true,
                disallowConfigDateTime = true,
                suspendBlockedApps = true,
                alwaysOnVpnLockdown = true,
                lockTaskEnabled = true,
                lockTaskAllowlist = setOf("com.example.reader"),
            ),
            blockedPackages = setOf("com.example.social", "com.example.stubborn"),
            previouslySuspended = setOf("com.example.released"),
        )
        assertTrue(res.applied)
        assertTrue(res.activeDeviceOwner)
        assertEquals(setOf("com.example.social"), res.suspendedPackages)
        assertEquals(1, res.errors.size)
        assertEquals("suspendPackages", res.errors.single().step)
        assertTrue(gateway.calls.contains("setUninstallBlocked:app.bastion.mobile:true"))
        assertTrue(gateway.calls.contains("addUserRestriction:${DeviceOwnerConstants.DISALLOW_UNINSTALL_APPS}"))
        assertTrue(gateway.calls.contains("addUserRestriction:${DeviceOwnerConstants.DISALLOW_SAFE_BOOT}"))
        assertTrue(gateway.calls.contains("addUserRestriction:${DeviceOwnerConstants.DISALLOW_CONFIG_DATE_TIME}"))
        assertTrue(gateway.calls.contains("setAlwaysOnVpnPackage:app.bastion.mobile:true"))
        assertTrue(gateway.calls.contains("setLockTaskPackages:app.bastion.mobile,com.example.reader"))
        assertTrue(gateway.calls.contains("setPackagesSuspended:com.example.released:false"))
        assertTrue(gateway.calls.contains("setPackagesSuspended:com.example.social,com.example.stubborn:true"))
    }

    @Test
    fun escapeHatchRefusesReleaseWhileUnverifiedLocksExistOrConfirmationMissing() {
        val lockA = LockEngagement("a", "Focus", "password", engaged = true)
        val lockB = LockEngagement("b", "Timer", "until", engaged = true)
        val expired = LockEngagement("c", "Old", "until", engaged = false)

        val unavailableFlavor = EscapeHatchEvaluator.evaluate(
            EscapeHatchRequest(false, true, emptyList(), emptySet(), true),
        )
        assertTrue(unavailableFlavor is EscapeHatchDecision.Unavailable)

        val notOwner = EscapeHatchEvaluator.evaluate(
            EscapeHatchRequest(true, false, emptyList(), emptySet(), true),
        )
        assertTrue(notOwner is EscapeHatchDecision.Unavailable)

        val lockedBoth = EscapeHatchEvaluator.evaluate(
            EscapeHatchRequest(true, true, listOf(lockA, lockB, expired), emptySet(), true),
        )
        assertTrue(lockedBoth is EscapeHatchDecision.Locked)
        assertEquals(listOf("a", "b"), (lockedBoth as EscapeHatchDecision.Locked).unverifiedLocks.map { it.blockId })

        val partiallyVerified = EscapeHatchEvaluator.evaluate(
            EscapeHatchRequest(true, true, listOf(lockA, lockB), setOf("a"), true),
        )
        assertTrue(partiallyVerified is EscapeHatchDecision.Locked)
        assertEquals(listOf("b"), (partiallyVerified as EscapeHatchDecision.Locked).unverifiedLocks.map { it.blockId })

        val needsConfirm = EscapeHatchEvaluator.evaluate(
            EscapeHatchRequest(true, true, listOf(lockA, expired), setOf("a"), userConfirmedRelease = false),
        )
        assertEquals(EscapeHatchDecision.ConfirmationRequired, needsConfirm)

        val allowed = EscapeHatchEvaluator.evaluate(
            EscapeHatchRequest(true, true, listOf(lockA, expired), setOf("a"), userConfirmedRelease = true),
        )
        assertEquals(EscapeHatchDecision.Allowed, allowed)
    }

    @Test
    fun releaseDeviceOwnerClearsRestrictionsInSafeOrderAndAbortsBeforeClearOnRollbackError() {
        val gateway = RecordingGateway(isOwner = true)
        val ctrl = DeviceOwnerPolicyController(gateway, flavorSupported = true)

        // Blocked while lock unverified -> zero DPM mutation calls.
        val blocked = ctrl.releaseDeviceOwner(
            engagedLocks = listOf(LockEngagement("lock-1", "Deep Work", "password", engaged = true)),
            verifiedLockIds = emptySet(),
            userConfirmedRelease = true,
            trackedSuspendedPackages = setOf("com.example.social"),
        )
        assertTrue(blocked is DeviceOwnerReleaseResult.Blocked)
        assertTrue(gateway.calls.isEmpty())

        // Rollback failure -> refuses to call clearDeviceOwnerApp so user can retry clearing.
        val failingGateway = RecordingGateway(
            isOwner = true,
            failStep = "clearUserRestriction:${DeviceOwnerConstants.DISALLOW_SAFE_BOOT}",
        )
        val failed = DeviceOwnerPolicyController(failingGateway, flavorSupported = true)
            .releaseDeviceOwner(
                engagedLocks = emptyList(),
                verifiedLockIds = emptySet(),
                userConfirmedRelease = true,
                trackedSuspendedPackages = setOf("com.example.social"),
            )
        assertTrue(failed is DeviceOwnerReleaseResult.RollbackFailed)
        assertFalse(failingGateway.calls.contains("clearDeviceOwnerApp"))

        // Clean release -> verifies exact teardown ordering with clearDeviceOwnerApp last.
        val cleanGateway = RecordingGateway(isOwner = true)
        val released = DeviceOwnerPolicyController(cleanGateway, flavorSupported = true)
            .releaseDeviceOwner(
                engagedLocks = listOf(LockEngagement("lock-1", "Deep Work", "password", engaged = true)),
                verifiedLockIds = setOf("lock-1"),
                userConfirmedRelease = true,
                trackedSuspendedPackages = setOf("com.example.social"),
                blockedPackages = setOf("com.example.video"),
            )
        assertEquals(DeviceOwnerReleaseResult.Released, released)
        assertEquals(
            listOf(
                "setLockTaskPackages:",
                "setAlwaysOnVpnPackage:null:false",
                "setPackagesSuspended:com.example.social,com.example.video:false",
                "clearUserRestriction:${DeviceOwnerConstants.DISALLOW_SAFE_BOOT}",
                "clearUserRestriction:${DeviceOwnerConstants.DISALLOW_CONFIG_DATE_TIME}",
                "clearUserRestriction:${DeviceOwnerConstants.DISALLOW_UNINSTALL_APPS}",
                "setUninstallBlocked:app.bastion.mobile:false",
                "clearDeviceOwnerApp",
            ),
            cleanGateway.calls,
        )
    }

    @Test
    fun provisioningModeSelectsFullyManagedOnlyWhenOffered() {
        assertEquals(
            Result.success(DeviceOwnerConstants.PROVISIONING_MODE_FULLY_MANAGED_DEVICE),
            DeviceOwnerPolicyPlanner.resolveProvisioningMode(listOf(2, 1)),
        )
        assertTrue(DeviceOwnerPolicyPlanner.resolveProvisioningMode(listOf(2, 3)).isFailure)
        assertTrue(DeviceOwnerPolicyPlanner.resolveProvisioningMode(emptyList()).isFailure)
        assertTrue(DeviceOwnerPolicyPlanner.resolveProvisioningMode(null).isFailure)
    }

    @Test
    fun scheduleLockedBlockGatesEscapeHatchDuringActiveSlot() {
        fun block(settings: CoreBlockSettings, lock: CoreLock = CoreLock(kind = "none")) = ManagedBlock(
            block = CoreBlock(id = "schedule-block", settings = settings, lock = lock),
            createdAtSecs = 0L,
            updatedAtSecs = 0L,
            breakAnchorEpochSecs = null,
            sessionStartEpochSecs = null,
        )
        val scheduleLocked = block(CoreBlockSettings(name = "Late-night focus", scheduleLock = true))
        val scheduleUnlocked = block(CoreBlockSettings(name = "Late-night focus", scheduleLock = false))

        assertEquals(
            LockEngagement(
                blockId = "schedule-block",
                blockName = "Late-night focus",
                lockKind = DeviceOwnerConstants.SCHEDULE_LOCK_KIND,
                engaged = true,
                lockLength = null,
            ),
            DeviceOwnerPolicyPlanner.engagedLockFor(scheduleLocked, scheduleSlotActive = true),
        )
        assertNull(DeviceOwnerPolicyPlanner.engagedLockFor(scheduleLocked, scheduleSlotActive = false))
        assertNull(DeviceOwnerPolicyPlanner.engagedLockFor(scheduleUnlocked, scheduleSlotActive = true))

        val passwordLocked = block(
            CoreBlockSettings(name = "Exam week", scheduleLock = true),
            CoreLock(kind = "password", length = 12),
        )
        val passwordEngaged = passwordLocked.copy(lockedNow = true)
        // An active schedule slot outranks a proof-verifiable password lock, matching core weakening checks.
        assertEquals(
            DeviceOwnerConstants.SCHEDULE_LOCK_KIND,
            DeviceOwnerPolicyPlanner.engagedLockFor(passwordEngaged, scheduleSlotActive = true)?.lockKind,
        )
        val passwordOnly = DeviceOwnerPolicyPlanner.engagedLockFor(passwordEngaged, scheduleSlotActive = false)
        assertEquals("password", passwordOnly?.lockKind)
        assertEquals(12, passwordOnly?.lockLength)
    }

    @Test
    fun qrProvisioningChecksumMatchesSha256UnpaddedBase64UrlAndValidatesInputs() {
        // Fixture digest computed independently (sha256sum + openssl base64 -A) and chosen to
        // contain both base64url-only characters '-' and '_' (32-byte digest -> 43 chars unpadded).
        val sample = "bastion-device-owner-fixture-0".toByteArray(Charsets.UTF_8)
        val expectedChecksum = "baFjKpKuagCHup9e5cFnfJiDTx_n6vDMlCSz72GkX-c"
        assertTrue(expectedChecksum.contains('-'))
        assertTrue(expectedChecksum.contains('_'))

        val computedBytes = QrProvisioningGenerator.computeSha256Base64Url(sample)
        val computedStream = QrProvisioningGenerator.computeSha256Base64Url(ByteArrayInputStream(sample))
        assertEquals(expectedChecksum, computedBytes)
        assertEquals(expectedChecksum, computedStream)
        assertEquals(43, computedBytes.length)
        assertFalse(computedBytes.contains('='))
        assertFalse(computedBytes.contains('+'))
        assertFalse(computedBytes.contains('/'))
        assertTrue(QrProvisioningGenerator.isValidUnpaddedBase64UrlSha256(computedBytes))

        // Reject padded, wrong length, and standard base64 characters.
        assertFalse(QrProvisioningGenerator.isValidUnpaddedBase64UrlSha256("$computedBytes="))
        assertFalse(QrProvisioningGenerator.isValidUnpaddedBase64UrlSha256("A".repeat(42)))
        assertFalse(QrProvisioningGenerator.isValidUnpaddedBase64UrlSha256("+" + "A".repeat(42)))
        assertFalse(QrProvisioningGenerator.isValidUnpaddedBase64UrlSha256("/" + "A".repeat(42)))

        // Reject insecure or credential-bearing URLs.
        assertTrue(
            QrProvisioningGenerator.generateJson(
                QrProvisioningConfig("http://example.com/app.apk", computedBytes),
            ).isFailure,
        )
        assertTrue(
            QrProvisioningGenerator.generateJson(
                QrProvisioningConfig("https://user:pass@example.com/app.apk", computedBytes),
            ).isFailure,
        )
        assertTrue(
            QrProvisioningGenerator.generateJson(
                QrProvisioningConfig("https://example.com/app.apk", "$computedBytes="),
            ).isFailure,
        )

        val jsonText = QrProvisioningGenerator.generateJson(
            QrProvisioningConfig(
                downloadUrl = "https://github.com/dhaiiryar/bastion/releases/download/v0.2.0/bastion-android-v0.2.0-device-owner.apk",
                checksumBase64Url = computedBytes,
                leaveAllSystemAppsEnabled = true,
                wifiSsid = "ProvisionWifi",
                wifiPassword = "secret",
                wifiSecurityType = "wpa",
                optInOnProvision = false,
            ),
        ).getOrThrow()
        val obj = Json.parseToJsonElement(jsonText).jsonObject
        assertEquals(
            DeviceOwnerConstants.COMPONENT_NAME,
            obj["android.app.extra.PROVISIONING_DEVICE_ADMIN_COMPONENT_NAME"]!!.jsonPrimitive.content,
        )
        assertEquals(
            computedBytes,
            obj["android.app.extra.PROVISIONING_DEVICE_ADMIN_PACKAGE_CHECKSUM"]!!.jsonPrimitive.content,
        )
        assertEquals(
            true,
            obj["android.app.extra.PROVISIONING_LEAVE_ALL_SYSTEM_APPS_ENABLED"]!!.jsonPrimitive.boolean,
        )
        assertEquals(
            "WPA",
            obj["android.app.extra.PROVISIONING_WIFI_SECURITY_TYPE"]!!.jsonPrimitive.content,
        )
        assertFalse(obj.containsKey("android.app.extra.PROVISIONING_ADMIN_EXTRAS_BUNDLE"))
        assertEquals(
            "adb shell dpm set-device-owner app.bastion.mobile/.dpc.BastionDeviceAdminReceiver",
            DeviceOwnerConstants.ADB_SET_DEVICE_OWNER_COMMAND,
        )
    }
}
