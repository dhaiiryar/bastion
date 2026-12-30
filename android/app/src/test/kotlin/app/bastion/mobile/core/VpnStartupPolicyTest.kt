package app.bastion.mobile.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnStartupPolicyTest {
    @Test
    fun startTriggerParsingAndAutoStartClassification() {
        assertEquals(VpnStartTrigger.EXPLICIT, VpnStartTrigger.fromExtra(null))
        assertEquals(VpnStartTrigger.EXPLICIT, VpnStartTrigger.fromExtra("unknown"))
        assertEquals(VpnStartTrigger.BOOT, VpnStartTrigger.fromExtra("BOOT"))
        assertEquals(VpnStartTrigger.PACKAGE_REPLACED, VpnStartTrigger.fromExtra("PACKAGE_REPLACED"))
        assertEquals(VpnStartTrigger.SYSTEM_RESTART, VpnStartTrigger.fromExtra("SYSTEM_RESTART"))
        assertEquals(VpnStartTrigger.REBUILD, VpnStartTrigger.fromExtra("REBUILD"))

        assertTrue(VpnStartTrigger.BOOT.isAutoStart)
        assertTrue(VpnStartTrigger.PACKAGE_REPLACED.isAutoStart)
        assertTrue(VpnStartTrigger.SYSTEM_RESTART.isAutoStart)
        assertFalse(VpnStartTrigger.EXPLICIT.isAutoStart)
        assertFalse(VpnStartTrigger.REBUILD.isAutoStart)

        assertEquals(
            VpnStartTrigger.SYSTEM_RESTART,
            VpnStartupPolicy.resolveStartTrigger(intentAction = null, extraTrigger = null),
        )
        assertEquals(
            VpnStartTrigger.SYSTEM_RESTART,
            VpnStartupPolicy.resolveStartTrigger(
                intentAction = VpnStartupPolicy.VPN_SERVICE_INTERFACE_ACTION,
                extraTrigger = null,
            ),
        )
        assertEquals(
            VpnStartTrigger.EXPLICIT,
            VpnStartupPolicy.resolveStartTrigger(
                intentAction = "app.bastion.mobile.START_VPN",
                extraTrigger = null,
            ),
        )
        assertEquals(
            VpnStartTrigger.BOOT,
            VpnStartupPolicy.resolveStartTrigger(
                intentAction = "app.bastion.mobile.START_VPN",
                extraTrigger = "BOOT",
            ),
        )
        assertEquals(
            VpnStartTrigger.PACKAGE_REPLACED,
            VpnStartupPolicy.resolveStartTrigger(
                intentAction = VpnStartupPolicy.VPN_SERVICE_INTERFACE_ACTION,
                extraTrigger = "PACKAGE_REPLACED",
            ),
        )
    }

    @Test
    fun evaluateBootStartStartsVpnWhenDesiredConsentedAndNoConflict() {
        val plan = VpnStartupPolicy.evaluateBootStart(
            vpnDesiredEnabled = true,
            appBlockingDesiredEnabled = true,
            hasVpnConsent = true,
            otherVpnActive = false,
            isPackageReplaced = false,
        )
        assertTrue(plan.startVpn)
        assertFalse(plan.startAppEnforcement)
        assertNull(plan.alertTitle)
        assertNull(plan.failureMessage)
    }

    @Test
    fun evaluateBootStartExplainsOtherVpnAndKeepsAppEnforcementWhenDesired() {
        val bootPlan = VpnStartupPolicy.evaluateBootStart(
            vpnDesiredEnabled = true,
            appBlockingDesiredEnabled = true,
            hasVpnConsent = true,
            otherVpnActive = true,
            isPackageReplaced = false,
        )
        assertFalse(bootPlan.startVpn)
        assertTrue(bootPlan.startAppEnforcement)
        assertEquals("other_vpn_active", bootPlan.logReason)
        assertEquals("Website blocking stopped", bootPlan.alertTitle)
        assertTrue(bootPlan.failureMessage!!.contains("after your phone restarted"))
        assertTrue(bootPlan.failureMessage!!.contains("another VPN is on"))

        val updatePlan = VpnStartupPolicy.evaluateBootStart(
            vpnDesiredEnabled = true,
            appBlockingDesiredEnabled = false,
            hasVpnConsent = true,
            otherVpnActive = true,
            isPackageReplaced = true,
        )
        assertFalse(updatePlan.startVpn)
        assertFalse(updatePlan.startAppEnforcement)
        assertTrue(updatePlan.failureMessage!!.contains("after an app update"))
    }

    @Test
    fun evaluateBootStartExplainsMissingConsent() {
        val plan = VpnStartupPolicy.evaluateBootStart(
            vpnDesiredEnabled = true,
            appBlockingDesiredEnabled = true,
            hasVpnConsent = false,
            otherVpnActive = false,
            isPackageReplaced = false,
        )
        assertFalse(plan.startVpn)
        assertTrue(plan.startAppEnforcement)
        assertEquals("missing_vpn_consent", plan.logReason)
        assertEquals("Website blocking stopped", plan.alertTitle)
        assertTrue(plan.failureMessage!!.contains("Android needs your permission first"))
    }

    @Test
    fun evaluateBootStartRoutesAppOnlyBlocksToAppGuardWithoutVpnOrAlerts() {
        val appOnly = VpnStartupPolicy.evaluateBootStart(
            vpnDesiredEnabled = true,
            appBlockingDesiredEnabled = false,
            hasVpnConsent = false,
            otherVpnActive = true,
            isPackageReplaced = false,
            hasWebRules = false,
            hasAppRules = true,
        )
        assertFalse(appOnly.startVpn)
        assertTrue(appOnly.startAppEnforcement)
        assertNull(appOnly.alertTitle)
        assertNull(appOnly.failureMessage)
        assertNull(appOnly.logReason)

        val noRules = VpnStartupPolicy.evaluateBootStart(
            vpnDesiredEnabled = true,
            appBlockingDesiredEnabled = false,
            hasVpnConsent = true,
            otherVpnActive = false,
            isPackageReplaced = false,
            hasWebRules = false,
            hasAppRules = false,
        )
        assertFalse(noRules.startVpn)
        assertFalse(noRules.startAppEnforcement)
        assertNull(noRules.alertTitle)
        assertNull(noRules.failureMessage)
        assertNull(noRules.logReason)

        val webAndApp = VpnStartupPolicy.evaluateBootStart(
            vpnDesiredEnabled = true,
            appBlockingDesiredEnabled = true,
            hasVpnConsent = true,
            otherVpnActive = false,
            isPackageReplaced = false,
            hasWebRules = true,
            hasAppRules = true,
        )
        assertTrue(webAndApp.startVpn)
        assertFalse(webAndApp.startAppEnforcement)
    }

    @Test
    fun evaluateBootStartLeavesVpnOffQuietlyWhenNotDesired() {
        val appOnly = VpnStartupPolicy.evaluateBootStart(
            vpnDesiredEnabled = false,
            appBlockingDesiredEnabled = true,
            hasVpnConsent = false,
            otherVpnActive = true,
            isPackageReplaced = false,
        )
        assertFalse(appOnly.startVpn)
        assertTrue(appOnly.startAppEnforcement)
        assertNull(appOnly.alertTitle)
        assertNull(appOnly.failureMessage)
    }

    @Test
    fun bootStartDefersVpnToOsAlwaysOnOnlyForOwnPackageOnBootWithWebRules() {
        assertTrue(
            VpnStartupPolicy.shouldDeferBootVpnToOsAlwaysOn(
                isBootCompleted = true,
                packageName = "app.bastion.mobile",
                alwaysOnVpnPackage = "app.bastion.mobile",
                vpnDesiredEnabled = true,
                hasWebRules = true,
            ),
        )
        assertFalse(
            VpnStartupPolicy.shouldDeferBootVpnToOsAlwaysOn(
                isBootCompleted = false,
                packageName = "app.bastion.mobile",
                alwaysOnVpnPackage = "app.bastion.mobile",
                vpnDesiredEnabled = true,
                hasWebRules = true,
            ),
        )
        assertFalse(
            VpnStartupPolicy.shouldDeferBootVpnToOsAlwaysOn(
                isBootCompleted = true,
                packageName = "app.bastion.mobile",
                alwaysOnVpnPackage = "com.example.othervpn",
                vpnDesiredEnabled = true,
                hasWebRules = true,
            ),
        )
        assertFalse(
            VpnStartupPolicy.shouldDeferBootVpnToOsAlwaysOn(
                isBootCompleted = true,
                packageName = "app.bastion.mobile",
                alwaysOnVpnPackage = null,
                vpnDesiredEnabled = true,
                hasWebRules = true,
            ),
        )
        assertFalse(
            VpnStartupPolicy.shouldDeferBootVpnToOsAlwaysOn(
                isBootCompleted = true,
                packageName = "app.bastion.mobile",
                alwaysOnVpnPackage = "app.bastion.mobile",
                vpnDesiredEnabled = true,
                hasWebRules = false,
            ),
        )
        assertFalse(
            VpnStartupPolicy.shouldDeferBootVpnToOsAlwaysOn(
                isBootCompleted = true,
                packageName = "app.bastion.mobile",
                alwaysOnVpnPackage = "app.bastion.mobile",
                vpnDesiredEnabled = false,
                hasWebRules = true,
            ),
        )
    }

    @Test
    fun prepareGuardsProtectOtherVpnOnlyOnAutoStartAndSurfaceConsentNeed() {
        assertNotNull(VpnStartupPolicy.shouldAbortBeforePrepare(VpnStartTrigger.BOOT, otherVpnActive = true))
        assertNotNull(VpnStartupPolicy.shouldAbortBeforePrepare(VpnStartTrigger.PACKAGE_REPLACED, otherVpnActive = true))
        assertNotNull(VpnStartupPolicy.shouldAbortBeforePrepare(VpnStartTrigger.SYSTEM_RESTART, otherVpnActive = true))
        assertNull(VpnStartupPolicy.shouldAbortBeforePrepare(VpnStartTrigger.EXPLICIT, otherVpnActive = true))
        assertNull(VpnStartupPolicy.shouldAbortBeforePrepare(VpnStartTrigger.REBUILD, otherVpnActive = true))
        assertNull(VpnStartupPolicy.shouldAbortBeforePrepare(VpnStartTrigger.BOOT, otherVpnActive = false))

        assertEquals(
            TunnelPrepareDecision.Proceed,
            VpnStartupPolicy.evaluatePrepareResult(VpnStartTrigger.BOOT, needsUserConsent = false),
        )
        val abort = VpnStartupPolicy.evaluatePrepareResult(
            VpnStartTrigger.BOOT,
            needsUserConsent = true,
        ) as TunnelPrepareDecision.Abort
        assertEquals("Website blocking stopped", abort.alertTitle)
        assertTrue(abort.failureMessage.contains("after your phone restarted"))
        assertTrue(abort.failureMessage.contains("permission"))
        assertTrue(abort.failureMessage.contains("Start protection"))
    }

    @Test
    fun failureMessageUsesPlainNextStepWithoutCauseDetailsAndGatesOverrides() {
        val msg = VpnStartupPolicy.formatStartupFailureMessage(
            VpnStartTrigger.BOOT,
            IllegalStateException("VpnService.Builder.establish() returned null"),
        )
        assertTrue(msg.contains("after your phone restarted"))
        assertTrue(msg.contains("Start protection"))
        assertFalse(msg.contains("IllegalStateException"))
        assertFalse(msg.contains("Turn on VPN"))

        val explicitTitle = VpnStartupPolicy.startupAlertTitle(VpnStartTrigger.EXPLICIT)
        assertEquals("Website blocking did not start", explicitTitle)

        val longMsg = VpnStartupPolicy.formatStartupFailureMessage(
            VpnStartTrigger.BOOT,
            RuntimeException("x".repeat(400)),
        )
        assertTrue(longMsg.length < 120)

        assertTrue(VpnStartupPolicy.shouldPersistAndAlert(null))
        assertFalse(VpnStartupPolicy.shouldPersistAndAlert("[]"))
    }
}
