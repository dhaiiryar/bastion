package app.bastion.mobile.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Covers routing: VPN starts only for website rules, app-only blocks use app guard. */
class ProtectionRoutingPolicyTest {
    @Test
    fun routeForSelectsVpnOnlyWhenWebsiteRulesExist() {
        assertEquals(ProtectionRoute.VPN, ProtectionRoutingPolicy.routeFor(hasWebRules = true, hasAppRules = false))
        assertEquals(ProtectionRoute.VPN, ProtectionRoutingPolicy.routeFor(hasWebRules = true, hasAppRules = true))
        assertEquals(ProtectionRoute.APP_GUARD, ProtectionRoutingPolicy.routeFor(hasWebRules = false, hasAppRules = true))
        assertEquals(ProtectionRoute.NONE, ProtectionRoutingPolicy.routeFor(hasWebRules = false, hasAppRules = false))
    }

    @Test
    fun vpnStartRequiresWebsiteRulesUnlessExplicitTestOverride() {
        assertTrue(ProtectionRoutingPolicy.shouldStartVpn(hasWebRules = true, overrideRulesJson = null))
        assertFalse(ProtectionRoutingPolicy.shouldStartVpn(hasWebRules = false, overrideRulesJson = null))
        assertTrue(ProtectionRoutingPolicy.shouldStartVpn(hasWebRules = false, overrideRulesJson = "[]"))
    }

    @Test
    fun removingWebsiteRulesMigratesDesiredVpnToAppGuardWhenAppsExist() {
        assertTrue(ProtectionRoutingPolicy.shouldMigrateFromVpnPrefs(vpnDesiredEnabled = true, hasWebRules = false))
        assertFalse(ProtectionRoutingPolicy.shouldMigrateFromVpnPrefs(vpnDesiredEnabled = true, hasWebRules = true))
        assertFalse(ProtectionRoutingPolicy.shouldMigrateFromVpnPrefs(vpnDesiredEnabled = false, hasWebRules = false))

        assertTrue(
            ProtectionRoutingPolicy.appBlockingDesiredAfterWebRuleRemoval(
                currentAppBlockingDesired = false,
                protectionRequested = true,
                hasAppRules = true,
            ),
        )
        assertFalse(
            ProtectionRoutingPolicy.appBlockingDesiredAfterWebRuleRemoval(
                currentAppBlockingDesired = false,
                protectionRequested = true,
                hasAppRules = false,
            ),
        )
        assertTrue(
            ProtectionRoutingPolicy.appBlockingDesiredAfterWebRuleRemoval(
                currentAppBlockingDesired = true,
                protectionRequested = false,
                hasAppRules = false,
            ),
        )
    }

    @Test
    fun standaloneAppGuardRunsOnlyForDesiredAppOnlyProtectionWithoutVpn() {
        assertTrue(
            ProtectionRoutingPolicy.shouldRunStandaloneAppGuard(
                protectionDesired = true,
                hasWebRules = false,
                hasAppRules = true,
                vpnRunning = false,
            ),
        )
        assertFalse(
            ProtectionRoutingPolicy.shouldRunStandaloneAppGuard(
                protectionDesired = true,
                hasWebRules = true,
                hasAppRules = true,
                vpnRunning = false,
            ),
        )
        assertFalse(
            ProtectionRoutingPolicy.shouldRunStandaloneAppGuard(
                protectionDesired = true,
                hasWebRules = false,
                hasAppRules = true,
                vpnRunning = true,
            ),
        )
        assertFalse(
            ProtectionRoutingPolicy.shouldRunStandaloneAppGuard(
                protectionDesired = false,
                hasWebRules = false,
                hasAppRules = true,
                vpnRunning = false,
            ),
        )
    }
}
