package app.bastion.mobile.core

/** Enforcement mechanism needed for the currently enabled blocks. */
enum class ProtectionRoute {
    NONE,
    APP_GUARD,
    VPN,
}

/**
 * Pure routing for local enforcement: the VPN is required only for website blocking rules,
 * while app-only blocks use the standalone foreground app guard without requesting VPN consent.
 */
object ProtectionRoutingPolicy {
    fun routeFor(hasWebRules: Boolean, hasAppRules: Boolean): ProtectionRoute = when {
        hasWebRules -> ProtectionRoute.VPN
        hasAppRules -> ProtectionRoute.APP_GUARD
        else -> ProtectionRoute.NONE
    }

    fun shouldStartVpn(hasWebRules: Boolean, overrideRulesJson: String?): Boolean =
        overrideRulesJson != null || hasWebRules

    fun shouldMigrateFromVpnPrefs(vpnDesiredEnabled: Boolean, hasWebRules: Boolean): Boolean =
        vpnDesiredEnabled && !hasWebRules

    fun appBlockingDesiredAfterWebRuleRemoval(
        currentAppBlockingDesired: Boolean,
        protectionRequested: Boolean,
        hasAppRules: Boolean,
    ): Boolean = currentAppBlockingDesired || (protectionRequested && hasAppRules)

    fun shouldRunStandaloneAppGuard(
        protectionDesired: Boolean,
        hasWebRules: Boolean,
        hasAppRules: Boolean,
        vpnRunning: Boolean,
    ): Boolean = protectionDesired && hasAppRules && !hasWebRules && !vpnRunning
}
