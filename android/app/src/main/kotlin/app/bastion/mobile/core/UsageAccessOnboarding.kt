package app.bastion.mobile.core

/** Decides when adding an app block should immediately ask for Android Usage Access. */
object UsageAccessOnboarding {
    /** True when the saved block blocks at least one Android app and Usage Access is still missing. */
    fun shouldAskAfterSaving(appRules: List<String>, usageAccessGranted: Boolean): Boolean =
        !usageAccessGranted && appRules.any { it.startsWith(ANDROID_APP_RULE_PREFIX) }
}

/** Chooses which permission prompt a saved block needs, if any. */
object SavedBlockPermissionPolicy {
    fun needsUsageAccess(settings: CoreBlockSettings, usageAccessGranted: Boolean): Boolean =
        UsageAccessOnboarding.shouldAskAfterSaving(settings.appRules, usageAccessGranted)

    /** App-only blocks never ask for VPN; website rules and allowlists do. */
    fun needsVpnConsent(settings: CoreBlockSettings): Boolean =
        settings.mode == "allowlist" || settings.webRules.isNotEmpty()
}
