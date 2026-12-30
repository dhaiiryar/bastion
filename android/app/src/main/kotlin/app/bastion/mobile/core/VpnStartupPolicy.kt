package app.bastion.mobile.core

/** Origin of a request to start `BastionVpnService`. */
enum class VpnStartTrigger {
    EXPLICIT,
    BOOT,
    PACKAGE_REPLACED,
    SYSTEM_RESTART,
    REBUILD;

    val isAutoStart: Boolean
        get() = this == BOOT || this == PACKAGE_REPLACED || this == SYSTEM_RESTART

    companion object {
        fun fromExtra(raw: String?): VpnStartTrigger =
            entries.firstOrNull { it.name == raw } ?: EXPLICIT
    }
}

/** Decisions for `BootReceiver` after boot or package replacement. */
data class BootStartPlan(
    val startVpn: Boolean,
    val startAppEnforcement: Boolean,
    val alertTitle: String? = null,
    val failureMessage: String? = null,
    val logReason: String? = null,
)

/** Decision produced before or after calling `VpnService.prepare()`. */
sealed interface TunnelPrepareDecision {
    data object Proceed : TunnelPrepareDecision
    data class Abort(val alertTitle: String, val failureMessage: String) : TunnelPrepareDecision
}

/** Pure policy rules for VPN startup checks, failure copy, and alert/persistence gating. */
object VpnStartupPolicy {
    const val VPN_SERVICE_INTERFACE_ACTION = "android.net.VpnService"

    /**
     * Android Always-on VPN launches `BastionVpnService` with a non-null `android.net.VpnService`
     * intent and no explicit trigger extra; classify that as a system restart alongside null intents.
     */
    fun resolveStartTrigger(intentAction: String?, extraTrigger: String?): VpnStartTrigger = when {
        !extraTrigger.isNullOrBlank() -> VpnStartTrigger.fromExtra(extraTrigger)
        intentAction == null || intentAction == VPN_SERVICE_INTERFACE_ACTION -> VpnStartTrigger.SYSTEM_RESTART
        else -> VpnStartTrigger.EXPLICIT
    }

    fun evaluateBootStart(
        vpnDesiredEnabled: Boolean,
        appBlockingDesiredEnabled: Boolean,
        hasVpnConsent: Boolean,
        otherVpnActive: Boolean,
        isPackageReplaced: Boolean,
        hasWebRules: Boolean = true,
        hasAppRules: Boolean = false,
    ): BootStartPlan {
        val contextLabel = if (isPackageReplaced) "after an app update" else "after your phone restarted"
        val alertTitle = startupAlertTitle(if (isPackageReplaced) VpnStartTrigger.PACKAGE_REPLACED else VpnStartTrigger.BOOT)
        val vpnWanted = vpnDesiredEnabled && hasWebRules
        val appGuardWanted = appBlockingDesiredEnabled ||
            (vpnDesiredEnabled && !hasWebRules && hasAppRules)
        return when {
            vpnWanted && otherVpnActive -> BootStartPlan(
                startVpn = false,
                startAppEnforcement = appGuardWanted,
                alertTitle = alertTitle,
                failureMessage = "Website blocking did not start $contextLabel because another VPN is on. Open Bastion and tap Start protection.",
                logReason = "other_vpn_active",
            )
            vpnWanted && !hasVpnConsent -> BootStartPlan(
                startVpn = false,
                startAppEnforcement = appGuardWanted,
                alertTitle = alertTitle,
                failureMessage = "Website blocking did not start $contextLabel because Android needs your permission first. Open Bastion and tap Start protection.",
                logReason = "missing_vpn_consent",
            )
            vpnWanted -> BootStartPlan(
                startVpn = true,
                startAppEnforcement = false,
            )
            else -> BootStartPlan(
                startVpn = false,
                startAppEnforcement = appGuardWanted,
            )
        }
    }

    /**
     * Android's Always-on VPN starts BastionVpnService itself on boot. Starting it again from
     * BootReceiver races the system start and makes the second attempt mistake Bastion's own
     * starting VPN for another VPN. Defer to the OS when Always-on VPN is configured for this app.
     */
    fun shouldDeferBootVpnToOsAlwaysOn(
        isBootCompleted: Boolean,
        packageName: String,
        alwaysOnVpnPackage: String?,
        vpnDesiredEnabled: Boolean,
        hasWebRules: Boolean,
    ): Boolean = isBootCompleted &&
        vpnDesiredEnabled &&
        hasWebRules &&
        !alwaysOnVpnPackage.isNullOrBlank() &&
        alwaysOnVpnPackage == packageName

    fun shouldAbortBeforePrepare(
        trigger: VpnStartTrigger,
        otherVpnActive: Boolean,
    ): TunnelPrepareDecision.Abort? {
        if (!trigger.isAutoStart || !otherVpnActive) return null
        val suffix = trigger.contextSuffix()
        return TunnelPrepareDecision.Abort(
            alertTitle = startupAlertTitle(trigger),
            failureMessage = "Website blocking stopped$suffix because another VPN is on. Open Bastion and tap Start protection.",
        )
    }

    fun evaluatePrepareResult(
        trigger: VpnStartTrigger,
        needsUserConsent: Boolean,
    ): TunnelPrepareDecision {
        if (!needsUserConsent) return TunnelPrepareDecision.Proceed
        val suffix = trigger.contextSuffix()
        return TunnelPrepareDecision.Abort(
            alertTitle = startupAlertTitle(trigger),
            failureMessage = "Website blocking needs your permission first$suffix. Open Bastion and tap Start protection.",
        )
    }

    fun startupAlertTitle(trigger: VpnStartTrigger): String =
        if (trigger.isAutoStart) "Website blocking stopped" else "Website blocking did not start"

    fun formatStartupFailureMessage(
        trigger: VpnStartTrigger,
        @Suppress("UNUSED_PARAMETER") cause: Throwable,
    ): String {
        val suffix = trigger.contextSuffix()
        return if (trigger.isAutoStart) {
            "Website blocking stopped$suffix. Open Bastion and tap Start protection to try again."
        } else {
            "Website blocking did not start. Open Bastion and tap Start protection to try again."
        }
    }

    fun shouldPersistAndAlert(overrideRulesJson: String?): Boolean = overrideRulesJson == null

    private fun VpnStartTrigger.contextSuffix(): String = when (this) {
        VpnStartTrigger.BOOT -> " after your phone restarted"
        VpnStartTrigger.PACKAGE_REPLACED -> " after an app update"
        VpnStartTrigger.SYSTEM_RESTART -> " after Android restarted it"
        VpnStartTrigger.REBUILD -> " after a network change"
        VpnStartTrigger.EXPLICIT -> ""
    }
}
