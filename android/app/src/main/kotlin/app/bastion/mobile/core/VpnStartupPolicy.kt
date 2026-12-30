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
    private const val MAX_ERROR_DETAIL_CHARS = 140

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
        val contextLabel = if (isPackageReplaced) "app update" else "reboot"
        val vpnWanted = vpnDesiredEnabled && hasWebRules
        val appGuardWanted = appBlockingDesiredEnabled ||
            (vpnDesiredEnabled && !hasWebRules && hasAppRules)
        return when {
            vpnWanted && otherVpnActive -> BootStartPlan(
                startVpn = false,
                startAppEnforcement = appGuardWanted,
                alertTitle = "Open Bastion to resume protection",
                failureMessage = "Bastion VPN did not start after $contextLabel because another VPN is active. Open Bastion and tap Turn on VPN to switch protection.",
                logReason = "other_vpn_active",
            )
            vpnWanted && !hasVpnConsent -> BootStartPlan(
                startVpn = false,
                startAppEnforcement = appGuardWanted,
                alertTitle = "Open Bastion to resume protection",
                failureMessage = "Bastion VPN did not start after $contextLabel because VPN permission is required. Open Bastion and tap Turn on VPN to resume protection.",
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
        return TunnelPrepareDecision.Abort(
            alertTitle = startupAlertTitle(trigger),
            failureMessage = "Bastion VPN paused (${trigger.contextPhrase()}) because another VPN is active. Open Bastion and tap Turn on VPN to switch protection.",
        )
    }

    fun evaluatePrepareResult(
        trigger: VpnStartTrigger,
        needsUserConsent: Boolean,
    ): TunnelPrepareDecision {
        if (!needsUserConsent) return TunnelPrepareDecision.Proceed
        return TunnelPrepareDecision.Abort(
            alertTitle = startupAlertTitle(trigger),
            failureMessage = "VPN consent or Always-on VPN preparation is required (${trigger.contextPhrase()}). Open Bastion and tap Turn on VPN to resume protection.",
        )
    }

    fun startupAlertTitle(trigger: VpnStartTrigger): String =
        if (trigger.isAutoStart) "Open Bastion to resume protection" else "Bastion VPN could not start"

    fun formatStartupFailureMessage(trigger: VpnStartTrigger, cause: Throwable): String {
        val simpleName = cause::class.java.simpleName.ifBlank { "Error" }
        val message = cause.message?.trim()?.replace('\n', ' ')
        val detail = if (message.isNullOrEmpty()) {
            simpleName
        } else {
            "$simpleName: $message"
        }.take(MAX_ERROR_DETAIL_CHARS)
        return "Bastion VPN failed to start (${trigger.contextPhrase()}): $detail. Tap Turn on VPN to retry."
    }

    fun shouldPersistAndAlert(overrideRulesJson: String?): Boolean = overrideRulesJson == null

    private fun VpnStartTrigger.contextPhrase(): String = when (this) {
        VpnStartTrigger.BOOT -> "after reboot"
        VpnStartTrigger.PACKAGE_REPLACED -> "after app update"
        VpnStartTrigger.SYSTEM_RESTART -> "on service restart"
        VpnStartTrigger.REBUILD -> "after network change"
        VpnStartTrigger.EXPLICIT -> "on start"
    }
}
