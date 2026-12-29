package app.bastion.mobile.core

/** One scannable item inside the standalone VpnService prominent disclosure dialog. */
data class VpnDisclosurePoint(
    val heading: String,
    val detail: String,
)

/**
 * Copy for the standalone in-app prominent disclosure shown before `VpnService.prepare()`.
 * Keep every statement aligned with `BastionVpnService` and `crates/platform-common/src/doh.rs`.
 */
object VpnDisclosureCopy {
    const val TITLE = "Local VPN protection disclosure"
    const val SUMMARY =
        "Bastion uses Android's VpnService to create a local VPN interface on this device to enforce your website blocking rules."
    val POINTS = listOf(
        VpnDisclosurePoint(
            heading = "On-device only",
            detail = "Traffic is not sent to a Bastion VPN server, proxy, or cloud service.",
        ),
        VpnDisclosurePoint(
            heading = "What is inspected",
            detail = "DNS queries (domain names) are checked in memory against your local blocking rules.",
        ),
        VpnDisclosurePoint(
            heading = "Blocked and bypass traffic",
            detail = "Blocked domains are stopped locally. Encrypted DNS bypass paths (DoT/DoQ, listed public DoH resolvers on port 443, and direct port-53 DNS) are dropped while protection is active.",
        ),
        VpnDisclosurePoint(
            heading = "Allowed traffic",
            detail = "Allowed DNS queries go to your active network resolver (or your configured IP literal). Allowed TCP and UDP traffic goes directly to its destination.",
        ),
        VpnDisclosurePoint(
            heading = "No logging or sharing",
            detail = "Bastion does not record, upload, sell, or share browsing history or traffic data.",
        ),
        VpnDisclosurePoint(
            heading = "How to stop",
            detail = "Turn protection off anytime from Overview, the Quick Settings tile, or Android VPN settings.",
        ),
    )
    const val OTHER_VPN_WARNING =
        "Another VPN is active. Android allows one active VPN per profile, so continuing may replace it."
    const val NEXT_STEP =
        "After you tap Agree and continue, Android may show its system prompt to allow Bastion's local VPN connection."
    const val CONFIRM_LABEL = "Agree and continue"
    const val DECLINE_LABEL = "Cancel"
}

/** UI state for the standalone VpnService prominent disclosure dialog. */
data class VpnDisclosureState(
    val visible: Boolean = false,
    val otherVpnActive: Boolean = false,
)

/**
 * Gate ensuring `VpnService.prepare()` runs only after the user explicitly accepts the
 * prominent disclosure dialog.
 */
class VpnDisclosureGate(
    private val isOtherVpnActive: () -> Boolean,
    private val prepareAndStartVpn: () -> Unit,
    private val onStateChanged: (VpnDisclosureState) -> Unit = {},
) {
    var state: VpnDisclosureState = VpnDisclosureState()
        private set

    fun request(fromExplicitAction: Boolean): Boolean {
        val otherVpn = isOtherVpnActive()
        if (!fromExplicitAction && otherVpn) {
            update(VpnDisclosureState(visible = false, otherVpnActive = false))
            return false
        }
        update(VpnDisclosureState(visible = true, otherVpnActive = otherVpn))
        return true
    }

    fun restore(visible: Boolean, otherVpnActive: Boolean) {
        update(VpnDisclosureState(visible = visible, otherVpnActive = otherVpnActive))
    }

    fun decline() {
        update(VpnDisclosureState(visible = false, otherVpnActive = false))
    }

    fun accept() {
        if (!state.visible) return
        // Hide before invoking prepare() so a rapid second tap cannot re-enter prepare().
        update(VpnDisclosureState(visible = false, otherVpnActive = false))
        prepareAndStartVpn()
    }

    private fun update(next: VpnDisclosureState) {
        state = next
        onStateChanged(next)
    }
}
