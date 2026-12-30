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
    const val TITLE = "Block websites on this phone"
    const val SUMMARY =
        "Bastion uses Android's VPN feature to check website addresses on this phone and block the ones you chose. Your traffic does not go to Bastion or any server."
    val BULLETS = listOf(
        "Checks website addresses against your blocks, on this phone.",
        "Stops blocked sites and known ways apps try to skip the filter.",
        "Everything else goes straight to its destination, untouched.",
        "Nothing is recorded, saved, or uploaded.",
        "You can turn it off anytime in Bastion, the Quick Settings tile, or Android VPN settings.",
    )
    const val HOW_FILTERING_HEADING = "How filtering works"
    val HOW_FILTERING_POINTS = listOf(
        VpnDisclosurePoint(
            heading = "What Bastion checks",
            detail = "In Android this feature is called VpnService. Website names (DNS queries) are checked in memory on this phone against your blocks. Allowed lookups go to your network's DNS server, or an IP address you chose, and normal traffic goes straight to its destination.",
        ),
        VpnDisclosurePoint(
            heading = "Known bypass routes",
            detail = "Blocked website names are stopped on this phone. Known ways apps try to skip the filter are dropped while protection is on: DoT/DoQ, listed public DoH resolvers on port 443, and direct port-53 DNS. Bastion does not record, save, upload, sell, or share your browsing history or traffic data.",
        ),
    )
    const val OTHER_VPN_WARNING =
        "Another VPN is on. Android allows one VPN at a time, so continuing will turn off the other VPN and use Bastion instead."
    const val NEXT_STEP =
        "After you tap Agree and continue, Android may ask you to let Bastion connect. This is Android's own VPN prompt."
    const val CONFIRM_LABEL = "Agree and continue"
    const val DECLINE_LABEL = "Not now"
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
