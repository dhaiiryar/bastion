package app.bastion.mobile.core

/** Details needed to show the blocked-app screen and its fallback notification. */
data class BlockedAppRequest(
    val packageName: String,
    val appLabel: String,
    val blockNames: List<String>,
    val cause: String = "schedule",
)

object BlockedPresentationPolicy {
    /**
     * The fallback notification exists only for devices where Android refuses the overlay
     * launch. Once the blocked-app screen is visible, a notification would duplicate it.
     */
    fun shouldPostFallbackNotification(overlayShown: Boolean): Boolean = !overlayShown
}

/**
 * Presents the blocked-app screen once, routing through Accessibility when connected because
 * Android 14-16 background activity launch rules otherwise block a service's direct start.
 * A delayed fallback notification is posted only if the overlay still is not visible.
 */
class BlockedAppPresenter(
    private val isOverlayShowing: (String) -> Boolean,
    private val isAccessibilityConnected: () -> Boolean,
    private val showViaAccessibility: (BlockedAppRequest) -> Boolean,
    private val showDirect: (BlockedAppRequest) -> Unit,
    private val postFallbackNotification: (BlockedAppRequest) -> Unit,
    private val sendHome: () -> Unit = {},
    private val scheduleFallbackNotificationCheck: ((String) -> Unit) -> Unit,
) {
    fun present(request: BlockedAppRequest) {
        if (isOverlayShowing(request.packageName)) return
        val shownViaAccessibility = isAccessibilityConnected() && showViaAccessibility(request)
        if (!shownViaAccessibility) {
            showDirect(request)
        }
        scheduleFallbackNotificationCheck { packageName ->
            if (BlockedPresentationPolicy.shouldPostFallbackNotification(isOverlayShowing(packageName))) {
                // Leave the blocked app as a last resort instead of leaving it usable underneath.
                sendHome()
                postFallbackNotification(request)
            }
        }
    }
}
