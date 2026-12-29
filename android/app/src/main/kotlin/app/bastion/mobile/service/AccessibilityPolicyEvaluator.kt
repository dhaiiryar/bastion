package app.bastion.mobile.service

import app.bastion.mobile.core.AccessibilityConsentState
import app.bastion.mobile.core.AccessibilityDisclosurePolicy
import app.bastion.mobile.core.BrowserUrlExtractionResult
import app.bastion.mobile.core.BrowserUrlInspector
import app.bastion.mobile.core.SafeRecovery
import app.bastion.mobile.core.SupportedBrowser
import app.bastion.mobile.core.UrlNodeSnapshot

/** Outcome of evaluating one Accessibility event without logging or retaining any URL. */
sealed interface AccessibilityDecision {
    data object Ignore : AccessibilityDecision
    data object ConsentRequired : AccessibilityDecision
    data object Allowed : AccessibilityDecision
    data class BrowserAllowed(val browser: SupportedBrowser) : AccessibilityDecision
    data object OmniboxFocused : AccessibilityDecision

    data class TransientUnavailable(
        val browser: SupportedBrowser,
        val reason: String,
    ) : AccessibilityDecision

    data class Degraded(
        val browser: SupportedBrowser,
        val reason: String,
    ) : AccessibilityDecision

    data class BlockApp(
        val packageName: String,
        val matchedBlockNames: List<String>,
    ) : AccessibilityDecision

    data class BlockUrl(
        val browserPackage: String,
        val browserName: String,
        val matchedBlockNames: List<String>,
    ) : AccessibilityDecision
}

data class PolicyCheckResult(
    val blocked: Boolean,
    val matchedBlockNames: List<String>,
)

/** Pure evaluator backing `BastionAccessibilityService` so all edge cases are JVM unit-testable. */
object AccessibilityPolicyEvaluator {
    fun evaluateEvent(
        consent: AccessibilityConsentState,
        packageName: String,
        homePackages: Set<String>,
        urlInspectionEnabled: Boolean,
        nodesProvider: () -> List<UrlNodeSnapshot>,
        checkAppBlocked: (String) -> PolicyCheckResult,
        checkUrlBlocked: (String) -> PolicyCheckResult,
        populatedTreeProvider: () -> Boolean = { false },
    ): AccessibilityDecision {
        if (!AccessibilityDisclosurePolicy.hasValidConsent(consent.disclosureAccepted, consent.acceptedVersion)) {
            return AccessibilityDecision.ConsentRequired
        }
        if (packageName.isBlank() || SafeRecovery.isExemptPackage(packageName, homePackages)) {
            return AccessibilityDecision.Ignore
        }

        val appMatch = checkAppBlocked(packageName)
        if (appMatch.blocked) {
            return AccessibilityDecision.BlockApp(
                packageName = packageName,
                matchedBlockNames = appMatch.matchedBlockNames,
            )
        }

        if (!urlInspectionEnabled) {
            return AccessibilityDecision.Allowed
        }

        val browser = SupportedBrowser.fromPackage(packageName) ?: return AccessibilityDecision.Allowed
        val nodes = try {
            nodesProvider()
        } catch (_: Throwable) {
            return AccessibilityDecision.TransientUnavailable(browser, "node_tree_error")
        }

        return when (val extracted = BrowserUrlInspector.extractUrl(packageName, nodes)) {
            BrowserUrlExtractionResult.NotBrowser -> AccessibilityDecision.Allowed
            is BrowserUrlExtractionResult.Unavailable -> when (extracted.reason) {
                BrowserUrlInspector.REASON_OMNIBOX_FOCUSED -> AccessibilityDecision.OmniboxFocused
                BrowserUrlInspector.REASON_NODE_IDS_MISSING ->
                    AccessibilityDecision.Degraded(extracted.browser, extracted.reason)
                BrowserUrlInspector.REASON_EMPTY_TREE -> if (populatedTreeProvider()) {
                    // A populated browser window with no address-bar candidate means unrecognized view IDs.
                    AccessibilityDecision.Degraded(extracted.browser, BrowserUrlInspector.REASON_NODE_IDS_MISSING)
                } else {
                    AccessibilityDecision.TransientUnavailable(extracted.browser, extracted.reason)
                }
                else ->
                    // New Tab Pages and blank/placeholder bars must not mark a browser degraded.
                    AccessibilityDecision.TransientUnavailable(extracted.browser, extracted.reason)
            }
            is BrowserUrlExtractionResult.Found -> {
                val urlMatch = checkUrlBlocked(extracted.normalizedUrl)
                if (urlMatch.blocked) {
                    AccessibilityDecision.BlockUrl(
                        browserPackage = packageName,
                        browserName = extracted.browser.displayName,
                        matchedBlockNames = urlMatch.matchedBlockNames,
                    )
                } else {
                    AccessibilityDecision.BrowserAllowed(extracted.browser)
                }
            }
        }
    }
}
