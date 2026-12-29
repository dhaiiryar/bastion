package app.bastion.mobile.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Covers BAST-23 intent: disclosure consent gating, Restricted Settings handling, health notices, and bypass docs. */
class AccessibilityDisclosureAndHealthTest {
    @Test
    fun consentGatingRequiresAcceptedCurrentVersion() {
        assertFalse(
            AccessibilityDisclosurePolicy.canLaunchSystemSettings(
                AccessibilityConsentState(disclosureAccepted = false, acceptedVersion = 1, acceptedAtEpochSecs = 100L),
            ),
        )
        assertFalse(
            AccessibilityDisclosurePolicy.canLaunchSystemSettings(
                AccessibilityConsentState(disclosureAccepted = true, acceptedVersion = 0, acceptedAtEpochSecs = 100L),
            ),
        )
        assertTrue(
            AccessibilityDisclosurePolicy.canLaunchSystemSettings(
                AccessibilityConsentState(
                    disclosureAccepted = true,
                    acceptedVersion = AccessibilityDisclosurePolicy.CURRENT_DISCLOSURE_VERSION,
                    acceptedAtEpochSecs = 100L,
                ),
            ),
        )
    }

    @Test
    fun restrictedSettingsGuideClassifiesInstallSourcesAndApiLevels() {
        assertEquals(
            RestrictedSettingsStatus.NOT_APPLICABLE,
            RestrictedSettingsGuide.classifyInstallSource(null, sdkInt = 30),
        )
        assertNull(RestrictedSettingsGuide.copyFor(RestrictedSettingsStatus.NOT_APPLICABLE, sdkInt = 30))

        assertEquals(
            RestrictedSettingsStatus.UNRESTRICTED_STORE,
            RestrictedSettingsGuide.classifyInstallSource("com.android.vending", sdkInt = 36),
        )
        assertNull(RestrictedSettingsGuide.copyFor(RestrictedSettingsStatus.UNRESTRICTED_STORE, sdkInt = 36))

        assertEquals(
            RestrictedSettingsStatus.LIKELY_RESTRICTED,
            RestrictedSettingsGuide.classifyInstallSource(null, sdkInt = 33),
        )
        assertEquals(
            RestrictedSettingsStatus.LIKELY_RESTRICTED,
            RestrictedSettingsGuide.classifyInstallSource("com.google.android.packageinstaller", sdkInt = 35),
        )
        assertEquals(
            RestrictedSettingsStatus.LIKELY_RESTRICTED,
            RestrictedSettingsGuide.classifyInstallSource("com.android.shell", sdkInt = 36),
        )
        assertEquals(
            RestrictedSettingsStatus.CHECK_IF_RESTRICTED,
            RestrictedSettingsGuide.classifyInstallSource("org.fdroid.fdroid", sdkInt = 36),
        )

        val api34Copy = RestrictedSettingsGuide.copyFor(RestrictedSettingsStatus.LIKELY_RESTRICTED, sdkInt = 34)
        assertNotNull(api34Copy)
        assertTrue(api34Copy!!.summary.contains("Android 13+"))
        assertTrue(api34Copy.steps.any { it.contains("Allow restricted settings") })

        val api36Copy = RestrictedSettingsGuide.copyFor(RestrictedSettingsStatus.LIKELY_RESTRICTED, sdkInt = 36)
        assertNotNull(api36Copy)
        assertTrue(api36Copy!!.title.contains("Enhanced Confirmation Mode"))
        assertTrue(api36Copy.summary.contains("Android 15+"))
    }

    @Test
    fun healthEvaluatorRespectsOptInAndSurfacesActionableStates() {
        // Opted-out users must not receive Accessibility warnings.
        assertTrue(
            AccessibilityHealthEvaluator.evaluate(
                optInEnabled = false,
                serviceEnabled = false,
                serviceConnected = false,
                restrictedStatus = RestrictedSettingsStatus.LIKELY_RESTRICTED,
                degradedBrowserFamily = "Chrome",
                sdkInt = 36,
            ).isEmpty(),
        )

        val restrictedAndOff = AccessibilityHealthEvaluator.evaluate(
            optInEnabled = true,
            serviceEnabled = false,
            serviceConnected = false,
            restrictedStatus = RestrictedSettingsStatus.LIKELY_RESTRICTED,
            degradedBrowserFamily = null,
            sdkInt = 36,
        )
        assertEquals(listOf("accessibility_restricted", "accessibility_disabled"), restrictedAndOff.map { it.id })
        assertTrue(restrictedAndOff.first().detail.contains("Enhanced Confirmation Mode"))

        val disconnected = AccessibilityHealthEvaluator.evaluate(
            optInEnabled = true,
            serviceEnabled = true,
            serviceConnected = false,
            restrictedStatus = RestrictedSettingsStatus.UNRESTRICTED_STORE,
            degradedBrowserFamily = null,
            sdkInt = 36,
        )
        assertEquals(listOf("accessibility_disconnected"), disconnected.map { it.id })

        val degraded = AccessibilityHealthEvaluator.evaluate(
            optInEnabled = true,
            serviceEnabled = true,
            serviceConnected = true,
            restrictedStatus = RestrictedSettingsStatus.UNRESTRICTED_STORE,
            degradedBrowserFamily = "Firefox",
            sdkInt = 36,
        )
        assertEquals(listOf("accessibility_url_degraded"), degraded.map { it.id })
        assertTrue(degraded.single().title.contains("Firefox"))
        assertTrue(degraded.single().detail.contains("DNS blocking"))

        assertTrue(
            AccessibilityHealthEvaluator.evaluate(
                optInEnabled = true,
                serviceEnabled = true,
                serviceConnected = true,
                restrictedStatus = RestrictedSettingsStatus.UNRESTRICTED_STORE,
                degradedBrowserFamily = null,
                sdkInt = 36,
            ).isEmpty(),
        )
    }

    @Test
    fun enabledServiceListMatchesFullAndShortComponentNames() {
        val pkg = "app.bastion.mobile"
        val cls = "app.bastion.mobile.service.BastionAccessibilityService"
        assertTrue(AccessibilityHealthEvaluator.isServiceInEnabledList("$pkg/$cls", pkg, cls))
        assertTrue(AccessibilityHealthEvaluator.isServiceInEnabledList("other.pkg/other.Svc:$pkg/.service.BastionAccessibilityService", pkg, cls))
        assertFalse(AccessibilityHealthEvaluator.isServiceInEnabledList("other.pkg/other.Svc", pkg, cls))
        assertFalse(AccessibilityHealthEvaluator.isServiceInEnabledList(null, pkg, cls))
    }

    @Test
    fun disclosureAndBypassDocsCoverRequiredFactsHonestly() {
        val titles = AccessibilityDisclosurePolicy.knownBypasses.map { it.title }
        assertTrue(titles.any { it.contains("Safe Mode") })
        assertTrue(titles.any { it.contains("Force Stop") })
        assertTrue(titles.any { it.contains("Private Space") })
        assertTrue(titles.any { it.contains("WebViews") })
        assertTrue(AccessibilityDisclosurePolicy.DISCLOSURE_LEAD.contains("not a disability accessibility tool"))
        assertTrue(AccessibilityDisclosurePolicy.privacySummary.contains("never logged"))
    }
}
