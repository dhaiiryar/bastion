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
        assertEquals("Allow restricted settings first", api34Copy!!.title)
        assertTrue(api34Copy.summary.contains("Android 13+"))
        assertTrue(api34Copy.steps.any { it.contains("Allow restricted settings") })

        val api36Copy = RestrictedSettingsGuide.copyFor(RestrictedSettingsStatus.LIKELY_RESTRICTED, sdkInt = 36)
        assertNotNull(api36Copy)
        assertTrue(api36Copy!!.title.contains("Allow restricted settings"))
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
        assertEquals(listOf("accessibility_restricted"), restrictedAndOff.map { it.id })
        assertEquals("Turn on instant app blocking (optional)", restrictedAndOff.single().title)
        assertEquals("Open settings", restrictedAndOff.single().actionLabel)

        val unrestrictedOff = AccessibilityHealthEvaluator.evaluate(
            optInEnabled = true,
            serviceEnabled = false,
            serviceConnected = false,
            restrictedStatus = RestrictedSettingsStatus.UNRESTRICTED_STORE,
            degradedBrowserFamily = null,
            sdkInt = 36,
        )
        assertEquals(listOf("accessibility_disabled"), unrestrictedOff.map { it.id })

        val disconnected = AccessibilityHealthEvaluator.evaluate(
            optInEnabled = true,
            serviceEnabled = true,
            serviceConnected = false,
            restrictedStatus = RestrictedSettingsStatus.UNRESTRICTED_STORE,
            degradedBrowserFamily = null,
            sdkInt = 36,
        )
        assertEquals(listOf("accessibility_disconnected"), disconnected.map { it.id })
        assertEquals("Instant app blocking is not connected", disconnected.single().title)

        val degraded = AccessibilityHealthEvaluator.evaluate(
            optInEnabled = true,
            serviceEnabled = true,
            serviceConnected = true,
            restrictedStatus = RestrictedSettingsStatus.UNRESTRICTED_STORE,
            degradedBrowserFamily = "Firefox",
            sdkInt = 36,
        )
        assertEquals(listOf("accessibility_url_degraded"), degraded.map { it.id })
        assertEquals("Page checks work in fewer browsers", degraded.single().title)
        assertEquals(
            "Instant page blocking works in Chrome, Brave, Edge and Firefox. Other browsers use website addresses only.",
            degraded.single().detail,
        )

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
        assertTrue(titles.any { it.contains("Pages inside other apps") })
        assertTrue(AccessibilityDisclosurePolicy.DISCLOSURE_LEAD.contains("not a disability tool"))
        assertTrue(AccessibilityDisclosurePolicy.dataReadSummary.contains("page address"))
        assertTrue(AccessibilityDisclosurePolicy.privacySummary.contains("never saved or uploaded"))
        assertEquals("Block apps the moment they open (optional)", AccessibilityDisclosurePolicy.DISCLOSURE_TITLE)
        assertEquals("Agree and open settings", AccessibilityDisclosurePolicy.CONFIRM_LABEL)
        assertEquals("Not now", AccessibilityDisclosurePolicy.DECLINE_LABEL)
    }
}
