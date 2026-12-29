package app.bastion.mobile.core

import app.bastion.mobile.service.AccessibilityDecision
import app.bastion.mobile.service.AccessibilityPolicyEvaluator
import app.bastion.mobile.service.PolicyCheckResult
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Covers BAST-23 intent: browser URL/path extraction, graceful fallbacks, instant app blocking, and no URL retention. */
class BrowserUrlInspectorTest {
    @Test
    fun extractsKnownViewIdsAcrossMajorBrowsersAndNormalizesBarePaths() {
        val chrome = BrowserUrlInspector.extractUrl(
            "com.android.chrome",
            listOf(UrlNodeSnapshot("com.android.chrome:id/url_bar", "youtube.com/shorts/abc123")),
        )
        assertEquals(
            BrowserUrlExtractionResult.Found(
                browser = SupportedBrowser.CHROME,
                normalizedUrl = "https://youtube.com/shorts/abc123",
                source = UrlExtractionSource.KNOWN_VIEW_ID,
            ),
            chrome,
        )

        val brave = BrowserUrlInspector.extractUrl(
            "com.brave.browser",
            listOf(UrlNodeSnapshot("com.brave.browser:id/url_bar", "https://www.reddit.com/r/all")),
        )
        assertEquals(
            BrowserUrlExtractionResult.Found(
                browser = SupportedBrowser.BRAVE,
                normalizedUrl = "https://www.reddit.com/r/all",
                source = UrlExtractionSource.KNOWN_VIEW_ID,
            ),
            brave,
        )

        val edge = BrowserUrlInspector.extractUrl(
            "com.microsoft.emmx",
            listOf(UrlNodeSnapshot("com.microsoft.emmx:id/url_bar", "http://example.com/news/top")),
        )
        assertEquals(
            BrowserUrlExtractionResult.Found(
                browser = SupportedBrowser.EDGE,
                normalizedUrl = "http://example.com/news/top",
                source = UrlExtractionSource.KNOWN_VIEW_ID,
            ),
            edge,
        )

        val firefox = BrowserUrlInspector.extractUrl(
            "org.mozilla.firefox",
            listOf(UrlNodeSnapshot("org.mozilla.firefox:id/mozac_browser_toolbar_url_view", "\u200Eyoutube.com/shorts\u2026")),
        )
        assertEquals(
            BrowserUrlExtractionResult.Found(
                browser = SupportedBrowser.FIREFOX,
                normalizedUrl = "https://youtube.com/shorts",
                source = UrlExtractionSource.KNOWN_VIEW_ID,
            ),
            firefox,
        )
    }

    @Test
    fun ignoresNonBrowsersAndSkipsFocusedOmniboxEdits() {
        val nonBrowser = BrowserUrlInspector.extractUrl(
            "com.example.chat",
            listOf(UrlNodeSnapshot("com.example.chat:id/url_bar", "youtube.com/shorts")),
        )
        assertEquals(BrowserUrlExtractionResult.NotBrowser, nonBrowser)

        val typing = BrowserUrlInspector.extractUrl(
            "com.android.chrome",
            listOf(UrlNodeSnapshot("com.android.chrome:id/url_bar", "youtube.com/sho", isFocused = true, isEditable = true)),
        )
        assertEquals(
            BrowserUrlExtractionResult.Unavailable(SupportedBrowser.CHROME, BrowserUrlInspector.REASON_OMNIBOX_FOCUSED),
            typing,
        )
    }

    @Test
    fun fallsBackOnRenamedToolbarHintButRejectsPageBodyText() {
        val fallback = BrowserUrlInspector.extractUrl(
            "com.android.chrome",
            listOf(UrlNodeSnapshot("com.android.chrome:id/new_location_bar_text", "m.youtube.com/shorts/xyz")),
        )
        assertEquals(
            BrowserUrlExtractionResult.Found(
                browser = SupportedBrowser.CHROME,
                normalizedUrl = "https://m.youtube.com/shorts/xyz",
                source = UrlExtractionSource.FALLBACK_NODE,
            ),
            fallback,
        )

        // Page body text nodes containing URLs must never trigger false-positive blocks.
        val bodyOnly = BrowserUrlInspector.extractUrl(
            "com.android.chrome",
            listOf(
                UrlNodeSnapshot("com.android.chrome:id/result_snippet", "youtube.com/shorts/1"),
                UrlNodeSnapshot(null, "youtube.com/shorts/2"),
                UrlNodeSnapshot("com.android.chrome:id/search_box_text", "youtube.com/shorts/3"),
            ),
        )
        assertEquals(
            BrowserUrlExtractionResult.Unavailable(SupportedBrowser.CHROME, BrowserUrlInspector.REASON_NODE_IDS_MISSING),
            bodyOnly,
        )

        val empty = BrowserUrlInspector.extractUrl("org.mozilla.firefox", emptyList())
        assertEquals(
            BrowserUrlExtractionResult.Unavailable(SupportedBrowser.FIREFOX, BrowserUrlInspector.REASON_EMPTY_TREE),
            empty,
        )
    }

    @Test
    fun rejectsSearchQueriesInternalSchemesPlaceholdersAndMalformedUrls() {
        assertNull(BrowserUrlInspector.normalizeAddressBarUrl(""))
        assertNull(BrowserUrlInspector.normalizeAddressBarUrl("Search or type web address"))
        assertNull(BrowserUrlInspector.normalizeAddressBarUrl("cat videos youtube.com/shorts"))
        assertNull(BrowserUrlInspector.normalizeAddressBarUrl("chrome://settings"))
        assertNull(BrowserUrlInspector.normalizeAddressBarUrl("about:blank"))
        assertNull(BrowserUrlInspector.normalizeAddressBarUrl("javascript:alert(1)"))
        assertNull(BrowserUrlInspector.normalizeAddressBarUrl("file:///sdcard/page.html"))
        assertNull(BrowserUrlInspector.normalizeAddressBarUrl("mailto:user@example.com"))
        assertNull(BrowserUrlInspector.normalizeAddressBarUrl("notahost"))
        assertNull(BrowserUrlInspector.normalizeAddressBarUrl("https://example.com/" + "a".repeat(2100)))

        assertEquals("https://localhost:8080/app", BrowserUrlInspector.normalizeAddressBarUrl("localhost:8080/app"))
        assertEquals("https://example.com:8443/path", BrowserUrlInspector.normalizeAddressBarUrl("example.com:8443/path"))
    }

    @Test
    fun evaluatorEnforcesConsentExemptionsInstantAppBlocksUrlRulesAndDegradesCleanly() {
        val validConsent = AccessibilityConsentState(true, AccessibilityDisclosurePolicy.CURRENT_DISCLOSURE_VERSION, 100L)
        val noConsent = AccessibilityConsentState(false, 0, null)

        val blockedWithoutConsent = AccessibilityPolicyEvaluator.evaluateEvent(
            consent = noConsent,
            packageName = "com.example.distract",
            homePackages = emptySet(),
            urlInspectionEnabled = true,
            nodesProvider = { throw AssertionError("Must not inspect nodes without consent") },
            checkAppBlocked = { throw AssertionError("Must not evaluate app without consent") },
            checkUrlBlocked = { throw AssertionError("Must not evaluate URL without consent") },
        )
        assertEquals(AccessibilityDecision.ConsentRequired, blockedWithoutConsent)

        val exemptHome = AccessibilityPolicyEvaluator.evaluateEvent(
            consent = validConsent,
            packageName = "com.example.launcher",
            homePackages = setOf("com.example.launcher"),
            urlInspectionEnabled = true,
            nodesProvider = { throw AssertionError("Must not inspect home launcher") },
            checkAppBlocked = { PolicyCheckResult(true, listOf("All")) },
            checkUrlBlocked = { PolicyCheckResult(false, emptyList()) },
        )
        assertEquals(AccessibilityDecision.Ignore, exemptHome)

        val instantApp = AccessibilityPolicyEvaluator.evaluateEvent(
            consent = validConsent,
            packageName = "com.example.distract",
            homePackages = emptySet(),
            urlInspectionEnabled = true,
            nodesProvider = { emptyList() },
            checkAppBlocked = { pkg -> PolicyCheckResult(pkg == "com.example.distract", listOf("Focus")) },
            checkUrlBlocked = { PolicyCheckResult(false, emptyList()) },
        )
        assertEquals(AccessibilityDecision.BlockApp("com.example.distract", listOf("Focus")), instantApp)

        val sentinel = "https://example.com/private-sentinel-path-bast23"
        var observedUrl: String? = null
        val urlBlock = AccessibilityPolicyEvaluator.evaluateEvent(
            consent = validConsent,
            packageName = "com.android.chrome",
            homePackages = emptySet(),
            urlInspectionEnabled = true,
            nodesProvider = { listOf(UrlNodeSnapshot("com.android.chrome:id/url_bar", sentinel)) },
            checkAppBlocked = { PolicyCheckResult(false, emptyList()) },
            checkUrlBlocked = { url ->
                observedUrl = url
                PolicyCheckResult(url.contains("/private-sentinel-path-bast23"), listOf("No Sentinel"))
            },
        )
        assertEquals(sentinel, observedUrl)
        assertEquals(
            AccessibilityDecision.BlockUrl("com.android.chrome", "Chrome", listOf("No Sentinel")),
            urlBlock,
        )
        // Ensure decision representation itself never leaks the URL.
        assertFalse(urlBlock.toString().contains("private-sentinel"))

        val nodeError = AccessibilityPolicyEvaluator.evaluateEvent(
            consent = validConsent,
            packageName = "org.mozilla.firefox",
            homePackages = emptySet(),
            urlInspectionEnabled = true,
            nodesProvider = { throw IllegalStateException("Stale node") },
            checkAppBlocked = { PolicyCheckResult(false, emptyList()) },
            checkUrlBlocked = { PolicyCheckResult(false, emptyList()) },
        )
        assertEquals(AccessibilityDecision.Degraded(SupportedBrowser.FIREFOX, "node_tree_error"), nodeError)
    }

    @Test
    fun runtimeStateTracksCountsAndDegradedFamilyWithoutRetainingUrls() {
        AccessibilityRuntimeState.reset()
        AccessibilityRuntimeState.setConnected(true)
        AccessibilityRuntimeState.recordDegraded("Chrome", BrowserUrlInspector.REASON_NODE_IDS_MISSING, 1000L)
        assertEquals("Chrome", AccessibilityRuntimeState.snapshot().degradedBrowserFamily)

        AccessibilityRuntimeState.incrementUrlBlock(1005L)
        val snap = AccessibilityRuntimeState.snapshot()
        assertTrue(snap.serviceConnected)
        assertEquals(1L, snap.urlBlocksCount)
        assertNull(snap.degradedBrowserFamily)
        assertEquals(AccessibilityRuntimeState.STATUS_MATCHED_URL, snap.lastInspectionStatus)

        AccessibilityRuntimeState.incrementInstantBlock(1010L)
        assertEquals(1L, AccessibilityRuntimeState.snapshot().instantBlocksCount)
        AccessibilityRuntimeState.reset()
    }
}
