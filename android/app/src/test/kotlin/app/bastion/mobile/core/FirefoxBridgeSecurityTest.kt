package app.bastion.mobile.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.SecureRandom

class FirefoxBridgeSecurityTest {
    @Test
    fun generatesUniqueTokensAndVerifiesConstantTimeHash() {
        val t1 = FirefoxBridgeSecurity.generateToken(SecureRandom())
        val t2 = FirefoxBridgeSecurity.generateToken(SecureRandom())
        assertNotEquals(t1, t2)
        assertTrue(t1.length >= 43)

        val hash = FirefoxBridgeSecurity.hashToken(t1)
        assertEquals(64, hash.length)
        assertTrue(FirefoxBridgeSecurity.verifyBearerHeader("Bearer $t1", hash))
        assertTrue(FirefoxBridgeSecurity.verifyBearerHeader("bearer $t1", hash))
        assertFalse(FirefoxBridgeSecurity.verifyBearerHeader("Bearer $t2", hash))
        assertFalse(FirefoxBridgeSecurity.verifyBearerHeader("Basic $t1", hash))
        assertFalse(FirefoxBridgeSecurity.verifyBearerHeader(null, hash))
        assertFalse(FirefoxBridgeSecurity.verifyBearerHeader("Bearer  $t1", hash))
        assertFalse(FirefoxBridgeSecurity.verifyTokenConstantTime(t1, "not-hex"))
        assertFalse(FirefoxBridgeSecurity.verifyTokenConstantTime("", hash))
    }

    @Test
    fun validatesStrictLoopbackHostHeaders() {
        assertTrue(FirefoxBridgeSecurity.isValidHostHeader("127.0.0.1:47831", 47831))
        assertTrue(FirefoxBridgeSecurity.isValidHostHeader("localhost:47831", 47831))
        assertTrue(FirefoxBridgeSecurity.isValidHostHeader("LOCALHOST:47831", 47831))

        assertFalse(FirefoxBridgeSecurity.isValidHostHeader(null, 47831))
        assertFalse(FirefoxBridgeSecurity.isValidHostHeader("127.0.0.1", 47831))
        assertFalse(FirefoxBridgeSecurity.isValidHostHeader("127.0.0.1:9999", 47831))
        assertFalse(FirefoxBridgeSecurity.isValidHostHeader("192.168.1.10:47831", 47831))
        assertFalse(FirefoxBridgeSecurity.isValidHostHeader("0.0.0.0:47831", 47831))
        assertFalse(FirefoxBridgeSecurity.isValidHostHeader("evil.example:47831", 47831))
        assertFalse(FirefoxBridgeSecurity.isValidHostHeader("127.0.0.1:47831@evil.example", 47831))
    }

    @Test
    fun validatesStrictMozExtensionOriginAndPinning() {
        val extA = "moz-extension://11111111-2222-3333-4444-555555555555"
        val extB = "moz-extension://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

        assertEquals(extA, FirefoxBridgeSecurity.normalizeMozExtensionOrigin(extA.uppercase().replace("MOZ-EXTENSION", "moz-extension")))
        assertTrue(FirefoxBridgeSecurity.isValidOriginHeader(extA, null))
        assertTrue(FirefoxBridgeSecurity.isValidOriginHeader(extA, extA))
        assertFalse(FirefoxBridgeSecurity.isValidOriginHeader(extB, extA))

        assertFalse(FirefoxBridgeSecurity.isValidOriginHeader(null, null))
        assertFalse(FirefoxBridgeSecurity.isValidOriginHeader("null", null))
        assertFalse(FirefoxBridgeSecurity.isValidOriginHeader("https://evil.example", null))
        assertFalse(FirefoxBridgeSecurity.isValidOriginHeader("http://127.0.0.1:47831", null))
        assertFalse(FirefoxBridgeSecurity.isValidOriginHeader("chrome-extension://abcdefghijklmnop", null))
        assertFalse(FirefoxBridgeSecurity.isValidOriginHeader("$extA/", null))
        assertFalse(FirefoxBridgeSecurity.isValidOriginHeader("moz-extension://not-a-uuid", null))
    }

    @Test
    fun rejectsTokensInQueryStringAndNormalizesInputs() {
        assertTrue(FirefoxBridgeSecurity.hasForbiddenQueryToken("token=abc"))
        assertTrue(FirefoxBridgeSecurity.hasForbiddenQueryToken("foo=1&ACCESS_TOKEN=xyz"))
        assertTrue(FirefoxBridgeSecurity.hasForbiddenQueryToken("bearer=abc"))
        assertFalse(FirefoxBridgeSecurity.hasForbiddenQueryToken("foo=bar"))
        assertFalse(FirefoxBridgeSecurity.hasForbiddenQueryToken(null))

        assertTrue(FirefoxBridgeSecurity.isValidHttpUrl("https://youtube.com/shorts/123"))
        assertTrue(FirefoxBridgeSecurity.isValidHttpUrl("http://example.com"))
        assertFalse(FirefoxBridgeSecurity.isValidHttpUrl("javascript:alert(1)"))
        assertFalse(FirefoxBridgeSecurity.isValidHttpUrl("file:///etc/passwd"))
        assertFalse(FirefoxBridgeSecurity.isValidHttpUrl("https://example.com/a b"))

        assertEquals("youtube.com", FirefoxBridgeSecurity.normalizeWebDomain("YouTube.COM."))
        assertNull(FirefoxBridgeSecurity.normalizeWebDomain("https://youtube.com"))
        assertNull(FirefoxBridgeSecurity.normalizeWebDomain("bad domain"))
        assertNull(FirefoxBridgeSecurity.normalizeWebDomain("..example.com"))
    }

    @Test
    fun slidingWindowRateLimiterEnforcesLimitAndResets() {
        var now = 1000L
        val limiter = SlidingWindowRateLimiter(maxRequests = 3, windowMs = 10_000L, nowMs = { now })

        assertTrue(limiter.tryAcquire())
        assertTrue(limiter.tryAcquire())
        assertTrue(limiter.tryAcquire())
        assertFalse(limiter.tryAcquire())
        assertTrue(limiter.isLimited())
        assertTrue(limiter.retryAfterSecs() >= 1L)

        now = 11_001L
        assertFalse(limiter.isLimited())
        assertTrue(limiter.tryAcquire())
    }

    @Test
    fun computesRfc6455AcceptKey() {
        val accept = FirefoxBridgeSecurity.computeWebSocketAcceptKey("dGhlIHNhbXBsZSBub25jZQ==")
        assertEquals("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", accept)
    }

    @Test
    fun emitsHonestFallbackNoticesForStoppedUnpairedAndStaleStates() {
        assertTrue(
            FirefoxBridgeFallbackNotices.buildHealthIssues(
                bridgeEnabled = false,
                bridgeRunning = false,
                hasToken = false,
                pairedOrigin = null,
                lastHeartbeatAtSecs = null,
                nowEpochSecs = 1000L,
            ).isEmpty(),
        )

        val stopped = FirefoxBridgeFallbackNotices.buildHealthIssues(
            bridgeEnabled = true,
            bridgeRunning = false,
            hasToken = true,
            pairedOrigin = "moz-extension://11111111-2222-3333-4444-555555555555",
            lastHeartbeatAtSecs = 999L,
            nowEpochSecs = 1000L,
        )
        assertEquals(listOf("firefox_bridge_stopped"), stopped.map { it.id })

        val unpaired = FirefoxBridgeFallbackNotices.buildHealthIssues(
            bridgeEnabled = true,
            bridgeRunning = true,
            hasToken = false,
            pairedOrigin = null,
            lastHeartbeatAtSecs = null,
            nowEpochSecs = 1000L,
        )
        assertEquals(listOf("firefox_bridge_unpaired"), unpaired.map { it.id })

        val stale = FirefoxBridgeFallbackNotices.buildHealthIssues(
            bridgeEnabled = true,
            bridgeRunning = true,
            hasToken = true,
            pairedOrigin = "moz-extension://11111111-2222-3333-4444-555555555555",
            lastHeartbeatAtSecs = 800L,
            nowEpochSecs = 1000L,
        )
        assertEquals(listOf("firefox_extension_disconnected"), stale.map { it.id })
        assertTrue(FirefoxBridgeFallbackNotices.PRIVATE_BROWSING_DETAIL.contains("Run in Private Browsing"))
        assertTrue(FirefoxBridgeFallbackNotices.DISABLED_EXTENSION_DETAIL.contains("Website blocking"))

        val healthy = FirefoxBridgeFallbackNotices.buildHealthIssues(
            bridgeEnabled = true,
            bridgeRunning = true,
            hasToken = true,
            pairedOrigin = "moz-extension://11111111-2222-3333-4444-555555555555",
            lastHeartbeatAtSecs = 990L,
            nowEpochSecs = 1000L,
        )
        assertTrue(healthy.isEmpty())
    }

    @Test
    fun allowanceMatcherRespectsUrlPathsDomainOnlyFallbackAndAllowlistMode() {
        val pathRule = listOf("youtube.com/shorts")
        val domainRule = listOf("youtube.com")

        // Full URL check drains only matching path rule.
        assertFalse(
            FirefoxBridgeAllowanceMatcher.shouldCountWebUsageForBlock(
                mode = "blocklist",
                webRules = pathRule,
                domain = "youtube.com",
                url = "https://youtube.com/watch?v=safe",
                blocksUrl = { it.contains("/shorts") },
                ruleMatchesDomain = { rule, host -> rule == host },
            ),
        )
        assertTrue(
            FirefoxBridgeAllowanceMatcher.shouldCountWebUsageForBlock(
                mode = "blocklist",
                webRules = pathRule,
                domain = "youtube.com",
                url = "https://youtube.com/shorts/abc",
                blocksUrl = { it.contains("/shorts") },
                ruleMatchesDomain = { rule, host -> rule == host },
            ),
        )

        // Domain-only fallback matches whole-domain rules and skips path-scoped rules.
        assertFalse(
            FirefoxBridgeAllowanceMatcher.shouldCountWebUsageForBlock(
                mode = "blocklist",
                webRules = pathRule,
                domain = "youtube.com",
                url = null,
                blocksUrl = { true },
                ruleMatchesDomain = { rule, host -> rule == host },
            ),
        )
        assertTrue(
            FirefoxBridgeAllowanceMatcher.shouldCountWebUsageForBlock(
                mode = "blocklist",
                webRules = domainRule,
                domain = "youtube.com",
                url = null,
                blocksUrl = { false },
                ruleMatchesDomain = { rule, host -> rule == host },
            ),
        )

        // Allowlist mode never drains allowance from blocked browsing reports.
        assertFalse(
            FirefoxBridgeAllowanceMatcher.shouldCountWebUsageForBlock(
                mode = "allowlist",
                webRules = domainRule,
                domain = "youtube.com",
                url = "https://youtube.com/watch?v=1",
                blocksUrl = { true },
                ruleMatchesDomain = { _, _ -> true },
            ),
        )

        // Stored target matching isolates block:<id> buckets and keeps android:<pkg>.
        assertTrue(FirefoxBridgeAllowanceMatcher.matchesStoredTarget("b1", listOf("android:com.app"), "block:b1"))
        assertFalse(FirefoxBridgeAllowanceMatcher.matchesStoredTarget("b1", listOf("android:com.app"), "block:b2"))
        assertTrue(FirefoxBridgeAllowanceMatcher.matchesStoredTarget("b1", listOf("android:com.app"), "android:com.app"))
    }
}
