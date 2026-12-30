package app.bastion.mobile.core

import java.net.URI
import java.net.URLDecoder
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

/**
 * Pure JVM security, validation, and rate-limiting primitives for the opt-in
 * Firefox for Android loopback companion bridge.
 *
 * Raw bearer tokens and checked URLs must never be logged or persisted in plaintext.
 */
object FirefoxBridgeSecurity {
    const val DEFAULT_PORT = 47831
    const val MIN_PORT = 1024
    const val MAX_PORT = 65535
    const val TOKEN_BYTES = 32
    const val MAX_TOKEN_LENGTH = 256
    const val MAX_REQUEST_BYTES = 16 * 1024
    const val MAX_WS_MESSAGE_BYTES = 8 * 1024
    const val MAX_URL_LENGTH = 2048
    const val MAX_DOMAIN_LENGTH = 253
    const val MAX_USAGE_DURATION_SECS = 3600
    const val MAX_CONCURRENT_CONNECTIONS = 16
    const val DEFAULT_RATE_LIMIT_PER_WINDOW = 120
    const val DEFAULT_AUTH_FAIL_LIMIT_PER_WINDOW = 20
    const val RATE_LIMIT_WINDOW_MS = 60_000L
    const val STALE_HEARTBEAT_SECS = 90L
    const val BRIDGE_VERSION = "1"
    const val DEFAULT_NEXT_HEARTBEAT_SECS = 5

    private const val WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

    private val mozExtensionOriginRegex = Regex(
        "^moz-extension://([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$",
    )

    private val forbiddenQueryKeys = setOf(
        "token",
        "access_token",
        "bearer",
        "auth",
        "authorization",
    )

    private val hexChars = "0123456789abcdef".toCharArray()

    /** Generates a cryptographically random 256-bit URL-safe unpadded base64 bearer token. */
    fun generateToken(random: SecureRandom = SecureRandom()): String {
        val bytes = ByteArray(TOKEN_BYTES)
        random.nextBytes(bytes)
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    }

    /** Computes the lowercase SHA-256 hex digest of [token] for storage without plaintext secrets. */
    fun hashToken(token: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(token.toByteArray(Charsets.UTF_8))
        return bytesToHex(digest)
    }

    /** Extracts a strict `Bearer <token>` credential from an HTTP `Authorization` header. */
    fun extractBearerToken(authorizationHeader: String?): String? {
        if (authorizationHeader == null) return null
        val spaceIndex = authorizationHeader.indexOf(' ')
        if (spaceIndex <= 0) return null
        val scheme = authorizationHeader.substring(0, spaceIndex)
        if (!scheme.equals("Bearer", ignoreCase = true)) return null
        val token = authorizationHeader.substring(spaceIndex + 1)
        if (token.isEmpty() || token.length > MAX_TOKEN_LENGTH) return null
        if (token.any { it.isWhitespace() || it.code < 0x21 || it.code > 0x7E }) return null
        return token
    }

    /** Constant-time verification of a candidate token against a stored SHA-256 hex digest. */
    fun verifyTokenConstantTime(candidateToken: String?, expectedTokenHashHex: String?): Boolean {
        if (candidateToken.isNullOrEmpty() || candidateToken.length > MAX_TOKEN_LENGTH) return false
        if (expectedTokenHashHex.isNullOrBlank()) return false
        val expectedBytes = hexToBytes(expectedTokenHashHex) ?: return false
        if (expectedBytes.size != 32) return false
        val candidateBytes = MessageDigest.getInstance("SHA-256")
            .digest(candidateToken.toByteArray(Charsets.UTF_8))
        return MessageDigest.isEqual(candidateBytes, expectedBytes)
    }

    /** Verifies an HTTP `Authorization: Bearer <token>` header against [expectedTokenHashHex]. */
    fun verifyBearerHeader(authorizationHeader: String?, expectedTokenHashHex: String?): Boolean {
        val token = extractBearerToken(authorizationHeader) ?: return false
        return verifyTokenConstantTime(token, expectedTokenHashHex)
    }

    fun isValidLoopbackPort(port: Int, allowEphemeral: Boolean = false): Boolean =
        port in MIN_PORT..MAX_PORT || (allowEphemeral && port == 0)

    /**
     * Strictly accepts only `127.0.0.1:<port>` or `localhost:<port>` to prevent DNS rebinding
     * and reject LAN IPs, wildcards, mismatched ports, and userinfo tricks.
     */
    fun isValidHostHeader(hostHeader: String?, boundPort: Int): Boolean {
        if (hostHeader.isNullOrEmpty() || boundPort <= 0) return false
        if (hostHeader.any { it.isWhitespace() || it == '@' || it == '/' || it == '\\' }) return false
        val expectedIp = "127.0.0.1:$boundPort"
        val expectedName = "localhost:$boundPort"
        return hostHeader == expectedIp || hostHeader.equals(expectedName, ignoreCase = true)
    }

    /** Validates and lowercases a Firefox WebExtension origin (`moz-extension://<uuid>`). */
    fun normalizeMozExtensionOrigin(originHeader: String?): String? {
        if (originHeader.isNullOrEmpty()) return null
        val match = mozExtensionOriginRegex.matchEntire(originHeader) ?: return null
        return "moz-extension://${match.groupValues[1].lowercase()}"
    }

    /**
     * Validates an incoming `Origin` header as a Firefox WebExtension origin and, when
     * [pairedExtensionOrigin] is set, enforces an exact match against the pinned pairing.
     */
    fun isValidOriginHeader(originHeader: String?, pairedExtensionOrigin: String?): Boolean {
        val normalized = normalizeMozExtensionOrigin(originHeader) ?: return false
        if (pairedExtensionOrigin.isNullOrBlank()) return true
        val expected = normalizeMozExtensionOrigin(pairedExtensionOrigin) ?: return false
        return normalized == expected
    }

    /** Rejects attempts to pass bearer credentials inside URL query parameters. */
    fun hasForbiddenQueryToken(query: String?): Boolean {
        if (query.isNullOrEmpty()) return false
        for (pair in query.split('&')) {
            if (pair.isEmpty()) continue
            val rawKey = pair.substringBefore('=')
            val decoded = try {
                URLDecoder.decode(rawKey, Charsets.UTF_8.name())
            } catch (_: Throwable) {
                rawKey
            }.lowercase()
            if (decoded in forbiddenQueryKeys) return true
        }
        return false
    }

    /** Validates that a URL check target is a well-formed `http:` or `https:` URL within bounds. */
    fun isValidHttpUrl(rawUrl: String): Boolean {
        if (rawUrl.isEmpty() || rawUrl.length > MAX_URL_LENGTH) return false
        if (rawUrl.any { it.isISOControl() || it.isWhitespace() }) return false
        return try {
            val uri = URI(rawUrl)
            val scheme = uri.scheme?.lowercase() ?: return false
            if (scheme != "http" && scheme != "https") return false
            !uri.host.isNullOrBlank()
        } catch (_: Throwable) {
            false
        }
    }

    /** Normalizes a reported site hostname and rejects invalid, scheme-prefixed, or empty values. */
    fun normalizeWebDomain(rawDomain: String): String? {
        val trimmed = rawDomain.trim().lowercase().trimEnd('.')
        if (trimmed.isEmpty() || trimmed.length > MAX_DOMAIN_LENGTH) return null
        if (trimmed.startsWith('.') || ".." in trimmed) return null
        val allowed = trimmed.all { it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '.' }
        return if (allowed) trimmed else null
    }

    /** Computes the RFC 6455 `Sec-WebSocket-Accept` header value. */
    fun computeWebSocketAcceptKey(secWebSocketKey: String): String {
        val combined = (secWebSocketKey.trim() + WS_GUID).toByteArray(Charsets.ISO_8859_1)
        val sha1 = MessageDigest.getInstance("SHA-1").digest(combined)
        return Base64.getEncoder().encodeToString(sha1)
    }

    private fun bytesToHex(bytes: ByteArray): String {
        val out = CharArray(bytes.size * 2)
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            out[i * 2] = hexChars[v ushr 4]
            out[i * 2 + 1] = hexChars[v and 0x0F]
        }
        return String(out)
    }

    private fun hexToBytes(hex: String): ByteArray? {
        if (hex.length % 2 != 0) return null
        val out = ByteArray(hex.length / 2)
        for (i in out.indices) {
            val hi = hex[i * 2].digitToIntOrNull(16) ?: return null
            val lo = hex[i * 2 + 1].digitToIntOrNull(16) ?: return null
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }
}

/** Thread-safe bounded sliding-window rate limiter with zero unbounded per-key growth. */
class SlidingWindowRateLimiter(
    private val maxRequests: Int,
    private val windowMs: Long = FirefoxBridgeSecurity.RATE_LIMIT_WINDOW_MS,
    private val nowMs: () -> Long = System::currentTimeMillis,
) {
    private val timestamps = ArrayDeque<Long>()

    @Synchronized
    fun tryAcquire(): Boolean {
        val now = nowMs()
        prune(now)
        if (timestamps.size >= maxRequests) {
            return false
        }
        timestamps.addLast(now)
        return true
    }

    @Synchronized
    fun isLimited(): Boolean {
        val now = nowMs()
        prune(now)
        return timestamps.size >= maxRequests
    }

    @Synchronized
    fun retryAfterSecs(): Long {
        val now = nowMs()
        prune(now)
        val oldest = timestamps.firstOrNull() ?: return 1L
        val remainingMs = (oldest + windowMs - now).coerceAtLeast(1000L)
        return (remainingMs + 999L) / 1000L
    }

    private fun prune(now: Long) {
        val cutoff = now - windowMs
        while (timestamps.isNotEmpty() && timestamps.first() <= cutoff) {
            timestamps.removeFirst()
        }
    }
}

/** Pure helper generating honest fallback notices for Firefox for Android companion limitations. */
object FirefoxBridgeFallbackNotices {
    const val PRIVATE_BROWSING_TITLE = "Private browsing needs manual access"
    const val PRIVATE_BROWSING_DETAIL =
        "Firefox for Android disables extensions in Private Browsing by default. Turn on Run in Private Browsing in Firefox > Settings > Extensions > Bastion (Android); otherwise only domain-level DNS blocking and optional Accessibility apply."

    const val DISABLED_EXTENSION_TITLE = "Firefox companion not connected"
    const val DISABLED_EXTENSION_DETAIL =
        "If the extension is disabled, removed, or unpaired, URL-path rules and tab usage reporting in Firefox pause. Domain-level DNS blocking (when VPN is active) and optional Accessibility guard stay active."

    const val AMO_SIGNING_NOTE =
        "Release Firefox for Android only loads Mozilla-signed extensions (AMO listing or custom collection). Unsigned local XPI builds work only in Firefox Nightly or Beta debug mode."

    fun buildHealthIssues(
        bridgeEnabled: Boolean,
        bridgeRunning: Boolean,
        hasToken: Boolean,
        pairedOrigin: String?,
        lastHeartbeatAtSecs: Long?,
        nowEpochSecs: Long,
    ): List<HealthIssue> {
        if (!bridgeEnabled) return emptyList()
        val issues = mutableListOf<HealthIssue>()
        if (!bridgeRunning) {
            issues.add(
                HealthIssue(
                    id = "firefox_bridge_stopped",
                    title = "Firefox companion bridge is stopped",
                    detail = "The local 127.0.0.1 bridge is not listening right now. Toggle it off and back on in Settings to resume URL-path checks and tab reporting.",
                    severity = HealthSeverity.WARN,
                    actionLabel = null,
                ),
            )
            return issues
        }
        if (!hasToken || pairedOrigin.isNullOrBlank()) {
            issues.add(
                HealthIssue(
                    id = "firefox_bridge_unpaired",
                    title = "Firefox companion is not paired",
                    detail = "Generate a token in Settings and pair the Bastion Firefox for Android extension. Until paired, only DNS blocking and optional Accessibility apply.",
                    severity = HealthSeverity.WARN,
                    actionLabel = null,
                ),
            )
            return issues
        }
        val stale = lastHeartbeatAtSecs == null ||
            (nowEpochSecs - lastHeartbeatAtSecs) > FirefoxBridgeSecurity.STALE_HEARTBEAT_SECS
        if (stale) {
            issues.add(
                HealthIssue(
                    id = "firefox_extension_disconnected",
                    title = DISABLED_EXTENSION_TITLE,
                    detail = DISABLED_EXTENSION_DETAIL,
                    severity = HealthSeverity.WARN,
                    actionLabel = null,
                ),
            )
        }
        return issues
    }
}
