package app.bastion.mobile.core

/** Supported browser families for best-effort address-bar URL inspection. */
enum class SupportedBrowser(
    val displayName: String,
    val packages: Set<String>,
    private val idSuffixes: List<String>,
) {
    CHROME(
        displayName = "Chrome",
        packages = setOf(
            "com.android.chrome",
            "com.chrome.beta",
            "com.chrome.dev",
            "com.chrome.canary",
        ),
        idSuffixes = listOf(":id/url_bar"),
    ),
    BRAVE(
        displayName = "Brave",
        packages = setOf(
            "com.brave.browser",
            "com.brave.browser_beta",
            "com.brave.browser_nightly",
        ),
        idSuffixes = listOf(":id/url_bar"),
    ),
    EDGE(
        displayName = "Edge",
        packages = setOf(
            "com.microsoft.emmx",
            "com.microsoft.emmx.beta",
            "com.microsoft.emmx.dev",
            "com.microsoft.emmx.canary",
        ),
        idSuffixes = listOf(":id/url_bar"),
    ),
    FIREFOX(
        displayName = "Firefox",
        packages = setOf(
            "org.mozilla.firefox",
            "org.mozilla.firefox_beta",
            "org.mozilla.fenix",
            "org.mozilla.fenix.nightly",
            "org.mozilla.focus",
        ),
        idSuffixes = listOf(
            ":id/mozac_browser_toolbar_url_view",
            ":id/url_bar_title",
            ":id/mozac_browser_toolbar_edit_url_view",
        ),
    ),
    ;

    /** Known resource IDs for fast `findAccessibilityNodeInfosByViewId` lookup. */
    fun knownViewIdsFor(packageName: String): List<String> = buildList {
        for (suffix in idSuffixes) {
            add("$packageName$suffix")
        }
        // Chromium/Fenix variants occasionally retain the upstream package prefix on resource IDs.
        val canonicalPrefix = when (this@SupportedBrowser) {
            CHROME, BRAVE -> "com.android.chrome"
            EDGE -> "com.microsoft.emmx"
            FIREFOX -> "org.mozilla.firefox"
        }
        if (canonicalPrefix != packageName) {
            for (suffix in idSuffixes) {
                add("$canonicalPrefix$suffix")
            }
        }
    }

    fun matchesKnownViewId(viewIdResourceName: String?): Boolean {
        if (viewIdResourceName.isNullOrBlank()) return false
        return idSuffixes.any { suffix -> viewIdResourceName.endsWith(suffix) }
    }

    companion object {
        fun fromPackage(packageName: String): SupportedBrowser? =
            entries.firstOrNull { packageName in it.packages }
    }
}

/** Pure immutable snapshot of an accessibility node relevant to URL inspection. */
data class UrlNodeSnapshot(
    val viewIdResourceName: String?,
    val text: String?,
    val isEditable: Boolean = false,
    val isFocused: Boolean = false,
    val isPassword: Boolean = false,
    val className: String? = null,
)

enum class UrlExtractionSource {
    KNOWN_VIEW_ID,
    FALLBACK_NODE,
}

sealed interface BrowserUrlExtractionResult {
    data class Found(
        val browser: SupportedBrowser,
        val normalizedUrl: String,
        val source: UrlExtractionSource,
    ) : BrowserUrlExtractionResult

    data object NotBrowser : BrowserUrlExtractionResult

    data class Unavailable(
        val browser: SupportedBrowser,
        val reason: String,
    ) : BrowserUrlExtractionResult
}

/**
 * Pure, zero-logging address-bar URL extractor and normalizer for major Android browsers.
 *
 * URLs returned here must remain strictly in memory for immediate policy matching and must never
 * be logged, stored, or placed in UI intents.
 */
object BrowserUrlInspector {
    const val REASON_EMPTY_TREE = "empty_tree"
    const val REASON_NODE_IDS_MISSING = "node_ids_missing"
    const val REASON_OMNIBOX_FOCUSED = "omnibox_focused"
    const val REASON_NO_URL_TEXT = "no_url_like_text"

    private const val MAX_URL_LENGTH = 2048

    private val invisibleChars = charArrayOf('\u200B', '\u200C', '\u200D', '\u200E', '\u200F', '\uFEFF')

    private val ignoredSchemes = listOf(
        "about:",
        "chrome:",
        "chrome-native:",
        "edge:",
        "brave:",
        "moz-extension:",
        "chrome-extension:",
        "content:",
        "file:",
        "javascript:",
        "data:",
        "blob:",
        "view-source:",
        "android-app:",
    )

    private val fallbackViewIdHints = listOf(
        "url_bar",
        "url_view",
        "toolbar_url",
        "address_bar",
        "location_bar",
        "omnibox",
    )

    private val blockedFallbackIdHints = listOf(
        "search_box",
        "suggestion",
        "autocomplete",
        "result",
        "password",
        "webview",
        "content",
    )

    /** Returns true when a view ID is plausibly a browser address bar fallback candidate. */
    fun isFallbackToolbarNodeId(viewIdResourceName: String?): Boolean {
        if (viewIdResourceName.isNullOrBlank()) return false
        val lower = viewIdResourceName.lowercase()
        if (blockedFallbackIdHints.any { it in lower }) return false
        return fallbackViewIdHints.any { it in lower }
    }

    /**
     * Normalizes raw address-bar text (with or without scheme) to an `http`/`https` URL string
     * suitable for `bastion-core`'s `inspectUrlPolicy`. Returns `null` for search queries,
     * placeholders, internal browser schemes, or malformed inputs.
     */
    fun normalizeAddressBarUrl(raw: String?): String? {
        if (raw.isNullOrBlank()) return null
        val cleaned = raw
            .filterNot { it in invisibleChars }
            .trim()
            .trimEnd('…')
        if (cleaned.isEmpty() || cleaned.length > MAX_URL_LENGTH) return null
        // Reject search queries or placeholder prompts containing whitespace or newlines.
        if (cleaned.any { it.isWhitespace() }) return null

        val lower = cleaned.lowercase()
        if (ignoredSchemes.any { lower.startsWith(it) }) return null

        val hasScheme = "://" in cleaned
        val candidate = if (hasScheme) {
            when {
                lower.startsWith("http://") || lower.startsWith("https://") -> cleaned
                else -> return null
            }
        } else {
            // Reject non-http explicit scheme strings such as "mailto:foo@bar".
            val colonIdx = cleaned.indexOf(':')
            val slashIdx = cleaned.indexOf('/')
            if (colonIdx > 0 && (slashIdx == -1 || colonIdx < slashIdx)) {
                val afterColon = cleaned.substring(colonIdx + 1)
                val portPart = afterColon.substringBefore('/').substringBefore('?').substringBefore('#')
                val isNumericPort = portPart.isNotEmpty() && portPart.all { it in '0'..'9' }
                if (!isNumericPort) return null
            }
            "https://$cleaned"
        }

        val afterScheme = candidate.substringAfter("://")
        val authority = afterScheme.substringBefore('/').substringBefore('?').substringBefore('#')
        if (authority.isEmpty()) return null
        val hostPort = authority.substringAfterLast('@')
        val host = if (hostPort.startsWith("[")) {
            val end = hostPort.indexOf(']')
            if (end <= 1) return null
            hostPort.substring(1, end)
        } else {
            hostPort.substringBefore(':')
        }

        if (!isPlausibleHost(host)) return null
        return candidate
    }

    private fun isPlausibleHost(host: String): Boolean {
        if (host.isEmpty()) return false
        val lower = host.lowercase()
        if (lower == "localhost") return true
        if (':' in lower) return lower.all { it in '0'..'9' || it in 'a'..'f' || it == ':' || it == '.' }
        if ('.' !in lower || lower.startsWith('.') || lower.endsWith('.') || ".." in lower) return false
        return lower.all { it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '.' }
    }

    /**
     * Extracts the active URL from snapshots collected from a browser window.
     *
     * Known view IDs are checked first. If none exist (for example after a browser update),
     * only non-focused, non-password nodes whose view ID carries an explicit address-bar hint are
     * inspected; arbitrary page body `TextView` nodes are never treated as URLs.
     */
    fun extractUrl(packageName: String, nodes: List<UrlNodeSnapshot>): BrowserUrlExtractionResult {
        val browser = SupportedBrowser.fromPackage(packageName) ?: return BrowserUrlExtractionResult.NotBrowser
        if (nodes.isEmpty()) {
            return BrowserUrlExtractionResult.Unavailable(browser, REASON_EMPTY_TREE)
        }

        val knownMatches = nodes.filter { browser.matchesKnownViewId(it.viewIdResourceName) }
        if (knownMatches.isNotEmpty()) {
            if (knownMatches.any { it.isFocused }) {
                return BrowserUrlExtractionResult.Unavailable(browser, REASON_OMNIBOX_FOCUSED)
            }
            for (node in knownMatches) {
                if (node.isPassword) continue
                val normalized = normalizeAddressBarUrl(node.text)
                if (normalized != null) {
                    return BrowserUrlExtractionResult.Found(browser, normalized, UrlExtractionSource.KNOWN_VIEW_ID)
                }
            }
            return BrowserUrlExtractionResult.Unavailable(browser, REASON_NO_URL_TEXT)
        }

        val fallbackMatches = nodes.filter { isFallbackToolbarNodeId(it.viewIdResourceName) }
        if (fallbackMatches.isEmpty()) {
            return BrowserUrlExtractionResult.Unavailable(browser, REASON_NODE_IDS_MISSING)
        }
        if (fallbackMatches.any { it.isFocused }) {
            return BrowserUrlExtractionResult.Unavailable(browser, REASON_OMNIBOX_FOCUSED)
        }
        for (node in fallbackMatches) {
            if (node.isPassword) continue
            val normalized = normalizeAddressBarUrl(node.text)
            if (normalized != null) {
                return BrowserUrlExtractionResult.Found(browser, normalized, UrlExtractionSource.FALLBACK_NODE)
            }
        }
        return BrowserUrlExtractionResult.Unavailable(browser, REASON_NO_URL_TEXT)
    }
}
