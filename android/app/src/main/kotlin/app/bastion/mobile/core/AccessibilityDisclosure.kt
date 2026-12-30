package app.bastion.mobile.core

/** Persisted consent record for Bastion's standalone Accessibility prominent disclosure. */
data class AccessibilityConsentState(
    val disclosureAccepted: Boolean,
    val acceptedVersion: Int,
    val acceptedAtEpochSecs: Long? = null,
)

/** Honest status for Android 13+ Restricted Settings / Enhanced Confirmation Mode. */
enum class RestrictedSettingsStatus {
    NOT_APPLICABLE,
    UNRESTRICTED_STORE,
    CHECK_IF_RESTRICTED,
    LIKELY_RESTRICTED,
}

data class RestrictedSettingsCopy(
    val title: String,
    val summary: String,
    val steps: List<String>,
)

data class BypassItem(
    val title: String,
    val detail: String,
)

object AccessibilityDisclosurePolicy {
    const val CURRENT_DISCLOSURE_VERSION = 1

    const val DISCLOSURE_TITLE = "Allow Accessibility access?"
    const val DISCLOSURE_LEAD =
        "Bastion can optionally use Android's AccessibilityService API to block apps instantly when opened and inspect browser address bars for URL/path rules such as youtube.com/shorts. Bastion is not a disability accessibility tool."
    const val DISCLOSURE_CHECKBOX_LABEL =
        "I understand Bastion reads foreground app names and supported browser address-bar URLs on-device only to enforce my blocks."

    val dataReadSummary =
        "Foreground app package names and, in Chrome, Brave, Edge, and Firefox, the visible address-bar URL."
    val privacySummary =
        "All inspection runs strictly on-device in memory. URLs are never logged, saved to disk, placed in block screens, or uploaded."
    val disableSummary =
        "This feature is optional. You can turn it off anytime in Android Settings under Accessibility, or withdraw consent inside Bastion."

    val knownBypasses: List<BypassItem> = listOf(
        BypassItem(
            title = "Safe Mode",
            detail = "Booting into Android Safe Mode disables third-party Accessibility services until you restart normally.",
        ),
        BypassItem(
            title = "Force Stop",
            detail = "Force stopping Bastion halts enforcement and Accessibility callbacks until you reopen the app.",
        ),
        BypassItem(
            title = "Private Space and Work Profiles",
            detail = "Android isolates Private Space and Work Profiles from your personal profile; Bastion cannot inspect apps or browsers inside them.",
        ),
        BypassItem(
            title = "WebViews and in-app browsers",
            detail = "Embedded WebViews inside other apps do not expose standard browser address bars, so URL/path rules cannot inspect them.",
        ),
        BypassItem(
            title = "Browser layout updates",
            detail = "If Chrome, Brave, Edge, or Firefox renames address-bar node IDs, URL/path inspection pauses gracefully while domain-level DNS blocking stays active.",
        ),
    )

    fun hasValidConsent(accepted: Boolean, version: Int): Boolean =
        accepted && version >= CURRENT_DISCLOSURE_VERSION

    fun canLaunchSystemSettings(consent: AccessibilityConsentState): Boolean =
        hasValidConsent(consent.disclosureAccepted, consent.acceptedVersion)
}

object RestrictedSettingsGuide {
    private const val PLAY_STORE_PACKAGE = "com.android.vending"
    private val sideloadInstallers = setOf(
        "com.google.android.packageinstaller",
        "com.android.packageinstaller",
        "com.android.shell",
    )

    fun classifyInstallSource(installerPackageName: String?, sdkInt: Int): RestrictedSettingsStatus {
        if (sdkInt < 33) return RestrictedSettingsStatus.NOT_APPLICABLE
        val installer = installerPackageName?.trim().orEmpty()
        return when {
            installer == PLAY_STORE_PACKAGE -> RestrictedSettingsStatus.UNRESTRICTED_STORE
            installer.isEmpty() || installer in sideloadInstallers -> RestrictedSettingsStatus.LIKELY_RESTRICTED
            else -> RestrictedSettingsStatus.CHECK_IF_RESTRICTED
        }
    }

    fun copyFor(status: RestrictedSettingsStatus, sdkInt: Int): RestrictedSettingsCopy? {
        if (status == RestrictedSettingsStatus.NOT_APPLICABLE || status == RestrictedSettingsStatus.UNRESTRICTED_STORE) {
            return null
        }
        val title = if (sdkInt >= 35) {
            "Restricted Settings and Enhanced Confirmation Mode"
        } else {
            "Android Restricted Settings"
        }
        val summary = if (status == RestrictedSettingsStatus.LIKELY_RESTRICTED) {
            if (sdkInt >= 35) {
                "Android 15+ Enhanced Confirmation Mode blocks sideloaded APKs from enabling Accessibility until you allow restricted settings in App Info."
            } else {
                "Android 13+ blocks sideloaded APKs from enabling Accessibility until you allow restricted settings in App Info."
            }
        } else {
            "If the toggle in Accessibility settings appears grayed out or blocked, allow restricted settings for Bastion in App Info."
        }
        val steps = listOf(
            "Tap Open App Info below.",
            "Tap the menu icon (⋮) in the top-right corner and select Allow restricted settings.",
            "Return here and open Accessibility settings to enable Bastion Instant & URL Guard.",
        )
        return RestrictedSettingsCopy(title = title, summary = summary, steps = steps)
    }
}
