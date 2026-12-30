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

    const val DISCLOSURE_TITLE = "Block apps the moment they open (optional)"
    const val DISCLOSURE_LEAD =
        "Android calls this an Accessibility service. Bastion would use it only to see which app or browser page is open so it can block it right away. It is not a disability tool."
    const val DISCLOSURE_CHECKBOX_LABEL =
        "I understand Bastion will read which app and page are open, only on this phone, to enforce my blocks."

    val dataReadSummary =
        "Bastion reads the app name on screen and, in Chrome, Brave, Edge and Firefox, the page address."
    val privacySummary =
        "Everything is checked on this phone and never saved or uploaded."
    val disableSummary =
        "You can turn it off anytime here or in Android Accessibility settings."
    const val CONFIRM_LABEL = "Agree and open settings"
    const val DECLINE_LABEL = "Not now"
    const val LEARN_MORE_LABEL = "Learn more"

    val knownBypasses: List<BypassItem> = listOf(
        BypassItem(
            title = "Safe Mode",
            detail = "Starting your phone in Safe Mode turns off Bastion's extra blocking until you restart normally.",
        ),
        BypassItem(
            title = "Force Stop",
            detail = "Force stopping Bastion stops blocking and page checks until you open Bastion again.",
        ),
        BypassItem(
            title = "Private Space and Work Profiles",
            detail = "Android keeps Private Space and Work Profiles separate, so Bastion cannot see apps or browsers inside them.",
        ),
        BypassItem(
            title = "Pages inside other apps",
            detail = "Pages opened inside other apps do not show a normal browser address, so page checks cannot see them.",
        ),
        BypassItem(
            title = "Browser updates",
            detail = "If a browser update changes its address bar, page checks may pause for that browser while website blocking stays on.",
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
        val title = "Allow restricted settings first"
        val summary = if (status == RestrictedSettingsStatus.LIKELY_RESTRICTED) {
            if (sdkInt >= 35) {
                "Android 15+ Enhanced Confirmation Mode blocks apps installed outside the Play Store from turning on Accessibility until you allow restricted settings in App Info."
            } else {
                "Android 13+ blocks apps installed outside the Play Store from turning on Accessibility until you allow restricted settings in App Info."
            }
        } else {
            "If the Accessibility switch appears grayed out, allow restricted settings for Bastion in App Info."
        }
        val steps = listOf(
            "Tap Open app info below.",
            "Tap the menu icon (⋮) in the top right and choose Allow restricted settings.",
            "Come back here and turn on Bastion instant app blocking in Accessibility settings.",
        )
        return RestrictedSettingsCopy(title = title, summary = summary, steps = steps)
    }
}
