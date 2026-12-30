package app.bastion.mobile.core

/** Where a settings explanation sits in the Settings screen. */
enum class SettingsHelpPlacement { MAIN, ADVANCED }

/** Plain-language explanation shown from an info icon beside a setting. */
data class SettingsHelp(
    val id: String,
    val title: String,
    val explanation: String,
    val placement: SettingsHelpPlacement,
)

/**
 * Single source of truth for the info text shown on the Settings screen.
 * Keep explanations in everyday words that do not assume networking or Android knowledge.
 */
object SettingsHelpCatalog {
    val THEME = SettingsHelp(
        id = "theme",
        title = "Theme",
        explanation = "Changes the colors of Bastion. Pick the look that is easiest on your eyes.",
        placement = SettingsHelpPlacement.MAIN,
    )

    val TEXT_SIZE = SettingsHelp(
        id = "text_size",
        title = "Text and button size",
        explanation = "Makes text and buttons bigger or smaller everywhere in Bastion.",
        placement = SettingsHelpPlacement.MAIN,
    )

    val BLOCK_REMINDERS = SettingsHelp(
        id = "block_reminders",
        title = "Remind me before a block starts",
        explanation = "Sends a notification shortly before a scheduled block starts, so you can wrap up what you are doing.",
        placement = SettingsHelpPlacement.MAIN,
    )

    val REMINDER_LEAD_TIME = SettingsHelp(
        id = "reminder_lead_time",
        title = "How early to remind you",
        explanation = "How many minutes before a block starts the reminder arrives. Pick a preset or type your own number.",
        placement = SettingsHelpPlacement.MAIN,
    )

    val ALLOWANCE_WARNINGS = SettingsHelp(
        id = "allowance_warnings",
        title = "Warn me when time is almost up",
        explanation = "Warns you before a time limit runs out, at 5 minutes and 1 minute left.",
        placement = SettingsHelpPlacement.MAIN,
    )

    val PERMISSIONS = SettingsHelp(
        id = "permissions",
        title = "Permissions",
        explanation = "Lets Bastion see which app is open so it can block apps and count time limits. Bastion never reads what you do inside an app. Notifications warn you before time runs out.",
        placement = SettingsHelpPlacement.MAIN,
    )

    val APP_BLOCKING = SettingsHelp(
        id = "app_blocking",
        title = "Block apps automatically",
        explanation = "Checks which app you open and blocks it when it is on a block list or over its time limit. It uses a little extra battery.",
        placement = SettingsHelpPlacement.MAIN,
    )

    val ADVANCED_SETTINGS = SettingsHelp(
        id = "advanced_settings",
        title = "Advanced settings",
        explanation = "Extra options for network and VPN, Firefox, syncing, managed phones, checking a site or app, diagnostics and recovery. Most people can leave these alone.",
        placement = SettingsHelpPlacement.MAIN,
    )

    val BYPASS_LAN = SettingsHelp(
        id = "bypass_lan",
        title = "Keep home Wi-Fi and hotel logins working",
        explanation = "Keeps home Wi-Fi devices and public Wi-Fi login pages working while Bastion is on. Turn it off only if you want Bastion to block devices on your own network.",
        placement = SettingsHelpPlacement.ADVANCED,
    )

    val CUSTOM_DNS = SettingsHelp(
        id = "custom_dns",
        title = "Custom DNS server",
        explanation = "Sends allowed website lookups to the DNS server you type here. Leave this blank unless you know you need it.",
        placement = SettingsHelpPlacement.ADVANCED,
    )

    val PRIVATE_DNS = SettingsHelp(
        id = "private_dns",
        title = "Private DNS",
        explanation = "Opens Android's Private DNS setting. Turn Private DNS off or set it to Automatic so website blocking works reliably.",
        placement = SettingsHelpPlacement.ADVANCED,
    )

    val VPN_SETTINGS = SettingsHelp(
        id = "vpn_settings",
        title = "VPN settings",
        explanation = "Opens Android's VPN settings so you can check or disconnect Bastion's local VPN.",
        placement = SettingsHelpPlacement.ADVANCED,
    )

    val BATTERY_SETTINGS = SettingsHelp(
        id = "battery_settings",
        title = "Battery settings",
        explanation = "Opens battery settings. Allow Bastion to run in the background so blocks stay on when the screen is off.",
        placement = SettingsHelpPlacement.ADVANCED,
    )

    val BACKUP_TRANSFER = SettingsHelp(
        id = "backup_transfer",
        title = "Back up and restore blocks",
        explanation = "Saves your blocks to a file you can keep or move to another phone. Lock passwords are not included.",
        placement = SettingsHelpPlacement.MAIN,
    )

    val ACCESSIBILITY_GUARD = SettingsHelp(
        id = "accessibility_guard",
        title = "Extra app and website blocking",
        explanation = "Blocks apps the moment they open and checks browser page addresses. Android calls this an Accessibility service. Bastion uses it only for blocking on this phone.",
        placement = SettingsHelpPlacement.ADVANCED,
    )

    val ACCESSIBILITY_URL_INSPECTION = SettingsHelp(
        id = "accessibility_url_inspection",
        title = "Check web addresses in browsers",
        explanation = "Reads the web address bar in supported browsers to block pages by address as well as by website name. Addresses are checked in memory only and never saved.",
        placement = SettingsHelpPlacement.ADVANCED,
    )

    val FIREFOX_COMPANION = SettingsHelp(
        id = "firefox_companion",
        title = "Firefox on this phone",
        explanation = "Lets the Bastion extension in Firefox check page rules and count time in Firefox. Everything stays on this phone.",
        placement = SettingsHelpPlacement.ADVANCED,
    )

    val DEVICE_OWNER = SettingsHelp(
        id = "device_owner",
        title = "Managed phone",
        explanation = "For a spare phone set up only for blocking. Do not turn this on for your everyday phone.",
        placement = SettingsHelpPlacement.ADVANCED,
    )

    val LAN_SYNC = SettingsHelp(
        id = "lan_sync",
        title = "Sync with another computer",
        explanation = "Copies blocks to or from Bastion on your computer over home Wi-Fi. No cloud server is used.",
        placement = SettingsHelpPlacement.ADVANCED,
    )

    val CHECK_SITE_APP = SettingsHelp(
        id = "check_site_app",
        title = "Check a site or app",
        explanation = "Checks whether a website, web address or app would be blocked right now, without opening it.",
        placement = SettingsHelpPlacement.ADVANCED,
    )

    val DIAGNOSTICS = SettingsHelp(
        id = "diagnostics",
        title = "Diagnostics",
        explanation = "Shows traffic counts, clock status and a troubleshooting check. These details help confirm that blocking is working.",
        placement = SettingsHelpPlacement.ADVANCED,
    )

    val PRIVACY_RECOVERY = SettingsHelp(
        id = "privacy_recovery",
        title = "Limits and recovery",
        explanation = "Explains what Bastion can and cannot block and how to turn it off in an emergency.",
        placement = SettingsHelpPlacement.ADVANCED,
    )

    val all: List<SettingsHelp> = listOf(
        THEME,
        TEXT_SIZE,
        BLOCK_REMINDERS,
        REMINDER_LEAD_TIME,
        ALLOWANCE_WARNINGS,
        PERMISSIONS,
        APP_BLOCKING,
        ADVANCED_SETTINGS,
        BYPASS_LAN,
        CUSTOM_DNS,
        PRIVATE_DNS,
        VPN_SETTINGS,
        BATTERY_SETTINGS,
        BACKUP_TRANSFER,
        ACCESSIBILITY_GUARD,
        ACCESSIBILITY_URL_INSPECTION,
        FIREFOX_COMPANION,
        DEVICE_OWNER,
        LAN_SYNC,
        CHECK_SITE_APP,
        DIAGNOSTICS,
        PRIVACY_RECOVERY,
    )

    fun forId(id: String): SettingsHelp =
        all.firstOrNull { it.id == id } ?: error("Missing settings help entry for $id")
}
