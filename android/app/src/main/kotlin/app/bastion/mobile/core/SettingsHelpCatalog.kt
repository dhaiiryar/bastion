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
        title = "Warn me before time runs out",
        explanation = "Shows a warning before a time limit runs out, so you can save some time for later.",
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
        explanation = "Extra options for VPN and DNS, backups, browser extras, device management, syncing and troubleshooting. Most people can leave these alone.",
        placement = SettingsHelpPlacement.MAIN,
    )

    val BYPASS_LAN = SettingsHelp(
        id = "bypass_lan",
        title = "Keep home Wi-Fi and hotel logins working",
        explanation = "Lets local network devices and public Wi-Fi sign-in pages load normally while website blocking stays on.",
        placement = SettingsHelpPlacement.ADVANCED,
    )

    val CUSTOM_DNS = SettingsHelp(
        id = "custom_dns",
        title = "Custom DNS server",
        explanation = "Sends website lookups to a DNS server you choose. Leave it blank to use your internet provider automatically.",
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
        title = "Backup and transfer",
        explanation = "Saves your blocks to a file, or brings blocks in from another phone or computer. Password hashes and device IDs are not included.",
        placement = SettingsHelpPlacement.ADVANCED,
    )

    val ACCESSIBILITY_GUARD = SettingsHelp(
        id = "accessibility_guard",
        title = "Extra app and website blocking",
        explanation = "Optional extra blocking that stops apps the moment they open and checks web addresses in supported browsers. Off by default and stays on this phone.",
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
        title = "Firefox browser add-on",
        explanation = "Lets the Bastion Firefox add-on on this phone talk to Bastion so Firefox can block pages and track tab time. Other devices on your network cannot connect.",
        placement = SettingsHelpPlacement.ADVANCED,
    )

    val DEVICE_OWNER = SettingsHelp(
        id = "device_owner",
        title = "Managed phone control",
        explanation = "Extra controls for a spare or shared phone managed by an administrator. Only needed with the separate Device Owner build.",
        placement = SettingsHelpPlacement.ADVANCED,
    )

    val LAN_SYNC = SettingsHelp(
        id = "lan_sync",
        title = "Sync with another device",
        explanation = "Copies blocks to or from another device running Bastion on the same Wi-Fi. Nothing goes through the cloud.",
        placement = SettingsHelpPlacement.ADVANCED,
    )

    val PRIVACY_RECOVERY = SettingsHelp(
        id = "privacy_recovery",
        title = "Privacy and recovery",
        explanation = "Explains what Bastion can and cannot block, how to turn it off in an emergency, and shows a troubleshooting check.",
        placement = SettingsHelpPlacement.ADVANCED,
    )

    val all: List<SettingsHelp> = listOf(
        THEME,
        TEXT_SIZE,
        BLOCK_REMINDERS,
        REMINDER_LEAD_TIME,
        ALLOWANCE_WARNINGS,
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
        PRIVACY_RECOVERY,
    )

    fun forId(id: String): SettingsHelp =
        all.firstOrNull { it.id == id } ?: error("Missing settings help entry for $id")
}
