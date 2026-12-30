package app.bastion.mobile.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Covers BAST-57 intent: immediate Usage Access prompting on app blocks and plain-English settings help. */
class SettingsAndOnboardingTest {
    @Test
    fun usageAccessPromptOnlyAfterSavingAppBlockWithoutPermission() {
        assertTrue(
            UsageAccessOnboarding.shouldAskAfterSaving(
                appRules = listOf("android:com.instagram.android"),
                usageAccessGranted = false,
            ),
        )
        assertFalse(
            UsageAccessOnboarding.shouldAskAfterSaving(
                appRules = listOf("android:com.instagram.android"),
                usageAccessGranted = true,
            ),
        )
        assertFalse(
            UsageAccessOnboarding.shouldAskAfterSaving(
                appRules = emptyList(),
                usageAccessGranted = false,
            ),
        )
        // Desktop-only rules imported into a block must not trigger an Android permissions prompt.
        assertFalse(
            UsageAccessOnboarding.shouldAskAfterSaving(
                appRules = listOf("desktop:steam", "/usr/bin/discord"),
                usageAccessGranted = false,
            ),
        )
    }

    @Test
    fun savedBlockPermissionPolicyAsksOnlyForThePermissionTheBlockNeeds() {
        val appBlock = CoreBlockSettings(
            name = "Social",
            appRules = listOf("android:com.instagram.android"),
        )
        val webBlock = CoreBlockSettings(
            name = "News",
            webRules = listOf("example.com"),
        )
        val allowlistBlock = CoreBlockSettings(
            name = "Allow list",
            mode = "allowlist",
            webRules = listOf("example.com"),
        )

        assertTrue(SavedBlockPermissionPolicy.needsUsageAccess(appBlock, usageAccessGranted = false))
        assertFalse(SavedBlockPermissionPolicy.needsUsageAccess(appBlock, usageAccessGranted = true))
        assertFalse(SavedBlockPermissionPolicy.needsUsageAccess(webBlock, usageAccessGranted = false))

        assertFalse(SavedBlockPermissionPolicy.needsVpnConsent(appBlock))
        assertTrue(SavedBlockPermissionPolicy.needsVpnConsent(webBlock))
        assertTrue(SavedBlockPermissionPolicy.needsVpnConsent(allowlistBlock))
    }

    @Test
    fun settingsHelpCatalogCoversEveryMainAndAdvancedOptionWithPlainExplanation() {
        val expectedMain = setOf(
            "theme",
            "text_size",
            "block_reminders",
            "reminder_lead_time",
            "allowance_warnings",
            "permissions",
            "app_blocking",
            "backup_transfer",
            "advanced_settings",
        )
        val expectedAdvanced = setOf(
            "bypass_lan",
            "custom_dns",
            "private_dns",
            "vpn_settings",
            "battery_settings",
            "accessibility_guard",
            "accessibility_url_inspection",
            "firefox_companion",
            "device_owner",
            "lan_sync",
            "check_site_app",
            "diagnostics",
            "privacy_recovery",
        )
        assertEquals(
            expectedMain,
            SettingsHelpCatalog.all.filter { it.placement == SettingsHelpPlacement.MAIN }.map { it.id }.toSet(),
        )
        assertEquals(
            expectedAdvanced,
            SettingsHelpCatalog.all.filter { it.placement == SettingsHelpPlacement.ADVANCED }.map { it.id }.toSet(),
        )
        assertEquals(SettingsHelpCatalog.all.size, SettingsHelpCatalog.all.map { it.id }.toSet().size)

        SettingsHelpCatalog.all.forEach { help ->
            assertEquals(help, SettingsHelpCatalog.forId(help.id))
            assertTrue("${help.id} needs a title", help.title.isNotBlank())
            assertTrue("${help.id} needs a full explanation", help.explanation.length in 25..220)
            assertTrue("${help.id} explanation should be complete sentences", help.explanation.endsWith("."))
        }
    }
}
