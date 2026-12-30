package app.bastion.mobile

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.ext.junit.runners.AndroidJUnit4
import app.bastion.mobile.core.AccessibilityRuntimeState
import app.bastion.mobile.core.CoreBlock
import app.bastion.mobile.core.CoreBlockSettings
import app.bastion.mobile.core.CoreLock
import app.bastion.mobile.core.ManagedBlock
import app.bastion.mobile.core.PermissionHealthSnapshot
import app.bastion.mobile.core.SettingsHelpCatalog
import app.bastion.mobile.core.SettingsHelpPlacement
import app.bastion.mobile.data.AppPreferencesEntity
import app.bastion.mobile.data.MutationResult
import app.bastion.mobile.ui.components.SETTINGS_INFO_TAG_PREFIX
import app.bastion.mobile.ui.screens.ADVANCED_SETTINGS_TOGGLE_TAG
import app.bastion.mobile.ui.screens.BlocksScreen
import app.bastion.mobile.ui.screens.SettingsScreen
import app.bastion.mobile.ui.theme.BastionTheme
import app.bastion.mobile.ui.theme.BastionThemePreset
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class NonTechnicalSettingsInstrumentedTest {
    @get:Rule
    val composeRule = createComposeRule()

    private fun health(usageStatsGranted: Boolean = true) = PermissionHealthSnapshot(
        vpnConsentGranted = false,
        vpnRunning = false,
        otherVpnActive = false,
        usageStatsGranted = usageStatsGranted,
        notificationsGranted = true,
        exactAlarmsGranted = true,
        ignoringBatteryOptimizations = true,
        privateDnsMode = "opportunistic",
        privateDnsSpecifier = null,
        vpnRevokedReason = null,
        issues = emptyList(),
    )

    @Test
    fun settingsKeepAdvancedHiddenAndExplainOptionsWithInfoIcons() {
        composeRule.setContent {
            BastionTheme(preset = BastionThemePreset.OBSIDIAN_EMBER) {
                SettingsScreen(
                    prefs = AppPreferencesEntity(),
                    health = health(),
                    accessibilitySnapshot = AccessibilityRuntimeState.snapshot(),
                    onUpdatePrefs = {},
                    onRequestEnableAccessibility = {},
                    onOpenAccessibilitySettings = {},
                    onOpenAppInfo = {},
                    onWithdrawAccessibilityConsent = {},
                    onOpenNetworkSettings = {},
                    onOpenBatterySettings = {},
                    onOpenVpnSettings = {},
                )
            }
        }

        // Main page stays focused on everyday options.
        composeRule.onNodeWithText("Theme").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("Remind me before a block starts").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("Block apps automatically").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("Back up and restore blocks").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("Back up blocks").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("Restore blocks").performScrollTo().assertIsDisplayed()
        SettingsHelpCatalog.all.filter { it.placement == SettingsHelpPlacement.MAIN }.forEach { help ->
            composeRule.onNodeWithTag("${SETTINGS_INFO_TAG_PREFIX}${help.id}").assertExists()
        }

        // Complicated sections are hidden until Advanced settings is opened.
        composeRule.onNodeWithText("Network and VPN").assertDoesNotExist()
        composeRule.onNodeWithText("Firefox on this phone").assertDoesNotExist()
        composeRule.onNodeWithText("Sync with another computer").assertDoesNotExist()
        composeRule.onNodeWithText("Check a site or app").assertDoesNotExist()
        composeRule.onNodeWithText("Diagnostics").assertDoesNotExist()
        composeRule.onNodeWithText("Limits and recovery").assertDoesNotExist()

        composeRule.onNodeWithTag("${SETTINGS_INFO_TAG_PREFIX}theme").performScrollTo().performClick()
        composeRule.onNodeWithText(SettingsHelpCatalog.THEME.explanation).assertIsDisplayed()
        composeRule.onNodeWithText("Got it").performClick()
        composeRule.onNodeWithText(SettingsHelpCatalog.THEME.explanation).assertDoesNotExist()

        composeRule.onNodeWithTag("${SETTINGS_INFO_TAG_PREFIX}backup_transfer").performScrollTo().performClick()
        composeRule.onNodeWithText(SettingsHelpCatalog.BACKUP_TRANSFER.explanation).assertIsDisplayed()
        composeRule.onNodeWithText("Got it").performClick()

        composeRule.onNodeWithTag(ADVANCED_SETTINGS_TOGGLE_TAG).performScrollTo().performClick()
        composeRule.onNodeWithText("Network and VPN").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("Firefox on this phone").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("Sync with another computer").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("Check a site or app").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("Diagnostics").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("Limits and recovery").performScrollTo().assertIsDisplayed()
        SettingsHelpCatalog.all.filter { it.placement == SettingsHelpPlacement.ADVANCED }.forEach { help ->
            composeRule.onNodeWithTag("${SETTINGS_INFO_TAG_PREFIX}${help.id}").assertExists()
        }
        composeRule.onNodeWithText("Back up and restore blocks").performScrollTo().assertIsDisplayed()

        composeRule.onNodeWithTag(ADVANCED_SETTINGS_TOGGLE_TAG).performScrollTo().performClick()
        composeRule.onNodeWithText("Network and VPN").assertDoesNotExist()
        composeRule.onNodeWithText("Back up and restore blocks").performScrollTo().assertIsDisplayed()
    }

    @Test
    fun savingAppBlockPromptsForUsageAccessImmediately() {
        var usageAccessOpened = 0
        var vpnRequested = 0
        val block = ManagedBlock(
            block = CoreBlock(
                id = "block-social",
                settings = CoreBlockSettings(
                    name = "Social",
                    appRules = listOf("android:com.example.social"),
                ),
            ),
            createdAtSecs = 0L,
            updatedAtSecs = 0L,
            breakAnchorEpochSecs = null,
            sessionStartEpochSecs = null,
        )

        composeRule.setContent {
            BastionTheme(preset = BastionThemePreset.OBSIDIAN_EMBER) {
                BlocksScreen(
                    blocks = listOf(block),
                    onCreateBlock = { _, _ -> MutationResult.Success },
                    onUpdateBlock = { _, _, _, _ -> MutationResult.Success },
                    onDeleteBlock = { _, _ -> MutationResult.Success },
                    onResetBreak = {},
                    buildTimerLock = { CoreLock(kind = "timer") },
                    buildRandomTextLock = { CoreLock(kind = "random_text") },
                    buildRestartLock = { CoreLock(kind = "restart") },
                    buildPasswordLock = { CoreLock(kind = "password") },
                    generateChallenge = { "type-me" },
                    usageAccessGranted = false,
                    onOpenUsageAccessSettings = { usageAccessOpened += 1 },
                    onRequestVpnForSavedBlock = { vpnRequested += 1 },
                )
            }
        }

        composeRule.onNodeWithText("Social").performScrollTo().performClick()
        composeRule.onNodeWithText("Save block").performClick()
        composeRule.waitUntil(timeoutMillis = 5_000L) {
            composeRule.onAllNodesWithText("Let Bastion see which app is open").fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithText(
            "Bastion needs this to block apps and count time limits. It only sees the name of the app on screen, not what you do inside it.",
        ).assertIsDisplayed()
        assertEquals(0, vpnRequested)
        composeRule.onNodeWithText("Open settings").performClick()
        assertEquals(1, usageAccessOpened)
        assertEquals(0, vpnRequested)
    }

    @Test
    fun savingWebsiteBlockPromptsForVpnImmediately() {
        var vpnRequested = 0
        val block = ManagedBlock(
            block = CoreBlock(
                id = "block-web",
                settings = CoreBlockSettings(
                    name = "News",
                    webRules = listOf("example.com"),
                ),
            ),
            createdAtSecs = 0L,
            updatedAtSecs = 0L,
            breakAnchorEpochSecs = null,
            sessionStartEpochSecs = null,
        )

        composeRule.setContent {
            BastionTheme(preset = BastionThemePreset.OBSIDIAN_EMBER) {
                BlocksScreen(
                    blocks = listOf(block),
                    onCreateBlock = { _, _ -> MutationResult.Success },
                    onUpdateBlock = { _, _, _, _ -> MutationResult.Success },
                    onDeleteBlock = { _, _ -> MutationResult.Success },
                    onResetBreak = {},
                    buildTimerLock = { CoreLock(kind = "timer") },
                    buildRandomTextLock = { CoreLock(kind = "random_text") },
                    buildRestartLock = { CoreLock(kind = "restart") },
                    buildPasswordLock = { CoreLock(kind = "password") },
                    generateChallenge = { "type-me" },
                    usageAccessGranted = false,
                    onOpenUsageAccessSettings = {},
                    onRequestVpnForSavedBlock = { vpnRequested += 1 },
                )
            }
        }

        composeRule.onNodeWithText("Edit").performScrollTo().performClick()
        composeRule.onNodeWithText("Save block").performClick()
        composeRule.waitUntil(timeoutMillis = 5_000L) {
            vpnRequested == 1
        }
        assertEquals(1, vpnRequested)
        assertTrue(
            composeRule.onAllNodesWithText("Let Bastion see which app is open").fetchSemanticsNodes().isEmpty(),
        )
    }
}
