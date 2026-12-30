package app.bastion.mobile

import android.content.Intent
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import app.bastion.mobile.core.AccessibilityRuntimeState
import app.bastion.mobile.core.ClockGuardStatus
import app.bastion.mobile.core.PermissionHealthSnapshot
import app.bastion.mobile.data.AppPreferencesEntity
import app.bastion.mobile.service.BastionEnforcementService
import app.bastion.mobile.service.VpnRuntimeSnapshot
import app.bastion.mobile.ui.MainActivity
import app.bastion.mobile.ui.screens.APP_GUARD_TOGGLE_TAG
import app.bastion.mobile.ui.screens.DashboardScreen
import app.bastion.mobile.ui.screens.SettingsScreen
import app.bastion.mobile.ui.theme.BastionTheme
import app.bastion.mobile.ui.theme.BastionThemePreset
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class StandaloneAppGuardUiInstrumentedTest {
    @get:Rule
    val composeRule = createComposeRule()

    private fun health(
        vpnRunning: Boolean = false,
        usageStatsGranted: Boolean = true,
    ) = PermissionHealthSnapshot(
        vpnConsentGranted = false,
        vpnRunning = vpnRunning,
        otherVpnActive = false,
        usageStatsGranted = usageStatsGranted,
        notificationsGranted = true,
        exactAlarmsGranted = true,
        ignoringBatteryOptimizations = true,
        privateDnsMode = "off",
        privateDnsSpecifier = null,
        vpnRevokedReason = null,
        issues = emptyList(),
    )

    @Test
    fun settingsToggleShowsStatusesAndUsageAccessAction() {
        val toggled = mutableListOf<Boolean>()
        var usageOpened = 0
        composeRule.setContent {
            BastionTheme(preset = BastionThemePreset.OBSIDIAN_EMBER) {
                SettingsScreen(
                    prefs = AppPreferencesEntity(appBlockingDesiredEnabled = false),
                    // Use non-"off" Private DNS so the exact "Off" assertion uniquely matches the App guard badge.
                    health = health(vpnRunning = false, usageStatsGranted = false).copy(privateDnsMode = "opportunistic"),
                    accessibilitySnapshot = AccessibilityRuntimeState.snapshot(),
                    appGuardRunning = false,
                    onUpdatePrefs = {},
                    onToggleAppGuard = { toggled.add(it) },
                    onOpenUsageAccessSettings = { usageOpened += 1 },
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

        composeRule.onNodeWithText("Block apps automatically").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("Off").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithTag(APP_GUARD_TOGGLE_TAG).performScrollTo().assertIsOff().performClick()
        assertEquals(listOf(true), toggled)

        composeRule.onNodeWithText("Allow Usage access").performScrollTo().performClick()
        assertEquals(1, usageOpened)
    }

    @Test
    fun settingsShowsVpnActiveWhenVpnOwnsEnforcement() {
        composeRule.setContent {
            BastionTheme(preset = BastionThemePreset.COLD_STEEL) {
                SettingsScreen(
                    prefs = AppPreferencesEntity(appBlockingDesiredEnabled = true),
                    health = health(vpnRunning = true, usageStatsGranted = true),
                    accessibilitySnapshot = AccessibilityRuntimeState.snapshot(),
                    appGuardRunning = false,
                    onUpdatePrefs = {},
                    onToggleAppGuard = {},
                    onOpenUsageAccessSettings = {},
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

        composeRule.onNodeWithText("Block apps automatically").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("VPN active").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithTag(APP_GUARD_TOGGLE_TAG).performScrollTo().assertIsOn()
    }

    @Test
    fun dashboardHeroShowsStandaloneAppGuardStatusAndStopButton() {
        var stopCalls = 0
        composeRule.setContent {
            BastionTheme(preset = BastionThemePreset.BASALT_BRASS) {
                DashboardScreen(
                    blocks = emptyList(),
                    vpnSnapshot = VpnRuntimeSnapshot(
                        running = false,
                        blockedDns = 0,
                        forwardedDns = 0,
                        droppedDot = 0,
                        droppedDoh = 0,
                        droppedTcpDns = 0,
                        droppedDirectDnsIpv4 = 0,
                        droppedDirectDnsIpv6 = 0,
                        droppedOther = 0,
                        tcpActiveSessions = 0,
                        udpActiveSessions = 0,
                        tcpSessionsOpened = 0,
                        udpSessionsOpened = 0,
                        upstreamErrors = 0,
                        lastBlockedDomain = null,
                        lastError = null,
                        activeUpstreamHost = null,
                    ),
                    appGuardRunning = true,
                    health = health(vpnRunning = false, usageStatsGranted = true),
                    clockStatus = ClockGuardStatus(
                        tamperDetected = false,
                        clockJumpCount = 0L,
                        clockSkewSecs = 0L,
                        effectiveNowSecs = 1_800_000_000L,
                        bootCount = 1,
                    ),
                    onStartVpn = {},
                    onStopVpn = {},
                    onStopAppGuard = { stopCalls += 1 },
                    onHealthAction = {},
                    onManageBlocks = {},
                )
            }
        }

        composeRule.onNodeWithText("App guard is active").assertIsDisplayed()
        composeRule.onNodeWithText("Start protection").assertIsDisplayed()
        composeRule.onNodeWithText("Stop app guard").performClick()
        assertEquals(1, stopCalls)
    }
}

@RunWith(AndroidJUnit4::class)
class StandaloneAppGuardInstrumentedTest {
    @get:Rule
    val composeRule = createEmptyComposeRule()

    @Test
    fun mainActivitySettingsToggleStartsAndStopsStandaloneEnforcementService() {
        val app = ApplicationProvider.getApplicationContext<BastionApplication>()
        val originalPrefs = runBlocking { app.repository.getPreferences() }
        runBlocking {
            app.repository.updatePreferences { it.copy(appBlockingDesiredEnabled = false, vpnDesiredEnabled = false) }
        }
        try {
            ActivityScenario.launch(MainActivity::class.java).use {
                composeRule.onNodeWithText("Settings").performClick()
                composeRule.waitUntil(timeoutMillis = 5_000L) {
                    composeRule.onAllNodesWithText("Block apps automatically").fetchSemanticsNodes().isNotEmpty()
                }
                composeRule.onNodeWithTag(APP_GUARD_TOGGLE_TAG).performScrollTo().assertIsOff().performClick()

                composeRule.waitUntil(timeoutMillis = 5_000L) {
                    runBlocking { app.repository.getPreferences().appBlockingDesiredEnabled } &&
                        BastionEnforcementService.running.get()
                }
                assertTrue(BastionEnforcementService.running.get())
                assertTrue(runBlocking { app.repository.getPreferences().appBlockingDesiredEnabled })

                composeRule.onNodeWithTag(APP_GUARD_TOGGLE_TAG).performScrollTo().assertIsOn().performClick()
                composeRule.waitUntil(timeoutMillis = 5_000L) {
                    !runBlocking { app.repository.getPreferences().appBlockingDesiredEnabled } &&
                        !BastionEnforcementService.running.get()
                }
                assertFalse(BastionEnforcementService.running.get())
                assertFalse(runBlocking { app.repository.getPreferences().appBlockingDesiredEnabled })
            }
        } finally {
            app.startService(
                Intent(app, BastionEnforcementService::class.java).apply {
                    action = BastionEnforcementService.ACTION_STOP
                },
            )
            runBlocking { app.repository.updatePreferences { originalPrefs } }
        }
    }
}
