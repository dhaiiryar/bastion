package app.bastion.mobile

import android.content.Intent
import androidx.compose.ui.test.assertIsDisplayed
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
import app.bastion.mobile.core.VpnDisclosureCopy
import app.bastion.mobile.ui.MainActivity
import app.bastion.mobile.ui.components.VPN_DISCLOSURE_ACCEPT_TAG
import app.bastion.mobile.ui.components.VPN_DISCLOSURE_DECLINE_TAG
import app.bastion.mobile.ui.components.VPN_DISCLOSURE_DIALOG_TAG
import app.bastion.mobile.ui.components.VpnDisclosureDialog
import app.bastion.mobile.ui.theme.BastionTheme
import app.bastion.mobile.ui.theme.BastionThemePreset
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.atomic.AtomicInteger

@RunWith(AndroidJUnit4::class)
class VpnDisclosureDialogInstrumentedTest {
    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun dialogDeclineDoesNotCallAcceptAndShowsWarningOnlyWhenOtherVpnActive() {
        var accepts = 0
        var declines = 0
        composeRule.setContent {
            BastionTheme(preset = BastionThemePreset.OBSIDIAN_EMBER) {
                VpnDisclosureDialog(
                    otherVpnActive = false,
                    onAccept = { accepts += 1 },
                    onDecline = { declines += 1 },
                )
            }
        }

        composeRule.onNodeWithTag(VPN_DISCLOSURE_DIALOG_TAG).assertIsDisplayed()
        composeRule.onNodeWithText(VpnDisclosureCopy.TITLE).assertIsDisplayed()
        composeRule.onNodeWithText(VpnDisclosureCopy.SUMMARY).assertIsDisplayed()
        assertTrue(composeRule.onAllNodesWithText(VpnDisclosureCopy.OTHER_VPN_WARNING).fetchSemanticsNodes().isEmpty())

        composeRule.onNodeWithTag(VPN_DISCLOSURE_DECLINE_TAG).performClick()
        assertEquals(0, accepts)
        assertEquals(1, declines)
    }

    @Test
    fun dialogAcceptCallsAcceptOnceAndDisplaysOtherVpnWarning() {
        var accepts = 0
        var declines = 0
        composeRule.setContent {
            BastionTheme(preset = BastionThemePreset.COLD_STEEL) {
                VpnDisclosureDialog(
                    otherVpnActive = true,
                    onAccept = { accepts += 1 },
                    onDecline = { declines += 1 },
                )
            }
        }

        composeRule.onNodeWithText(VpnDisclosureCopy.OTHER_VPN_WARNING).assertIsDisplayed()
        composeRule.onNodeWithTag(VPN_DISCLOSURE_ACCEPT_TAG).performClick()
        assertEquals(1, accepts)
        assertEquals(0, declines)
    }
}

@RunWith(AndroidJUnit4::class)
class VpnDisclosureInstrumentedTest {
    @get:Rule
    val composeRule = createEmptyComposeRule()

    @After
    fun tearDown() {
        MainActivity.vpnPrepareLauncherForTest = null
    }

    @Test
    fun mainActivityQuickSettingsAndOverviewRequireDisclosureBeforePrepare() {
        val prepareCalls = AtomicInteger(0)
        MainActivity.vpnPrepareLauncherForTest = { prepareCalls.incrementAndGet() }

        val context = ApplicationProvider.getApplicationContext<BastionApplication>()
        val launchIntent = Intent(context, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            putExtra(MainActivity.EXTRA_PROMPT_VPN, true)
        }

        ActivityScenario.launch<MainActivity>(launchIntent).use {
            // Quick Settings tile intent opens disclosure first; canceling must not invoke prepare().
            composeRule.waitUntil(timeoutMillis = 5_000L) {
                composeRule.onAllNodesWithText(VpnDisclosureCopy.TITLE).fetchSemanticsNodes().isNotEmpty()
            }
            assertEquals(0, prepareCalls.get())
            composeRule.onNodeWithTag(VPN_DISCLOSURE_DECLINE_TAG).performClick()
            composeRule.waitUntil(timeoutMillis = 5_000L) {
                composeRule.onAllNodesWithText(VpnDisclosureCopy.TITLE).fetchSemanticsNodes().isEmpty()
            }
            assertEquals(0, prepareCalls.get())

            // Overview Start protection opens disclosure; canceling must not invoke prepare().
            composeRule.onNodeWithText("Start protection").performScrollTo().performClick()
            composeRule.waitUntil(timeoutMillis = 5_000L) {
                composeRule.onAllNodesWithText(VpnDisclosureCopy.TITLE).fetchSemanticsNodes().isNotEmpty()
            }
            assertEquals(0, prepareCalls.get())
            composeRule.onNodeWithTag(VPN_DISCLOSURE_DECLINE_TAG).performClick()
            composeRule.waitUntil(timeoutMillis = 5_000L) {
                composeRule.onAllNodesWithText(VpnDisclosureCopy.TITLE).fetchSemanticsNodes().isEmpty()
            }
            assertEquals(0, prepareCalls.get())

            // Affirmative consent invokes prepare() exactly once.
            composeRule.onNodeWithText("Start protection").performScrollTo().performClick()
            composeRule.waitUntil(timeoutMillis = 5_000L) {
                composeRule.onAllNodesWithText(VpnDisclosureCopy.TITLE).fetchSemanticsNodes().isNotEmpty()
            }
            composeRule.onNodeWithTag(VPN_DISCLOSURE_ACCEPT_TAG).performClick()
            composeRule.waitUntil(timeoutMillis = 5_000L) {
                prepareCalls.get() == 1
            }
            assertEquals(1, prepareCalls.get())
        }
    }

    @Test
    fun mainActivityHealthBannerActionsRequireDisclosureBeforePrepare() {
        val prepareCalls = AtomicInteger(0)
        MainActivity.vpnPrepareLauncherForTest = { prepareCalls.incrementAndGet() }

        val app = ApplicationProvider.getApplicationContext<BastionApplication>()
        val originalPrefs = runBlocking { app.repository.getPreferences() }
        runBlocking {
            app.repository.updatePreferences {
                it.copy(
                    vpnDesiredEnabled = true,
                    lastVpnRevokedReason = "Test revocation reason",
                )
            }
        }
        try {
            ActivityScenario.launch(MainActivity::class.java).use {
                composeRule.waitUntil(timeoutMillis = 5_000L) {
                    composeRule.onAllNodesWithText("Enable VPN").fetchSemanticsNodes().isNotEmpty() &&
                        composeRule.onAllNodesWithText("Turn on VPN").fetchSemanticsNodes().isNotEmpty()
                }

                // Health banner Enable VPN: cancel must not call prepare().
                composeRule.onNodeWithText("Enable VPN").performScrollTo().performClick()
                composeRule.waitUntil(timeoutMillis = 5_000L) {
                    composeRule.onAllNodesWithText(VpnDisclosureCopy.TITLE).fetchSemanticsNodes().isNotEmpty()
                }
                assertEquals(0, prepareCalls.get())
                composeRule.onNodeWithTag(VPN_DISCLOSURE_DECLINE_TAG).performClick()
                composeRule.waitUntil(timeoutMillis = 5_000L) {
                    composeRule.onAllNodesWithText(VpnDisclosureCopy.TITLE).fetchSemanticsNodes().isEmpty()
                }
                assertEquals(0, prepareCalls.get())

                // Health banner Turn on VPN: cancel must not call prepare().
                composeRule.onNodeWithText("Turn on VPN").performScrollTo().performClick()
                composeRule.waitUntil(timeoutMillis = 5_000L) {
                    composeRule.onAllNodesWithText(VpnDisclosureCopy.TITLE).fetchSemanticsNodes().isNotEmpty()
                }
                assertEquals(0, prepareCalls.get())
                composeRule.onNodeWithTag(VPN_DISCLOSURE_DECLINE_TAG).performClick()
                composeRule.waitUntil(timeoutMillis = 5_000L) {
                    composeRule.onAllNodesWithText(VpnDisclosureCopy.TITLE).fetchSemanticsNodes().isEmpty()
                }
                assertEquals(0, prepareCalls.get())

                // Accepting from Turn on VPN calls prepare() once.
                composeRule.onNodeWithText("Turn on VPN").performScrollTo().performClick()
                composeRule.waitUntil(timeoutMillis = 5_000L) {
                    composeRule.onAllNodesWithText(VpnDisclosureCopy.TITLE).fetchSemanticsNodes().isNotEmpty()
                }
                composeRule.onNodeWithTag(VPN_DISCLOSURE_ACCEPT_TAG).performClick()
                composeRule.waitUntil(timeoutMillis = 5_000L) {
                    prepareCalls.get() == 1
                }
                assertEquals(1, prepareCalls.get())
            }
        } finally {
            runBlocking { app.repository.updatePreferences { originalPrefs } }
        }
    }
}
