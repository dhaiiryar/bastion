package app.bastion.mobile

import android.content.Intent
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasText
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
import app.bastion.mobile.core.CoreBlockSettings
import app.bastion.mobile.core.CoreSchedule
import app.bastion.mobile.core.VpnDisclosureCopy
import app.bastion.mobile.data.MutationResult
import app.bastion.mobile.service.BastionEnforcementService
import app.bastion.mobile.service.BastionVpnState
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
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.bastion_mobile_ffi.FfiProof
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
        composeRule.onNodeWithText(VpnDisclosureCopy.BULLETS.first()).performScrollTo().assertIsDisplayed()
        assertTrue(composeRule.onAllNodesWithText(VpnDisclosureCopy.OTHER_VPN_WARNING).fetchSemanticsNodes().isEmpty())

        composeRule.onNodeWithText(VpnDisclosureCopy.HOW_FILTERING_HEADING).performScrollTo().performClick()
        composeRule.onNodeWithText(VpnDisclosureCopy.HOW_FILTERING_POINTS.first().detail)
            .performScrollTo()
            .assertIsDisplayed()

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

    private suspend fun createTestBlock(
        app: BastionApplication,
        name: String,
        webRules: List<String> = emptyList(),
        appRules: List<String> = emptyList(),
    ): String {
        val existingIds = app.repository.loadRuntimeBundle().managedBlocks.map { it.id }.toSet()
        assertEquals(
            MutationResult.Success,
            app.repository.createBlock(
                CoreBlockSettings(
                    name = name,
                    mode = "blocklist",
                    webRules = webRules,
                    appRules = appRules,
                    enabled = true,
                    schedule = CoreSchedule(kind = "always"),
                ),
            ),
        )
        return app.repository.loadRuntimeBundle().managedBlocks.first { it.id !in existingIds }.id
    }

    private suspend fun deleteTestBlock(app: BastionApplication, blockId: String) {
        app.repository.deleteBlock(blockId, FfiProof.None)
    }

    @Test
    fun mainActivityQuickSettingsAndOverviewRequireDisclosureBeforePrepare() {
        val prepareCalls = AtomicInteger(0)
        MainActivity.vpnPrepareLauncherForTest = { prepareCalls.incrementAndGet() }

        val context = ApplicationProvider.getApplicationContext<BastionApplication>()
        val originalPrefs = runBlocking { context.repository.getPreferences() }
        val blockId = runBlocking {
            createTestBlock(context, name = "Disclosure web test", webRules = listOf("example.test"))
        }
        val launchIntent = Intent(context, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            putExtra(MainActivity.EXTRA_PROMPT_VPN, true)
        }

        try {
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
                composeRule.waitUntil(timeoutMillis = 5_000L) {
                    composeRule.onAllNodesWithText("Protection is off").fetchSemanticsNodes().isNotEmpty()
                }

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
        } finally {
            runBlocking {
                deleteTestBlock(context, blockId)
                context.repository.updatePreferences { originalPrefs }
            }
        }
    }

    @Test
    fun mainActivityHealthBannerActionsRequireDisclosureBeforePrepare() {
        val prepareCalls = AtomicInteger(0)
        MainActivity.vpnPrepareLauncherForTest = { prepareCalls.incrementAndGet() }

        val app = ApplicationProvider.getApplicationContext<BastionApplication>()
        val originalPrefs = runBlocking { app.repository.getPreferences() }
        val blockId = runBlocking {
            val id = createTestBlock(app, name = "Health web test", webRules = listOf("example.test"))
            app.repository.updatePreferences {
                it.copy(
                    vpnDesiredEnabled = true,
                    lastVpnRevokedReason = "Test revocation reason",
                )
            }
            id
        }
        try {
            ActivityScenario.launch(MainActivity::class.java).use {
                composeRule.waitUntil(timeoutMillis = 5_000L) {
                    val vpnIssueTitleShown =
                        composeRule.onAllNodesWithText("Turn on website blocking").fetchSemanticsNodes().isNotEmpty() ||
                            composeRule.onAllNodesWithText("Website blocking stopped").fetchSemanticsNodes().isNotEmpty()
                    vpnIssueTitleShown &&
                        composeRule.onAllNodesWithText("Turn on").fetchSemanticsNodes().isNotEmpty()
                }

                // First health action (VPN consent or revoked consent): cancel must not call prepare().
                composeRule.onAllNodesWithText("Turn on")[0].performScrollTo().performClick()
                composeRule.waitUntil(timeoutMillis = 5_000L) {
                    composeRule.onAllNodesWithText(VpnDisclosureCopy.TITLE).fetchSemanticsNodes().isNotEmpty()
                }
                assertEquals(0, prepareCalls.get())
                composeRule.onNodeWithTag(VPN_DISCLOSURE_DECLINE_TAG).performClick()
                composeRule.waitUntil(timeoutMillis = 5_000L) {
                    composeRule.onAllNodesWithText(VpnDisclosureCopy.TITLE).fetchSemanticsNodes().isEmpty()
                }
                assertEquals(0, prepareCalls.get())

                // Accepting from the same health action calls prepare() once.
                composeRule.onAllNodesWithText("Turn on")[0].performScrollTo().performClick()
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
            runBlocking {
                deleteTestBlock(app, blockId)
                app.repository.updatePreferences { originalPrefs }
            }
        }
    }

    @Test
    fun savingWebsiteBlockOpensVpnDisclosureBeforePrepare() {
        val prepareCalls = AtomicInteger(0)
        MainActivity.vpnPrepareLauncherForTest = { prepareCalls.incrementAndGet() }

        val app = ApplicationProvider.getApplicationContext<BastionApplication>()
        val originalPrefs = runBlocking { app.repository.getPreferences() }
        val blockId = runBlocking {
            app.repository.updatePreferences {
                it.copy(
                    vpnDesiredEnabled = false,
                    appBlockingDesiredEnabled = false,
                    lastVpnRevokedReason = null,
                    lastVpnRevokedAtSecs = null,
                )
            }
            createTestBlock(app, name = "Save web test", webRules = listOf("save.example"))
        }
        try {
            ActivityScenario.launch(MainActivity::class.java).use {
                composeRule.waitUntil(timeoutMillis = 5_000L) {
                    composeRule.onAllNodesWithText("Blocks").fetchSemanticsNodes().isNotEmpty()
                }
                composeRule.onNode(
                    hasText("Blocks") and SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Tab),
                ).performClick()
                composeRule.onNodeWithText("Save web test").performScrollTo().performClick()
                composeRule.onNodeWithText("Save block").performClick()
                composeRule.waitUntil(timeoutMillis = 5_000L) {
                    composeRule.onAllNodesWithText(VpnDisclosureCopy.TITLE).fetchSemanticsNodes().isNotEmpty()
                }
                assertEquals(0, prepareCalls.get())
                composeRule.onNodeWithTag(VPN_DISCLOSURE_DECLINE_TAG).performClick()
                composeRule.waitUntil(timeoutMillis = 5_000L) {
                    composeRule.onAllNodesWithText(VpnDisclosureCopy.TITLE).fetchSemanticsNodes().isEmpty()
                }
                assertEquals(0, prepareCalls.get())

                composeRule.onNodeWithText("Save web test").performScrollTo().performClick()
                composeRule.onNodeWithText("Save block").performClick()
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
            runBlocking {
                deleteTestBlock(app, blockId)
                app.repository.updatePreferences { originalPrefs }
            }
        }
    }

    @Test
    fun savingAppOnlyBlockNeverOpensVpnDisclosure() {
        val prepareCalls = AtomicInteger(0)
        MainActivity.vpnPrepareLauncherForTest = { prepareCalls.incrementAndGet() }

        val app = ApplicationProvider.getApplicationContext<BastionApplication>()
        val originalPrefs = runBlocking { app.repository.getPreferences() }
        val blockId = runBlocking {
            app.repository.updatePreferences {
                it.copy(
                    vpnDesiredEnabled = false,
                    appBlockingDesiredEnabled = false,
                    lastVpnRevokedReason = null,
                    lastVpnRevokedAtSecs = null,
                )
            }
            createTestBlock(app, name = "Save app only test", appRules = listOf("android:com.example.social"))
        }
        try {
            ActivityScenario.launch(MainActivity::class.java).use {
                composeRule.waitUntil(timeoutMillis = 5_000L) {
                    composeRule.onAllNodesWithText("Blocks").fetchSemanticsNodes().isNotEmpty()
                }
                composeRule.onNode(
                    hasText("Blocks") and SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Tab),
                ).performClick()
                composeRule.onNodeWithText("Save app only test").performScrollTo().performClick()
                composeRule.onNodeWithText("Save block").performClick()
                composeRule.waitUntil(timeoutMillis = 5_000L) {
                    composeRule.onAllNodesWithText("Save block").fetchSemanticsNodes().isEmpty()
                }
                assertEquals(0, prepareCalls.get())
                assertTrue(
                    composeRule.onAllNodesWithText(VpnDisclosureCopy.TITLE).fetchSemanticsNodes().isEmpty(),
                )
            }
        } finally {
            runBlocking {
                deleteTestBlock(app, blockId)
                app.repository.updatePreferences { originalPrefs }
            }
        }
    }

    @Test
    fun appOnlyStartProtectionSkipsVpnDisclosureAndStartsStandaloneGuard() {
        val prepareCalls = AtomicInteger(0)
        MainActivity.vpnPrepareLauncherForTest = { prepareCalls.incrementAndGet() }

        val app = ApplicationProvider.getApplicationContext<BastionApplication>()
        val originalPrefs = runBlocking { app.repository.getPreferences() }
        val blockId = runBlocking {
            app.repository.updatePreferences {
                it.copy(
                    vpnDesiredEnabled = false,
                    appBlockingDesiredEnabled = false,
                    lastVpnRevokedReason = null,
                    lastVpnRevokedAtSecs = null,
                )
            }
            createTestBlock(app, name = "App only test", appRules = listOf("android:com.example.social"))
        }
        try {
            ActivityScenario.launch(MainActivity::class.java).use {
                composeRule.waitUntil(timeoutMillis = 5_000L) {
                    composeRule.onAllNodesWithText("Protection is off").fetchSemanticsNodes().isNotEmpty()
                }
                assertFalse(BastionVpnState.running.get())
                assertTrue(
                    "App-only block should not show a VPN permission warning",
                    composeRule.onAllNodesWithText("Turn on website blocking").fetchSemanticsNodes().isEmpty() &&
                        composeRule.onAllNodesWithText("Website blocking stopped").fetchSemanticsNodes().isEmpty(),
                )
                composeRule.onNodeWithText("Start protection").performScrollTo().performClick()
                composeRule.waitUntil(timeoutMillis = 5_000L) {
                    runBlocking { app.repository.getPreferences().appBlockingDesiredEnabled } &&
                        BastionEnforcementService.running.get()
                }
                assertEquals(0, prepareCalls.get())
                assertTrue(
                    composeRule.onAllNodesWithText(VpnDisclosureCopy.TITLE).fetchSemanticsNodes().isEmpty(),
                )
                assertFalse(runBlocking { app.repository.getPreferences().vpnDesiredEnabled })
                assertFalse(BastionVpnState.running.get())
            }
        } finally {
            app.startService(
                Intent(app, BastionEnforcementService::class.java).apply {
                    action = BastionEnforcementService.ACTION_STOP
                },
            )
            runBlocking {
                deleteTestBlock(app, blockId)
                app.repository.updatePreferences { originalPrefs }
            }
        }
    }
}
