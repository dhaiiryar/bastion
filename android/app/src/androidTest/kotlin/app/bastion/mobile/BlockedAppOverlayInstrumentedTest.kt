package app.bastion.mobile

import android.content.Context
import android.content.Intent
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import app.bastion.mobile.ui.BlockedAppActivity
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/** Covers that the block overlay is tracked and Back cannot return to the blocked app. */
@RunWith(AndroidJUnit4::class)
class BlockedAppOverlayInstrumentedTest {
    @get:Rule
    val composeRule = createEmptyComposeRule()

    @Test
    fun blockedScreenIsTrackedVisibleAndBackReturnsHome() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val intent = Intent(context, BlockedAppActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            putExtra(BlockedAppActivity.EXTRA_PACKAGE_NAME, "com.example.social")
            putExtra(BlockedAppActivity.EXTRA_APP_LABEL, "Social")
            putStringArrayListExtra(BlockedAppActivity.EXTRA_BLOCK_NAMES, arrayListOf("Focus"))
        }

        ActivityScenario.launch<BlockedAppActivity>(intent).use { scenario ->
            composeRule.waitUntil(timeoutMillis = 5_000L) {
                BlockedAppActivity.isShowingFor("com.example.social")
            }
            assertTrue(BlockedAppActivity.isShowing())
            assertFalse(BlockedAppActivity.isShowingFor("com.example.other"))
            composeRule.waitUntil(timeoutMillis = 5_000L) {
                composeRule.onAllNodesWithText("Social is blocked").fetchSemanticsNodes().isNotEmpty()
            }
            composeRule.onNodeWithText("Blocked by your “Focus” block.").assertIsDisplayed()
            composeRule.onNodeWithText("Change this block").assertIsDisplayed()

            var finishing = false
            scenario.onActivity { activity ->
                activity.onBackPressedDispatcher.onBackPressed()
                finishing = activity.isFinishing
            }
            assertTrue("Back on the block screen must finish the overlay instead of revealing the blocked app", finishing)
            composeRule.waitUntil(timeoutMillis = 5_000L) {
                !BlockedAppActivity.isShowing()
            }
            assertFalse(BlockedAppActivity.isShowingFor("com.example.social"))
        }
    }

    @Test
    fun allowanceBlockScreenShowsTimeUpHeadingAndReturnsHome() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val intent = Intent(context, BlockedAppActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            putExtra(BlockedAppActivity.EXTRA_PACKAGE_NAME, "com.example.social")
            putExtra(BlockedAppActivity.EXTRA_APP_LABEL, "Instagram")
            putStringArrayListExtra(BlockedAppActivity.EXTRA_BLOCK_NAMES, arrayListOf("Social"))
            putExtra(BlockedAppActivity.EXTRA_BLOCK_CAUSE, "allowance")
            putExtra(BlockedAppActivity.EXTRA_ALLOWANCE_LIMIT_SECS, 30 * 60L)
            putExtra(BlockedAppActivity.EXTRA_REFILL_KIND, "daily")
        }

        ActivityScenario.launch<BlockedAppActivity>(intent).use {
            composeRule.waitUntil(timeoutMillis = 5_000L) {
                composeRule.onAllNodesWithText("Time's up for Instagram").fetchSemanticsNodes().isNotEmpty()
            }
            composeRule.onNodeWithText("You've used your 30 minutes for today.").assertIsDisplayed()
            composeRule.onNodeWithText("Resets at midnight").assertIsDisplayed()
            composeRule.onNodeWithText("Blocked by your “Social” block.").assertIsDisplayed()
            composeRule.onNodeWithText("Back to home").performClick()
            composeRule.waitUntil(timeoutMillis = 5_000L) {
                !BlockedAppActivity.isShowing()
            }
        }
    }
}
