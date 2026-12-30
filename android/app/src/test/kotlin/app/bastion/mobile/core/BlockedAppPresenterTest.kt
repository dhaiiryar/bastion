package app.bastion.mobile.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Covers blocked-app overlay presentation and notification suppression. */
class BlockedAppPresenterTest {
    private val request = BlockedAppRequest(
        packageName = "com.example.social",
        appLabel = "Social",
        blockNames = listOf("Focus"),
    )

    private class Harness(
        var overlayVisible: Boolean = false,
        var accessibilityConnected: Boolean = false,
        var accessibilityStartsOverlay: Boolean = true,
        var directStartsOverlay: Boolean = true,
    ) {
        val events = mutableListOf<String>()

        val presenter = BlockedAppPresenter(
            isOverlayShowing = { packageName -> overlayVisible && packageName == "com.example.social" },
            isAccessibilityConnected = { accessibilityConnected },
            showViaAccessibility = {
                events += "accessibility"
                if (accessibilityStartsOverlay) {
                    overlayVisible = true
                }
                true
            },
            showDirect = {
                events += "direct"
                if (directStartsOverlay) {
                    overlayVisible = true
                }
            },
            postFallbackNotification = { events += "notification" },
            sendHome = { events += "home" },
            scheduleFallbackNotificationCheck = { check ->
                events += "scheduled"
                check("com.example.social")
            },
        )
    }

    @Test
    fun overlayAlreadyShowingSkipsLaunchAndNotification() {
        val harness = Harness(overlayVisible = true, accessibilityConnected = true)

        harness.presenter.present(request)

        assertTrue(harness.events.isEmpty())
    }

    @Test
    fun accessibilityOverlaySuppressesFallbackNotificationWhenVisible() {
        val harness = Harness(accessibilityConnected = true, accessibilityStartsOverlay = true)

        harness.presenter.present(request)

        assertEquals(listOf("accessibility", "scheduled"), harness.events)
        assertFalse(harness.events.contains("notification"))
    }

    @Test
    fun accessibilityOverlayFallsBackToNotificationWhenScreenStaysHidden() {
        val harness = Harness(accessibilityConnected = true, accessibilityStartsOverlay = false)

        harness.presenter.present(request)

        assertEquals(listOf("accessibility", "scheduled", "home", "notification"), harness.events)
    }

    @Test
    fun disconnectedAccessibilityUsesDirectOverlayWithoutNotificationWhenVisible() {
        val harness = Harness(accessibilityConnected = false, directStartsOverlay = true)

        harness.presenter.present(request)

        assertEquals(listOf("direct", "scheduled"), harness.events)
    }

    @Test
    fun blockedDirectLaunchPostsFallbackNotificationWhenOverlayDoesNotAppear() {
        val harness = Harness(accessibilityConnected = false, directStartsOverlay = false)

        harness.presenter.present(request)

        assertEquals(listOf("direct", "scheduled", "home", "notification"), harness.events)
    }

    @Test
    fun policyPostsFallbackOnlyWhenOverlayIsNotShown() {
        assertTrue(BlockedPresentationPolicy.shouldPostFallbackNotification(overlayShown = false))
        assertFalse(BlockedPresentationPolicy.shouldPostFallbackNotification(overlayShown = true))
    }
}
