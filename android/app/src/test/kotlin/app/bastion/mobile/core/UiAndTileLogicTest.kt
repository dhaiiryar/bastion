package app.bastion.mobile.core

import app.bastion.mobile.service.TileDisplayState
import app.bastion.mobile.service.TileStateLogic
import app.bastion.mobile.service.TileTransition
import app.bastion.mobile.ui.components.computeHorizontalScrollMetrics
import app.bastion.mobile.ui.components.scrollCueText
import app.bastion.mobile.ui.screens.visibleHourRange
import app.bastion.mobile.ui.theme.BastionThemePreset
import app.bastion.mobile.ui.theme.colorSchemeFor
import app.bastion.mobile.ui.theme.paletteFor
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class UiAndTileLogicTest {
    @Test
    fun pluralizeFormatsSingularAndPluralCounts() {
        assertEquals("0 apps", pluralize(0, "app"))
        assertEquals("1 app", pluralize(1, "app"))
        assertEquals("2 apps", pluralize(2, "app"))
        assertEquals("0 slots", pluralize(0, "slot"))
        assertEquals("1 slot", pluralize(1, "slot"))
        assertEquals("4 slots", pluralize(4, "slot"))
        assertEquals("1 active block", pluralize(1, "active block"))
        assertEquals("3 active blocks", pluralize(3, "active block"))
    }

    @Test
    fun serviceNotificationCopyUsesPlainCounts() {
        assertEquals("Bastion is on", ServiceNotificationCopy.TITLE)
        assertEquals("Blocking 2 apps and 1 website", ServiceNotificationCopy.statusLine(2, 1))
        assertEquals("Blocking 1 app", ServiceNotificationCopy.statusLine(1, 0))
        assertEquals("Blocking 1 website", ServiceNotificationCopy.statusLine(0, 1))
        assertEquals("Blocking is on", ServiceNotificationCopy.statusLine(0, 0))

        val enabledWeb = ManagedBlock(
            block = CoreBlock(
                id = "web",
                settings = CoreBlockSettings(
                    name = "Web",
                    webRules = listOf("example.com"),
                ),
            ),
            createdAtSecs = 0,
            updatedAtSecs = 0,
            breakAnchorEpochSecs = null,
            sessionStartEpochSecs = null,
        )
        val enabledApps = ManagedBlock(
            block = CoreBlock(
                id = "apps",
                settings = CoreBlockSettings(
                    name = "Apps",
                    appRules = listOf("android:com.example.one", "android:com.example.two", "desktop:steam"),
                ),
            ),
            createdAtSecs = 0,
            updatedAtSecs = 0,
            breakAnchorEpochSecs = null,
            sessionStartEpochSecs = null,
        )
        val disabled = ManagedBlock(
            block = CoreBlock(
                id = "off",
                settings = CoreBlockSettings(
                    name = "Off",
                    enabled = false,
                    appRules = listOf("android:com.example.three"),
                    webRules = listOf("off.example"),
                ),
            ),
            createdAtSecs = 0,
            updatedAtSecs = 0,
            breakAnchorEpochSecs = null,
            sessionStartEpochSecs = null,
        )
        assertEquals(
            "Bastion is on" to "Blocking 2 apps and 1 website",
            ServiceNotificationCopy.forBlocks(listOf(enabledWeb, enabledApps, disabled)),
        )
    }

    @Test
    fun sentenceCaseMessageCapitalizesLeadingLowercaseLetter() {
        assertEquals(
            "Deleting the block is not allowed: the block is locked until the device restarts",
            sentenceCaseMessage("deleting the block is not allowed: the block is locked until the device restarts"),
        )
        assertEquals("Already capitalized", sentenceCaseMessage("Already capitalized"))
        assertEquals("", sentenceCaseMessage(""))
    }

    @Test
    fun themeColorSchemeMatchesSecondaryAccentAcrossAllPresets() {
        BastionThemePreset.entries.forEach { preset ->
            val palette = paletteFor(preset)
            val scheme = colorSchemeFor(palette)
            assertEquals("secondary for $preset", palette.accent, scheme.secondary)
            assertEquals("onSecondary for $preset", palette.accentFg, scheme.onSecondary)
            assertEquals("onSecondaryContainer for $preset", palette.accent, scheme.onSecondaryContainer)
        }
    }

    @Test
    fun horizontalScrollMetricsAndCueTrackPositionAndOverflow() {
        val fits = computeHorizontalScrollMetrics(scrollValuePx = 0, maxValuePx = 0, viewportWidthPx = 300)
        assertFalse(fits.isScrollable)
        assertEquals("", scrollCueText(fits.canScrollBackward, fits.canScrollForward))

        val atStart = computeHorizontalScrollMetrics(scrollValuePx = 0, maxValuePx = 300, viewportWidthPx = 300)
        assertTrue(atStart.isScrollable)
        assertEquals(0.5f, atStart.thumbFraction, 0.001f)
        assertEquals(0f, atStart.thumbOffsetFraction, 0.001f)
        assertEquals("Swipe for more →", scrollCueText(atStart.canScrollBackward, atStart.canScrollForward))

        val middle = computeHorizontalScrollMetrics(scrollValuePx = 150, maxValuePx = 300, viewportWidthPx = 300)
        assertEquals(0.25f, middle.thumbOffsetFraction, 0.001f)
        assertEquals("← Swipe →", scrollCueText(middle.canScrollBackward, middle.canScrollForward))

        val atEnd = computeHorizontalScrollMetrics(scrollValuePx = 300, maxValuePx = 300, viewportWidthPx = 300)
        assertEquals(0.5f, atEnd.thumbOffsetFraction, 0.001f)
        assertEquals("← Swipe back", scrollCueText(atEnd.canScrollBackward, atEnd.canScrollForward))

        val hugeOverflow = computeHorizontalScrollMetrics(scrollValuePx = 0, maxValuePx = 5000, viewportWidthPx = 200)
        assertEquals(0.16f, hugeOverflow.thumbFraction, 0.001f)
    }

    @Test
    fun visibleHourRangeTracksScrolledGridViewport() {
        assertNull(visibleHourRange(scrollValuePx = 0, viewportWidthPx = 0, cellWidthPx = 20f, gapPx = 2f))
        assertEquals(0..12, visibleHourRange(scrollValuePx = 0, viewportWidthPx = 286, cellWidthPx = 20f, gapPx = 2f))
        assertEquals(11..23, visibleHourRange(scrollValuePx = 240, viewportWidthPx = 286, cellWidthPx = 20f, gapPx = 2f))
    }

    @Test
    fun tileStateLogicShowsImmediateTransitionAndClearsOnMatchErrorOrTimeout() {
        assertEquals(
            TileDisplayState(active = false, subtitle = "Stopped"),
            TileStateLogic.resolveDisplay(vpnRunning = false, transition = null),
        )
        assertEquals(
            TileDisplayState(active = true, subtitle = "Guarding"),
            TileStateLogic.resolveDisplay(vpnRunning = true, transition = null),
        )

        val starting = TileTransition(targetRunning = true, errorBaseline = "old", deadlineElapsedMs = 5_000L)
        assertEquals(
            TileDisplayState(active = false, subtitle = "Starting..."),
            TileStateLogic.resolveDisplay(vpnRunning = false, transition = starting),
        )
        assertNotNull(
            TileStateLogic.reconcileTransition(starting, vpnRunning = false, lastError = "old", nowElapsedMs = 1_000L),
        )
        assertNull(
            TileStateLogic.reconcileTransition(starting, vpnRunning = true, lastError = null, nowElapsedMs = 1_000L),
        )
        assertNull(
            TileStateLogic.reconcileTransition(starting, vpnRunning = false, lastError = "new", nowElapsedMs = 1_000L),
        )
        assertNull(
            TileStateLogic.reconcileTransition(starting, vpnRunning = false, lastError = null, nowElapsedMs = 5_000L),
        )

        val stopping = TileTransition(targetRunning = false, errorBaseline = null, deadlineElapsedMs = 5_000L)
        assertEquals(
            TileDisplayState(active = true, subtitle = "Stopping..."),
            TileStateLogic.resolveDisplay(vpnRunning = true, transition = stopping),
        )
        assertNull(
            TileStateLogic.reconcileTransition(stopping, vpnRunning = false, lastError = null, nowElapsedMs = 500L),
        )
    }

    @Test
    fun tileStateLogicReflectsStandaloneAppGuard() {
        assertEquals(
            TileDisplayState(active = true, subtitle = "Guarding"),
            TileStateLogic.resolveDisplay(vpnRunning = false, transition = null, appGuardRunning = true),
        )
        val starting = TileTransition(targetRunning = true, errorBaseline = null, deadlineElapsedMs = 5_000L)
        assertNull(
            TileStateLogic.reconcileTransition(
                starting,
                vpnRunning = false,
                lastError = null,
                nowElapsedMs = 1_000L,
                appGuardRunning = true,
            ),
        )
        val stopping = TileTransition(targetRunning = false, errorBaseline = null, deadlineElapsedMs = 5_000L)
        assertNotNull(
            TileStateLogic.reconcileTransition(
                stopping,
                vpnRunning = false,
                lastError = null,
                nowElapsedMs = 1_000L,
                appGuardRunning = true,
            ),
        )
    }

    @Test
    fun partitionAndMergeAppRulesPreserveNonAndroidRulesVerbatim() {
        val digest = "0".repeat(64)
        val input = listOf(
            "steam",
            "android:com.twitter.android",
            "/usr/bin/discord",
            "C:\\Games\\game.exe",
            "flatpak:com.valvesoftware.Steam",
            "snap:steam",
            "appimage:/opt/Steam.AppImage",
            "desktop:steam.desktop",
            "sha256:$digest",
            "Android:steam",
            "android:com.Example.App",
        )
        val partitioned = partitionAppRules(input)
        assertEquals(setOf("com.twitter.android", "com.Example.App"), partitioned.androidPackages)
        assertEquals(
            listOf(
                "steam",
                "/usr/bin/discord",
                "C:\\Games\\game.exe",
                "flatpak:com.valvesoftware.Steam",
                "snap:steam",
                "appimage:/opt/Steam.AppImage",
                "desktop:steam.desktop",
                "sha256:$digest",
                "Android:steam",
            ),
            partitioned.otherRules,
        )

        val expectedTail = partitioned.otherRules
        assertEquals(
            listOf("android:com.Example.App", "android:com.twitter.android") + expectedTail,
            partitioned.mergeWith(partitioned.androidPackages),
        )
        assertEquals(
            listOf("android:com.instagram.android", "android:com.twitter.android") + expectedTail,
            partitioned.mergeWith(setOf("com.twitter.android", "com.instagram.android")),
        )
        assertEquals(expectedTail, partitioned.mergeWith(emptySet()))

        val androidOnly = partitionAppRules(listOf("android:com.z.app", "android:com.a.app"))
        assertEquals(emptyList<String>(), androidOnly.otherRules)
        assertEquals(
            listOf("android:com.a.app", "android:com.z.app"),
            androidOnly.mergeWith(androidOnly.androidPackages),
        )

        val empty = partitionAppRules(emptyList())
        assertEquals(emptySet<String>(), empty.androidPackages)
        assertEquals(emptyList<String>(), empty.otherRules)
        assertEquals(emptyList<String>(), empty.mergeWith(emptySet()))
    }
}
