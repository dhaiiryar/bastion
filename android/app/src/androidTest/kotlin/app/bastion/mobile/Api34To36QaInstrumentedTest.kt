package app.bastion.mobile

import android.content.Context
import android.net.VpnService
import android.os.Build
import android.provider.Settings
import android.util.Log
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.room.Room
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import app.bastion.mobile.core.AccessibilityDisclosurePolicy
import app.bastion.mobile.core.CidrRouting
import app.bastion.mobile.core.ClockGuard
import app.bastion.mobile.core.ClockSource
import app.bastion.mobile.core.CoreAllowance
import app.bastion.mobile.core.CoreBlockSettings
import app.bastion.mobile.core.CoreBreakConfig
import app.bastion.mobile.core.CoreRefillPeriod
import app.bastion.mobile.core.CoreSchedule
import app.bastion.mobile.core.CoreTimeSlot
import app.bastion.mobile.core.DuplicateStrategy
import app.bastion.mobile.core.HealthSeverity
import app.bastion.mobile.core.ImportMode
import app.bastion.mobile.core.PermissionHealthInspector
import app.bastion.mobile.core.PrivateDnsDetector
import app.bastion.mobile.core.VpnStartTrigger
import app.bastion.mobile.core.VpnStartupPolicy
import app.bastion.mobile.data.BastionDatabase
import app.bastion.mobile.data.BlockRepository
import app.bastion.mobile.data.MutationResult
import app.bastion.mobile.service.BastionVpnService
import app.bastion.mobile.ui.MainActivity
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.bastion_mobile_ffi.FfiProof
import java.io.File

/**
 * Repeatable API 34-36 emulator QA checks covering BAST-16 gaps and newly merged Android features:
 * Private Space notices, Private DNS strict/automatic health detection, LAN bypass route plan,
 * Always-on VPN start-trigger classification, JSON export/import round-trip with lock protection,
 * and opt-in shell-coordinated seeding helpers for BAL, Always-on, and BOOT_COMPLETED checks.
 */
@RunWith(AndroidJUnit4::class)
class Api34To36QaInstrumentedTest {
    companion object {
        private const val TAG = "BastionApiQa"
        private const val DASHBOARD_ISOLATION_NOTICE =
            "Personal profile only. Android isolates Work Profiles and Private Space; install Bastion inside them if needed."
    }

    @get:Rule
    val composeRule = createEmptyComposeRule()

    private class FixedClock(
        private val wall: Long = 1_800_000_000L,
        private val elapsed: Long = 1_000L,
        private val boot: Int = 5,
    ) : ClockSource {
        override fun wallNowSecs(): Long = wall
        override fun elapsedRealtimeSecs(): Long = elapsed
        override fun bootCount(): Int = boot
    }

    @Test
    fun privateSpaceIsolationNoticesAreVisibleOnDashboardAndDisclosure() {
        val bypass = AccessibilityDisclosurePolicy.knownBypasses.firstOrNull {
            it.title == "Private Space and Work Profiles"
        }
        assertNotNull("Expected Private Space bypass entry in AccessibilityDisclosurePolicy", bypass)
        assertTrue(
            "Expected isolation explanation to mention Private Space",
            bypass!!.detail.contains("Private Space"),
        )

        ActivityScenario.launch(MainActivity::class.java).use {
            composeRule.waitUntil(timeoutMillis = 8_000L) {
                composeRule.onAllNodesWithText(DASHBOARD_ISOLATION_NOTICE).fetchSemanticsNodes().isNotEmpty()
            }
            composeRule.onNodeWithText(DASHBOARD_ISOLATION_NOTICE).performScrollTo().assertIsDisplayed()

            composeRule.onNodeWithText("Settings").performClick()
            composeRule.waitUntil(timeoutMillis = 8_000L) {
                composeRule.onAllNodesWithText("Backup and transfer").fetchSemanticsNodes().isNotEmpty()
            }
            composeRule.onNodeWithText("Export JSON").performScrollTo().assertIsDisplayed()
            composeRule.onNodeWithText("Import JSON").performScrollTo().assertIsDisplayed()
        }
        Log.i(TAG, "PRIVATE_SPACE_AND_TRANSFER_UI_PASS sdk=${Build.VERSION.SDK_INT}")
    }

    @Test
    fun privateDnsStrictAndAutomaticModesAreDetectedByHealthInspector() {
        val strict = PrivateDnsDetector.evaluate("hostname", "dns.google")
        assertNotNull(strict)
        assertEquals("private_dns_strict", strict!!.id)
        assertEquals(HealthSeverity.CRITICAL, strict.severity)
        assertTrue(strict.detail.contains("dns.google"))

        val auto = PrivateDnsDetector.evaluate("opportunistic", null)
        assertNotNull(auto)
        assertEquals("private_dns_auto", auto!!.id)
        assertEquals(HealthSeverity.WARN, auto.severity)

        assertNull(PrivateDnsDetector.evaluate("off", null))

        // When invoked by run-emulator-qa.sh after toggling Settings.Global, verify the live inspector.
        val expectedLiveMode = InstrumentationRegistry.getArguments().getString("expected_private_dns_mode")
        if (!expectedLiveMode.isNullOrBlank()) {
            val context = ApplicationProvider.getApplicationContext<Context>()
            val actualMode = Settings.Global.getString(context.contentResolver, "private_dns_mode") ?: "off"
            assertEquals("Settings.Global private_dns_mode mismatch", expectedLiveMode, actualMode)
            val snap = PermissionHealthInspector.inspect(
                context = context,
                bastionVpnRunning = false,
                vpnDesiredEnabled = false,
                vpnRevokedReason = null,
                hasWebRules = true,
                hasAppRules = false,
            )
            assertEquals(expectedLiveMode, snap.privateDnsMode)
            when (expectedLiveMode) {
                "hostname" -> assertTrue(
                    "Expected critical private_dns_strict issue in hostname mode, got ${snap.issues}",
                    snap.issues.any { it.id == "private_dns_strict" && it.severity == HealthSeverity.CRITICAL },
                )
                "opportunistic" -> assertTrue(
                    "Expected warn private_dns_auto issue in opportunistic mode, got ${snap.issues}",
                    snap.issues.any { it.id == "private_dns_auto" && it.severity == HealthSeverity.WARN },
                )
                "off" -> assertFalse(
                    "Expected no Private DNS issue in off mode, got ${snap.issues}",
                    snap.issues.any { it.id == "private_dns_strict" || it.id == "private_dns_auto" },
                )
            }
            Log.i(TAG, "PRIVATE_DNS_LIVE_PASS mode=$expectedLiveMode sdk=${Build.VERSION.SDK_INT}")
        }
    }

    @Test
    fun lanBypassRoutePlanSeparatesGatewayFromFullRouteAndCapturesDns() {
        val bypassPlan = CidrRouting.buildRoutePlan(
            vpnDnsIpv4 = BastionVpnService.VPN_DNS_IPV4,
            vpnDnsIpv6 = BastionVpnService.VPN_DNS_IPV6,
            vpnClientIpv4 = BastionVpnService.VPN_CLIENT_IPV4,
            vpnClientIpv6 = BastionVpnService.VPN_CLIENT_IPV6,
            activeNetworkDnsServers = listOf("10.0.2.3"),
            dohIpv4 = listOf("1.1.1.1"),
            dohIpv6 = listOf("2606:4700:4700::1111"),
            bypassLan = true,
        )
        assertFalse("bypassLan=true must exclude emulator host gateway 10.0.2.2", CidrRouting.matchesAny("10.0.2.2", bypassPlan.ipv4Routes))
        assertFalse("bypassLan=true must exclude RFC1918 192.168.1.50", CidrRouting.matchesAny("192.168.1.50", bypassPlan.ipv4Routes))
        assertTrue("bypassLan=true must capture active DNS 10.0.2.3", CidrRouting.matchesAny("10.0.2.3", bypassPlan.ipv4Routes))
        assertTrue("bypassLan=true must capture virtual DNS", CidrRouting.matchesAny(BastionVpnService.VPN_DNS_IPV4, bypassPlan.ipv4Routes))
        assertTrue("bypassLan=true must capture known DoH IPv4", CidrRouting.matchesAny("1.1.1.1", bypassPlan.ipv4Routes))
        assertTrue("bypassLan=true must capture known DoH IPv6", CidrRouting.matchesAny("2606:4700:4700::1111", bypassPlan.ipv6Routes))

        val fullPlan = CidrRouting.buildRoutePlan(
            vpnDnsIpv4 = BastionVpnService.VPN_DNS_IPV4,
            vpnDnsIpv6 = BastionVpnService.VPN_DNS_IPV6,
            vpnClientIpv4 = BastionVpnService.VPN_CLIENT_IPV4,
            vpnClientIpv6 = BastionVpnService.VPN_CLIENT_IPV6,
            activeNetworkDnsServers = listOf("10.0.2.3"),
            dohIpv4 = listOf("1.1.1.1"),
            dohIpv6 = listOf("2606:4700:4700::1111"),
            bypassLan = false,
        )
        assertTrue("bypassLan=false must capture emulator host gateway 10.0.2.2", CidrRouting.matchesAny("10.0.2.2", fullPlan.ipv4Routes))
        assertTrue("bypassLan=false must capture RFC1918 192.168.1.50", CidrRouting.matchesAny("192.168.1.50", fullPlan.ipv4Routes))
        Log.i(TAG, "LAN_BYPASS_ROUTE_PLAN_PASS v4Bypass=${bypassPlan.ipv4Routes.size} v4Full=${fullPlan.ipv4Routes.size}")
    }

    @Test
    fun alwaysOnVpnStartTriggerAndLockdownStateCheck() {
        assertEquals(
            VpnStartTrigger.SYSTEM_RESTART,
            VpnStartupPolicy.resolveStartTrigger(VpnService.SERVICE_INTERFACE, null),
        )
        assertEquals(
            VpnStartTrigger.SYSTEM_RESTART,
            VpnStartupPolicy.resolveStartTrigger(null, null),
        )
        assertEquals(
            VpnStartTrigger.EXPLICIT,
            VpnStartupPolicy.resolveStartTrigger(BastionVpnService.ACTION_START, null),
        )
        assertEquals(
            VpnStartTrigger.BOOT,
            VpnStartupPolicy.resolveStartTrigger(BastionVpnService.ACTION_START, "BOOT"),
        )
        Log.i(TAG, "ALWAYS_ON_TRIGGER_PASS sdk=${Build.VERSION.SDK_INT}")
    }

    @Test
    fun jsonExportImportRoundTripAndLockProtection(): Unit = runBlocking<Unit> {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val dbFile = File(context.cacheDir, "bastion_qa_json_roundtrip.db")
        dbFile.delete()
        File(dbFile.path + "-wal").delete()
        File(dbFile.path + "-shm").delete()
        val db = Room.databaseBuilder(context, BastionDatabase::class.java, dbFile.path).build()
        val clock = ClockGuard(FixedClock(), null)
        val repo = BlockRepository(context, db, clock, reminderScheduler = { false })

        try {
            val desktopEnvelope = """
                {
                  "format": "bastion.blocks",
                  "version": 1,
                  "source": "desktop",
                  "blocks": [
                    {
                      "id": "11111111-1111-4111-8111-111111111111",
                      "settings": {
                        "name": "Deep Work",
                        "mode": "blocklist",
                        "web_rules": ["reddit.com", "youtube.com/shorts"],
                        "app_rules": ["android:com.example.social", "desktop:steam"],
                        "enabled": true,
                        "schedule": {
                          "kind": "weekly",
                          "slots": [{ "day": "mon", "start": 540, "end": 1020 }]
                        },
                        "schedule_lock": false,
                        "allowance": {
                          "daily_limit_secs": 900,
                          "count_background": false,
                          "refill_period": { "kind": "daily" }
                        },
                        "breaks": { "work_secs": 1500, "break_secs": 300 }
                      },
                      "lock": { "kind": "none" }
                    }
                  ]
                }
            """.trimIndent()

            // Preview and apply desktop v1 envelope into Android Room.
            val preview = repo.previewImport(desktopEnvelope, ImportMode.MERGE, DuplicateStrategy.SKIP).getOrThrow()
            assertTrue(preview.canApply)
            assertEquals(1, preview.createCount)
            val applied = repo.applyImport(desktopEnvelope, ImportMode.MERGE, DuplicateStrategy.SKIP).getOrThrow()
            assertEquals(1, applied.createCount)

            // Duplicate with SKIP leaves 1 block; RENAME creates a second copy.
            val dupSkip = repo.applyImport(desktopEnvelope, ImportMode.MERGE, DuplicateStrategy.SKIP).getOrThrow()
            assertEquals(1, dupSkip.skipCount)
            assertEquals(1, repo.loadRuntimeBundle().managedBlocks.size)

            val dupRename = repo.applyImport(desktopEnvelope, ImportMode.MERGE, DuplicateStrategy.RENAME).getOrThrow()
            assertEquals(1, dupRename.renameCount)
            assertEquals(2, repo.loadRuntimeBundle().managedBlocks.size)

            // Add a password-locked block and verify export strips the hash while replace rejects deletion.
            val pwLock = repo.buildPasswordLock("roundtrip-secret")
            assertEquals(
                MutationResult.Success,
                repo.createBlock(
                    CoreBlockSettings(
                        name = "Locked Focus",
                        webRules = listOf("blocked.test"),
                        appRules = listOf("android:com.example.locked"),
                        schedule = CoreSchedule("weekly", listOf(CoreTimeSlot("mon", 0, 1440))),
                        allowance = CoreAllowance(600L, refillPeriod = CoreRefillPeriod("daily")),
                        breaks = CoreBreakConfig(1500L, 300L),
                    ),
                    pwLock,
                ),
            )
            val (exported, count) = repo.exportBlocks().getOrThrow()
            assertEquals(3, count)
            assertTrue(exported.contains("\"format\": \"bastion.blocks\""))
            assertTrue(exported.contains("\"source\": \"android\""))
            assertTrue(exported.contains("desktop:steam"))
            assertTrue(exported.contains("youtube.com/shorts"))
            assertFalse("Password hash must be stripped on export", exported.contains("argon2"))
            assertFalse("Password plaintext must never appear in export", exported.contains("roundtrip-secret"))

            // Attempting to replace all blocks with a file missing the locked block must be rejected atomically.
            val rejectPreview = repo.previewImport(desktopEnvelope, ImportMode.REPLACE, DuplicateStrategy.UPDATE).getOrThrow()
            assertFalse("Replacing a password-locked block must be blocked", rejectPreview.canApply)
            assertTrue(rejectPreview.rejectedCount >= 1)
            val rejectApply = repo.applyImport(desktopEnvelope, ImportMode.REPLACE, DuplicateStrategy.UPDATE)
            assertTrue("applyImport must reject lock-weakening replace", rejectApply.isFailure)
            assertEquals(3, repo.loadRuntimeBundle().managedBlocks.size)

            // Malformed JSON must fail cleanly without touching Room.
            val bad = repo.previewImport("{not-valid-json", ImportMode.MERGE, DuplicateStrategy.SKIP)
            assertTrue(bad.isFailure)
            assertEquals(3, repo.loadRuntimeBundle().managedBlocks.size)

            // Clean up password lock check only inside temp DB (file deleted in finally).
            val lockedId = repo.loadRuntimeBundle().managedBlocks.first { it.name == "Locked Focus" }.id
            assertEquals(MutationResult.Success, repo.deleteBlock(lockedId, FfiProof.Password("roundtrip-secret")))
            Log.i(TAG, "JSON_ROUNDTRIP_PASS sdk=${Build.VERSION.SDK_INT} exportedBytes=${exported.length}")
        } finally {
            db.close()
            dbFile.delete()
        }
    }

    /**
     * Opt-in helper invoked exclusively by `android/scripts/run-emulator-qa.sh` to seed real app
     * state for shell-driven BAL, Always-on VPN lockdown, and BOOT_COMPLETED checks.
     */
    @Test
    fun seedQaStateForShellTests(): Unit = runBlocking<Unit> {
        val args = InstrumentationRegistry.getArguments()
        val action = args.getString("qa_shell_action")
        assumeTrue("Skipped outside run-emulator-qa.sh shell orchestration", action == "seed" || action == "cleanup" || action == "consent_accessibility")

        val app = ApplicationProvider.getApplicationContext<BastionApplication>()
        when (action) {
            "seed" -> {
                val targetPkg = args.getString("target_pkg")
                val existing = app.repository.loadRuntimeBundle().managedBlocks
                for (b in existing) {
                    app.repository.deleteBlock(b.id, FfiProof.None)
                }
                val appRules = if (!targetPkg.isNullOrBlank()) listOf("android:$targetPkg") else emptyList()
                val res = app.repository.createBlock(
                    CoreBlockSettings(
                        name = "QA Guard",
                        mode = "blocklist",
                        webRules = listOf("blocked.test"),
                        appRules = appRules,
                        enabled = true,
                        schedule = CoreSchedule(kind = "always"),
                    ),
                )
                assertEquals(MutationResult.Success, res)
                app.repository.updatePreferences {
                    it.copy(
                        vpnDesiredEnabled = true,
                        appBlockingDesiredEnabled = true,
                        lastVpnRevokedReason = null,
                        lastVpnRevokedAtSecs = null,
                    )
                }
                Log.i(TAG, "QA_SEED_DONE targetPkg=$targetPkg")
            }
            "consent_accessibility" -> {
                app.repository.recordAccessibilityConsent()
                Log.i(TAG, "QA_ACCESSIBILITY_CONSENT_DONE")
            }
            "cleanup" -> {
                val existing = app.repository.loadRuntimeBundle().managedBlocks
                for (b in existing) {
                    app.repository.deleteBlock(b.id, FfiProof.None)
                }
                app.repository.withdrawAccessibilityConsent()
                app.repository.updatePreferences {
                    it.copy(
                        vpnDesiredEnabled = false,
                        appBlockingDesiredEnabled = false,
                        lastVpnRevokedReason = null,
                        lastVpnRevokedAtSecs = null,
                    )
                }
                Log.i(TAG, "QA_CLEANUP_DONE")
            }
        }
    }
}
