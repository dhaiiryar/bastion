package app.bastion.mobile

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.provider.Settings
import android.util.Log
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithTag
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
import app.bastion.mobile.data.BastionDatabase
import app.bastion.mobile.data.BlockRepository
import app.bastion.mobile.data.MutationResult
import app.bastion.mobile.service.BastionVpnService
import app.bastion.mobile.service.BastionVpnState
import app.bastion.mobile.ui.MainActivity
import app.bastion.mobile.ui.screens.ADVANCED_SETTINGS_TOGGLE_TAG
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
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.ByteBuffer

/**
 * Repeatable API 34-36 emulator QA checks covering BAST-16 gaps and newly merged Android features:
 * Private Space notices rendered in real dialogs, Private DNS strict/automatic health detection
 * plus live DoT-853 drop/sinkhole check, LAN bypass route plan, JSON export/import round-trip
 * fidelity with secret and boot_id stripping, and opt-in shell-coordinated helpers.
 */
@RunWith(AndroidJUnit4::class)
class Api34To36QaInstrumentedTest {
    companion object {
        private const val TAG = "BastionApiQa"
        private const val DASHBOARD_ISOLATION_NOTICE =
            "Personal profile only. Android isolates Work Profiles and Private Space; install Bastion inside them if needed."
        private const val DISCLOSURE_PRIVATE_SPACE_TITLE = "Private Space and Work Profiles"
        private const val DISCLOSURE_PRIVATE_SPACE_DETAIL =
            "Android keeps Private Space and Work Profiles separate, so Bastion cannot see apps or browsers inside them."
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

    private fun buildDnsQuery(domain: String, id: Int = 0x4242): ByteArray {
        val out = ByteArrayOutputStream()
        out.write((id shr 8) and 0xff)
        out.write(id and 0xff)
        out.write(byteArrayOf(0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))
        for (label in domain.split('.')) {
            out.write(label.length)
            out.write(label.toByteArray(Charsets.US_ASCII))
        }
        out.write(byteArrayOf(0x00, 0x00, 0x01, 0x00, 0x01))
        return out.toByteArray()
    }

    private fun parseFirstARecord(msg: ByteArray): String {
        var idx = 12
        while (idx < msg.size && msg[idx].toInt() != 0) {
            idx += 1 + (msg[idx].toInt() and 0xff)
        }
        val qEnd = idx + 5
        val anCount = ((msg[6].toInt() and 0xff) shl 8) or (msg[7].toInt() and 0xff)
        assertTrue("Expected at least one DNS answer record", anCount >= 1)
        var nameEnd = qEnd
        while (nameEnd < msg.size) {
            val len = msg[nameEnd].toInt() and 0xff
            if (len == 0) {
                nameEnd += 1
                break
            }
            if ((len and 0xc0) == 0xc0) {
                nameEnd += 2
                break
            }
            nameEnd += 1 + len
        }
        val rdOffset = nameEnd + 8
        val rdLen = ByteBuffer.wrap(msg, rdOffset, 2).short.toInt() and 0xffff
        assertEquals(4, rdLen)
        return "${msg[rdOffset + 2].toInt() and 0xff}.${msg[rdOffset + 3].toInt() and 0xff}." +
            "${msg[rdOffset + 4].toInt() and 0xff}.${msg[rdOffset + 5].toInt() and 0xff}"
    }

    private fun assertBlockedDomainSinkholed(domain: String = "blocked.test") {
        // VPN transport and state can become visible just before the tun reader/pump threads
        // are scheduled, so retry the UDP probe instead of failing on the first lost datagram.
        DatagramSocket().use { socket ->
            socket.soTimeout = 1500
            val query = buildDnsQuery(domain)
            val deadline = System.currentTimeMillis() + 12_000L
            val buf = ByteArray(512)
            var lastTimeout: java.net.SocketTimeoutException? = null
            while (System.currentTimeMillis() < deadline) {
                socket.send(
                    DatagramPacket(
                        query,
                        query.size,
                        InetAddress.getByName(BastionVpnService.VPN_DNS_IPV4),
                        53,
                    ),
                )
                val reply = DatagramPacket(buf, buf.size)
                try {
                    socket.receive(reply)
                    assertEquals("0.0.0.0", parseFirstARecord(buf.copyOf(reply.length)))
                    return
                } catch (timeout: java.net.SocketTimeoutException) {
                    lastTimeout = timeout
                }
            }
            throw AssertionError("Timed out waiting for sinkhole DNS reply for $domain", lastTimeout)
        }
    }

    @Test
    fun privateSpaceIsolationNoticeIsVisibleInAdvancedDiagnosticsAndDisclosure() {
        ActivityScenario.launch(MainActivity::class.java).use {
            composeRule.waitUntil(timeoutMillis = 8_000L) {
                composeRule.onAllNodesWithText("Protection is off").fetchSemanticsNodes().isNotEmpty()
            }
            assertTrue(
                "Home should stay plain and leave the Private Space notice under Advanced",
                composeRule.onAllNodesWithText(DASHBOARD_ISOLATION_NOTICE).fetchSemanticsNodes().isEmpty(),
            )

            composeRule.onNodeWithText("Settings").performClick()
            composeRule.waitUntil(timeoutMillis = 8_000L) {
                composeRule.onAllNodesWithText("Advanced settings").fetchSemanticsNodes().isNotEmpty()
            }
            composeRule.onNodeWithText("Back up blocks").performScrollTo().assertIsDisplayed()
            composeRule.onNodeWithText("Restore blocks").performScrollTo().assertIsDisplayed()
            composeRule.onNodeWithTag(ADVANCED_SETTINGS_TOGGLE_TAG).performScrollTo().performClick()
            composeRule.waitUntil(timeoutMillis = 8_000L) {
                composeRule.onAllNodesWithText("Network and VPN").fetchSemanticsNodes().isNotEmpty()
            }
            composeRule.onNodeWithText("Diagnostics").performScrollTo().assertIsDisplayed()
            composeRule.onNodeWithText(DASHBOARD_ISOLATION_NOTICE).performScrollTo().assertIsDisplayed()

            // Open the actual AccessibilityDisclosureDialog UI and assert the Private Space notice renders.
            val triggerText = if (composeRule.onAllNodesWithText("Review disclosure").fetchSemanticsNodes().isNotEmpty()) {
                "Review disclosure"
            } else {
                "Turn on extra blocking"
            }
            composeRule.onNodeWithText(triggerText).performScrollTo().performClick()
            composeRule.waitUntil(timeoutMillis = 8_000L) {
                composeRule.onAllNodesWithText(AccessibilityDisclosurePolicy.DISCLOSURE_TITLE)
                    .fetchSemanticsNodes()
                    .isNotEmpty()
            }
            if (composeRule.onAllNodesWithText(DISCLOSURE_PRIVATE_SPACE_TITLE).fetchSemanticsNodes().isEmpty()) {
                composeRule.onNodeWithText("Learn more").performScrollTo().performClick()
            }
            composeRule.onNodeWithText(DISCLOSURE_PRIVATE_SPACE_TITLE).performScrollTo().assertIsDisplayed()
            composeRule.onNodeWithText(DISCLOSURE_PRIVATE_SPACE_DETAIL).performScrollTo().assertIsDisplayed()
            composeRule.onNodeWithText("Not now").performClick()
            composeRule.waitUntil(timeoutMillis = 5_000L) {
                composeRule.onAllNodesWithText(AccessibilityDisclosurePolicy.DISCLOSURE_TITLE)
                    .fetchSemanticsNodes()
                    .isEmpty()
            }
        }
        Log.i(TAG, "PRIVATE_SPACE_AND_DISCLOSURE_DIALOG_UI_PASS sdk=${Build.VERSION.SDK_INT}")
    }

    @Test
    fun privateDnsStrictAndAutomaticModesAreDetectedByHealthInspector() {
        val strict = PrivateDnsDetector.evaluate("hostname", "dns.google")
        assertNotNull(strict)
        assertEquals("private_dns_strict", strict!!.id)
        assertEquals(HealthSeverity.CRITICAL, strict.severity)
        assertEquals("Private DNS may skip Bastion", strict.title)
        assertTrue(strict.detail.contains("website blocking"))

        val auto = PrivateDnsDetector.evaluate("opportunistic", null)
        assertNotNull(auto)
        assertEquals("private_dns_auto", auto!!.id)
        assertEquals("Private DNS may skip Bastion", auto.title)
        assertEquals(HealthSeverity.WARN, auto.severity)

        assertNull(PrivateDnsDetector.evaluate("off", null))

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
    fun jsonExportImportRoundTripAndLockProtection(): Unit = runBlocking<Unit> {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val dbFile = File(context.cacheDir, "bastion_qa_json_roundtrip.db")
        val dbReimportFile = File(context.cacheDir, "bastion_qa_json_reimport.db")
        for (f in listOf(dbFile, dbReimportFile)) {
            f.delete()
            File(f.path + "-wal").delete()
            File(f.path + "-shm").delete()
        }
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

            // Duplicate with SKIP leaves 1 block.
            val dupSkip = repo.applyImport(desktopEnvelope, ImportMode.MERGE, DuplicateStrategy.SKIP).getOrThrow()
            assertEquals(1, dupSkip.skipCount)
            assertEquals(1, repo.loadRuntimeBundle().managedBlocks.size)

            // Duplicate with UPDATE updates the existing unlocked block in place without duplicating.
            val updatedEnvelope = desktopEnvelope.replace("\"reddit.com\"", "\"news.ycombinator.com\"")
            val dupUpdate = repo.applyImport(updatedEnvelope, ImportMode.MERGE, DuplicateStrategy.UPDATE).getOrThrow()
            assertEquals(1, dupUpdate.updateCount)
            val afterUpdate = repo.loadRuntimeBundle().managedBlocks
            assertEquals(1, afterUpdate.size)
            assertTrue(afterUpdate.single().block.settings.webRules.contains("news.ycombinator.com"))
            assertFalse(afterUpdate.single().block.settings.webRules.contains("reddit.com"))

            // Duplicate with RENAME creates a second copy.
            val dupRename = repo.applyImport(desktopEnvelope, ImportMode.MERGE, DuplicateStrategy.RENAME).getOrThrow()
            assertEquals(1, dupRename.renameCount)
            assertEquals(2, repo.loadRuntimeBundle().managedBlocks.size)

            // Add a password-locked block and a restart-locked block; verify export strips secrets and boot_id.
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
            assertEquals(
                MutationResult.Success,
                repo.createBlock(
                    CoreBlockSettings(
                        name = "Restart Guard",
                        webRules = listOf("restart.test"),
                        schedule = CoreSchedule("always"),
                    ),
                    repo.buildRestartLock(),
                ),
            )
            val (exported, count) = repo.exportBlocks().getOrThrow()
            assertEquals(4, count)
            assertTrue(exported.contains("\"format\": \"bastion.blocks\""))
            assertTrue(exported.contains("\"source\": \"android\""))
            assertTrue(exported.contains("desktop:steam"))
            assertTrue(exported.contains("youtube.com/shorts"))
            assertFalse("Password hash must be stripped on export", exported.contains("argon2"))
            assertFalse("Password plaintext must never appear in export", exported.contains("roundtrip-secret"))
            assertTrue("Restart lock kind must be preserved on export", exported.contains("\"kind\": \"restart\""))
            assertFalse("Restart lock boot_id must be stripped on export", exported.contains("\"boot_id\""))

            // Re-import the exported JSON into a fresh Room DB and verify full field fidelity.
            val db2 = Room.databaseBuilder(context, BastionDatabase::class.java, dbReimportFile.path).build()
            try {
                val repo2 = BlockRepository(context, db2, ClockGuard(FixedClock(boot = 9), null), reminderScheduler = { false })
                val reimport = repo2.applyImport(exported, ImportMode.MERGE, DuplicateStrategy.SKIP).getOrThrow()
                assertEquals(4, reimport.createCount)
                val deepWork = repo2.loadRuntimeBundle().managedBlocks.first { it.name == "Deep Work" }.block.settings
                assertEquals("blocklist", deepWork.mode)
                assertTrue(deepWork.enabled)
                assertFalse(deepWork.scheduleLock)
                assertEquals("weekly", deepWork.schedule.kind)
                assertEquals(listOf(CoreTimeSlot("mon", 540, 1020)), deepWork.schedule.slots)
                assertEquals(listOf("android:com.example.social", "desktop:steam.desktop"), deepWork.appRules)
                assertEquals(900L, deepWork.allowance?.dailyLimitSecs)
                assertEquals(false, deepWork.allowance?.countBackground)
                assertEquals("daily", deepWork.allowance?.refillPeriod?.kind)
                assertEquals(1500L, deepWork.breaks?.workSecs)
                assertEquals(300L, deepWork.breaks?.breakSecs)

                val restartCopy = repo2.loadRuntimeBundle().managedBlocks.first { it.name == "Restart Guard" }.block
                assertEquals("restart", restartCopy.lock.kind)
                assertEquals("9", restartCopy.lock.bootId)
            } finally {
                db2.close()
            }

            // Attempting to replace all blocks with a file missing the locked block must be rejected atomically.
            val rejectPreview = repo.previewImport(desktopEnvelope, ImportMode.REPLACE, DuplicateStrategy.UPDATE).getOrThrow()
            assertFalse("Replacing a password-locked block must be blocked", rejectPreview.canApply)
            assertTrue(rejectPreview.rejectedCount >= 1)
            val rejectApply = repo.applyImport(desktopEnvelope, ImportMode.REPLACE, DuplicateStrategy.UPDATE)
            assertTrue("applyImport must reject lock-weakening replace", rejectApply.isFailure)
            assertEquals(4, repo.loadRuntimeBundle().managedBlocks.size)

            // Malformed JSON must fail cleanly without touching Room.
            val bad = repo.previewImport("{not-valid-json", ImportMode.MERGE, DuplicateStrategy.SKIP)
            assertTrue(bad.isFailure)
            assertEquals(4, repo.loadRuntimeBundle().managedBlocks.size)

            // Clean up password lock inside temp DB (file deleted in finally).
            val lockedId = repo.loadRuntimeBundle().managedBlocks.first { it.name == "Locked Focus" }.id
            assertEquals(MutationResult.Success, repo.deleteBlock(lockedId, FfiProof.Password("roundtrip-secret")))
            Log.i(TAG, "JSON_ROUNDTRIP_PASS sdk=${Build.VERSION.SDK_INT} exportedBytes=${exported.length}")
        } finally {
            db.close()
            for (f in listOf(dbFile, dbReimportFile)) {
                f.delete()
                File(f.path + "-wal").delete()
                File(f.path + "-shm").delete()
            }
        }
    }

    private fun hasActiveVpnTransport(context: Context): Boolean {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return false
        return cm.allNetworks.any { net ->
            cm.getNetworkCapabilities(net)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        }
    }

    private fun startTestVpn(context: Context, bypassLan: Boolean) {
        val overrideBlocksJson =
            """[{"id":"00000000-0000-0000-0000-000000000099","settings":{"name":"QA","mode":"blocklist","web_rules":["blocked.test"],"app_rules":[],"enabled":true,"schedule":{"kind":"always"},"schedule_lock":false},"lock":{"kind":"none"}}]"""
        context.startForegroundService(
            Intent(context, BastionVpnService::class.java).apply {
                action = BastionVpnService.ACTION_START
                putExtra(BastionVpnService.EXTRA_OVERRIDE_RULES, overrideBlocksJson)
                putExtra(BastionVpnService.EXTRA_BYPASS_LAN, bypassLan)
            },
        )
        val deadline = System.currentTimeMillis() + 6_000L
        while (!BastionVpnState.running.get() && System.currentTimeMillis() < deadline) {
            Thread.sleep(50)
        }
        assertTrue("VPN failed to start: ${BastionVpnState.lastError.get()}", BastionVpnState.running.get())
        val netDeadline = System.currentTimeMillis() + 6_000L
        while (!hasActiveVpnTransport(context) && System.currentTimeMillis() < netDeadline) {
            Thread.sleep(50)
        }
        assertTrue("Expected active VPN transport after starting BastionVpnService", hasActiveVpnTransport(context))
    }

    private fun stopTestVpn(context: Context) {
        context.startService(
            Intent(context, BastionVpnService::class.java).apply { action = BastionVpnService.ACTION_STOP },
        )
        val deadline = System.currentTimeMillis() + 3_000L
        while (BastionVpnState.running.get() && System.currentTimeMillis() < deadline) {
            Thread.sleep(50)
        }
    }

    /**
     * Opt-in shell-orchestrated helper invoked by `android/scripts/run-emulator-qa.sh`.
     * Starts its own `BastionVpnService` inside the instrumented process for live VPN checks
     * because `am instrument` force-stops the target app before starting.
     */
    @Test
    fun seedQaStateForShellTests(): Unit = runBlocking<Unit> {
        val args = InstrumentationRegistry.getArguments()
        val action = args.getString("qa_shell_action")
        assumeTrue(
            "Skipped outside run-emulator-qa.sh shell orchestration",
            action in setOf(
                "seed",
                "cleanup",
                "consent_accessibility",
                "check_echo",
                "check_opportunistic_dns",
            ),
        )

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
            "check_echo" -> {
                val host = args.getString("echo_host") ?: "10.0.2.2"
                val port = args.getString("echo_port")?.toIntOrNull() ?: 45678
                val bypassLan = args.getString("bypass_lan")?.toBooleanStrictOrNull() ?: false
                val label = if (bypassLan) "bypass" else "full"
                try {
                    startTestVpn(app, bypassLan = bypassLan)
                    // Ensure DNS sinkhole stays active in both modes.
                    assertBlockedDomainSinkholed("blocked.test")
                    val before = BastionVpnState.snapshot()
                    // Relay counters are process-wide across all UIDs, so unrelated system traffic can open
                    // sessions while this echo runs. Six rounds allow up to five ambient sessions while a
                    // bypass regression still adds six, and the longer timeout covers slow emulator relays.
                    val rounds = 6
                    repeat(rounds) { round ->
                        val tcpPayload = "bastion-tcp-$label-$round"
                        Socket().use { s ->
                            s.soTimeout = 6000
                            s.connect(InetSocketAddress(InetAddress.getByName(host), port), 6000)
                            s.getOutputStream().write(tcpPayload.toByteArray(Charsets.US_ASCII))
                            val buf = ByteArray(128)
                            val n = s.getInputStream().read(buf)
                            assertTrue("Expected TCP echo bytes from $host:$port, got $n", n > 0)
                            assertEquals(tcpPayload, String(buf, 0, n, Charsets.US_ASCII))
                        }
                        val udpPayload = "bastion-udp-$label-$round".toByteArray(Charsets.US_ASCII)
                        DatagramSocket().use { d ->
                            d.soTimeout = 6000
                            d.send(DatagramPacket(udpPayload, udpPayload.size, InetAddress.getByName(host), port))
                            val rbuf = ByteArray(128)
                            val rp = DatagramPacket(rbuf, rbuf.size)
                            d.receive(rp)
                            assertEquals(String(udpPayload, Charsets.US_ASCII), String(rbuf, 0, rp.length, Charsets.US_ASCII))
                        }
                    }
                    Thread.sleep(200)
                    val after = BastionVpnState.snapshot()
                    val tcpDelta = after.tcpSessionsOpened - before.tcpSessionsOpened
                    val udpDelta = after.udpSessionsOpened - before.udpSessionsOpened
                    if (bypassLan) {
                        assertTrue(
                            "Expected bypassLan=true to bypass tun0 TCP relay across $rounds rounds (delta=$tcpDelta)",
                            tcpDelta < rounds.toLong(),
                        )
                        assertTrue(
                            "Expected bypassLan=true to bypass tun0 UDP relay across $rounds rounds (delta=$udpDelta)",
                            udpDelta < rounds.toLong(),
                        )
                    } else {
                        assertTrue(
                            "Expected bypassLan=false to relay TCP via tun0 for $rounds rounds (delta=$tcpDelta)",
                            tcpDelta >= rounds.toLong(),
                        )
                        assertTrue(
                            "Expected bypassLan=false to relay UDP via tun0 for $rounds rounds (delta=$udpDelta)",
                            udpDelta >= rounds.toLong(),
                        )
                    }
                    Log.i(TAG, "QA_ECHO_PASS host=$host port=$port bypassLan=$bypassLan rounds=$rounds before=$before after=$after tcpDelta=$tcpDelta udpDelta=$udpDelta")
                } finally {
                    stopTestVpn(app)
                }
            }
            "check_opportunistic_dns" -> {
                val mode = Settings.Global.getString(app.contentResolver, "private_dns_mode") ?: "off"
                assertEquals("opportunistic", mode)
                try {
                    startTestVpn(app, bypassLan = false)
                    val beforeDot = BastionVpnState.snapshot().droppedDot
                    assertBlockedDomainSinkholed("blocked.test")
                    try {
                        Socket().use { s ->
                            s.connect(InetSocketAddress(InetAddress.getByName("9.9.9.9"), 853), 1500)
                        }
                        throw AssertionError("Expected DoT TCP/853 to 9.9.9.9 to be dropped under opportunistic mode")
                    } catch (_: IOException) {
                    }
                    val deadline = System.currentTimeMillis() + 3000L
                    var afterDot = BastionVpnState.snapshot().droppedDot
                    while (afterDot <= beforeDot && System.currentTimeMillis() < deadline) {
                        Thread.sleep(50)
                        afterDot = BastionVpnState.snapshot().droppedDot
                    }
                    assertTrue("Expected droppedDot to increment (before=$beforeDot, after=$afterDot)", afterDot > beforeDot)
                    Log.i(TAG, "QA_OPPORTUNISTIC_DOT_DROP_PASS before=$beforeDot after=$afterDot")
                } finally {
                    stopTestVpn(app)
                }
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
