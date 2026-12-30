package app.bastion.mobile

import android.accessibilityservice.AccessibilityServiceInfo
import android.content.Context
import android.os.Build
import android.view.accessibility.AccessibilityManager
import androidx.room.Room
import androidx.sqlite.db.SupportSQLiteDatabase
import androidx.sqlite.db.SupportSQLiteOpenHelper
import androidx.sqlite.db.framework.FrameworkSQLiteOpenHelperFactory
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import app.bastion.mobile.core.AccessibilityConsentState
import app.bastion.mobile.core.AccessibilityDisclosurePolicy
import app.bastion.mobile.core.AccessibilityRuntimeState
import app.bastion.mobile.core.ClockGuard
import app.bastion.mobile.core.ClockSource
import app.bastion.mobile.core.CoreBlockSettings
import app.bastion.mobile.core.CoreSchedule
import app.bastion.mobile.core.SupportedBrowser
import app.bastion.mobile.core.UrlNodeSnapshot
import app.bastion.mobile.data.BastionDatabase
import app.bastion.mobile.data.BlockRepository
import app.bastion.mobile.service.AccessibilityDecision
import app.bastion.mobile.service.AccessibilityPolicyEvaluator
import app.bastion.mobile.service.PolicyCheckResult
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.bastion_mobile_ffi.inspectAndroidAppPolicy
import uniffi.bastion_mobile_ffi.inspectUrlPolicy

/** Covers BAST-23 intent on API 36: non-tool Accessibility registration, UniFFI URL/app matching, privacy, and Room v1->v2 migration. */
@RunWith(AndroidJUnit4::class)
class AccessibilityPhase2InstrumentedTest {
    @Test
    fun accessibilityServiceRegistersWithIsAccessibilityToolFalse() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val am = context.getSystemService(AccessibilityManager::class.java)
        assertNotNull(am)
        val info = am.installedAccessibilityServiceList.firstOrNull { svc ->
            svc.resolveInfo?.serviceInfo?.packageName == context.packageName &&
                svc.resolveInfo?.serviceInfo?.name == "app.bastion.mobile.service.BastionAccessibilityService"
        }
        assertNotNull("BastionAccessibilityService must be registered", info)
        info!!
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            assertFalse("isAccessibilityTool must be false", info.isAccessibilityTool)
        }
        assertTrue(
            "Must declare canRetrieveWindowContent",
            (info.capabilities and AccessibilityServiceInfo.CAPABILITY_CAN_RETRIEVE_WINDOW_CONTENT) != 0,
        )
    }

    @Test
    fun urlAndInstantAppPolicyMatchViaUniFfiWithoutRetainingSentinelUrl() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val db = BastionDatabase.createInMemory(context)
        try {
            val clock = ClockGuard(
                source = object : ClockSource {
                    override fun wallNowSecs(): Long = 1_800_000_000L
                    override fun elapsedRealtimeSecs(): Long = 500L
                    override fun bootCount(): Int = 7
                },
                persisted = null,
            )
            val repo = BlockRepository(context, db, clock)
            repo.createBlock(
                CoreBlockSettings(
                    name = "No Shorts",
                    webRules = listOf("youtube.com/shorts", "example.com/private-sentinel-path-bast23"),
                    appRules = listOf("android:com.example.distract"),
                    schedule = CoreSchedule(kind = "always"),
                ),
            )
            repo.recordAccessibilityConsent()
            val prefs = repo.getPreferences()
            val bundle = repo.loadRuntimeBundle()
            val consent = AccessibilityConsentState(
                disclosureAccepted = prefs.accessibilityDisclosureAccepted,
                acceptedVersion = prefs.accessibilityDisclosureVersion,
                acceptedAtEpochSecs = prefs.accessibilityDisclosureAcceptedAtSecs,
            )
            assertTrue(AccessibilityDisclosurePolicy.canLaunchSystemSettings(consent))

            val sentinelUrl = "https://example.com/private-sentinel-path-bast23"
            AccessibilityRuntimeState.reset()
            val decision = AccessibilityPolicyEvaluator.evaluateEvent(
                consent = consent,
                packageName = "com.android.chrome",
                homePackages = emptySet(),
                urlInspectionEnabled = true,
                nodesProvider = { listOf(UrlNodeSnapshot("com.android.chrome:id/url_bar", sentinelUrl)) },
                checkAppBlocked = { pkg ->
                    val r = inspectAndroidAppPolicy(bundle.blocksJson, pkg, bundle.allowanceRemainingIds, bundle.onBreakIds, bundle.nowEpochSecs, bundle.tzId)
                    PolicyCheckResult(r.blocked, r.matchedBlockNames)
                },
                checkUrlBlocked = { url ->
                    val r = inspectUrlPolicy(bundle.blocksJson, url, bundle.allowanceRemainingIds, bundle.onBreakIds, bundle.nowEpochSecs, bundle.tzId)
                    PolicyCheckResult(r.blocked, r.matchedBlockNames)
                },
            )
            assertEquals(AccessibilityDecision.BlockUrl("com.android.chrome", "Chrome", listOf("No Shorts")), decision)
            AccessibilityRuntimeState.incrementUrlBlock(bundle.nowEpochSecs)
            assertFalse(AccessibilityRuntimeState.snapshot().toString().contains("private-sentinel"))

            val watchAllowed = AccessibilityPolicyEvaluator.evaluateEvent(
                consent = consent,
                packageName = "com.android.chrome",
                homePackages = emptySet(),
                urlInspectionEnabled = true,
                nodesProvider = { listOf(UrlNodeSnapshot("com.android.chrome:id/url_bar", "youtube.com/watch?v=123")) },
                checkAppBlocked = { PolicyCheckResult(false, emptyList()) },
                checkUrlBlocked = { url ->
                    val r = inspectUrlPolicy(bundle.blocksJson, url, bundle.allowanceRemainingIds, bundle.onBreakIds, bundle.nowEpochSecs, bundle.tzId)
                    PolicyCheckResult(r.blocked, r.matchedBlockNames)
                },
            )
            assertEquals(AccessibilityDecision.BrowserAllowed(SupportedBrowser.CHROME), watchAllowed)

            val appBlocked = AccessibilityPolicyEvaluator.evaluateEvent(
                consent = consent,
                packageName = "com.example.distract",
                homePackages = emptySet(),
                urlInspectionEnabled = true,
                nodesProvider = { emptyList() },
                checkAppBlocked = { pkg ->
                    val r = inspectAndroidAppPolicy(bundle.blocksJson, pkg, bundle.allowanceRemainingIds, bundle.onBreakIds, bundle.nowEpochSecs, bundle.tzId)
                    PolicyCheckResult(r.blocked, r.matchedBlockNames)
                },
                checkUrlBlocked = { PolicyCheckResult(false, emptyList()) },
            )
            assertEquals(AccessibilityDecision.BlockApp("com.example.distract", listOf("No Shorts")), appBlocked)
        } finally {
            db.close()
        }
    }

    @Test
    fun roomMigration1ToCurrentPreservesBlocksLocksAndClockAnchor() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val dbName = "bastion_migration_test.db"
        context.deleteDatabase(dbName)

        // Create a real version-1 SQLite schema matching Phase 1 before upgrading through Room's full migration chain.
        val helper = FrameworkSQLiteOpenHelperFactory().create(
            SupportSQLiteOpenHelper.Configuration.builder(context)
                .name(dbName)
                .callback(object : SupportSQLiteOpenHelper.Callback(1) {
                    override fun onCreate(db: SupportSQLiteDatabase) {
                        db.execSQL("CREATE TABLE IF NOT EXISTS blocks (id TEXT NOT NULL PRIMARY KEY, json TEXT NOT NULL, createdAtSecs INTEGER NOT NULL, updatedAtSecs INTEGER NOT NULL, breakAnchorEpochSecs INTEGER, sessionStartEpochSecs INTEGER)")
                        db.execSQL("CREATE TABLE IF NOT EXISTS usage_records (target TEXT NOT NULL, dateKey TEXT NOT NULL, weekKey TEXT NOT NULL, bucketEpochSecs INTEGER NOT NULL, durationSecs INTEGER NOT NULL, PRIMARY KEY(target, bucketEpochSecs))")
                        db.execSQL("CREATE TABLE IF NOT EXISTS clock_anchor (singletonId INTEGER NOT NULL PRIMARY KEY, bootCount INTEGER NOT NULL, wallAnchorSecs INTEGER NOT NULL, elapsedAnchorSecs INTEGER NOT NULL, highWaterWallSecs INTEGER NOT NULL)")
                        db.execSQL("CREATE TABLE IF NOT EXISTS fired_reminders (blockId TEXT NOT NULL, startEpochSecs INTEGER NOT NULL, firedAtEpochSecs INTEGER NOT NULL, PRIMARY KEY(blockId, startEpochSecs))")
                        db.execSQL("CREATE TABLE IF NOT EXISTS fired_allowance_warnings (blockId TEXT NOT NULL, periodKey TEXT NOT NULL, thresholdSecs INTEGER NOT NULL, firedAtEpochSecs INTEGER NOT NULL, PRIMARY KEY(blockId, periodKey, thresholdSecs))")
                        db.execSQL("CREATE TABLE IF NOT EXISTS app_preferences (singletonId INTEGER NOT NULL PRIMARY KEY, themeId TEXT NOT NULL, uiScaleId TEXT NOT NULL, remindersEnabled INTEGER NOT NULL, reminderLeadMinutes INTEGER NOT NULL, allowanceWarningsEnabled INTEGER NOT NULL, allowanceThresholdsCsv TEXT NOT NULL, bypassLan INTEGER NOT NULL, upstreamDnsOverride TEXT NOT NULL, vpnDesiredEnabled INTEGER NOT NULL, appBlockingDesiredEnabled INTEGER NOT NULL, lastVpnRevokedReason TEXT, lastVpnRevokedAtSecs INTEGER)")
                        db.execSQL("INSERT INTO blocks VALUES ('b1', '{\"id\":\"b1\",\"settings\":{\"name\":\"Legacy\"}}', 100, 100, NULL, 100)")
                        db.execSQL("INSERT INTO clock_anchor VALUES (1, 12, 1000, 50, 1000)")
                        db.execSQL("INSERT INTO app_preferences VALUES (1, 'cold_steel', 'default', 1, 10, 1, '300,60', 1, '', 1, 0, NULL, NULL)")
                    }

                    override fun onUpgrade(db: SupportSQLiteDatabase, oldVersion: Int, newVersion: Int) = Unit
                })
                .build(),
        )
        helper.writableDatabase.close()

        val upgraded = Room.databaseBuilder(context, BastionDatabase::class.java, dbName)
            .addMigrations(
                BastionDatabase.MIGRATION_1_2,
                BastionDatabase.MIGRATION_2_3,
                BastionDatabase.MIGRATION_3_4,
                BastionDatabase.MIGRATION_4_5,
            )
            .allowMainThreadQueries()
            .build()
        try {
            val block = upgraded.blockDao().getById("b1")
            assertNotNull(block)
            assertEquals(12, upgraded.clockAnchorDao().get()?.bootCount)
            val prefs = upgraded.preferencesDao().get()
            assertNotNull(prefs)
            assertEquals("cold_steel", prefs!!.themeId)
            assertEquals(10, prefs.reminderLeadMinutes)
            assertTrue(prefs.vpnDesiredEnabled)
            assertFalse(prefs.accessibilityOptInEnabled)
            assertFalse(prefs.accessibilityDisclosureAccepted)
            assertEquals(0, prefs.accessibilityDisclosureVersion)
            assertTrue(prefs.accessibilityUrlInspectionEnabled)
            assertFalse(prefs.firefoxBridgeEnabled)
            assertFalse(prefs.deviceOwnerOptInEnabled)
            assertFalse(prefs.deviceOwnerBlockUninstall)
            assertFalse(prefs.syncEnabled)
            assertEquals("Bastion Android", prefs.syncDeviceName)
        } finally {
            upgraded.close()
            context.deleteDatabase(dbName)
        }
    }
}
