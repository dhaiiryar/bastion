package app.bastion.mobile.data

import android.content.Context
import androidx.room.Dao
import androidx.room.Database
import androidx.room.Entity
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase
import kotlinx.coroutines.flow.Flow

@Entity(tableName = "blocks")
data class BlockEntity(
    @PrimaryKey val id: String,
    val json: String,
    val createdAtSecs: Long,
    val updatedAtSecs: Long,
    val breakAnchorEpochSecs: Long?,
    val sessionStartEpochSecs: Long?,
)

@Entity(
    tableName = "usage_records",
    primaryKeys = ["target", "bucketEpochSecs"],
)
data class UsageRecordEntity(
    val target: String,
    val dateKey: String,
    val weekKey: String,
    val bucketEpochSecs: Long,
    val durationSecs: Long,
)

@Entity(tableName = "clock_anchor")
data class ClockAnchorEntity(
    @PrimaryKey val singletonId: Int = 1,
    val bootCount: Int,
    val wallAnchorSecs: Long,
    val elapsedAnchorSecs: Long,
    val highWaterWallSecs: Long,
)

@Entity(
    tableName = "fired_reminders",
    primaryKeys = ["blockId", "startEpochSecs"],
)
data class FiredReminderEntity(
    val blockId: String,
    val startEpochSecs: Long,
    val firedAtEpochSecs: Long,
)

@Entity(
    tableName = "fired_allowance_warnings",
    primaryKeys = ["blockId", "periodKey", "thresholdSecs"],
)
data class FiredAllowanceWarningEntity(
    val blockId: String,
    val periodKey: String,
    val thresholdSecs: Long,
    val firedAtEpochSecs: Long,
)

@Entity(tableName = "app_preferences")
data class AppPreferencesEntity(
    @PrimaryKey val singletonId: Int = 1,
    val themeId: String = "obsidian_ember",
    val uiScaleId: String = "default",
    val remindersEnabled: Boolean = true,
    val reminderLeadMinutes: Int = 5,
    val allowanceWarningsEnabled: Boolean = true,
    val allowanceThresholdsCsv: String = "300,60",
    val bypassLan: Boolean = true,
    val upstreamDnsOverride: String = "",
    val vpnDesiredEnabled: Boolean = false,
    val appBlockingDesiredEnabled: Boolean = false,
    val lastVpnRevokedReason: String? = null,
    val lastVpnRevokedAtSecs: Long? = null,
    val accessibilityOptInEnabled: Boolean = false,
    val accessibilityDisclosureAccepted: Boolean = false,
    val accessibilityDisclosureVersion: Int = 0,
    val accessibilityDisclosureAcceptedAtSecs: Long? = null,
    val accessibilityUrlInspectionEnabled: Boolean = true,
    val firefoxBridgeEnabled: Boolean = false,
    val firefoxBridgePort: Int = 47831,
    val firefoxBridgeTokenHash: String? = null,
    val firefoxBridgePairedOrigin: String? = null,
    val firefoxBridgeLastHeartbeatAtSecs: Long? = null,
    val deviceOwnerOptInEnabled: Boolean = false,
    val deviceOwnerBlockUninstall: Boolean = false,
    val deviceOwnerDisallowUninstallApps: Boolean = false,
    val deviceOwnerDisallowSafeBoot: Boolean = false,
    val deviceOwnerDisallowConfigDateTime: Boolean = false,
    val deviceOwnerSuspendBlockedApps: Boolean = false,
    val deviceOwnerAlwaysOnVpnLockdown: Boolean = false,
    val deviceOwnerLockTaskEnabled: Boolean = false,
    val deviceOwnerLockTaskAllowlistCsv: String = "",
    val deviceOwnerSuspendedPackagesCsv: String = "",
    val syncEnabled: Boolean = false,
    val syncDeviceId: String = "",
    val syncDeviceName: String = "Bastion Android",
    val syncLocalRevision: Long = 0L,
)

@Entity(tableName = "sync_peers")
data class SyncPeerEntity(
    @PrimaryKey val peerId: String,
    val peerName: String,
    val endpoint: String,
    val pskB64: String,
    val lastSas: String,
    val lastKnownRemoteRevision: Long,
    val lastLocalRevisionSent: Long,
    val lastSyncedAtSecs: Long?,
    val createdAtSecs: Long,
)

@Dao
interface BlockDao {
    @Query("SELECT * FROM blocks ORDER BY createdAtSecs ASC")
    fun observeAll(): Flow<List<BlockEntity>>

    @Query("SELECT * FROM blocks ORDER BY createdAtSecs ASC")
    suspend fun getAll(): List<BlockEntity>

    @Query("SELECT * FROM blocks WHERE id = :id")
    suspend fun getById(id: String): BlockEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entity: BlockEntity)

    @Query("DELETE FROM blocks WHERE id = :id")
    suspend fun deleteById(id: String)
}

@Dao
interface UsageDao {
    @Query("SELECT * FROM usage_records WHERE target IN (:targets)")
    suspend fun getForTargets(targets: List<String>): List<UsageRecordEntity>

    @Query("SELECT * FROM usage_records WHERE bucketEpochSecs >= :sinceEpochSecs")
    suspend fun getSince(sinceEpochSecs: Long): List<UsageRecordEntity>

    @Query("SELECT * FROM usage_records WHERE target = :target AND bucketEpochSecs = :bucketEpochSecs")
    suspend fun getBucket(target: String, bucketEpochSecs: Long): UsageRecordEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entity: UsageRecordEntity)

    @Query("DELETE FROM usage_records WHERE bucketEpochSecs < :beforeEpochSecs")
    suspend fun pruneBefore(beforeEpochSecs: Long)
}

@Dao
interface ClockAnchorDao {
    @Query("SELECT * FROM clock_anchor WHERE singletonId = 1")
    suspend fun get(): ClockAnchorEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entity: ClockAnchorEntity)
}

@Dao
interface ReminderDao {
    @Query("SELECT EXISTS(SELECT 1 FROM fired_reminders WHERE blockId = :blockId AND startEpochSecs = :startEpochSecs)")
    suspend fun hasFired(blockId: String, startEpochSecs: Long): Boolean

    @Query("SELECT * FROM fired_reminders")
    suspend fun getAllFired(): List<FiredReminderEntity>

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun markFired(entity: FiredReminderEntity)

    @Query("DELETE FROM fired_reminders WHERE startEpochSecs <= :nowEpochSecs")
    suspend fun pruneExpired(nowEpochSecs: Long)

    @Query(
        "SELECT thresholdSecs FROM fired_allowance_warnings " +
            "WHERE blockId = :blockId AND periodKey = :periodKey",
    )
    suspend fun getFiredWarningThresholds(blockId: String, periodKey: String): List<Long>

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun markAllowanceWarningFired(entity: FiredAllowanceWarningEntity)

    @Query("DELETE FROM fired_allowance_warnings WHERE firedAtEpochSecs < :beforeEpochSecs")
    suspend fun pruneOldWarnings(beforeEpochSecs: Long)
}

@Dao
interface PreferencesDao {
    @Query("SELECT * FROM app_preferences WHERE singletonId = 1")
    fun observe(): Flow<AppPreferencesEntity?>

    @Query("SELECT * FROM app_preferences WHERE singletonId = 1")
    suspend fun get(): AppPreferencesEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entity: AppPreferencesEntity)
}

@Dao
interface SyncPeerDao {
    @Query("SELECT * FROM sync_peers ORDER BY peerName ASC, peerId ASC")
    fun observeAll(): Flow<List<SyncPeerEntity>>

    @Query("SELECT * FROM sync_peers ORDER BY peerName ASC, peerId ASC")
    suspend fun getAll(): List<SyncPeerEntity>

    @Query("SELECT * FROM sync_peers WHERE peerId = :peerId")
    suspend fun getById(peerId: String): SyncPeerEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entity: SyncPeerEntity)

    @Query("DELETE FROM sync_peers WHERE peerId = :peerId")
    suspend fun deleteById(peerId: String)
}

@Database(
    entities = [
        BlockEntity::class,
        UsageRecordEntity::class,
        ClockAnchorEntity::class,
        FiredReminderEntity::class,
        FiredAllowanceWarningEntity::class,
        AppPreferencesEntity::class,
        SyncPeerEntity::class,
    ],
    version = 5,
    exportSchema = false,
)
abstract class BastionDatabase : RoomDatabase() {
    abstract fun blockDao(): BlockDao
    abstract fun usageDao(): UsageDao
    abstract fun clockAnchorDao(): ClockAnchorDao
    abstract fun reminderDao(): ReminderDao
    abstract fun preferencesDao(): PreferencesDao
    abstract fun syncPeerDao(): SyncPeerDao

    companion object {
        private const val DB_NAME = "bastion_local.db"

        /** Adds opt-in Accessibility consent columns without disturbing blocks, locks, or clock anchors. */
        val MIGRATION_1_2: Migration = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE app_preferences ADD COLUMN accessibilityOptInEnabled INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_preferences ADD COLUMN accessibilityDisclosureAccepted INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_preferences ADD COLUMN accessibilityDisclosureVersion INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_preferences ADD COLUMN accessibilityDisclosureAcceptedAtSecs INTEGER")
                db.execSQL("ALTER TABLE app_preferences ADD COLUMN accessibilityUrlInspectionEnabled INTEGER NOT NULL DEFAULT 1")
            }
        }

        /** Adds opt-in Firefox for Android loopback bridge settings without touching blocks or locks. */
        val MIGRATION_2_3: Migration = object : Migration(2, 3) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE app_preferences ADD COLUMN firefoxBridgeEnabled INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_preferences ADD COLUMN firefoxBridgePort INTEGER NOT NULL DEFAULT 47831")
                db.execSQL("ALTER TABLE app_preferences ADD COLUMN firefoxBridgeTokenHash TEXT")
                db.execSQL("ALTER TABLE app_preferences ADD COLUMN firefoxBridgePairedOrigin TEXT")
                db.execSQL("ALTER TABLE app_preferences ADD COLUMN firefoxBridgeLastHeartbeatAtSecs INTEGER")
            }
        }

        /** Adds opt-in Device Owner policy preferences and suspended-package tracking columns. */
        val MIGRATION_3_4: Migration = object : Migration(3, 4) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE app_preferences ADD COLUMN deviceOwnerOptInEnabled INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_preferences ADD COLUMN deviceOwnerBlockUninstall INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_preferences ADD COLUMN deviceOwnerDisallowUninstallApps INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_preferences ADD COLUMN deviceOwnerDisallowSafeBoot INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_preferences ADD COLUMN deviceOwnerDisallowConfigDateTime INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_preferences ADD COLUMN deviceOwnerSuspendBlockedApps INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_preferences ADD COLUMN deviceOwnerAlwaysOnVpnLockdown INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_preferences ADD COLUMN deviceOwnerLockTaskEnabled INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_preferences ADD COLUMN deviceOwnerLockTaskAllowlistCsv TEXT NOT NULL DEFAULT ''")
                db.execSQL("ALTER TABLE app_preferences ADD COLUMN deviceOwnerSuspendedPackagesCsv TEXT NOT NULL DEFAULT ''")
            }
        }

        /** Adds opt-in LAN sync preferences and paired peer table without disturbing blocks, locks, or clock anchors. */
        val MIGRATION_4_5: Migration = object : Migration(4, 5) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE app_preferences ADD COLUMN syncEnabled INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_preferences ADD COLUMN syncDeviceId TEXT NOT NULL DEFAULT ''")
                db.execSQL("ALTER TABLE app_preferences ADD COLUMN syncDeviceName TEXT NOT NULL DEFAULT 'Bastion Android'")
                db.execSQL("ALTER TABLE app_preferences ADD COLUMN syncLocalRevision INTEGER NOT NULL DEFAULT 0")
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS sync_peers (
                        peerId TEXT NOT NULL PRIMARY KEY,
                        peerName TEXT NOT NULL,
                        endpoint TEXT NOT NULL,
                        pskB64 TEXT NOT NULL,
                        lastSas TEXT NOT NULL,
                        lastKnownRemoteRevision INTEGER NOT NULL,
                        lastLocalRevisionSent INTEGER NOT NULL,
                        lastSyncedAtSecs INTEGER,
                        createdAtSecs INTEGER NOT NULL
                    )
                    """.trimIndent(),
                )
            }
        }

        fun create(context: Context): BastionDatabase =
            Room.databaseBuilder(context.applicationContext, BastionDatabase::class.java, DB_NAME)
                .addMigrations(MIGRATION_1_2, MIGRATION_2_3, MIGRATION_3_4, MIGRATION_4_5)
                .setJournalMode(JournalMode.WRITE_AHEAD_LOGGING)
                .build()

        fun createInMemory(context: Context): BastionDatabase =
            Room.inMemoryDatabaseBuilder(context.applicationContext, BastionDatabase::class.java)
                .addMigrations(MIGRATION_1_2, MIGRATION_2_3, MIGRATION_3_4, MIGRATION_4_5)
                .allowMainThreadQueries()
                .build()
    }
}
