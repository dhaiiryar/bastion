package app.bastion.mobile

import android.app.Application
import android.os.SystemClock
import android.provider.Settings
import app.bastion.mobile.core.ClockGuard
import app.bastion.mobile.core.ClockSource
import app.bastion.mobile.core.PersistedClockAnchor
import app.bastion.mobile.data.BastionDatabase
import app.bastion.mobile.data.BlockRepository
import app.bastion.mobile.service.NotificationHelper
import kotlinx.coroutines.runBlocking

class BastionApplication : Application() {
    lateinit var database: BastionDatabase
        private set
    lateinit var clockGuard: ClockGuard
        private set
    lateinit var repository: BlockRepository
        private set

    override fun onCreate() {
        super.onCreate()
        NotificationHelper.ensureChannels(this)
        database = BastionDatabase.create(this)
        val persisted = runBlocking {
            database.clockAnchorDao().get()?.let {
                PersistedClockAnchor(
                    bootCount = it.bootCount,
                    wallAnchorSecs = it.wallAnchorSecs,
                    elapsedAnchorSecs = it.elapsedAnchorSecs,
                    highWaterWallSecs = it.highWaterWallSecs,
                )
            }
        }
        clockGuard = ClockGuard(
            source = object : ClockSource {
                override fun wallNowSecs(): Long = System.currentTimeMillis() / 1000L
                override fun elapsedRealtimeSecs(): Long = SystemClock.elapsedRealtime() / 1000L
                override fun bootCount(): Int = try {
                    Settings.Global.getInt(contentResolver, Settings.Global.BOOT_COUNT, 0)
                } catch (_: Throwable) {
                    0
                }
            },
            persisted = persisted,
        )
        repository = BlockRepository(this, database, clockGuard)
    }
}
