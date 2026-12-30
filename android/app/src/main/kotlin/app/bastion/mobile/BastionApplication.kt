package app.bastion.mobile

import android.app.Application
import android.os.SystemClock
import android.provider.Settings
import app.bastion.mobile.core.ClockGuard
import app.bastion.mobile.core.ClockSource
import app.bastion.mobile.core.PersistedClockAnchor
import app.bastion.mobile.data.BastionDatabase
import app.bastion.mobile.data.BlockRepository
import app.bastion.mobile.dpc.DeviceOwnerBackendFactory
import app.bastion.mobile.service.BastionAccessibilityService
import app.bastion.mobile.service.BastionVpnService
import app.bastion.mobile.service.NotificationHelper
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

class BastionApplication : Application() {
    lateinit var database: BastionDatabase
        private set
    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val clockReady = CompletableDeferred<ClockGuard>()

    @Volatile
    private var loadedClockGuard: ClockGuard? = null

    val clockGuard: ClockGuard
        get() = loadedClockGuard ?: createFallbackClockGuard()

    lateinit var repository: BlockRepository
        private set

    override fun onCreate() {
        super.onCreate()
        NotificationHelper.ensureChannels(this)
        database = BastionDatabase.create(this)
        val source = androidClockSource()
        // Provide an immediate monotonic guard without blocking main thread on SQLite I/O;
        // once the persisted anchor loads on Dispatchers.IO it replaces the initial instance.
        val initial = ClockGuard(source = source, persisted = null)
        loadedClockGuard = initial
        repository = BlockRepository(
            context = this,
            db = database,
            clockGuardProvider = { awaitClockGuard() },
            onPolicyChanged = { notifyPolicyChanged() },
        )
        if (DeviceOwnerBackendFactory.get().flavorSupported) {
            appScope.launch {
                try {
                    repository.syncDeviceOwnerPolicies()
                } catch (_: Throwable) {
                }
            }
        }
        appScope.launch {
            val persisted = try {
                database.clockAnchorDao().get()?.let {
                    PersistedClockAnchor(
                        bootCount = it.bootCount,
                        wallAnchorSecs = it.wallAnchorSecs,
                        elapsedAnchorSecs = it.elapsedAnchorSecs,
                        highWaterWallSecs = it.highWaterWallSecs,
                    )
                }
            } catch (_: Throwable) {
                null
            }
            val hydrated = ClockGuard(source = source, persisted = persisted)
            loadedClockGuard = hydrated
            clockReady.complete(hydrated)
        }
    }

    suspend fun awaitClockGuard(): ClockGuard = clockReady.await()

    /**
     * Refreshes runtime enforcement consumers after preference, block, or active-block changes.
     * Device Owner resync replays persisted opt-in policies even when a schedule slot or break
     * flips active blocks without a repository mutation.
     */
    fun notifyPolicyChanged() {
        BastionVpnService.notifyPolicyChanged()
        BastionAccessibilityService.notifyPolicyChanged()
        if (DeviceOwnerBackendFactory.get().flavorSupported) {
            appScope.launch {
                try {
                    repository.syncDeviceOwnerPolicies(clearPreviousWhenInactive = false)
                } catch (_: Throwable) {
                }
            }
        }
    }

    private fun androidClockSource(): ClockSource = object : ClockSource {
        override fun wallNowSecs(): Long = System.currentTimeMillis() / 1000L
        override fun elapsedRealtimeSecs(): Long = SystemClock.elapsedRealtime() / 1000L
        override fun bootCount(): Int = try {
            Settings.Global.getInt(contentResolver, Settings.Global.BOOT_COUNT, 0)
        } catch (_: Throwable) {
            0
        }
    }

    private fun createFallbackClockGuard(): ClockGuard = ClockGuard(source = androidClockSource(), persisted = null)
}
