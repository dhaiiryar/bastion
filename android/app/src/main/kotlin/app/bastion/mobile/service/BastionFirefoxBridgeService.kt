package app.bastion.mobile.service

import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import app.bastion.mobile.BastionApplication
import app.bastion.mobile.BuildConfig
import app.bastion.mobile.core.AccessibilityRuntimeState
import app.bastion.mobile.core.BridgeAllowancesResponse
import app.bastion.mobile.core.BridgeCheckUrlResponse
import app.bastion.mobile.core.BridgeHeartbeatRequest
import app.bastion.mobile.core.BridgeHeartbeatResponse
import app.bastion.mobile.core.BridgePairResult
import app.bastion.mobile.core.BridgeReportUsageRequest
import app.bastion.mobile.core.BridgeStatusResponse
import app.bastion.mobile.core.BridgeUsageAckResponse
import app.bastion.mobile.core.FirefoxBridgeConfig
import app.bastion.mobile.core.FirefoxBridgeDelegate
import app.bastion.mobile.core.FirefoxBridgeSecurity
import kotlinx.coroutines.runBlocking
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

data class FirefoxBridgeRuntimeSnapshot(
    val running: Boolean,
    val port: Int,
    val lastError: String?,
)

object BastionFirefoxBridgeState {
    val running = AtomicBoolean(false)
    val boundPort = AtomicInteger(-1)
    val lastError = AtomicReference<String?>(null)

    fun snapshot(): FirefoxBridgeRuntimeSnapshot = FirefoxBridgeRuntimeSnapshot(
        running = running.get(),
        port = boundPort.get(),
        lastError = lastError.get(),
    )
}

/**
 * Opt-in `specialUse` foreground service hosting the loopback-only (`127.0.0.1`)
 * HTTP/WebSocket bridge for the Firefox for Android companion extension.
 */
class BastionFirefoxBridgeService : Service() {
    companion object {
        const val ACTION_START = "app.bastion.mobile.START_FIREFOX_BRIDGE"
        const val ACTION_STOP = "app.bastion.mobile.STOP_FIREFOX_BRIDGE"
        private const val NOTIF_ID_FIREFOX_BRIDGE = 4109
    }

    private var server: FirefoxBridgeServer? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopBridge()
            stopSelf()
            return START_NOT_STICKY
        }

        val app = application as BastionApplication
        val prefs = runBlocking { app.repository.getPreferences() }
        if (!prefs.firefoxBridgeEnabled) {
            stopBridge()
            stopSelf()
            return START_NOT_STICKY
        }

        val targetPort = prefs.firefoxBridgePort.takeIf {
            FirefoxBridgeSecurity.isValidLoopbackPort(it)
        } ?: FirefoxBridgeSecurity.DEFAULT_PORT

        val notification = NotificationHelper.buildServiceNotification(
            this,
            "Bastion Firefox bridge active",
            "Listening on 127.0.0.1:$targetPort for paired extension checks",
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIF_ID_FIREFOX_BRIDGE,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(NOTIF_ID_FIREFOX_BRIDGE, notification)
        }

        val existing = server
        if (existing != null && existing.isRunning && existing.boundPort == targetPort) {
            BastionFirefoxBridgeState.running.set(true)
            BastionFirefoxBridgeState.boundPort.set(targetPort)
            BastionFirefoxBridgeState.lastError.set(null)
            return START_STICKY
        }

        stopBridge()
        val delegate = createDelegate(app)
        val instance = FirefoxBridgeServer(delegate = delegate, requestedPort = targetPort)
        try {
            instance.start()
            server = instance
            BastionFirefoxBridgeState.running.set(true)
            BastionFirefoxBridgeState.boundPort.set(instance.boundPort)
            BastionFirefoxBridgeState.lastError.set(null)
        } catch (t: Throwable) {
            BastionFirefoxBridgeState.running.set(false)
            BastionFirefoxBridgeState.boundPort.set(-1)
            BastionFirefoxBridgeState.lastError.set(
                t.message?.take(160) ?: t::class.java.simpleName,
            )
            stopSelf()
            return START_NOT_STICKY
        }

        return START_STICKY
    }

    override fun onDestroy() {
        stopBridge()
        super.onDestroy()
    }

    private fun stopBridge() {
        val current = server
        server = null
        runCatching { current?.stop() }
        BastionFirefoxBridgeState.running.set(false)
        BastionFirefoxBridgeState.boundPort.set(-1)
    }

    private fun createDelegate(app: BastionApplication): FirefoxBridgeDelegate = object : FirefoxBridgeDelegate {
        override fun currentConfig(): FirefoxBridgeConfig = runBlocking {
            val prefs = app.repository.getPreferences()
            FirefoxBridgeConfig(
                enabled = prefs.firefoxBridgeEnabled,
                port = prefs.firefoxBridgePort,
                tokenHashHex = prefs.firefoxBridgeTokenHash,
                pairedOrigin = prefs.firefoxBridgePairedOrigin,
            )
        }

        override fun pairOrigin(origin: String, expectedTokenHash: String): BridgePairResult = runBlocking {
            app.repository.pairFirefoxBridgeOrigin(origin, expectedTokenHash)
        }

        override fun onHeartbeat(request: BridgeHeartbeatRequest, expectedTokenHash: String): BridgeHeartbeatResponse = runBlocking {
            app.repository.recordFirefoxBridgeHeartbeat(
                vpnRunning = BastionVpnState.running.get(),
                accessibilityActive = AccessibilityRuntimeState.snapshot().serviceConnected,
                expectedTokenHash = expectedTokenHash,
            )
        }

        override fun onGetStatus(): BridgeStatusResponse = runBlocking {
            app.repository.bridgeStatusResponse(
                versionName = BuildConfig.VERSION_NAME,
                vpnRunning = BastionVpnState.running.get(),
                accessibilityActive = AccessibilityRuntimeState.snapshot().serviceConnected,
            )
        }

        override fun onGetAllowances(): BridgeAllowancesResponse = runBlocking {
            app.repository.bridgeAllowancesResponse()
        }

        override fun onCheckUrl(url: String): BridgeCheckUrlResponse = runBlocking {
            app.repository.checkBridgeUrl(url)
        }

        override fun onReportUsage(request: BridgeReportUsageRequest): BridgeUsageAckResponse = runBlocking {
            app.repository.reportBridgeUsage(
                domain = request.domain,
                durationSecs = request.durationSecs,
                url = request.url,
            )
        }
    }
}
