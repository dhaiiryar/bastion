package app.bastion.mobile.service

import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import android.util.Log
import app.bastion.mobile.BastionApplication
import app.bastion.mobile.core.CidrPrefix
import app.bastion.mobile.core.CidrRouting
import app.bastion.mobile.core.PermissionHealthInspector
import app.bastion.mobile.core.ProtectionRoutingPolicy
import app.bastion.mobile.core.TunnelPrepareDecision
import app.bastion.mobile.core.VpnStartTrigger
import app.bastion.mobile.core.VpnStartupPolicy
import app.bastion.mobile.data.RuntimePolicyBundle
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import uniffi.bastion_mobile_ffi.DnsForwardRequest
import uniffi.bastion_mobile_ffi.RelayCounters
import uniffi.bastion_mobile_ffi.SocketProtector
import uniffi.bastion_mobile_ffi.TunRelayEngine
import uniffi.bastion_mobile_ffi.buildTunDnsReply
import uniffi.bastion_mobile_ffi.dohBlockedIpv4
import uniffi.bastion_mobile_ffi.dohBlockedIpv6
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

data class VpnRuntimeSnapshot(
    val running: Boolean,
    val blockedDns: Long,
    val forwardedDns: Long,
    val droppedDot: Long,
    val droppedDoh: Long,
    val droppedTcpDns: Long,
    val droppedDirectDnsIpv4: Long,
    val droppedDirectDnsIpv6: Long,
    val droppedOther: Long,
    val tcpActiveSessions: Long,
    val udpActiveSessions: Long,
    val tcpSessionsOpened: Long,
    val udpSessionsOpened: Long,
    val upstreamErrors: Long,
    val lastBlockedDomain: String?,
    val lastError: String?,
    val activeUpstreamHost: String?,
)

object BastionVpnState {
    val running = AtomicBoolean(false)
    val counters = AtomicReference(emptyCounters())
    val upstreamErrors = AtomicLong(0L)
    val lastError = AtomicReference<String?>(null)
    val activeUpstreamHost = AtomicReference<String?>(null)

    private fun emptyCounters() = RelayCounters(
        blockedDns = 0u,
        forwardedDns = 0u,
        droppedDot = 0u,
        droppedDoh = 0u,
        droppedTcpDns = 0u,
        droppedDirectDnsIpv4 = 0u,
        droppedDirectDnsIpv6 = 0u,
        droppedOther = 0u,
        tcpSessionsOpened = 0u,
        tcpActiveSessions = 0u,
        udpSessionsOpened = 0u,
        udpActiveSessions = 0u,
        protectFailures = 0u,
        lastBlockedDomain = null,
        lastError = null,
    )

    fun reset() {
        upstreamErrors.set(0L)
        lastError.set(null)
        counters.set(emptyCounters())
    }

    fun snapshot(): VpnRuntimeSnapshot {
        val c = counters.get()
        return VpnRuntimeSnapshot(
            running = running.get(),
            blockedDns = c.blockedDns.toLong(),
            forwardedDns = c.forwardedDns.toLong(),
            droppedDot = c.droppedDot.toLong(),
            droppedDoh = c.droppedDoh.toLong(),
            droppedTcpDns = c.droppedTcpDns.toLong(),
            droppedDirectDnsIpv4 = c.droppedDirectDnsIpv4.toLong(),
            droppedDirectDnsIpv6 = c.droppedDirectDnsIpv6.toLong(),
            droppedOther = c.droppedOther.toLong(),
            tcpActiveSessions = c.tcpActiveSessions.toLong(),
            udpActiveSessions = c.udpActiveSessions.toLong(),
            tcpSessionsOpened = c.tcpSessionsOpened.toLong(),
            udpSessionsOpened = c.udpSessionsOpened.toLong(),
            upstreamErrors = upstreamErrors.get(),
            lastBlockedDomain = c.lastBlockedDomain,
            lastError = lastError.get() ?: c.lastError,
            activeUpstreamHost = activeUpstreamHost.get(),
        )
    }
}

internal fun forwardDnsOnce(
    isActive: () -> Boolean,
    upstreamAddress: InetAddress,
    port: Int,
    dnsQuery: ByteArray,
    timeoutMs: Int,
    protectSocket: (DatagramSocket) -> Boolean,
    wrapAndWrite: (response: ByteArray) -> Boolean,
    onForwarded: () -> Unit,
    onError: (String) -> Unit,
    maxPacketBytes: Int = 4096,
    socketFactory: () -> DatagramSocket = { DatagramSocket() },
) {
    if (!isActive()) return
    try {
        socketFactory().use { socket ->
            socket.soTimeout = timeoutMs
            if (!protectSocket(socket)) {
                if (isActive()) {
                    onError("VpnService.protect() returned false for DNS")
                }
                return
            }
            socket.connect(upstreamAddress, port)
            socket.send(DatagramPacket(dnsQuery, dnsQuery.size))

            val recvBuf = ByteArray(maxPacketBytes)
            val recvPacket = DatagramPacket(recvBuf, recvBuf.size)
            socket.receive(recvPacket)
            val response = recvBuf.copyOf(recvPacket.length)
            if (isActive() && wrapAndWrite(response) && isActive()) {
                onForwarded()
            }
        }
    } catch (t: Throwable) {
        if (isActive()) {
            onError("upstream DNS: ${t::class.java.simpleName}: ${t.message}")
        }
    }
}

/**
 * Local `VpnService` running Bastion's full-route DNS/DoT/DoH/TCP-DNS sinkhole plus
 * userspace IPv4/IPv6 TCP and UDP relay over protected sockets.
 */
class BastionVpnService : VpnService() {
    companion object {
        const val ACTION_START = "app.bastion.mobile.START_VPN"
        const val ACTION_STOP = "app.bastion.mobile.STOP_VPN"
        const val ACTION_REFRESH_POLICY = "app.bastion.mobile.REFRESH_POLICY"
        const val EXTRA_UPSTREAM_HOST = "upstream_host"
        const val EXTRA_UPSTREAM_PORT = "upstream_port"
        const val EXTRA_OVERRIDE_RULES = "override_rules_json"
        const val EXTRA_BYPASS_LAN = "bypass_lan"
        const val EXTRA_START_TRIGGER = "start_trigger"

        private const val TAG = "BastionVpnService"

        const val VPN_CLIENT_IPV4 = "10.111.222.2"
        const val VPN_DNS_IPV4 = "10.111.222.1"
        const val VPN_CLIENT_IPV6 = "fd00:b457:10::2"
        const val VPN_DNS_IPV6 = "fd00:b457:10::1"

        private const val MAX_PACKET_BYTES = 4096
        private const val READ_POLL_TIMEOUT_MS = 250
        private const val UPSTREAM_TIMEOUT_MS = 2500
        private const val DEFAULT_UPSTREAM_DNS = "1.1.1.1"

        @Volatile
        private var activeInstance: BastionVpnService? = null

        fun hasActiveInstance(): Boolean = activeInstance != null

        fun notifyPolicyChanged() {
            activeInstance?.triggerInProcessRefresh()
        }
    }

    private class TunnelSession(
        val active: AtomicBoolean,
        val pfd: ParcelFileDescriptor,
        val relay: TunRelayEngine,
        val dnsExecutor: ExecutorService,
        val writeLock: Any = Any(),
        val pumpLock: Object = Object(),
        var readerThread: Thread? = null,
        var pumpThread: Thread? = null,
        val overrideRulesJson: String?,
        val bypassLan: Boolean,
        val upstreamOverride: String?,
        val explicitUpstreamPort: Int,
        val activeDnsRoutes: Set<String>,
    )

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val activeSession = AtomicReference<TunnelSession?>(null)
    private val upstreamAddressRef = AtomicReference<InetAddress?>(null)
    private val upstreamPortRef = AtomicReference(53)
    private val explicitUpstreamOverride = AtomicBoolean(false)
    private var networkCallbackRegistered = false
    private val rebuildInFlight = AtomicBoolean(false)
    private val startAttemptSeq = AtomicLong(0L)

    // BootReceiver and OS Always-on VPN can deliver concurrent start commands; serialize
    // establishment so overlapping Builder.establish() calls cannot create tun0 and tun1
    // simultaneously and leave Android disconnecting the newer tunnel.
    private val establishMutex = Mutex()

    private val underlyingCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            val session = activeSession.get() ?: return
            if (session.overrideRulesJson != null) return
            // Compare the union of all active underlying networks with activeDnsRoutes so a single
            // network callback (for example cellular while Wi-Fi is active) does not trigger rebuild loops.
            val activeDnsList = collectActiveNetworkDnsServers()
            val activeDnsSet = activeDnsList.toSet()
            if (activeDnsSet.isEmpty()) return
            if (!explicitUpstreamOverride.get()) {
                pickPreferredUpstream(activeDnsList)?.let { addr ->
                    upstreamAddressRef.set(addr)
                    BastionVpnState.activeUpstreamHost.set(addr.hostAddress)
                }
            }
            if (activeDnsSet != session.activeDnsRoutes) {
                if (activeSession.get() !== session || !session.active.get()) return
                triggerRebuild(session.overrideRulesJson, session.bypassLan, session.upstreamOverride, session.explicitUpstreamPort)
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                // Invalidate an establishment or queued rebuild already launched so it cannot
                // publish a new VPN session after this stop.
                startAttemptSeq.incrementAndGet()
                Log.i(TAG, "Stopping Bastion VPN tunnel (ACTION_STOP)")
                stopTunnel()
                BastionTileService.requestUpdate(this)
                EnforcementCoordinator.stopIfIdle(this)
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_REFRESH_POLICY -> {
                triggerInProcessRefresh()
                return START_STICKY
            }
        }

        val trigger = VpnStartupPolicy.resolveStartTrigger(
            intentAction = intent?.action,
            extraTrigger = intent?.getStringExtra(EXTRA_START_TRIGGER),
        )
        val overrideRules = intent?.getStringExtra(EXTRA_OVERRIDE_RULES)
        val hasBypassExtra = intent?.hasExtra(EXTRA_BYPASS_LAN) == true
        val bypassExtra = if (hasBypassExtra) intent?.getBooleanExtra(EXTRA_BYPASS_LAN, true) else null
        val upstreamExtra = intent?.getStringExtra(EXTRA_UPSTREAM_HOST)?.takeIf { it.isNotBlank() }
        val portExtra = intent?.getIntExtra(EXTRA_UPSTREAM_PORT, 53) ?: 53
        val attemptId = startAttemptSeq.incrementAndGet()
        Log.i(TAG, "Handling VPN start request (trigger=$trigger, attempt=$attemptId)")

        try {
            startForegroundWithType()
        } catch (t: Throwable) {
            Log.e(TAG, "Failed to enter foreground for BastionVpnService (trigger=$trigger)", t)
            val userMessage = VpnStartupPolicy.formatStartupFailureMessage(trigger, t)
            val stateError = "${t::class.java.simpleName}: ${t.message}"
            BastionVpnState.lastError.set(stateError)
            BastionVpnState.running.set(false)
            BastionTileService.requestUpdate(this)
            if (VpnStartupPolicy.shouldPersistAndAlert(overrideRules)) {
                NotificationHelper.postAlert(
                    this,
                    NotificationHelper.NOTIF_ID_BOOT_FALLBACK,
                    VpnStartupPolicy.startupAlertTitle(trigger),
                    userMessage,
                )
                serviceScope.launch {
                    persistStartupFailureSafely(userMessage)
                    if (startAttemptSeq.get() == attemptId) {
                        stopSelf(startId)
                    }
                }
            } else {
                stopSelf(startId)
            }
            return START_NOT_STICKY
        }
        activeInstance = this

        serviceScope.launch {
            establishTunnel(overrideRules, bypassExtra, upstreamExtra, portExtra, trigger, attemptId, startId)
        }
        return START_STICKY
    }

    override fun onRevoke() {
        startAttemptSeq.incrementAndGet()
        val reason = "Android turned off Bastion's VPN permission, or another VPN replaced it."
        val app = application as BastionApplication
        serviceScope.launch {
            app.repository.updatePreferences {
                it.copy(
                    vpnDesiredEnabled = false,
                    lastVpnRevokedReason = reason,
                    lastVpnRevokedAtSecs = app.clockGuard.effectiveNowSecs(),
                )
            }
        }
        NotificationHelper.postAlert(
            this,
            NotificationHelper.NOTIF_ID_REVOKED,
            "Website blocking stopped",
            reason + " Open Bastion and tap Start protection to turn it back on.",
        )
        stopTunnel()
        BastionTileService.requestUpdate(this)
        EnforcementCoordinator.stopIfIdle(this)
        super.onRevoke()
    }

    override fun onDestroy() {
        startAttemptSeq.incrementAndGet()
        serviceScope.cancel()
        if (activeInstance === this) activeInstance = null
        stopTunnel()
        EnforcementCoordinator.stopIfIdle(this)
        super.onDestroy()
    }

    private fun triggerInProcessRefresh() {
        val session = activeSession.get() ?: return
        serviceScope.launch {
            val app = application as BastionApplication
            if (session.overrideRulesJson == null) {
                val bundle = app.repository.loadRuntimeBundle()
                if (!ProtectionRoutingPolicy.shouldStartVpn(bundle.hasWebRules, null)) {
                    val prefs = app.repository.getPreferences()
                    transitionFromVpnToAppGuard(
                        app = app,
                        bundle = bundle,
                        protectionRequested = prefs.vpnDesiredEnabled,
                    )
                    return@launch
                }
                val prefs = app.repository.getPreferences()
                val desiredOverride = prefs.upstreamDnsOverride.trim().takeIf { it.isNotEmpty() }
                if (prefs.bypassLan != session.bypassLan || desiredOverride != session.upstreamOverride) {
                    triggerRebuild(null, prefs.bypassLan, desiredOverride, 53)
                    return@launch
                }
            }
            refreshPolicyOnSession(session)
        }
    }

    private fun triggerRebuild(
        overrideRules: String?,
        bypassLan: Boolean,
        upstreamHost: String?,
        upstreamPort: Int,
    ) {
        // A network callback already queued when the tunnel stopped must not recreate it; a
        // rebuild also aborts if the session that requested it was replaced or closed first.
        val sourceSession = activeSession.get() ?: return
        if (!rebuildInFlight.compareAndSet(false, true)) return
        val attemptId = startAttemptSeq.incrementAndGet()
        serviceScope.launch {
            try {
                establishTunnel(
                    overrideRulesJson = overrideRules,
                    bypassLanOverride = bypassLan,
                    intentUpstream = upstreamHost,
                    chosenPort = upstreamPort,
                    trigger = VpnStartTrigger.REBUILD,
                    attemptId = attemptId,
                    startId = null,
                    expectedSession = sourceSession,
                )
            } finally {
                rebuildInFlight.set(false)
            }
        }
    }

    private suspend fun establishTunnel(
        overrideRulesJson: String?,
        bypassLanOverride: Boolean?,
        intentUpstream: String?,
        chosenPort: Int,
        trigger: VpnStartTrigger,
        attemptId: Long,
        startId: Int?,
        expectedSession: TunnelSession? = null,
    ) = establishMutex.withLock {
        if (startAttemptSeq.get() != attemptId) return@withLock
        if (expectedSession != null && activeSession.get() !== expectedSession) return@withLock
        val app = application as BastionApplication
        var pendingPfd: ParcelFileDescriptor? = null
        var pendingSession: TunnelSession? = null
        try {
            val prefs = app.repository.getPreferences()
            if (trigger == VpnStartTrigger.SYSTEM_RESTART && overrideRulesJson == null && !prefs.vpnDesiredEnabled) {
                Log.i(TAG, "Skipping SYSTEM_RESTART because vpnDesiredEnabled is false")
                if (startAttemptSeq.get() == attemptId) {
                    BastionVpnState.running.set(false)
                    BastionTileService.requestUpdate(this)
                    stopSelfIfOwned(startId)
                }
                return
            }

            if (overrideRulesJson == null) {
                val bundle = app.repository.loadRuntimeBundle()
                NotificationHelper.updateServiceNotification(
                    this,
                    NotificationHelper.NOTIF_ID_VPN,
                    bundle.managedBlocks,
                )
                if (!ProtectionRoutingPolicy.shouldStartVpn(bundle.hasWebRules, null)) {
                    Log.i(TAG, "Skipping VPN start (trigger=$trigger): no enabled block has website rules")
                    transitionFromVpnToAppGuard(
                        app = app,
                        bundle = bundle,
                        protectionRequested = prefs.vpnDesiredEnabled || trigger == VpnStartTrigger.EXPLICIT,
                        startAttemptId = attemptId,
                        startId = startId,
                    )
                    return
                }
                // Auto-start checks for another active VPN before prepare(), because prepare()
                // disconnects any pre-existing non-Always-on VPN once our app is pre-consented.
                val preAbort = VpnStartupPolicy.shouldAbortBeforePrepare(
                    trigger = trigger,
                    otherVpnActive = PermissionHealthInspector.isOtherVpnActive(this, BastionVpnState.running.get()),
                )
                if (preAbort != null) {
                    Log.w(TAG, "Aborting VPN start (trigger=$trigger): ${preAbort.failureMessage}")
                    handleStartupFailure(
                        overrideRulesJson = null,
                        attemptId = attemptId,
                        startId = startId,
                        alertTitle = preAbort.alertTitle,
                        userMessage = preAbort.failureMessage,
                        stateError = preAbort.failureMessage,
                    )
                    return
                }

                // Android 11 resets Vpn.mOwnerUID to LEGACY_VPN on reboot while keeping
                // OP_ACTIVATE_VPN allowed, so establish() returns null without checking the
                // app-op until prepare() binds our package in VpnService state.
                val prepareIntent = VpnService.prepare(this)
                val prepareDecision = VpnStartupPolicy.evaluatePrepareResult(
                    trigger = trigger,
                    needsUserConsent = prepareIntent != null,
                )
                if (prepareDecision is TunnelPrepareDecision.Abort) {
                    Log.w(TAG, "VpnService.prepare() requires user consent (trigger=$trigger)")
                    handleStartupFailure(
                        overrideRulesJson = null,
                        attemptId = attemptId,
                        startId = startId,
                        alertTitle = prepareDecision.alertTitle,
                        userMessage = prepareDecision.failureMessage,
                        stateError = prepareDecision.failureMessage,
                    )
                    return
                }
            }

            stopTunnel()
            BastionVpnState.reset()
            if (startAttemptSeq.get() != attemptId) return@withLock

            val bypassLan = bypassLanOverride ?: prefs.bypassLan
            val activeDnsList = collectActiveNetworkDnsServers()

            val validatedOverride = listOfNotNull(intentUpstream, prefs.upstreamDnsOverride.trim().takeIf { it.isNotEmpty() })
                .firstOrNull { CidrRouting.isValidIpLiteral(it) }
            val upstreamAddr = validatedOverride?.let { CidrPrefix.parseIpLiteral(it) }
                ?: pickPreferredUpstream(activeDnsList)
                ?: CidrPrefix.parseIpLiteral(DEFAULT_UPSTREAM_DNS)

            explicitUpstreamOverride.set(validatedOverride != null)
            upstreamAddressRef.set(upstreamAddr)
            upstreamPortRef.set(chosenPort)
            BastionVpnState.activeUpstreamHost.set(upstreamAddr.hostAddress)

            val routePlan = CidrRouting.buildRoutePlan(
                vpnDnsIpv4 = VPN_DNS_IPV4,
                vpnDnsIpv6 = VPN_DNS_IPV6,
                vpnClientIpv4 = VPN_CLIENT_IPV4,
                vpnClientIpv6 = VPN_CLIENT_IPV6,
                activeNetworkDnsServers = activeDnsList,
                dohIpv4 = dohBlockedIpv4(),
                dohIpv6 = dohBlockedIpv6(),
                bypassLan = bypassLan,
            )

            val builder = Builder()
                .setSession("Bastion")
                .setMtu(1500)
                .setBlocking(true)
                .addAddress(VPN_CLIENT_IPV4, 32)
                .addDnsServer(VPN_DNS_IPV4)
                .addAddress(VPN_CLIENT_IPV6, 128)
                .addDnsServer(VPN_DNS_IPV6)

            for (prefix in routePlan.ipv4Routes) {
                builder.addRoute(prefix.formatAddress(), prefix.prefixLength)
            }
            for (prefix in routePlan.ipv6Routes) {
                builder.addRoute(prefix.formatAddress(), prefix.prefixLength)
            }

            if (startAttemptSeq.get() != attemptId) return@withLock
            val pfd = builder.establish()
                ?: throw IllegalStateException("VpnService.Builder.establish() returned null (consent missing, revoked, or refused by system)")
            pendingPfd = pfd
            val relay = TunRelayEngine(
                vpnDnsIpv4 = VPN_DNS_IPV4,
                vpnDnsIpv6 = VPN_DNS_IPV6,
                protector = object : SocketProtector {
                    override fun protectFd(fd: Int): Boolean = protect(fd)
                },
            )

            val session = TunnelSession(
                active = AtomicBoolean(true),
                pfd = pfd,
                relay = relay,
                dnsExecutor = Executors.newFixedThreadPool(4),
                overrideRulesJson = overrideRulesJson,
                bypassLan = bypassLan,
                upstreamOverride = prefs.upstreamDnsOverride.trim().takeIf { it.isNotEmpty() },
                explicitUpstreamPort = chosenPort,
                activeDnsRoutes = activeDnsList.toSet(),
            )
            pendingPfd = null
            pendingSession = session
            refreshPolicyOnSession(session)

            activeSession.set(session)
            if (startAttemptSeq.get() != attemptId) {
                if (activeSession.compareAndSet(session, null)) {
                    closeSession(session)
                }
                pendingSession = null
                return@withLock
            }
            pendingSession = null
            BastionVpnState.running.set(true)
            BastionTileService.requestUpdate(this)
            EnforcementCoordinator.ensureStarted(this)
            if (BastionEnforcementService.running.get()) {
                startService(
                    Intent(this, BastionEnforcementService::class.java).apply {
                        action = BastionEnforcementService.ACTION_STOP
                    },
                )
            }
            registerUnderlyingCallback()

            if (overrideRulesJson == null) {
                NotificationHelper.cancelAlert(this, NotificationHelper.NOTIF_ID_BOOT_FALLBACK)
                NotificationHelper.cancelAlert(this, NotificationHelper.NOTIF_ID_REVOKED)
                if (!prefs.vpnDesiredEnabled || prefs.lastVpnRevokedReason != null) {
                    app.repository.updatePreferences {
                        it.copy(vpnDesiredEnabled = true, lastVpnRevokedReason = null, lastVpnRevokedAtSecs = null)
                    }
                }
            }
            Log.i(TAG, "Bastion VPN tunnel established (trigger=$trigger, upstream=${upstreamAddr.hostAddress}, bypassLan=$bypassLan)")

            session.readerThread = Thread({ runReaderLoop(session) }, "bastion-tun-reader").apply { start() }
            session.pumpThread = Thread({ runPumpLoop(session) }, "bastion-tun-pump").apply { start() }
        } catch (t: Throwable) {
            pendingSession?.let { closeSession(it) }
            pendingPfd?.let { pfd ->
                try {
                    pfd.close()
                } catch (_: IOException) {
                }
            }
            if (startAttemptSeq.get() != attemptId) {
                stopTunnel()
                Log.i(TAG, "Abandoned cancelled VPN start (trigger=$trigger, attempt=$attemptId)")
                return@withLock
            }
            Log.e(TAG, "Failed to establish Bastion VPN tunnel (trigger=$trigger)", t)
            handleStartupFailure(
                overrideRulesJson = overrideRulesJson,
                attemptId = attemptId,
                startId = startId,
                alertTitle = VpnStartupPolicy.startupAlertTitle(trigger),
                userMessage = VpnStartupPolicy.formatStartupFailureMessage(trigger, t),
                stateError = "${t::class.java.simpleName}: ${t.message}",
            )
        }
    }

    private suspend fun transitionFromVpnToAppGuard(
        app: BastionApplication,
        bundle: RuntimePolicyBundle,
        protectionRequested: Boolean,
        startAttemptId: Long? = null,
        startId: Int? = null,
    ) {
        if (startAttemptId != null && startAttemptSeq.get() != startAttemptId) return
        // Stop the tunnel before persisting preferences so the resulting policy-changed callback
        // cannot re-enter this transition while the VPN is still marked active.
        BastionVpnState.lastError.set(null)
        stopTunnel()
        BastionVpnState.running.set(false)
        val updated = app.repository.updatePreferences { current ->
            current.copy(
                vpnDesiredEnabled = false,
                appBlockingDesiredEnabled = ProtectionRoutingPolicy.appBlockingDesiredAfterWebRuleRemoval(
                    currentAppBlockingDesired = current.appBlockingDesiredEnabled,
                    protectionRequested = current.vpnDesiredEnabled || protectionRequested,
                    hasAppRules = bundle.hasAppRules,
                ),
            )
        }
        BastionTileService.requestUpdate(this)
        if (updated.appBlockingDesiredEnabled && !BastionEnforcementService.running.get()) {
            try {
                startForegroundService(
                    Intent(this, BastionEnforcementService::class.java).apply {
                        action = BastionEnforcementService.ACTION_START
                    },
                )
            } catch (t: Throwable) {
                Log.w(TAG, "Could not start standalone app guard after leaving VPN mode", t)
            }
        } else {
            EnforcementCoordinator.stopIfIdle(this)
        }
        stopSelfIfOwned(startId)
    }

    private suspend fun handleStartupFailure(
        overrideRulesJson: String?,
        attemptId: Long,
        startId: Int?,
        alertTitle: String,
        userMessage: String,
        stateError: String,
    ) {
        if (startAttemptSeq.get() != attemptId) return
        BastionVpnState.lastError.set(stateError)
        stopTunnel()
        BastionVpnState.running.set(false)
        BastionTileService.requestUpdate(this)
        if (VpnStartupPolicy.shouldPersistAndAlert(overrideRulesJson)) {
            persistStartupFailureSafely(userMessage)
            NotificationHelper.postAlert(
                this,
                NotificationHelper.NOTIF_ID_BOOT_FALLBACK,
                alertTitle,
                userMessage,
            )
        }
        stopSelfIfOwned(startId)
    }

    private suspend fun persistStartupFailureSafely(userMessage: String) {
        try {
            val app = application as BastionApplication
            app.repository.recordVpnStartupFailure(userMessage, app.clockGuard.effectiveNowSecs())
        } catch (t: Throwable) {
            Log.e(TAG, "Failed to persist VPN startup failure", t)
        }
    }

    private fun stopSelfIfOwned(startId: Int?) {
        if (startId != null) stopSelf(startId) else stopSelf()
    }

    private fun pickPreferredUpstream(dnsList: List<String>): InetAddress? {
        val parsed = dnsList.mapNotNull { raw ->
            try {
                CidrPrefix.parseIpLiteral(raw)
            } catch (_: Throwable) {
                null
            }
        }.filter { !it.isLoopbackAddress }
        return parsed.firstOrNull { it is Inet4Address } ?: parsed.firstOrNull()
    }

    private suspend fun refreshPolicyOnSession(session: TunnelSession) {
        val app = application as BastionApplication
        val overrideJson = session.overrideRulesJson
        if (overrideJson != null) {
            val now = app.awaitClockGuard().effectiveNowSecs()
            session.relay.updatePolicy(
                blocksJson = overrideJson,
                allowanceRemainingIds = emptyList(),
                onBreakIds = emptyList(),
                nowEpochSecs = now,
                tzId = java.util.TimeZone.getDefault().id,
            )
            return
        }
        val bundle = app.repository.loadRuntimeBundle()
        NotificationHelper.updateServiceNotification(
            this,
            NotificationHelper.NOTIF_ID_VPN,
            bundle.managedBlocks,
        )
        session.relay.updatePolicy(
            blocksJson = bundle.blocksJson,
            allowanceRemainingIds = bundle.allowanceRemainingIds,
            onBreakIds = bundle.onBreakIds,
            nowEpochSecs = bundle.nowEpochSecs,
            tzId = bundle.tzId,
        )
    }

    private fun runReaderLoop(session: TunnelSession) {
        val tunFd = session.pfd
        val input = FileInputStream(tunFd.fileDescriptor)
        val output = FileOutputStream(tunFd.fileDescriptor)
        val buffer = ByteArray(MAX_PACKET_BYTES)
        val pollFds = arrayOf(
            StructPollfd().apply {
                fd = tunFd.fileDescriptor
                events = OsConstants.POLLIN.toShort()
            },
        )

        try {
            while (session.active.get()) {
                val pollFd = pollFds[0]
                pollFd.revents = 0.toShort()
                val ready = try {
                    // Poll with a short timeout so closing the descriptor on stop wakes this loop
                    // even when a blocking tun read would otherwise hold the interface open.
                    Os.poll(pollFds, READ_POLL_TIMEOUT_MS)
                } catch (e: ErrnoException) {
                    if (!session.active.get()) break else throw IOException(e)
                }
                if (!session.active.get()) break
                if (ready == 0) continue
                val revents = pollFd.revents.toInt()
                if (revents and OsConstants.POLLNVAL != 0) break
                if (revents and (OsConstants.POLLIN or OsConstants.POLLHUP or OsConstants.POLLERR) == 0) continue
                val read = try {
                    input.read(buffer)
                } catch (e: IOException) {
                    if (!session.active.get()) break else throw e
                }
                if (read < 0) break
                if (read == 0) continue

                val packet = buffer.copyOf(read)
                val out = session.relay.ingestPacket(packet)
                for (reply in out.tunPackets) {
                    writePacket(session, output, reply)
                }
                for (req in out.dnsForwards) {
                    session.dnsExecutor.execute { forwardDns(session, output, req) }
                }
                BastionVpnState.counters.set(session.relay.counters())
                synchronized(session.pumpLock) {
                    session.pumpLock.notifyAll()
                }
            }
        } catch (t: Throwable) {
            if (session.active.get() && activeSession.get() === session) {
                BastionVpnState.lastError.set("${t::class.java.simpleName}: ${t.message}")
            }
        } finally {
            closeSession(session)
        }
    }

    private fun runPumpLoop(session: TunnelSession) {
        val output = FileOutputStream(session.pfd.fileDescriptor)
        while (session.active.get()) {
            try {
                val out = session.relay.pump()
                for (reply in out.tunPackets) {
                    writePacket(session, output, reply)
                }
                BastionVpnState.counters.set(session.relay.counters())
                val waitMs = if (session.relay.hasActiveSessions()) 4L else 80L
                synchronized(session.pumpLock) {
                    if (session.active.get()) {
                        session.pumpLock.wait(waitMs)
                    }
                }
            } catch (_: InterruptedException) {
                break
            } catch (t: Throwable) {
                if (session.active.get() && activeSession.get() === session) {
                    BastionVpnState.lastError.set("relay pump: ${t::class.java.simpleName}: ${t.message}")
                }
            }
        }
    }

    private fun forwardDns(
        session: TunnelSession,
        output: FileOutputStream,
        request: DnsForwardRequest,
    ) {
        val isActive = { session.active.get() && activeSession.get() === session }
        val upstreamAddress = upstreamAddressRef.get() ?: CidrPrefix.parseIpLiteral(DEFAULT_UPSTREAM_DNS)
        val port = upstreamPortRef.get()
        forwardDnsOnce(
            isActive = isActive,
            upstreamAddress = upstreamAddress,
            port = port,
            dnsQuery = request.dnsQuery,
            timeoutMs = UPSTREAM_TIMEOUT_MS,
            protectSocket = { socket -> protect(socket) },
            wrapAndWrite = { response ->
                val wrapped = buildTunDnsReply(request.requestPacket, response)
                writePacket(session, output, wrapped)
            },
            onForwarded = {
                session.relay.recordForwardedDns()
                if (isActive()) {
                    BastionVpnState.counters.set(session.relay.counters())
                }
            },
            onError = { message ->
                BastionVpnState.upstreamErrors.incrementAndGet()
                BastionVpnState.lastError.set(message)
            },
        )
    }

    private fun writePacket(session: TunnelSession, output: FileOutputStream, packet: ByteArray): Boolean {
        synchronized(session.writeLock) {
            if (!session.active.get()) return false
            return try {
                output.write(packet)
                true
            } catch (e: IOException) {
                if (session.active.get() && activeSession.get() === session) {
                    BastionVpnState.lastError.set("TUN write: ${e.message}")
                }
                false
            }
        }
    }

    private fun collectActiveNetworkDnsServers(): List<String> {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return emptyList()
        val result = linkedSetOf<String>()
        for (net in cm.allNetworks) {
            val caps = cm.getNetworkCapabilities(net) ?: continue
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
            val lp = cm.getLinkProperties(net) ?: continue
            for (addr in lp.dnsServers) {
                addr.hostAddress?.let { result.add(it) }
            }
        }
        return result.toList()
    }

    private fun registerUnderlyingCallback() {
        if (networkCallbackRegistered) return
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        try {
            val req = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            cm.registerNetworkCallback(req, underlyingCallback)
            networkCallbackRegistered = true
        } catch (_: Throwable) {
        }
    }

    private fun unregisterUnderlyingCallback() {
        if (!networkCallbackRegistered) return
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        try {
            cm.unregisterNetworkCallback(underlyingCallback)
        } catch (_: Throwable) {
        }
        networkCallbackRegistered = false
    }

    private fun stopTunnel() {
        unregisterUnderlyingCallback()
        val old = activeSession.getAndSet(null)
        if (old == null) {
            Log.i(TAG, "stopTunnel found no active VPN session")
            return
        }
        closeSession(old)
    }

    private fun closeSession(session: TunnelSession) {
        if (!session.active.getAndSet(false)) return
        Log.i(TAG, "Closing Bastion VPN tunnel session")
        synchronized(session.pumpLock) {
            session.pumpLock.notifyAll()
        }
        session.dnsExecutor.shutdownNow()
        session.relay.shutdown()
        try {
            session.pfd.close()
        } catch (_: IOException) {
        }
        session.readerThread?.interrupt()
        session.pumpThread?.interrupt()
        if (activeSession.compareAndSet(session, null) || activeSession.get() == null) {
            BastionVpnState.running.set(false)
            BastionTileService.requestUpdate(this)
        }
    }

    private fun startForegroundWithType() {
        val notification = NotificationHelper.buildServiceNotification(this)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NotificationHelper.NOTIF_ID_VPN,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(NotificationHelper.NOTIF_ID_VPN, notification)
        }
    }
}
