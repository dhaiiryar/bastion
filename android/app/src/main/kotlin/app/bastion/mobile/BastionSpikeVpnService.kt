package app.bastion.mobile

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import uniffi.bastion_mobile_ffi.TunPacketAction
import uniffi.bastion_mobile_ffi.buildTunDnsReply
import uniffi.bastion_mobile_ffi.dohBlockedIpv4
import uniffi.bastion_mobile_ffi.dohBlockedIpv6
import uniffi.bastion_mobile_ffi.processTunPacket
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

data class SpikeVpnSnapshot(
    val running: Boolean,
    val blockedCount: Long,
    val forwardedCount: Long,
    val droppedDotCount: Long,
    val droppedDohCount: Long,
    val droppedDirectDnsIpv4Count: Long,
    val droppedDirectDnsIpv6Count: Long,
    val droppedIpv6Count: Long,
    val droppedOtherCount: Long,
    val upstreamErrorCount: Long,
    val lastBlockedDomain: String?,
    val lastError: String?,
)

object SpikeVpnState {
    val running = AtomicBoolean(false)
    val blockedCount = AtomicLong(0)
    val forwardedCount = AtomicLong(0)
    val droppedDotCount = AtomicLong(0)
    val droppedDohCount = AtomicLong(0)
    val droppedDirectDnsIpv4Count = AtomicLong(0)
    val droppedDirectDnsIpv6Count = AtomicLong(0)
    val droppedIpv6Count = AtomicLong(0)
    val droppedOtherCount = AtomicLong(0)
    val upstreamErrorCount = AtomicLong(0)
    val lastBlockedDomain = AtomicReference<String?>(null)
    val lastError = AtomicReference<String?>(null)

    fun reset() {
        blockedCount.set(0)
        forwardedCount.set(0)
        droppedDotCount.set(0)
        droppedDohCount.set(0)
        droppedDirectDnsIpv4Count.set(0)
        droppedDirectDnsIpv6Count.set(0)
        droppedIpv6Count.set(0)
        droppedOtherCount.set(0)
        upstreamErrorCount.set(0)
        lastBlockedDomain.set(null)
        lastError.set(null)
    }

    fun snapshot(): SpikeVpnSnapshot = SpikeVpnSnapshot(
        running = running.get(),
        blockedCount = blockedCount.get(),
        forwardedCount = forwardedCount.get(),
        droppedDotCount = droppedDotCount.get(),
        droppedDohCount = droppedDohCount.get(),
        droppedDirectDnsIpv4Count = droppedDirectDnsIpv4Count.get(),
        droppedDirectDnsIpv6Count = droppedDirectDnsIpv6Count.get(),
        droppedIpv6Count = droppedIpv6Count.get(),
        droppedOtherCount = droppedOtherCount.get(),
        upstreamErrorCount = upstreamErrorCount.get(),
        lastBlockedDomain = lastBlockedDomain.get(),
        lastError = lastError.get(),
    )
}

/**
 * Minimal Phase 0 local DNS sinkhole VpnService.
 *
 * Routes the VPN's IPv4/IPv6 DNS addresses, known DoH resolver IPs, and all IPv6 traffic (`::/0`)
 * into the TUN so blocked domains receive local unspecified-address replies and IPv6/DoT/DoH
 * bypass attempts are dropped instead of leaking outside the tunnel.
 */
class BastionSpikeVpnService : VpnService() {
    companion object {
        const val ACTION_START = "app.bastion.mobile.START_SPIKE_VPN"
        const val ACTION_STOP = "app.bastion.mobile.STOP_SPIKE_VPN"
        const val EXTRA_BLOCKED_RULES = "blocked_rules"
        const val EXTRA_UPSTREAM_HOST = "upstream_host"
        const val EXTRA_UPSTREAM_PORT = "upstream_port"

        const val VPN_CLIENT_IPV4 = "10.111.222.2"
        const val VPN_DNS_IPV4 = "10.111.222.1"
        const val VPN_CLIENT_IPV6 = "fd00:b457:10::2"
        const val VPN_DNS_IPV6 = "fd00:b457:10::1"

        private const val CHANNEL_ID = "bastion_spike_vpn"
        private const val NOTIFICATION_ID = 1001
        private const val MAX_PACKET_BYTES = 4096
        private const val UPSTREAM_TIMEOUT_MS = 2000
    }

    private class TunnelSession(
        val active: AtomicBoolean,
        val pfd: ParcelFileDescriptor,
        val executor: ExecutorService,
        val writeLock: Any = Any(),
        var readerThread: Thread? = null,
    )

    private val activeSession = AtomicReference<TunnelSession?>(null)

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopTunnel()
            stopSelf()
            return START_NOT_STICKY
        }

        val blockedRules = intent?.getStringArrayListExtra(EXTRA_BLOCKED_RULES)
            ?.filter { it.isNotBlank() }
            ?: listOf("blocked.test")
        val upstreamHost = intent?.getStringExtra(EXTRA_UPSTREAM_HOST) ?: "1.1.1.1"
        val upstreamPort = intent?.getIntExtra(EXTRA_UPSTREAM_PORT, 53) ?: 53

        startForegroundNotification()
        stopTunnel()
        SpikeVpnState.reset()

        try {
            val builder = Builder()
                .setSession("Bastion DNS Spike")
                .setMtu(1500)
                .setBlocking(true)
                .addAddress(VPN_CLIENT_IPV4, 32)
                .addDnsServer(VPN_DNS_IPV4)
                .addRoute(VPN_DNS_IPV4, 32)
                .addAddress(VPN_CLIENT_IPV6, 128)
                .addDnsServer(VPN_DNS_IPV6)
                .addRoute(VPN_DNS_IPV6, 128)
                // Capture all IPv6 traffic so unlisted IPv6 DNS, DoT, and QUIC cannot leak outside TUN.
                .addRoute("::", 0)

            for (ipv4 in dohBlockedIpv4()) {
                builder.addRoute(ipv4, 32)
            }
            for (ipv6 in dohBlockedIpv6()) {
                builder.addRoute(ipv6, 128)
            }

            val pfd = builder.establish()
                ?: throw IllegalStateException("VpnService.Builder.establish() returned null (consent missing or revoked)")

            val session = TunnelSession(
                active = AtomicBoolean(true),
                pfd = pfd,
                executor = Executors.newFixedThreadPool(4),
            )
            activeSession.set(session)
            SpikeVpnState.running.set(true)

            session.readerThread = Thread({
                runTunLoop(session, blockedRules, upstreamHost, upstreamPort)
            }, "bastion-spike-tun").apply { start() }
        } catch (t: Throwable) {
            SpikeVpnState.lastError.set("${t::class.java.simpleName}: ${t.message}")
            stopTunnel()
            stopSelf()
        }

        return START_NOT_STICKY
    }

    override fun onRevoke() {
        stopTunnel()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopTunnel()
        super.onDestroy()
    }

    private fun runTunLoop(
        session: TunnelSession,
        blockedRules: List<String>,
        upstreamHost: String,
        upstreamPort: Int,
    ) {
        val input = FileInputStream(session.pfd.fileDescriptor)
        val output = FileOutputStream(session.pfd.fileDescriptor)
        val buffer = ByteArray(MAX_PACKET_BYTES)

        try {
            // Resolve upstream host off the main thread to avoid NetworkOnMainThreadException.
            val upstreamAddress = InetAddress.getByName(upstreamHost)
            while (session.active.get()) {
                val read = try {
                    input.read(buffer)
                } catch (e: IOException) {
                    if (!session.active.get()) break else throw e
                }
                if (read < 0) break
                if (read == 0) continue

                val packet = buffer.copyOf(read)
                val decision = processTunPacket(packet, blockedRules, VPN_DNS_IPV4, VPN_DNS_IPV6)
                when (decision.action) {
                    TunPacketAction.REPLY_LOCAL -> {
                        SpikeVpnState.blockedCount.incrementAndGet()
                        decision.matchedDomain?.let { SpikeVpnState.lastBlockedDomain.set(it) }
                        writePacket(session, output, decision.packet)
                    }
                    TunPacketAction.FORWARD_DNS -> {
                        session.executor.execute {
                            forwardDns(session, output, packet, decision.dnsQuery, upstreamAddress, upstreamPort)
                        }
                    }
                    TunPacketAction.DROP -> {
                        recordDrop(decision.reason)
                    }
                }
            }
        } catch (t: Throwable) {
            if (session.active.get() && activeSession.get() === session) {
                SpikeVpnState.lastError.set("${t::class.java.simpleName}: ${t.message}")
            }
        } finally {
            session.active.set(false)
            session.executor.shutdownNow()
            try {
                session.pfd.close()
            } catch (_: IOException) {
            }
            if (activeSession.compareAndSet(session, null)) {
                SpikeVpnState.running.set(false)
            }
        }
    }

    private fun forwardDns(
        session: TunnelSession,
        output: FileOutputStream,
        requestPacket: ByteArray,
        dnsQuery: ByteArray,
        upstreamAddress: InetAddress,
        upstreamPort: Int,
    ) {
        if (!session.active.get()) return
        try {
            DatagramSocket().use { socket ->
                socket.soTimeout = UPSTREAM_TIMEOUT_MS
                if (!protect(socket)) {
                    SpikeVpnState.upstreamErrorCount.incrementAndGet()
                    if (session.active.get() && activeSession.get() === session) {
                        SpikeVpnState.lastError.set("VpnService.protect() returned false")
                    }
                    return
                }
                socket.connect(upstreamAddress, upstreamPort)
                socket.send(DatagramPacket(dnsQuery, dnsQuery.size))

                val recvBuf = ByteArray(MAX_PACKET_BYTES)
                val recvPacket = DatagramPacket(recvBuf, recvBuf.size)
                socket.receive(recvPacket)
                val response = recvBuf.copyOf(recvPacket.length)
                val wrapped = buildTunDnsReply(requestPacket, response)
                writePacket(session, output, wrapped)
                SpikeVpnState.forwardedCount.incrementAndGet()
            }
        } catch (t: Throwable) {
            if (session.active.get() && activeSession.get() === session) {
                SpikeVpnState.upstreamErrorCount.incrementAndGet()
                SpikeVpnState.lastError.set("upstream: ${t::class.java.simpleName}: ${t.message}")
            }
        }
    }

    private fun writePacket(session: TunnelSession, output: FileOutputStream, packet: ByteArray) {
        synchronized(session.writeLock) {
            if (!session.active.get()) return
            try {
                output.write(packet)
            } catch (e: IOException) {
                if (session.active.get() && activeSession.get() === session) {
                    SpikeVpnState.lastError.set("TUN write: ${e.message}")
                }
            }
        }
    }

    private fun recordDrop(reason: String) {
        when (reason) {
            "dot_blocked" -> SpikeVpnState.droppedDotCount.incrementAndGet()
            "doh_blocked" -> SpikeVpnState.droppedDohCount.incrementAndGet()
            "ipv4_direct_dns_bypass" -> SpikeVpnState.droppedDirectDnsIpv4Count.incrementAndGet()
            "ipv6_direct_dns_bypass" -> SpikeVpnState.droppedDirectDnsIpv6Count.incrementAndGet()
            "ipv6_unhandled" -> SpikeVpnState.droppedIpv6Count.incrementAndGet()
            else -> SpikeVpnState.droppedOtherCount.incrementAndGet()
        }
    }

    private fun stopTunnel() {
        val old = activeSession.getAndSet(null) ?: return
        old.active.set(false)
        old.executor.shutdownNow()
        try {
            old.pfd.close()
        } catch (_: IOException) {
        }
        old.readerThread?.interrupt()
        SpikeVpnState.running.set(false)
    }

    private fun startForegroundNotification() {
        val manager = getSystemService(NotificationManager::class.java)
        val channel = NotificationChannel(CHANNEL_ID, "Bastion DNS Spike", NotificationManager.IMPORTANCE_LOW)
        manager.createNotificationChannel(channel)
        val notification = Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("Bastion DNS Spike active")
            .setContentText("Local DNS sinkhole prototype running")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOngoing(true)
            .build()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }
}
