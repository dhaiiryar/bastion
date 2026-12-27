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
    val droppedDirectDnsCount: Long,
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
    val droppedDirectDnsCount = AtomicLong(0)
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
        droppedDirectDnsCount.set(0)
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
        droppedDirectDnsCount = droppedDirectDnsCount.get(),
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

    private var tunInterface: ParcelFileDescriptor? = null
    private var readerThread: Thread? = null
    private var forwardExecutor: ExecutorService? = null
    private val active = AtomicBoolean(false)
    private val writeLock = Any()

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

            tunInterface = pfd
            active.set(true)
            SpikeVpnState.running.set(true)
            val executor = Executors.newFixedThreadPool(4)
            forwardExecutor = executor
            val upstreamAddress = InetAddress.getByName(upstreamHost)

            readerThread = Thread({
                runTunLoop(pfd, blockedRules, upstreamAddress, upstreamPort, executor)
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
        pfd: ParcelFileDescriptor,
        blockedRules: List<String>,
        upstreamAddress: InetAddress,
        upstreamPort: Int,
        executor: ExecutorService,
    ) {
        val input = FileInputStream(pfd.fileDescriptor)
        val output = FileOutputStream(pfd.fileDescriptor)
        val buffer = ByteArray(MAX_PACKET_BYTES)

        try {
            while (active.get()) {
                val read = try {
                    input.read(buffer)
                } catch (_: IOException) {
                    if (!active.get()) break else throw IOException("TUN read failed while active")
                }
                if (read < 0) break
                if (read == 0) continue

                val packet = buffer.copyOf(read)
                val decision = processTunPacket(packet, blockedRules, VPN_DNS_IPV4, VPN_DNS_IPV6)
                when (decision.action) {
                    TunPacketAction.REPLY_LOCAL -> {
                        SpikeVpnState.blockedCount.incrementAndGet()
                        decision.matchedDomain?.let { SpikeVpnState.lastBlockedDomain.set(it) }
                        writePacket(output, decision.packet)
                    }
                    TunPacketAction.FORWARD_DNS -> {
                        executor.execute {
                            forwardDns(output, packet, decision.dnsQuery, upstreamAddress, upstreamPort)
                        }
                    }
                    TunPacketAction.DROP -> {
                        recordDrop(decision.reason)
                    }
                }
            }
        } catch (t: Throwable) {
            if (active.get()) {
                SpikeVpnState.lastError.set("${t::class.java.simpleName}: ${t.message}")
            }
        } finally {
            SpikeVpnState.running.set(false)
        }
    }

    private fun forwardDns(
        output: FileOutputStream,
        requestPacket: ByteArray,
        dnsQuery: ByteArray,
        upstreamAddress: InetAddress,
        upstreamPort: Int,
    ) {
        if (!active.get()) return
        try {
            DatagramSocket().use { socket ->
                socket.soTimeout = UPSTREAM_TIMEOUT_MS
                if (!protect(socket)) {
                    SpikeVpnState.upstreamErrorCount.incrementAndGet()
                    SpikeVpnState.lastError.set("VpnService.protect() returned false")
                    return
                }
                val sendPacket = DatagramPacket(dnsQuery, dnsQuery.size, upstreamAddress, upstreamPort)
                socket.send(sendPacket)

                val recvBuf = ByteArray(MAX_PACKET_BYTES)
                val recvPacket = DatagramPacket(recvBuf, recvBuf.size)
                socket.receive(recvPacket)
                val response = recvBuf.copyOf(recvPacket.length)
                val wrapped = buildTunDnsReply(requestPacket, response)
                writePacket(output, wrapped)
                SpikeVpnState.forwardedCount.incrementAndGet()
            }
        } catch (t: Throwable) {
            if (active.get()) {
                SpikeVpnState.upstreamErrorCount.incrementAndGet()
                SpikeVpnState.lastError.set("upstream: ${t::class.java.simpleName}: ${t.message}")
            }
        }
    }

    private fun writePacket(output: FileOutputStream, packet: ByteArray) {
        synchronized(writeLock) {
            if (!active.get()) return
            try {
                output.write(packet)
            } catch (e: IOException) {
                if (active.get()) {
                    SpikeVpnState.lastError.set("TUN write: ${e.message}")
                }
            }
        }
    }

    private fun recordDrop(reason: String) {
        when (reason) {
            "dot_blocked" -> SpikeVpnState.droppedDotCount.incrementAndGet()
            "doh_blocked" -> SpikeVpnState.droppedDohCount.incrementAndGet()
            "ipv4_direct_dns_bypass", "ipv6_direct_dns_bypass" -> SpikeVpnState.droppedDirectDnsCount.incrementAndGet()
            "ipv6_unhandled" -> SpikeVpnState.droppedIpv6Count.incrementAndGet()
            else -> SpikeVpnState.droppedOtherCount.incrementAndGet()
        }
    }

    private fun stopTunnel() {
        active.set(false)
        SpikeVpnState.running.set(false)
        forwardExecutor?.shutdownNow()
        forwardExecutor = null
        try {
            tunInterface?.close()
        } catch (_: IOException) {
        }
        tunInterface = null
        readerThread?.interrupt()
        readerThread = null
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
