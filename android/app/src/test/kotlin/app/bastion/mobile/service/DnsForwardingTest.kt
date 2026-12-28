package app.bastion.mobile.service

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicBoolean

class DnsForwardingTest {
    private val loopback = InetAddress.getByName("127.0.0.1")

    @Test
    fun recordsForwardedOnlyAfterUpstreamReplyIsReceivedAndWritten() {
        val mockReply = byteArrayOf(0x12, 0x34, 0x81.toByte(), 0x80.toByte())
        DatagramSocket(0, loopback).use { upstream ->
            upstream.soTimeout = 2000
            val server = Thread {
                val buf = ByteArray(128)
                val pkt = DatagramPacket(buf, buf.size)
                upstream.receive(pkt)
                upstream.send(DatagramPacket(mockReply, mockReply.size, pkt.address, pkt.port))
            }.apply { start() }

            var forwarded = 0
            val errors = mutableListOf<String>()
            var writtenReply: ByteArray? = null

            forwardDnsOnce(
                isActive = { true },
                upstreamAddress = loopback,
                port = upstream.localPort,
                dnsQuery = byteArrayOf(0x12, 0x34, 0x01, 0x00),
                timeoutMs = 1000,
                protectSocket = { true },
                wrapAndWrite = {
                    writtenReply = it
                    true
                },
                onForwarded = { forwarded++ },
                onError = { errors += it },
            )
            server.join(2000)

            assertArrayEquals(mockReply, writtenReply)
            assertEquals(1, forwarded)
            assertTrue(errors.isEmpty())
        }
    }

    @Test
    fun protectFailureCountsUpstreamErrorWithoutForwarding() {
        var forwarded = 0
        val errors = mutableListOf<String>()

        forwardDnsOnce(
            isActive = { true },
            upstreamAddress = loopback,
            port = 53,
            dnsQuery = byteArrayOf(1, 2, 3),
            timeoutMs = 200,
            protectSocket = { false },
            wrapAndWrite = { true },
            onForwarded = { forwarded++ },
            onError = { errors += it },
        )

        assertEquals(0, forwarded)
        assertEquals(listOf("VpnService.protect() returned false for DNS"), errors)
    }

    @Test
    fun upstreamTimeoutCountsErrorWithoutForwarding() {
        DatagramSocket(0, loopback).use { silentUpstream ->
            var forwarded = 0
            val errors = mutableListOf<String>()

            forwardDnsOnce(
                isActive = { true },
                upstreamAddress = loopback,
                port = silentUpstream.localPort,
                dnsQuery = byteArrayOf(1, 2, 3),
                timeoutMs = 100,
                protectSocket = { true },
                wrapAndWrite = { true },
                onForwarded = { forwarded++ },
                onError = { errors += it },
            )

            assertEquals(0, forwarded)
            assertEquals(1, errors.size)
            assertTrue(errors[0].startsWith("upstream DNS: SocketTimeoutException"))
        }
    }

    @Test
    fun wrapFailureCountsErrorWithoutForwarding() {
        val mockReply = byteArrayOf(0x01, 0x02)
        DatagramSocket(0, loopback).use { upstream ->
            upstream.soTimeout = 2000
            val server = Thread {
                val buf = ByteArray(128)
                val pkt = DatagramPacket(buf, buf.size)
                upstream.receive(pkt)
                upstream.send(DatagramPacket(mockReply, mockReply.size, pkt.address, pkt.port))
            }.apply { start() }

            var forwarded = 0
            val errors = mutableListOf<String>()

            forwardDnsOnce(
                isActive = { true },
                upstreamAddress = loopback,
                port = upstream.localPort,
                dnsQuery = byteArrayOf(0x01, 0x02),
                timeoutMs = 1000,
                protectSocket = { true },
                wrapAndWrite = { throw IllegalStateException("bad reply packet") },
                onForwarded = { forwarded++ },
                onError = { errors += it },
            )
            server.join(2000)

            assertEquals(0, forwarded)
            assertEquals(1, errors.size)
            assertTrue(errors[0].contains("bad reply packet"))
        }
    }

    @Test
    fun failedTunWriteDoesNotCountForwardedOrUpstreamError() {
        val mockReply = byteArrayOf(0x01, 0x02)
        DatagramSocket(0, loopback).use { upstream ->
            upstream.soTimeout = 2000
            val server = Thread {
                val buf = ByteArray(128)
                val pkt = DatagramPacket(buf, buf.size)
                upstream.receive(pkt)
                upstream.send(DatagramPacket(mockReply, mockReply.size, pkt.address, pkt.port))
            }.apply { start() }

            var forwarded = 0
            val errors = mutableListOf<String>()

            forwardDnsOnce(
                isActive = { true },
                upstreamAddress = loopback,
                port = upstream.localPort,
                dnsQuery = byteArrayOf(0x01, 0x02),
                timeoutMs = 1000,
                protectSocket = { true },
                wrapAndWrite = { false },
                onForwarded = { forwarded++ },
                onError = { errors += it },
            )
            server.join(2000)

            assertEquals(0, forwarded)
            assertTrue(errors.isEmpty())
        }
    }

    @Test
    fun inactiveSessionSkipsCallbacksAfterReceive() {
        val mockReply = byteArrayOf(0x01, 0x02)
        val active = AtomicBoolean(true)
        DatagramSocket(0, loopback).use { upstream ->
            upstream.soTimeout = 2000
            val server = Thread {
                val buf = ByteArray(128)
                val pkt = DatagramPacket(buf, buf.size)
                upstream.receive(pkt)
                active.set(false)
                upstream.send(DatagramPacket(mockReply, mockReply.size, pkt.address, pkt.port))
            }.apply { start() }

            var forwarded = 0
            val errors = mutableListOf<String>()

            forwardDnsOnce(
                isActive = { active.get() },
                upstreamAddress = loopback,
                port = upstream.localPort,
                dnsQuery = byteArrayOf(0x01, 0x02),
                timeoutMs = 1000,
                protectSocket = { true },
                wrapAndWrite = { true },
                onForwarded = { forwarded++ },
                onError = { errors += it },
            )
            server.join(2000)

            assertEquals(0, forwarded)
            assertTrue(errors.isEmpty())
        }
    }
}
