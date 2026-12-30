package app.bastion.mobile

import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.system.ErrnoException
import android.system.OsConstants
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import app.bastion.mobile.core.PermissionHealthInspector
import app.bastion.mobile.service.BastionVpnService
import app.bastion.mobile.service.BastionVpnState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.bastion_mobile_ffi.FfiBreakPhase
import uniffi.bastion_mobile_ffi.FfiProof
import uniffi.bastion_mobile_ffi.MobileFfiException
import uniffi.bastion_mobile_ffi.appRuleMatchesAndroidPackage
import uniffi.bastion_mobile_ffi.blockBlocksAndroidApp
import uniffi.bastion_mobile_ffi.blockBlocksDomain
import uniffi.bastion_mobile_ffi.checkBlockChange
import uniffi.bastion_mobile_ffi.createPasswordLockJson
import uniffi.bastion_mobile_ffi.createRandomTextLockJson
import uniffi.bastion_mobile_ffi.createRestartLockJson
import uniffi.bastion_mobile_ffi.createTimerLockJson
import uniffi.bastion_mobile_ffi.evaluateBreakCycle
import uniffi.bastion_mobile_ffi.isLockEngaged
import uniffi.bastion_mobile_ffi.localDateKey
import uniffi.bastion_mobile_ffi.localWeekKey
import uniffi.bastion_mobile_ffi.parseScheduleJson
import uniffi.bastion_mobile_ffi.probeTimezone
import uniffi.bastion_mobile_ffi.scheduleIsActive
import uniffi.bastion_mobile_ffi.scheduleNextStartWithin
import uniffi.bastion_mobile_ffi.validateAppRule
import uniffi.bastion_mobile_ffi.validateBlockSettingsJson
import uniffi.bastion_mobile_ffi.validateWebRule
import uniffi.bastion_mobile_ffi.verifyArgon2Password
import uniffi.bastion_mobile_ffi.verifyLockProof
import uniffi.bastion_mobile_ffi.webRuleMatchesDomain
import uniffi.bastion_mobile_ffi.webRuleMatchesUrl
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.nio.ByteBuffer
import java.security.SecureRandom
import java.util.TimeZone
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean

@RunWith(AndroidJUnit4::class)
class Phase0SpikeInstrumentedTest {
    companion object {
        private const val TAG = "BastionPhase0Spike"
    }

    @Test
    fun uniffiBridgeAllCapabilitiesWork() {
        assertEquals("example.com", validateWebRule("WWW.Example.COM."))
        assertEquals("android:com.Example.App", validateAppRule("android: com.Example.App "))
        assertTrue(webRuleMatchesDomain("example.com", "www.example.com"))
        assertTrue(webRuleMatchesUrl("youtube.com/shorts", "https://youtube.com/shorts/abc"))
        assertTrue(appRuleMatchesAndroidPackage("android:com.android.Chrome", "com.android.Chrome"))
        assertFalse(appRuleMatchesAndroidPackage("android:com.android.Chrome", "com.android.chrome"))

        try {
            validateAppRule("android:bad-pkg")
            fail("Expected MobileFfiException.Rule for invalid Android package")
        } catch (_: MobileFfiException.Rule) {
        }

        val settingsJson = validateBlockSettingsJson(
            """{"name":" Social ","enabled":true,"web_rules":["blocked.test"],"app_rules":["android:com.example.app"]}""",
        )
        assertTrue(blockBlocksDomain(settingsJson, "www.blocked.test"))
        assertTrue(blockBlocksAndroidApp(settingsJson, "com.example.app"))

        val scheduleJson = parseScheduleJson("mon-fri 09:00-17:00")
        val beforeStart = 1797238500L
        val exactStart = 1797238800L
        assertFalse(scheduleIsActive(scheduleJson, beforeStart, "UTC"))
        assertTrue(scheduleIsActive(scheduleJson, exactStart, "UTC"))
        assertEquals(exactStart, scheduleNextStartWithin(scheduleJson, beforeStart, "UTC", 300u))

        val timerLock = createTimerLockJson(exactStart, 600L)
        assertTrue(isLockEngaged(timerLock, exactStart + 599L, "UTC", "1"))
        assertFalse(isLockEngaged(timerLock, exactStart + 600L, "UTC", "1"))

        val rtLock = createRandomTextLockJson(8u)
        assertTrue(verifyLockProof(rtLock, FfiProof.RandomText("abcdefgh", "abcdefgh")))
        assertFalse(verifyLockProof(rtLock, FfiProof.RandomText("abcdefgh", "abcdefgi")))

        val restartLock = createRestartLockJson("17")
        assertTrue(isLockEngaged(restartLock, exactStart, "UTC", "17"))
        assertFalse(isLockEngaged(restartLock, exactStart, "UTC", "18"))

        val breakStatus = evaluateBreakCycle(1500u, 300u, exactStart, exactStart + 1500L)
        assertEquals(FfiBreakPhase.BREAK, breakStatus.phase)
        assertEquals(300u, breakStatus.remainingSecs)

        val salt = "0123456789abcdef".toByteArray(Charsets.UTF_8)
        val pwLock = createPasswordLockJson("correct horse", salt)
        val blockJson = """{"id":"00000000-0000-0000-0000-000000000007","settings":$settingsJson,"lock":$pwLock}"""
        try {
            checkBlockChange(blockJson, null, exactStart, "UTC", "17", FfiProof.None)
            fail("Expected PolicyRejected without proof")
        } catch (_: MobileFfiException.PolicyRejected) {
        }
        try {
            checkBlockChange(blockJson, null, exactStart, "UTC", "17", FfiProof.Password("wrong"))
            fail("Expected PolicyInvalidProof with wrong password")
        } catch (_: MobileFfiException.PolicyInvalidProof) {
        }
        checkBlockChange(blockJson, null, exactStart, "UTC", "17", FfiProof.Password("correct horse"))
        Log.i(TAG, "UNIFFI_CONTRACT_PASS")
    }

    @Test
    fun jiffTimezoneAndDstResolution() {
        val springBefore = 1772952900L
        val springExpected = 1772953200L

        val deviceTzId = TimeZone.getDefault().id
        val sysProbe = try {
            probeTimezone(springExpected, null)
        } catch (_: Throwable) {
            null
        }
        val fallbackProbe = probeTimezone(springExpected, deviceTzId)
        assertEquals(deviceTzId, fallbackProbe.resolvedIanaName)
        if (sysProbe != null) {
            assertFalse("system timezone probe must not return unknown", sysProbe.systemIsUnknown)
            assertEquals(sysProbe.systemIanaName != deviceTzId, fallbackProbe.usedFallback)
        } else {
            assertTrue("expected usedFallback=true when system probe failed", fallbackProbe.usedFallback)
        }

        val nySpring = probeTimezone(springExpected, "America/New_York")
        assertEquals("America/New_York", nySpring.resolvedIanaName)
        assertEquals(-4 * 3600, nySpring.offsetSecs)
        assertEquals("2026-03-08", localDateKey(springExpected, "America/New_York"))
        assertEquals("week:2026-03-02", localWeekKey(springExpected, "America/New_York"))

        val springSched = parseScheduleJson("sun 02:30-03:30")
        assertEquals(springExpected, scheduleNextStartWithin(springSched, springBefore, "America/New_York", 2100u))

        val fallSched = parseScheduleJson("sun 01:30-02:30")
        val firstStart = 1793511000L
        val secondStart = 1793514600L
        assertEquals(firstStart, scheduleNextStartWithin(fallSched, 1793510400L, "America/New_York", 1200u))
        assertNull(scheduleNextStartWithin(fallSched, 1793511780L, "America/New_York", 1200u))
        assertEquals(secondStart, scheduleNextStartWithin(fallSched, 1793511780L, "America/New_York", 3600u))

        val kolkata = probeTimezone(springExpected, "Asia/Kolkata")
        assertEquals("Asia/Kolkata", kolkata.resolvedIanaName)
        assertEquals(19800, kolkata.offsetSecs)
        Log.i(TAG, "JIFF_TZ_DST_PASS nySpring=${nySpring.localIso} kolkata=${kolkata.localIso}")
    }

    @Test
    fun argon2idLatencyBenchmark() {
        val random = SecureRandom()
        val hashTimes = mutableListOf<Long>()
        val verifyOkTimes = mutableListOf<Long>()
        val pw = "correct horse battery staple"

        repeat(5) { idx ->
            val salt = ByteArray(16).also { random.nextBytes(it) }
            val t0 = System.nanoTime()
            val lockJson = createPasswordLockJson(pw, salt)
            val t1 = System.nanoTime()
            val hash = Regex("\"hash\":\"([^\"]+)\"").find(lockJson)!!.groupValues[1]
            assertTrue(verifyArgon2Password(hash, pw))
            val t2 = System.nanoTime()
            assertFalse(verifyArgon2Password(hash, "wrong-password"))
            val hMs = (t1 - t0) / 1_000_000L
            val vMs = (t2 - t1) / 1_000_000L
            hashTimes.add(hMs)
            verifyOkTimes.add(vMs)
            Log.i(TAG, "ARGON2_ITER=$idx hashMs=$hMs verifyOkMs=$vMs")
        }

        val medianHash = hashTimes.sorted()[hashTimes.size / 2]
        assertTrue("Expected median Argon2id hash < 1500ms, got ${medianHash}ms", medianHash < 1500L)
    }

    @Test
    fun vpnServiceDnsTunBlocksDomainAndUnlistedResolvers() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        assertNull(
            "VPN consent must be granted before test",
            VpnService.prepare(context),
        )

        val upstreamQueries = CopyOnWriteArrayList<String>()
        val mockRunning = AtomicBoolean(true)
        val mockSocket = DatagramSocket(0, InetAddress.getByName("127.0.0.1")).apply { soTimeout = 250 }
        val mockPort = mockSocket.localPort
        val mockThread = Thread {
            val buf = ByteArray(1500)
            while (mockRunning.get()) {
                try {
                    val pkt = DatagramPacket(buf, buf.size)
                    mockSocket.receive(pkt)
                    val query = buf.copyOf(pkt.length)
                    upstreamQueries.add(parseDnsQuestionName(query))
                    val reply = buildMockAReply(query, byteArrayOf(203.toByte(), 0, 113, 42))
                    mockSocket.send(DatagramPacket(reply, reply.size, pkt.address, pkt.port))
                } catch (_: SocketTimeoutException) {
                } catch (_: Throwable) {
                    if (mockRunning.get()) break
                }
            }
        }.apply { start() }

        val overrideBlocksJson =
            """[{"id":"00000000-0000-0000-0000-000000000001","settings":{"name":"Test","mode":"blocklist","web_rules":["blocked.test","*.wild.test","keyword:gamble"],"app_rules":[],"enabled":true,"schedule":{"kind":"always"},"schedule_lock":false},"lock":{"kind":"none"}}]"""

        try {
            context.startForegroundService(
                Intent(context, BastionVpnService::class.java).apply {
                    action = BastionVpnService.ACTION_START
                    putExtra(BastionVpnService.EXTRA_OVERRIDE_RULES, overrideBlocksJson)
                    // Capture full IPv4/IPv6 ranges (including emulator DNS 10.0.2.3) even on devices with another LAN DNS.
                    putExtra(BastionVpnService.EXTRA_BYPASS_LAN, false)
                    putExtra(BastionVpnService.EXTRA_UPSTREAM_HOST, "127.0.0.1")
                    putExtra(BastionVpnService.EXTRA_UPSTREAM_PORT, mockPort)
                },
            )

            val deadline = System.currentTimeMillis() + 5000L
            while (!BastionVpnState.running.get() && System.currentTimeMillis() < deadline) {
                Thread.sleep(50)
            }
            assertTrue("VPN failed to start: ${BastionVpnState.lastError.get()}", BastionVpnState.running.get())

            val cm = context.getSystemService(ConnectivityManager::class.java)
            val expectedV4Dns = InetAddress.getByName(BastionVpnService.VPN_DNS_IPV4)
            val expectedV6Dns = InetAddress.getByName(BastionVpnService.VPN_DNS_IPV6)
            var ready = false
            var lastNetError: SecurityException? = null
            val netDeadline = System.currentTimeMillis() + 5000L
            while (System.currentTimeMillis() < netDeadline) {
                val (caps, lp) = try {
                    val active = cm.activeNetwork
                    (active?.let { cm.getNetworkCapabilities(it) }) to (active?.let { cm.getLinkProperties(it) })
                } catch (e: SecurityException) {
                    // Android 11 can throw transiently while another tun0 is tearing down or switching owners.
                    lastNetError = e
                    null to null
                }
                if (caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true &&
                    lp != null &&
                    expectedV4Dns in lp.dnsServers &&
                    expectedV6Dns in lp.dnsServers &&
                    lp.routes.isNotEmpty()
                ) {
                    Log.i(TAG, "VPN_NET_READY iface=${lp.interfaceName} routes=${lp.routes.size}")
                    ready = true
                    break
                }
                Thread.sleep(50)
            }
            assertTrue("ConnectivityManager did not activate VPN network in time (lastError=$lastNetError)", ready)
            assertFalse(
                "Bastion's own VPN network must not count as another VPN",
                PermissionHealthInspector.isOtherVpnActive(context, bastionVpnRunning = false),
            )

            // Wait via unbound sockets until netd finishes NetReassign for both IPv4 and IPv6 routes into tun0.
            val blockedV4 = awaitDnsQuery(BastionVpnService.VPN_DNS_IPV4, 53, buildDnsQuery(0x1111, "www.blocked.test", 1))
            assertEquals("0.0.0.0", parseFirstARecord(blockedV4))

            val blockedWild = sendDnsQuery(BastionVpnService.VPN_DNS_IPV4, 53, buildDnsQuery(0x1112, "sub.wild.test", 1))
            assertEquals("0.0.0.0", parseFirstARecord(blockedWild))

            val blockedKw = sendDnsQuery(BastionVpnService.VPN_DNS_IPV4, 53, buildDnsQuery(0x1113, "topgamble.org", 1))
            assertEquals("0.0.0.0", parseFirstARecord(blockedKw))

            val blockedV6 = awaitDnsQuery(BastionVpnService.VPN_DNS_IPV6, 53, buildDnsQuery(0x2222, "blocked.test", 28))
            assertEquals("::", parseFirstAaaaRecord(blockedV6))

            val allowedV4 = sendDnsQuery(BastionVpnService.VPN_DNS_IPV4, 53, buildDnsQuery(0x3333, "allowed.test", 1))
            assertEquals("203.0.113.42", parseFirstARecord(allowedV4))

            val allowedV6 = sendDnsQuery(BastionVpnService.VPN_DNS_IPV6, 53, buildDnsQuery(0x3334, "allowed.test", 1))
            assertEquals("203.0.113.42", parseFirstARecord(allowedV6))

            // Unlisted IPv4 resolver (4.2.2.1:53) AND emulator DNS (10.0.2.3:53) must be dropped!
            assertTimedOutUdp("4.2.2.1", 53, buildDnsQuery(0x4440, "allowed.test", 1))
            assertTimedOutUdp("10.0.2.3", 53, buildDnsQuery(0x4441, "allowed.test", 1))
            assertTimedOutUdp("8.8.8.8", 53, buildDnsQuery(0x4444, "allowed.test", 1))
            assertTimedOutUdp("2001:4860:4860::8888", 53, buildDnsQuery(0x5555, "allowed.test", 1))

            // TCP/53 DNS bypass to unlisted resolver 4.2.2.1 must be RST/dropped.
            try {
                Socket().use { s ->
                    s.connect(InetSocketAddress("4.2.2.1", 53), 800)
                    fail("Expected TCP/53 DNS to unlisted resolver 4.2.2.1 to be blocked")
                }
            } catch (_: IOException) {
            }

            // DoT TCP/853 to unlisted resolver 4.2.2.1 must be RST/dropped.
            try {
                Socket().use { s ->
                    s.connect(InetSocketAddress("4.2.2.1", 853), 800)
                    fail("Expected TCP/853 DoT to unlisted resolver 4.2.2.1 to be dropped")
                }
            } catch (_: IOException) {
            }

            // DoH IPv6 TCP/443 to Cloudflare must be RST/dropped.
            try {
                Socket().use { s ->
                    s.connect(InetSocketAddress("2606:4700:4700::1111", 443), 800)
                    fail("Expected IPv6 DoH TCP/443 to be dropped")
                }
            } catch (_: IOException) {
            }

            Thread.sleep(250)
            val snap = BastionVpnState.snapshot()
            Log.i(TAG, "VPN_MVP_SNAPSHOT=$snap upstreamQueries=$upstreamQueries")

            assertFalse("blocked.test leaked to upstream: $upstreamQueries", upstreamQueries.any { it.contains("blocked.test") })
            assertFalse("wild.test leaked to upstream: $upstreamQueries", upstreamQueries.any { it.contains("wild.test") })
            assertFalse("gamble leaked to upstream: $upstreamQueries", upstreamQueries.any { it.contains("gamble") })
            assertTrue("expected allowed.test at mock upstream: $upstreamQueries", upstreamQueries.contains("allowed.test"))
            assertTrue("expected >=4 blocked local replies, got ${snap.blockedDns}", snap.blockedDns >= 4)
            assertTrue("expected >=2 forwarded DNS replies, got ${snap.forwardedDns}", snap.forwardedDns >= 2)
            assertTrue("expected >=1 DoT drop, got ${snap.droppedDot}", snap.droppedDot >= 1)
            assertTrue("expected >=1 DoH drop, got ${snap.droppedDoh}", snap.droppedDoh >= 1)
            assertTrue("expected >=1 TCP/53 drop, got ${snap.droppedTcpDns}", snap.droppedTcpDns >= 1)
            assertTrue("expected >=3 direct IPv4 DNS drops, got ${snap.droppedDirectDnsIpv4}", snap.droppedDirectDnsIpv4 >= 3)
            assertTrue("expected >=1 direct IPv6 DNS drop, got ${snap.droppedDirectDnsIpv6}", snap.droppedDirectDnsIpv6 >= 1)
        } finally {
            context.startService(
                Intent(context, BastionVpnService::class.java).apply { action = BastionVpnService.ACTION_STOP },
            )
            val stopDeadline = System.currentTimeMillis() + 2000L
            while (BastionVpnState.running.get() && System.currentTimeMillis() < stopDeadline) {
                Thread.sleep(50)
            }
            mockRunning.set(false)
            mockSocket.close()
            mockThread.join(1000)
        }
    }

    private fun awaitDnsQuery(host: String, port: Int, query: ByteArray, timeoutMs: Long = 5000L): ByteArray {
        val deadline = System.currentTimeMillis() + timeoutMs
        var lastError: Throwable? = null
        var attempts = 0
        while (System.currentTimeMillis() < deadline) {
            attempts += 1
            try {
                val reply = sendDnsQuery(host, port, query, soTimeoutMs = 250)
                if (attempts > 1) {
                    Log.i(TAG, "VPN_DNS_READY host=$host attempts=$attempts")
                }
                return reply
            } catch (e: SocketTimeoutException) {
                lastError = e
            } catch (e: IOException) {
                val cause = e.cause
                if (cause is ErrnoException && cause.errno == OsConstants.ENETUNREACH) {
                    lastError = e
                } else {
                    throw e
                }
            }
            Thread.sleep(50)
        }
        throw AssertionError("DNS endpoint $host:$port was not reachable through tun0 within ${timeoutMs}ms after $attempts attempts", lastError)
    }

    private fun sendDnsQuery(host: String, port: Int, query: ByteArray, soTimeoutMs: Int = 2000): ByteArray {
        DatagramSocket().use { socket ->
            socket.soTimeout = soTimeoutMs
            socket.send(DatagramPacket(query, query.size, InetAddress.getByName(host), port))
            val buf = ByteArray(1500)
            val resp = DatagramPacket(buf, buf.size)
            socket.receive(resp)
            return buf.copyOf(resp.length)
        }
    }

    private fun assertTimedOutUdp(host: String, port: Int, query: ByteArray) {
        try {
            DatagramSocket().use { socket ->
                socket.soTimeout = 800
                socket.send(DatagramPacket(query, query.size, InetAddress.getByName(host), port))
                val buf = ByteArray(1500)
                socket.receive(DatagramPacket(buf, buf.size))
                fail("Expected UDP bypass to $host:$port to be dropped")
            }
        } catch (_: SocketTimeoutException) {
        } catch (_: java.net.SocketException) {
        }
    }

    private fun buildDnsQuery(id: Int, domain: String, qtype: Int): ByteArray {
        val out = ByteArrayOutputStream()
        out.write((id shr 8) and 0xff)
        out.write(id and 0xff)
        out.write(byteArrayOf(0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))
        for (label in domain.split('.')) {
            out.write(label.length)
            out.write(label.toByteArray(Charsets.US_ASCII))
        }
        out.write(0x00)
        out.write((qtype shr 8) and 0xff)
        out.write(qtype and 0xff)
        out.write(0x00)
        out.write(0x01)
        return out.toByteArray()
    }

    private fun parseDnsQuestionName(msg: ByteArray): String {
        val labels = mutableListOf<String>()
        var idx = 12
        while (idx < msg.size) {
            val len = msg[idx].toInt() and 0xff
            if (len == 0) break
            labels.add(String(msg, idx + 1, len, Charsets.US_ASCII))
            idx += 1 + len
        }
        return labels.joinToString(".")
    }

    private fun buildMockAReply(query: ByteArray, ipv4: ByteArray): ByteArray {
        val qEnd = findQuestionEnd(query)
        val out = ByteArrayOutputStream()
        out.write(query[0].toInt() and 0xff)
        out.write(query[1].toInt() and 0xff)
        out.write(byteArrayOf(0x81.toByte(), 0x80.toByte(), 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00))
        out.write(query, 12, qEnd - 12)
        out.write(byteArrayOf(0xc0.toByte(), 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x04))
        out.write(ipv4)
        return out.toByteArray()
    }

    private fun findQuestionEnd(msg: ByteArray): Int {
        var idx = 12
        while (idx < msg.size && msg[idx].toInt() != 0) {
            idx += 1 + (msg[idx].toInt() and 0xff)
        }
        return idx + 5
    }

    private fun parseFirstARecord(msg: ByteArray): String {
        val qEnd = findQuestionEnd(msg)
        val anCount = ((msg[6].toInt() and 0xff) shl 8) or (msg[7].toInt() and 0xff)
        assertTrue("expected answer record", anCount >= 1)
        val rdOffset = skipName(msg, qEnd) + 8
        val rdLen = ByteBuffer.wrap(msg, rdOffset, 2).short.toInt() and 0xffff
        assertEquals(4, rdLen)
        return "${msg[rdOffset + 2].toInt() and 0xff}.${msg[rdOffset + 3].toInt() and 0xff}." +
            "${msg[rdOffset + 4].toInt() and 0xff}.${msg[rdOffset + 5].toInt() and 0xff}"
    }

    private fun parseFirstAaaaRecord(msg: ByteArray): String {
        val qEnd = findQuestionEnd(msg)
        val anCount = ((msg[6].toInt() and 0xff) shl 8) or (msg[7].toInt() and 0xff)
        assertTrue("expected AAAA answer record", anCount >= 1)
        val rdOffset = skipName(msg, qEnd) + 8
        val rdLen = ByteBuffer.wrap(msg, rdOffset, 2).short.toInt() and 0xffff
        assertEquals(16, rdLen)
        val bytes = msg.copyOfRange(rdOffset + 2, rdOffset + 18)
        return if (bytes.all { it.toInt() == 0 }) "::" else InetAddress.getByAddress(bytes).hostAddress ?: ""
    }

    private fun skipName(msg: ByteArray, start: Int): Int {
        var idx = start
        while (idx < msg.size) {
            val len = msg[idx].toInt() and 0xff
            if (len == 0) return idx + 1
            if ((len and 0xc0) == 0xc0) return idx + 2
            idx += 1 + len
        }
        return idx
    }
}
