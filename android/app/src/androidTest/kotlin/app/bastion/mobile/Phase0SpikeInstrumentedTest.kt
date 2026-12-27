package app.bastion.mobile

import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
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
        val beforeStart = 1797238500L // 2026-12-14T08:55:00Z (Monday)
        val exactStart = 1797238800L // 2026-12-14T09:00:00Z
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
        val springBefore = 1772952900L // 2026-03-08T06:55:00Z = 01:55 EST in America/New_York
        val springExpected = 1772953200L // 2026-03-08T07:00:00Z = 03:00 EDT in America/New_York

        val deviceTzId = TimeZone.getDefault().id
        val sysProbe = try {
            probeTimezone(springExpected, null)
        } catch (t: Throwable) {
            Log.w(TAG, "JIFF_SYSTEM_PROBE_ERROR=${t::class.java.simpleName}: ${t.message}")
            null
        }
        val fallbackProbe = probeTimezone(springExpected, deviceTzId)
        Log.i(
            TAG,
            "JIFF_TZ_SYSTEM deviceTz=$deviceTzId sysOk=${sysProbe != null} " +
                "sysIana=${sysProbe?.systemIanaName} sysUnknown=${sysProbe?.systemIsUnknown} " +
                "sysOffset=${sysProbe?.offsetSecs} sysLocal=${sysProbe?.localIso}",
        )
        Log.i(
            TAG,
            "JIFF_TZ_FALLBACK resolved=${fallbackProbe.resolvedIanaName} usedFallback=${fallbackProbe.usedFallback} " +
                "offset=${fallbackProbe.offsetSecs} local=${fallbackProbe.localIso}",
        )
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
        val firstStart = 1793511000L // 2026-11-01T05:30:00Z = 01:30 EDT
        val secondStart = 1793514600L // 2026-11-01T06:30:00Z = 01:30 EST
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
        val verifyBadTimes = mutableListOf<Long>()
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
            val t3 = System.nanoTime()

            val hMs = (t1 - t0) / 1_000_000L
            val vOkMs = (t2 - t1) / 1_000_000L
            val vBadMs = (t3 - t2) / 1_000_000L
            hashTimes.add(hMs)
            verifyOkTimes.add(vOkMs)
            verifyBadTimes.add(vBadMs)
            Log.i(TAG, "ARGON2_ITER=$idx hashMs=$hMs verifyOkMs=$vOkMs verifyBadMs=$vBadMs")
        }

        val sortedHash = hashTimes.sorted()
        val sortedVerify = verifyOkTimes.sorted()
        val medianHash = sortedHash[sortedHash.size / 2]
        val maxHash = sortedHash.last()
        val medianVerify = sortedVerify[sortedVerify.size / 2]
        Log.i(
            TAG,
            "ARGON2_SUMMARY medianHashMs=$medianHash maxHashMs=$maxHash " +
                "medianVerifyMs=$medianVerify maxVerifyMs=${verifyOkTimes.max()}",
        )
        assertTrue("Expected median Argon2id hash < 1500ms, got ${medianHash}ms", medianHash < 1500L)
    }

    @Test
    fun vpnServiceDnsTunBlocksDomainWithoutIpv6OrUdpLeaks() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        assertNull(
            "VPN consent must be granted before test (e.g. adb shell appops set app.bastion.mobile ACTIVATE_VPN allow)",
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
                    val qname = parseDnsQuestionName(query)
                    upstreamQueries.add(qname)
                    val reply = buildMockAReply(query, byteArrayOf(203.toByte(), 0, 113, 42))
                    mockSocket.send(DatagramPacket(reply, reply.size, pkt.address, pkt.port))
                } catch (_: SocketTimeoutException) {
                } catch (_: Throwable) {
                    if (mockRunning.get()) break
                }
            }
        }.apply { start() }

        try {
            val startIntent = Intent(context, BastionSpikeVpnService::class.java).apply {
                action = BastionSpikeVpnService.ACTION_START
                putStringArrayListExtra(BastionSpikeVpnService.EXTRA_BLOCKED_RULES, arrayListOf("blocked.test"))
                putExtra(BastionSpikeVpnService.EXTRA_UPSTREAM_HOST, "127.0.0.1")
                putExtra(BastionSpikeVpnService.EXTRA_UPSTREAM_PORT, mockPort)
            }
            context.startForegroundService(startIntent)

            val deadline = System.currentTimeMillis() + 5000L
            while (!SpikeVpnState.running.get() && System.currentTimeMillis() < deadline) {
                Thread.sleep(50)
            }
            assertTrue("VPN failed to start: ${SpikeVpnState.lastError.get()}", SpikeVpnState.running.get())

            // Wait for ConnectivityService/netd to finish installing the VPN network and routes.
            val cm = context.getSystemService(ConnectivityManager::class.java)
            var vpnNetworkReady = false
            val netDeadline = System.currentTimeMillis() + 5000L
            while (System.currentTimeMillis() < netDeadline) {
                val active = cm.activeNetwork
                val caps = active?.let { cm.getNetworkCapabilities(it) }
                val lp = active?.let { cm.getLinkProperties(it) }
                val hasVpn = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
                val hasDns = lp?.dnsServers?.any { it.hostAddress == BastionSpikeVpnService.VPN_DNS_IPV4 } == true
                if (hasVpn && hasDns) {
                    Log.i(TAG, "VPN_NET_READY iface=${lp?.interfaceName} dns=${lp?.dnsServers} routes=${lp?.routes}")
                    vpnNetworkReady = true
                    break
                }
                Thread.sleep(50)
            }
            assertTrue("ConnectivityManager did not activate VPN network in time", vpnNetworkReady)

            // 1. Blocked IPv4 A query to VPN DNS -> 0.0.0.0 locally, never hits upstream.
            val blockedReplyV4 = sendDnsQuery(BastionSpikeVpnService.VPN_DNS_IPV4, 53, buildDnsQuery(0x1111, "www.blocked.test", 1))
            Log.i(TAG, "BLOCKED_V4_HEX=${blockedReplyV4.joinToString("") { "%02x".format(it) }} snap=${SpikeVpnState.snapshot()}")
            assertEquals("0.0.0.0", parseFirstARecord(blockedReplyV4))

            // 2. Blocked IPv6 AAAA query to VPN DNS -> :: locally, never hits upstream.
            val blockedReplyV6 = sendDnsQuery(BastionSpikeVpnService.VPN_DNS_IPV6, 53, buildDnsQuery(0x2222, "blocked.test", 28))
            Log.i(TAG, "BLOCKED_V6_HEX=${blockedReplyV6.joinToString("") { "%02x".format(it) }} snap=${SpikeVpnState.snapshot()}")
            assertEquals("::", parseFirstAaaaRecord(blockedReplyV6))

            // 3. Allowed IPv4 A query to VPN DNS -> forwarded to local mock upstream returning 203.0.113.42.
            val allowedReplyV4 = sendDnsQuery(BastionSpikeVpnService.VPN_DNS_IPV4, 53, buildDnsQuery(0x3333, "allowed.test", 1))
            Log.i(TAG, "ALLOWED_V4_HEX=${allowedReplyV4.joinToString("") { "%02x".format(it) }} snap=${SpikeVpnState.snapshot()}")
            assertEquals("203.0.113.42", parseFirstARecord(allowedReplyV4))

            // 3b. Allowed A query sent over IPv6 to VPN IPv6 DNS -> forwarded and returned with valid IPv6 UDP checksum.
            val allowedReplyV6 = sendDnsQuery(BastionSpikeVpnService.VPN_DNS_IPV6, 53, buildDnsQuery(0x3334, "allowed.test", 1))
            assertEquals("203.0.113.42", parseFirstARecord(allowedReplyV6))

            // 4. Direct UDP/53 bypass to 8.8.8.8 (known DoH/DNS IP routed to TUN) must drop with no reply.
            assertTimedOutUdp("8.8.8.8", 53, buildDnsQuery(0x4444, "allowed.test", 1))

            // 5. Direct IPv6 UDP/53 bypass to 2001:4860:4860::8888 must drop with no reply.
            assertTimedOutUdp("2001:4860:4860::8888", 53, buildDnsQuery(0x5555, "allowed.test", 1))

            // 6. Direct DoT TCP/853 to 1.1.1.1 must fail/drop.
            try {
                Socket().use { s ->
                    s.connect(InetSocketAddress("1.1.1.1", 853), 800)
                    fail("Expected TCP/853 DoT connection to be dropped by TUN")
                }
            } catch (_: IOException) {
            }

            // 7. Direct IPv6 DoH TCP/443 to 2606:4700:4700::1111 must fail/drop.
            try {
                Socket().use { s ->
                    s.connect(InetSocketAddress("2606:4700:4700::1111", 443), 800)
                    fail("Expected IPv6 DoH TCP/443 connection to be dropped by TUN")
                }
            } catch (_: IOException) {
            }

            // 8. Unlisted IPv6 UDP traffic must be captured by ::/0 and dropped rather than leaked.
            assertTimedOutUdp("2001:db8::1", 12345, byteArrayOf(1, 2, 3, 4))

            Thread.sleep(200)
            val snap = SpikeVpnState.snapshot()
            Log.i(TAG, "VPN_TUN_SNAPSHOT=$snap upstreamQueries=$upstreamQueries")

            assertFalse("blocked.test leaked to upstream: $upstreamQueries", upstreamQueries.any { it.contains("blocked.test") })
            assertTrue("expected allowed.test at mock upstream: $upstreamQueries", upstreamQueries.contains("allowed.test"))
            assertTrue("expected >=2 blocked local replies, got ${snap.blockedCount}", snap.blockedCount >= 2)
            assertTrue("expected >=2 forwarded DNS replies (IPv4 + IPv6), got ${snap.forwardedCount}", snap.forwardedCount >= 2)
            assertTrue("expected >=1 DoT drop, got ${snap.droppedDotCount}", snap.droppedDotCount >= 1)
            assertTrue("expected >=1 DoH drop, got ${snap.droppedDohCount}", snap.droppedDohCount >= 1)
            assertTrue("expected >=1 direct IPv4 DNS drop, got ${snap.droppedDirectDnsIpv4Count}", snap.droppedDirectDnsIpv4Count >= 1)
            assertTrue("expected >=1 direct IPv6 DNS drop, got ${snap.droppedDirectDnsIpv6Count}", snap.droppedDirectDnsIpv6Count >= 1)
            assertTrue("expected >=1 unhandled IPv6 drop, got ${snap.droppedIpv6Count}", snap.droppedIpv6Count >= 1)
        } finally {
            context.startService(
                Intent(context, BastionSpikeVpnService::class.java).apply {
                    action = BastionSpikeVpnService.ACTION_STOP
                },
            )
            mockRunning.set(false)
            mockSocket.close()
            mockThread.join(1000)
        }
    }

    private fun sendDnsQuery(host: String, port: Int, query: ByteArray): ByteArray {
        DatagramSocket().use { socket ->
            socket.soTimeout = 2000
            val addr = InetAddress.getByName(host)
            socket.send(DatagramPacket(query, query.size, addr, port))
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
                fail("Expected UDP/53 bypass to $host:$port to be dropped")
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
        assertTrue("expected answer record (len=${msg.size}, anCount=$anCount, rcode=${msg[3].toInt() and 0x0f})", anCount >= 1)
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
