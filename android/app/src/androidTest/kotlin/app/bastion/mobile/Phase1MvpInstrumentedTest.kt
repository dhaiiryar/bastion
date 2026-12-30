package app.bastion.mobile

import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.util.Log
import androidx.room.Room
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import app.bastion.mobile.core.ClockGuard
import app.bastion.mobile.core.ClockSource
import app.bastion.mobile.core.CoreAllowance
import app.bastion.mobile.core.CoreBlockSettings
import app.bastion.mobile.core.CoreRefillPeriod
import app.bastion.mobile.core.CoreSchedule
import app.bastion.mobile.core.CoreTimeSlot
import app.bastion.mobile.core.ScheduledReminder
import app.bastion.mobile.data.BastionDatabase
import app.bastion.mobile.data.BlockRepository
import app.bastion.mobile.data.MutationResult
import app.bastion.mobile.service.BastionVpnService
import app.bastion.mobile.service.BastionVpnState
import app.bastion.mobile.service.VpnRuntimeSnapshot
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.bastion_mobile_ffi.FfiProof
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException

@RunWith(AndroidJUnit4::class)
class Phase1MvpInstrumentedTest {
    companion object {
        private const val TAG = "BastionPhase1Mvp"
    }

    private class MutableClock(
        var wall: Long,
        var elapsed: Long,
        var boot: Int = 10,
    ) : ClockSource {
        override fun wallNowSecs(): Long = wall
        override fun elapsedRealtimeSecs(): Long = elapsed
        override fun bootCount(): Int = boot
    }

    // The trailing Log.i call returns Int, so the inferred return type would be int;
    // JUnit requires @Test methods to return void, so keep the explicit : Unit.
    @Test
    fun roomPersistenceSurvivesReopenAndEnforcesAllLockTypes(): Unit = runBlocking<Unit> {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val dbFile = File(context.cacheDir, "bastion_mvp_test.db")
        dbFile.delete()
        File(dbFile.path + "-wal").delete()
        File(dbFile.path + "-shm").delete()

        // 2026-12-14T10:00:00Z is Monday 10:00 UTC.
        val mondayTenUtc = 1_797_242_400L
        val clock = MutableClock(wall = mondayTenUtc, elapsed = 100L, boot = 42)
        val guard1 = ClockGuard(clock, null)
        // Capture scheduled reminders instead of arming past RTC_WAKEUP alarms on AlarmManager.
        val scheduledReminders = mutableListOf<ScheduledReminder?>()
        val fakeScheduler: (ScheduledReminder?) -> Boolean = { reminder ->
            scheduledReminders.add(reminder)
            false
        }
        val db1 = Room.databaseBuilder(context, BastionDatabase::class.java, dbFile.path).build()
        val repo1 = BlockRepository(context, db1, guard1, reminderScheduler = fakeScheduler)

        // Persist theme preferences, password-locked block with allowance, and fired warning/reminder.
        repo1.updatePreferences { it.copy(themeId = "basalt_brass", reminderLeadMinutes = 12) }
        val pwLock = repo1.buildPasswordLock("secret-pass")
        assertEquals(
            MutationResult.Success,
            repo1.createBlock(
                CoreBlockSettings(
                    name = "Social",
                    mode = "blocklist",
                    webRules = listOf("reddit.com", "*.youtube.com"),
                    appRules = listOf("android:com.example.social"),
                    enabled = true,
                    schedule = CoreSchedule("weekly", listOf(CoreTimeSlot("mon", 0, 1440))),
                    scheduleLock = false,
                    allowance = CoreAllowance(dailyLimitSecs = 600L, refillPeriod = CoreRefillPeriod("daily")),
                ),
                pwLock,
            ),
        )
        repo1.recordForegroundUsage("com.example.social", 350L)
        val preWarnBundle = repo1.loadRuntimeBundle()
        val socialPreWarn = preWarnBundle.managedBlocks.first()
        val prefs1 = repo1.getPreferences()
        assertEquals(listOf(300L), repo1.claimDueAllowanceWarnings(socialPreWarn, prefs1))
        assertTrue(repo1.tryClaimReminderFire("b1", mondayTenUtc + 1000L))
        assertFalse(repo1.tryClaimReminderFire("b1", mondayTenUtc + 1000L))
        assertTrue(scheduledReminders.any { it != null && it.blockName == "Social" && it.leadMinutes == 12 })
        db1.close()

        // Reopen database fresh and verify all rows survived offline.
        val db2 = Room.databaseBuilder(context, BastionDatabase::class.java, dbFile.path).build()
        val persistedAnchor = db2.clockAnchorDao().get()!!
        val guard2 = ClockGuard(
            clock,
            app.bastion.mobile.core.PersistedClockAnchor(
                persistedAnchor.bootCount,
                persistedAnchor.wallAnchorSecs,
                persistedAnchor.elapsedAnchorSecs,
                persistedAnchor.highWaterWallSecs,
            ),
        )
        val repo2 = BlockRepository(context, db2, guard2, reminderScheduler = fakeScheduler)
        val prefs = repo2.getPreferences()
        assertEquals("basalt_brass", prefs.themeId)
        assertEquals(12, prefs.reminderLeadMinutes)

        val bundle = repo2.loadRuntimeBundle()
        assertEquals(1, bundle.managedBlocks.size)
        val saved = bundle.managedBlocks.first()
        assertTrue(saved.lockedNow)
        // Allowance warning dedupe survived database reopen.
        assertEquals(emptyList<Long>(), repo2.claimDueAllowanceWarnings(saved, prefs))
        // Usage record survived reopen, keeping allowance unexhausted until budget hits 600s.
        assertFalse(saved.allowance!!.exhausted)
        assertFalse(repo2.testDomain("www.reddit.com").blocked)
        repo2.recordForegroundUsage("com.example.social", 250L)
        assertTrue(repo2.testDomain("www.reddit.com").blocked)
        assertTrue(repo2.testApp("com.example.social").blocked)

        // Wrong password and no proof reject deletion; valid password succeeds.
        assertTrue(repo2.deleteBlock(saved.id, FfiProof.None) is MutationResult.Rejected)
        assertTrue(repo2.deleteBlock(saved.id, FfiProof.Password("wrong")) is MutationResult.Rejected)
        assertEquals(MutationResult.Success, repo2.deleteBlock(saved.id, FfiProof.Password("secret-pass")))
        assertNull(scheduledReminders.last())

        // RandomText lock enforces exact challenge match.
        assertEquals(
            MutationResult.Success,
            repo2.createBlock(CoreBlockSettings(name = "Random", webRules = listOf("rt.test")), repo2.buildRandomTextLock(8)),
        )
        val rtBlock = repo2.loadRuntimeBundle().managedBlocks.first()
        assertTrue(repo2.deleteBlock(rtBlock.id, FfiProof.None) is MutationResult.Rejected)
        assertTrue(repo2.deleteBlock(rtBlock.id, FfiProof.RandomText("Abcd1234", "Abcd1235")) is MutationResult.Rejected)
        assertEquals(MutationResult.Success, repo2.deleteBlock(rtBlock.id, FfiProof.RandomText("Abcd1234", "Abcd1234")))

        // schedule_lock blocks weakening edits even with valid password proof while active.
        val schedPwLock = repo2.buildPasswordLock("pw-override")
        assertEquals(
            MutationResult.Success,
            repo2.createBlock(
                CoreBlockSettings(
                    name = "SchedLocked",
                    webRules = listOf("sl.test"),
                    enabled = true,
                    schedule = CoreSchedule("weekly", listOf(CoreTimeSlot("mon", 0, 1440))),
                    scheduleLock = true,
                ),
                schedPwLock,
            ),
        )
        val slBlock = repo2.loadRuntimeBundle().managedBlocks.first()
        assertTrue(repo2.deleteBlock(slBlock.id, FfiProof.Password("pw-override")) is MutationResult.Rejected)
        db2.close()

        // Timer lock + ClockGuard forward wall-clock tamper clamping.
        val db3 = Room.databaseBuilder(context, BastionDatabase::class.java, dbFile.path).build()
        val guard3 = ClockGuard(clock, null)
        val repo3 = BlockRepository(context, db3, guard3, reminderScheduler = fakeScheduler)
        assertEquals(
            MutationResult.Success,
            repo3.createBlock(CoreBlockSettings(name = "Timer", webRules = listOf("news.com")), repo3.buildTimerLock(600L)),
        )
        val timerBlock = repo3.loadRuntimeBundle().managedBlocks.first { it.name == "Timer" }
        assertTrue(repo3.deleteBlock(timerBlock.id, FfiProof.None) is MutationResult.Rejected)
        // Jump wall clock +1h without advancing monotonic elapsedRealtime: lock stays engaged!
        clock.wall += 3600L
        assertTrue(guard3.status().tamperDetected)
        assertTrue(repo3.deleteBlock(timerBlock.id, FfiProof.None) is MutationResult.Rejected)
        clock.elapsed += 601L
        assertEquals(MutationResult.Success, repo3.deleteBlock(timerBlock.id, FfiProof.None))

        // Restart lock tied to BOOT_COUNT unlocks only after boot count advances.
        assertEquals(
            MutationResult.Success,
            repo3.createBlock(CoreBlockSettings(name = "Restart", webRules = listOf("x.com")), repo3.buildRestartLock()),
        )
        val restartBlock = repo3.loadRuntimeBundle().managedBlocks.first { it.name == "Restart" }
        assertTrue(repo3.deleteBlock(restartBlock.id, FfiProof.None) is MutationResult.Rejected)
        clock.boot = 43
        val guard4 = ClockGuard(clock, null)
        val repo4 = BlockRepository(context, db3, guard4, reminderScheduler = fakeScheduler)
        assertEquals(MutationResult.Success, repo4.deleteBlock(restartBlock.id, FfiProof.None))

        db3.close()
        dbFile.delete()
        Log.i(TAG, "ROOM_AND_LOCKS_PASS")
    }

    private fun dnsQueryPacket(host: String): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(byteArrayOf(0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))
        for (label in host.split('.')) {
            out.write(label.length)
            out.write(label.toByteArray(Charsets.US_ASCII))
        }
        out.write(0)
        out.write(byteArrayOf(0x00, 0x01, 0x00, 0x01))
        return out.toByteArray()
    }

    private fun assertUdpDropped(host: String, port: Int, payload: ByteArray, timeoutMs: Int = 1200) {
        DatagramSocket().use { socket ->
            socket.soTimeout = timeoutMs
            socket.send(DatagramPacket(payload, payload.size, InetAddress.getByName(host), port))
            val buf = ByteArray(512)
            val response = DatagramPacket(buf, buf.size)
            var answered = false
            try {
                socket.receive(response)
                answered = true
            } catch (_: SocketTimeoutException) {
            } catch (_: IOException) {
                // No route or reset also yields no answer; the relay counter below proves the drop.
            }
            assertFalse("Expected dropped UDP $host:$port but received a reply", answered)
        }
    }

    private fun assertTcpBlocked(host: String, port: Int) {
        val address = InetAddress.getByName(host)
        try {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(address, port), 1500)
            }
        } catch (_: IOException) {
            return
        }
        throw AssertionError("Expected TCP $host:$port to be blocked, but connect succeeded")
    }

    private fun awaitSnapshot(description: String, predicate: (VpnRuntimeSnapshot) -> Boolean): VpnRuntimeSnapshot {
        val deadline = System.currentTimeMillis() + 4000L
        var snapshot = BastionVpnState.snapshot()
        while (System.currentTimeMillis() < deadline) {
            snapshot = BastionVpnState.snapshot()
            if (predicate(snapshot)) return snapshot
            Thread.sleep(50)
        }
        throw AssertionError("Timed out waiting for $description; snapshot=$snapshot")
    }

    // Live-routing proof: unlisted DNS resolvers, TCP/53, DoT 853, and known DoH IPs must not bypass the tunnel.
    @Test
    fun unlistedDirectDnsDotDohAreDroppedNotForwardedThroughLiveVpn() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        assertNull("VPN consent must be granted before test", VpnService.prepare(context))

        val overrideBlocksJson =
            """[{"id":"00000000-0000-0000-0000-000000000003","settings":{"name":"Web","mode":"blocklist","web_rules":["blocked.test"],"app_rules":[],"enabled":true,"schedule":{"kind":"always"},"schedule_lock":false},"lock":{"kind":"none"}}]"""

        try {
            context.startForegroundService(
                Intent(context, BastionVpnService::class.java).apply {
                    action = BastionVpnService.ACTION_START
                    putExtra(BastionVpnService.EXTRA_OVERRIDE_RULES, overrideBlocksJson)
                    putExtra(BastionVpnService.EXTRA_BYPASS_LAN, false)
                },
            )
            val deadline = System.currentTimeMillis() + 5000L
            while (!BastionVpnState.running.get() && System.currentTimeMillis() < deadline) {
                Thread.sleep(50)
            }
            assertTrue("VPN failed to start: ${BastionVpnState.lastError.get()}", BastionVpnState.running.get())

            val cm = context.getSystemService(ConnectivityManager::class.java)
            var ready = false
            val netDeadline = System.currentTimeMillis() + 5000L
            while (System.currentTimeMillis() < netDeadline) {
                val active = cm.activeNetwork
                val caps = active?.let { cm.getNetworkCapabilities(it) }
                if (caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true) {
                    ready = true
                    break
                }
                Thread.sleep(50)
            }
            assertTrue("VPN network did not activate", ready)

            val before = BastionVpnState.snapshot()

            // Positive control: the virtual DNS endpoint answers listed domains from the local sinkhole.
            // The VPN network can report connected just before the tun relay threads start, so retry
            // a lost first datagram instead of failing on a transient startup race.
            DatagramSocket().use { socket ->
                socket.soTimeout = 1500
                val query = dnsQueryPacket("blocked.test")
                val deadline = System.currentTimeMillis() + 12_000L
                val buf = ByteArray(512)
                var received = false
                while (!received && System.currentTimeMillis() < deadline) {
                    socket.send(DatagramPacket(query, query.size, InetAddress.getByName("10.111.222.1"), 53))
                    val reply = DatagramPacket(buf, buf.size)
                    try {
                        socket.receive(reply)
                        assertTrue("Expected a local sinkhole DNS reply", reply.length >= 16)
                        received = true
                    } catch (_: SocketTimeoutException) {
                    }
                }
                assertTrue("Timed out waiting for a local sinkhole DNS reply", received)
            }
            awaitSnapshot("blocked.test sinkhole reply counted") {
                it.blockedDns >= before.blockedDns + 1 && it.lastBlockedDomain == "blocked.test"
            }

            // Unlisted IPv4 and IPv6 resolvers on UDP/53 receive no response; the relay counts each drop.
            assertUdpDropped("8.8.8.8", 53, dnsQueryPacket("example.com"))
            assertUdpDropped("9.9.9.9", 53, dnsQueryPacket("example.com"))
            assertUdpDropped("2001:4860:4860::8888", 53, dnsQueryPacket("example.com"))
            awaitSnapshot("unlisted UDP/53 direct DNS drops counted") {
                it.droppedDirectDnsIpv4 >= before.droppedDirectDnsIpv4 + 2 &&
                    it.droppedDirectDnsIpv6 >= before.droppedDirectDnsIpv6 + 1
            }

            // Direct DoT (TCP/853 and UDP/853), TCP/53, and known DoH IP port 443 are dropped.
            assertTcpBlocked("8.8.8.8", 53)
            assertTcpBlocked("9.9.9.9", 853)
            assertTcpBlocked("2606:4700:4700::1111", 853)
            assertTcpBlocked("1.1.1.1", 443)
            assertUdpDropped("9.9.9.9", 853, "doq-probe".toByteArray())
            awaitSnapshot("DoT, DoH and TCP/53 drops counted") {
                it.droppedTcpDns >= before.droppedTcpDns + 1 &&
                    it.droppedDot >= before.droppedDot + 3 &&
                    it.droppedDoh >= before.droppedDoh + 1
            }

            val after = BastionVpnState.snapshot()
            Log.i(TAG, "UNLISTED_RESOLVER_SNAPSHOT_BEFORE=$before")
            Log.i(TAG, "UNLISTED_RESOLVER_SNAPSHOT_AFTER=$after")
        } finally {
            context.startService(
                Intent(context, BastionVpnService::class.java).apply { action = BastionVpnService.ACTION_STOP },
            )
        }
    }

    @Test
    fun ordinaryNonDnsIpv4AndIpv6TrafficPassesThroughFullRouteVpn() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        assertNull("VPN consent must be granted before test", VpnService.prepare(context))

        val args = InstrumentationRegistry.getArguments()
        val echoIpv4 = args.getString("echo_ipv4")
        val echoIpv6 = args.getString("echo_ipv6")
        val echoPort = args.getString("echo_port")?.toIntOrNull()
        assertNotNull("echo_ipv4 instrumentation arg is required so this relay test cannot pass vacuously", echoIpv4)
        assertNotNull("echo_ipv6 instrumentation arg is required so this relay test cannot pass vacuously", echoIpv6)
        assertNotNull("echo_port instrumentation arg is required so this relay test cannot pass vacuously", echoPort)

        val overrideBlocksJson =
            """[{"id":"00000000-0000-0000-0000-000000000002","settings":{"name":"Web","mode":"blocklist","web_rules":["blocked.test"],"app_rules":[],"enabled":true,"schedule":{"kind":"always"},"schedule_lock":false},"lock":{"kind":"none"}}]"""

        try {
            context.startForegroundService(
                Intent(context, BastionVpnService::class.java).apply {
                    action = BastionVpnService.ACTION_START
                    putExtra(BastionVpnService.EXTRA_OVERRIDE_RULES, overrideBlocksJson)
                    putExtra(BastionVpnService.EXTRA_BYPASS_LAN, false)
                },
            )

            val deadline = System.currentTimeMillis() + 5000L
            while (!BastionVpnState.running.get() && System.currentTimeMillis() < deadline) {
                Thread.sleep(50)
            }
            assertTrue("VPN failed to start: ${BastionVpnState.lastError.get()}", BastionVpnState.running.get())

            val cm = context.getSystemService(ConnectivityManager::class.java)
            var ready = false
            val netDeadline = System.currentTimeMillis() + 5000L
            while (System.currentTimeMillis() < netDeadline) {
                val active = cm.activeNetwork
                val caps = active?.let { cm.getNetworkCapabilities(it) }
                if (caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true) {
                    ready = true
                    break
                }
                Thread.sleep(50)
            }
            assertTrue("VPN network did not activate", ready)

            Socket().use { s ->
                s.soTimeout = 3000
                s.connect(InetSocketAddress(echoIpv4!!, echoPort!!), 3000)
                s.getOutputStream().write("bastion-v4-tcp".toByteArray())
                val buf = ByteArray(64)
                val n = s.getInputStream().read(buf)
                assertEquals("bastion-v4-tcp", String(buf, 0, n))
            }
            DatagramSocket().use { d ->
                d.soTimeout = 3000
                val msg = "bastion-v4-udp".toByteArray()
                d.send(DatagramPacket(msg, msg.size, InetAddress.getByName(echoIpv4), echoPort!!))
                val rbuf = ByteArray(64)
                val rp = DatagramPacket(rbuf, rbuf.size)
                d.receive(rp)
                assertEquals("bastion-v4-udp", String(rbuf, 0, rp.length))
            }

            Socket().use { s ->
                s.soTimeout = 3000
                s.connect(InetSocketAddress(InetAddress.getByName(echoIpv6), echoPort!!), 3000)
                s.getOutputStream().write("bastion-v6-tcp".toByteArray())
                val buf = ByteArray(64)
                val n = s.getInputStream().read(buf)
                assertEquals("bastion-v6-tcp", String(buf, 0, n))
            }
            DatagramSocket().use { d ->
                d.soTimeout = 3000
                val msg = "bastion-v6-udp".toByteArray()
                d.send(DatagramPacket(msg, msg.size, InetAddress.getByName(echoIpv6), echoPort!!))
                val rbuf = ByteArray(64)
                val rp = DatagramPacket(rbuf, rbuf.size)
                d.receive(rp)
                assertEquals("bastion-v6-udp", String(rbuf, 0, rp.length))
            }

            Thread.sleep(200)
            val snap = BastionVpnState.snapshot()
            Log.i(TAG, "ORDINARY_RELAY_SNAPSHOT=$snap echoIpv4=$echoIpv4 echoIpv6=$echoIpv6")
            assertTrue("Expected TCP relay sessions opened >= 2, got ${snap.tcpSessionsOpened}", snap.tcpSessionsOpened >= 2)
            assertTrue("Expected UDP relay sessions opened >= 2, got ${snap.udpSessionsOpened}", snap.udpSessionsOpened >= 2)
        } finally {
            context.startService(
                Intent(context, BastionVpnService::class.java).apply { action = BastionVpnService.ACTION_STOP },
            )
        }
    }
}
