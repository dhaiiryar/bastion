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
import app.bastion.mobile.core.CoreBlockSettings
import app.bastion.mobile.core.CoreLock
import app.bastion.mobile.core.CoreSchedule
import app.bastion.mobile.core.CoreTimeSlot
import app.bastion.mobile.data.AppPreferencesEntity
import app.bastion.mobile.data.BastionDatabase
import app.bastion.mobile.data.BlockRepository
import app.bastion.mobile.data.MutationResult
import app.bastion.mobile.service.BastionVpnService
import app.bastion.mobile.service.BastionVpnState
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.bastion_mobile_ffi.FfiProof
import java.io.File
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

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

    @Test
    fun roomPersistenceSurvivesReopenAndEnforcesAllLockTypes() = runBlocking {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val dbFile = File(context.cacheDir, "bastion_mvp_test.db")
        dbFile.delete()
        File(dbFile.path + "-wal").delete()
        File(dbFile.path + "-shm").delete()

        val clock = MutableClock(wall = 1_797_240_000L, elapsed = 100L, boot = 42)
        val guard1 = ClockGuard(clock, null)
        val db1 = Room.databaseBuilder(context, BastionDatabase::class.java, dbFile.path).build()
        val repo1 = BlockRepository(context, db1, guard1)

        // Persist theme preferences and a password-locked block.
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
                ),
                pwLock,
            ),
        )
        repo1.recordForegroundUsage("com.example.social", 45L)
        assertTrue(repo1.tryClaimReminderFire("b1", 1_797_241_000L))
        assertFalse(repo1.tryClaimReminderFire("b1", 1_797_241_000L))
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
        val repo2 = BlockRepository(context, db2, guard2)
        val prefs = repo2.getPreferences()
        assertEquals("basalt_brass", prefs.themeId)
        assertEquals(12, prefs.reminderLeadMinutes)

        val bundle = repo2.loadRuntimeBundle()
        assertEquals(1, bundle.managedBlocks.size)
        val saved = bundle.managedBlocks.first()
        assertTrue(saved.lockedNow)
        assertTrue(repo2.testDomain("www.reddit.com").blocked)
        assertTrue(repo2.testApp("com.example.social").blocked)

        // Wrong password and no proof reject deletion; valid password succeeds.
        assertTrue(repo2.deleteBlock(saved.id, FfiProof.None) is MutationResult.Rejected)
        assertTrue(repo2.deleteBlock(saved.id, FfiProof.Password("wrong")) is MutationResult.Rejected)
        assertEquals(MutationResult.Success, repo2.deleteBlock(saved.id, FfiProof.Password("secret-pass")))

        // Timer lock rejects weakening until time advances.
        assertEquals(
            MutationResult.Success,
            repo2.createBlock(CoreBlockSettings(name = "Timer", webRules = listOf("news.com")), repo2.buildTimerLock(600L)),
        )
        val timerBlock = repo2.loadRuntimeBundle().managedBlocks.first()
        assertTrue(repo2.deleteBlock(timerBlock.id, FfiProof.None) is MutationResult.Rejected)
        clock.wall += 601L
        clock.elapsed += 601L
        assertEquals(MutationResult.Success, repo2.deleteBlock(timerBlock.id, FfiProof.None))

        // Restart lock tied to BOOT_COUNT unlocks only after boot count advances.
        assertEquals(
            MutationResult.Success,
            repo2.createBlock(CoreBlockSettings(name = "Restart", webRules = listOf("x.com")), repo2.buildRestartLock()),
        )
        val restartBlock = repo2.loadRuntimeBundle().managedBlocks.first()
        assertTrue(repo2.deleteBlock(restartBlock.id, FfiProof.None) is MutationResult.Rejected)
        clock.boot = 43
        val guard3 = ClockGuard(clock, null)
        val repo3 = BlockRepository(context, db2, guard3)
        assertEquals(MutationResult.Success, repo3.deleteBlock(restartBlock.id, FfiProof.None))

        db2.close()
        dbFile.delete()
        Log.i(TAG, "ROOM_AND_LOCKS_PASS")
    }

    @Test
    fun ordinaryNonDnsIpv4AndIpv6TrafficPassesThroughFullRouteVpn() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        assertNull("VPN consent must be granted before test", VpnService.prepare(context))

        val overrideBlocksJson =
            """[{"id":"00000000-0000-0000-0000-000000000002","settings":{"name":"Web","mode":"blocklist","web_rules":["blocked.test"],"app_rules":[],"enabled":true,"schedule":{"kind":"always"},"schedule_lock":false},"lock":{"kind":"none"}}]"""

        // Local host echo test targets injected via instrumentation arguments when present!
        val args = InstrumentationRegistry.getArguments()
        val echoIpv4 = args.getString("echo_ipv4")
        val echoIpv6 = args.getString("echo_ipv6")
        val echoPort = args.getString("echo_port")?.toIntOrNull()

        try {
            // bypassLan=false ensures even private emulator host addresses (e.g. 10.0.2.2) traverse TUN.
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

            if (echoIpv4 != null && echoPort != null) {
                Socket().use { s ->
                    s.soTimeout = 3000
                    s.connect(InetSocketAddress(echoIpv4, echoPort), 3000)
                    s.getOutputStream().write("bastion-v4-tcp".toByteArray())
                    val buf = ByteArray(64)
                    val n = s.getInputStream().read(buf)
                    assertEquals("bastion-v4-tcp", String(buf, 0, n))
                }
                DatagramSocket().use { d ->
                    d.soTimeout = 3000
                    val msg = "bastion-v4-udp".toByteArray()
                    d.send(DatagramPacket(msg, msg.size, InetAddress.getByName(echoIpv4), echoPort))
                    val rbuf = ByteArray(64)
                    val rp = DatagramPacket(rbuf, rbuf.size)
                    d.receive(rp)
                    assertEquals("bastion-v4-udp", String(rbuf, 0, rp.length))
                }
            }

            if (echoIpv6 != null && echoPort != null) {
                Socket().use { s ->
                    s.soTimeout = 3000
                    s.connect(InetSocketAddress(InetAddress.getByName(echoIpv6), echoPort), 3000)
                    s.getOutputStream().write("bastion-v6-tcp".toByteArray())
                    val buf = ByteArray(64)
                    val n = s.getInputStream().read(buf)
                    assertEquals("bastion-v6-tcp", String(buf, 0, n))
                }
                DatagramSocket().use { d ->
                    d.soTimeout = 3000
                    val msg = "bastion-v6-udp".toByteArray()
                    d.send(DatagramPacket(msg, msg.size, InetAddress.getByName(echoIpv6), echoPort))
                    val rbuf = ByteArray(64)
                    val rp = DatagramPacket(rbuf, rbuf.size)
                    d.receive(rp)
                    assertEquals("bastion-v6-udp", String(rbuf, 0, rp.length))
                }
            }

            Thread.sleep(200)
            val snap = BastionVpnState.snapshot()
            Log.i(TAG, "ORDINARY_RELAY_SNAPSHOT=$snap echoIpv4=$echoIpv4 echoIpv6=$echoIpv6")
            if (echoIpv4 != null || echoIpv6 != null) {
                assertTrue("Expected TCP relay sessions opened >= 1, got ${snap.tcpSessionsOpened}", snap.tcpSessionsOpened >= 1)
                assertTrue("Expected UDP relay sessions opened >= 1, got ${snap.udpSessionsOpened}", snap.udpSessionsOpened >= 1)
            }
        } finally {
            context.startService(
                Intent(context, BastionVpnService::class.java).apply { action = BastionVpnService.ACTION_STOP },
            )
        }
    }
}
