package app.bastion.mobile.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnDisclosureTest {
    @Test
    fun requestShowsDisclosureWithoutInvokingPrepare() {
        var prepareCalls = 0
        val states = mutableListOf<VpnDisclosureState>()
        val gate = VpnDisclosureGate(
            isOtherVpnActive = { false },
            prepareAndStartVpn = { prepareCalls += 1 },
            onStateChanged = { states.add(it) },
        )

        assertTrue(gate.request(fromExplicitAction = true))
        assertEquals(VpnDisclosureState(visible = true, otherVpnActive = false), gate.state)
        assertEquals(0, prepareCalls)
        assertEquals(listOf(VpnDisclosureState(visible = true, otherVpnActive = false)), states)
    }

    @Test
    fun quickSettingsRequestShowsDisclosureWhenNoOtherVpnIsActive() {
        var prepareCalls = 0
        val gate = VpnDisclosureGate(
            isOtherVpnActive = { false },
            prepareAndStartVpn = { prepareCalls += 1 },
        )

        assertTrue(gate.request(fromExplicitAction = false))
        assertTrue(gate.state.visible)
        assertFalse(gate.state.otherVpnActive)
        assertEquals(0, prepareCalls)
    }

    @Test
    fun quickSettingsRequestSkipsDisclosureAndPrepareWhenOtherVpnIsActive() {
        var prepareCalls = 0
        val gate = VpnDisclosureGate(
            isOtherVpnActive = { true },
            prepareAndStartVpn = { prepareCalls += 1 },
        )

        assertFalse(gate.request(fromExplicitAction = false))
        assertFalse(gate.state.visible)
        assertFalse(gate.state.otherVpnActive)
        assertEquals(0, prepareCalls)
    }

    @Test
    fun explicitRequestShowsOtherVpnWarningWithoutInvokingPrepare() {
        var prepareCalls = 0
        val gate = VpnDisclosureGate(
            isOtherVpnActive = { true },
            prepareAndStartVpn = { prepareCalls += 1 },
        )

        assertTrue(gate.request(fromExplicitAction = true))
        assertEquals(VpnDisclosureState(visible = true, otherVpnActive = true), gate.state)
        assertEquals(0, prepareCalls)
    }

    @Test
    fun declineHidesDisclosureAndNeverInvokesPrepare() {
        var prepareCalls = 0
        val gate = VpnDisclosureGate(
            isOtherVpnActive = { false },
            prepareAndStartVpn = { prepareCalls += 1 },
        )

        gate.request(fromExplicitAction = true)
        gate.decline()

        assertEquals(VpnDisclosureState(visible = false, otherVpnActive = false), gate.state)
        assertEquals(0, prepareCalls)
    }

    @Test
    fun acceptRunsPrepareExactlyOnceAfterHidingDisclosure() {
        val events = mutableListOf<String>()
        val gate = VpnDisclosureGate(
            isOtherVpnActive = { false },
            prepareAndStartVpn = { events.add("prepare") },
            onStateChanged = { if (!it.visible) events.add("hidden") else events.add("shown") },
        )

        // Calling accept when no disclosure is visible must be a no-op.
        gate.accept()
        assertTrue(events.isEmpty())

        gate.request(fromExplicitAction = true)
        gate.accept()
        gate.accept()

        assertEquals(listOf("shown", "hidden", "prepare"), events)
        assertFalse(gate.state.visible)
    }

    @Test
    fun restorePreservesPendingDisclosureAcrossRecreationWithoutInvokingPrepare() {
        var prepareCalls = 0
        val gate = VpnDisclosureGate(
            isOtherVpnActive = { false },
            prepareAndStartVpn = { prepareCalls += 1 },
        )

        gate.restore(visible = true, otherVpnActive = true)
        assertEquals(VpnDisclosureState(visible = true, otherVpnActive = true), gate.state)
        assertEquals(0, prepareCalls)

        gate.decline()
        assertEquals(0, prepareCalls)

        gate.restore(visible = true, otherVpnActive = false)
        gate.accept()
        assertEquals(1, prepareCalls)
    }

    @Test
    fun disclosureCopyCoversRequiredPlayVpnFacts() {
        val combined = buildString {
            appendLine(VpnDisclosureCopy.TITLE)
            appendLine(VpnDisclosureCopy.SUMMARY)
            VpnDisclosureCopy.BULLETS.forEach { appendLine(it) }
            appendLine(VpnDisclosureCopy.HOW_FILTERING_HEADING)
            VpnDisclosureCopy.HOW_FILTERING_POINTS.forEach {
                appendLine(it.heading)
                appendLine(it.detail)
            }
            appendLine(VpnDisclosureCopy.NEXT_STEP)
        }
        assertEquals("Block websites on this phone", VpnDisclosureCopy.TITLE)
        assertTrue(combined.contains("VpnService"))
        assertTrue(combined.contains("on this phone", ignoreCase = true))
        assertTrue(combined.contains("Your traffic does not go to Bastion or any server"))
        assertTrue(combined.contains("DNS queries", ignoreCase = true))
        assertTrue(combined.contains("DoT/DoQ"))
        assertTrue(combined.contains("DoH"))
        assertTrue(combined.contains("port 443"))
        assertTrue(combined.contains("port-53") || combined.contains("port 53"))
        assertTrue(combined.contains("Nothing is recorded, saved, or uploaded"))
        assertTrue(combined.contains("does not record, save, upload, sell, or share", ignoreCase = true))
        assertTrue(combined.contains("Quick Settings tile", ignoreCase = true))
        assertTrue(VpnDisclosureCopy.OTHER_VPN_WARNING.contains("Another VPN is on"))
        assertEquals("Agree and continue", VpnDisclosureCopy.CONFIRM_LABEL)
        assertEquals("Not now", VpnDisclosureCopy.DECLINE_LABEL)
    }
}
