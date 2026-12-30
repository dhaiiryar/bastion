package app.bastion.mobile.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SyncSupportTest {
    @Test
    fun validatesManualLanEndpointsAndRejectsCloudUrls() {
        assertTrue(SyncSupport.validateEndpoint("192.168.1.42:45821").isSuccess)
        assertTrue(SyncSupport.validateEndpoint("[::1]:45821").isSuccess)
        assertEquals("127.0.0.1:45821", SyncSupport.validateEndpoint(" 127.0.0.1:45821 ").getOrNull())

        assertTrue(SyncSupport.validateEndpoint("").isFailure)
        assertTrue(SyncSupport.validateEndpoint("https://relay.example.com:443").isFailure)
        assertTrue(SyncSupport.validateEndpoint("192.168.1.42").isFailure)
        assertTrue(SyncSupport.validateEndpoint("192.168.1.42:0").isFailure)
        assertTrue(SyncSupport.validateEndpoint("192.168.1.42:70000").isFailure)
        assertTrue(SyncSupport.validateEndpoint("[::1]").isFailure)
    }

    @Test
    fun recognizesPairingUriAndJsonAndFormatsSummaries() {
        assertTrue(SyncSupport.looksLikePairingPayload("bastion-sync://v1?id=123&name=Laptop&psk=abc"))
        assertTrue(SyncSupport.looksLikePairingPayload("{\"version\":1,\"device_id\":\"123\"}"))
        assertFalse(SyncSupport.looksLikePairingPayload("https://example.com"))
        assertFalse(SyncSupport.looksLikePairingPayload(""))

        assertEquals(
            "Synced with Work Laptop (code 482913): 1 created, 2 updated, 1 lock kept.",
            SyncSupport.formatSyncSummary("Work Laptop", "482913", 1, 2, 1),
        )
        assertEquals(
            "Synced with Work Laptop (code 482913): already up to date.",
            SyncSupport.formatSyncSummary("Work Laptop", "482913", 0, 0, 0),
        )
    }
}
