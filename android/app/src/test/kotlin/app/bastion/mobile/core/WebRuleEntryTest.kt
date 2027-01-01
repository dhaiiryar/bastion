package app.bastion.mobile.core

import org.junit.Assert.assertEquals
import org.junit.Test

class WebRuleEntryTest {
    @Test
    fun splitsCombinedSiteListsLikeDesktopEditor() {
        assertEquals(
            listOf("youtube.com/shorts", "*.x.com", "reddit.com"),
            splitWebRuleEntries("youtube.com/shorts, *.x.com, reddit.com"),
        )
        assertEquals(
            listOf("instagram.com", "youtube.com", "x.com"),
            splitWebRuleEntries("instagram.com\nyoutube.com; x.com"),
        )
        assertEquals(
            listOf("keyword:social media", "reddit.com"),
            splitWebRuleEntries("keyword:social media, reddit.com"),
        )
        assertEquals(emptyList<String>(), splitWebRuleEntries("  , \n ; "))
    }
}
