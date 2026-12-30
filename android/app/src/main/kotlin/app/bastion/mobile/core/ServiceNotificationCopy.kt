package app.bastion.mobile.core

/** Plain wording for the ongoing Bastion service notification. */
object ServiceNotificationCopy {
    const val TITLE = "Bastion is on"

    fun statusLine(appCount: Int, websiteCount: Int): String {
        val parts = buildList {
            if (appCount > 0) add(pluralize(appCount, "app"))
            if (websiteCount > 0) add(pluralize(websiteCount, "website"))
        }
        return when (parts.size) {
            0 -> "Blocking is on"
            1 -> "Blocking " + parts[0]
            else -> "Blocking " + parts[0] + " and " + parts[1]
        }
    }

    fun counts(blocks: List<ManagedBlock>): Pair<Int, Int> {
        val enabled = blocks.filter { it.enabled }
        val apps = enabled
            .flatMap { it.block.settings.appRules }
            .filter { it.startsWith(ANDROID_APP_RULE_PREFIX) }
            .map { it.removePrefix(ANDROID_APP_RULE_PREFIX) }
            .filter { it.isNotBlank() }
            .toSet()
            .size
        val websites = enabled
            .flatMap { it.block.settings.webRules }
            .filter { it.isNotBlank() }
            .toSet()
            .size
        return apps to websites
    }

    fun forBlocks(blocks: List<ManagedBlock>): Pair<String, String> {
        val (apps, websites) = counts(blocks)
        return TITLE to statusLine(apps, websites)
    }
}
