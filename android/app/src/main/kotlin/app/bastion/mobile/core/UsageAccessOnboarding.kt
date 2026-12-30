package app.bastion.mobile.core

/** Decides when adding an app block should immediately ask for Android Usage Access. */
object UsageAccessOnboarding {
    /** True when the saved block blocks at least one Android app and Usage Access is still missing. */
    fun shouldAskAfterSaving(appRules: List<String>, usageAccessGranted: Boolean): Boolean =
        !usageAccessGranted && appRules.any { it.startsWith("android:") }
}
