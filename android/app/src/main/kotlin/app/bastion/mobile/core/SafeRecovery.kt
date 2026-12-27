package app.bastion.mobile.core

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager

/**
 * Packages that must never be blocked so the user can always reach Bastion,
 * system Settings, the home screen, or recovery controls.
 */
object SafeRecovery {
    private val alwaysExempt = setOf(
        "app.bastion.mobile",
        "com.android.settings",
        "com.android.systemui",
        "com.android.packageinstaller",
        "com.google.android.packageinstaller",
        "com.android.permissioncontroller",
        "com.google.android.permissioncontroller",
        "com.android.vpndialogs",
        "android",
    )

    fun isExemptPackage(packageName: String, homePackages: Set<String> = emptySet()): Boolean {
        if (packageName.isBlank()) return true
        return packageName in alwaysExempt || packageName in homePackages
    }

    fun resolveHomePackages(context: Context): Set<String> {
        val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME)
        val flags = PackageManager.MATCH_DEFAULT_ONLY
        return try {
            context.packageManager.queryIntentActivities(intent, flags)
                .mapNotNull { it.activityInfo?.packageName }
                .toSet()
        } catch (_: Throwable) {
            emptySet()
        }
    }
}
