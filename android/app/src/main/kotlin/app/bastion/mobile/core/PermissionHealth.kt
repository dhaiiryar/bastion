package app.bastion.mobile.core

import android.Manifest
import android.app.AlarmManager
import android.app.AppOpsManager
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.os.PowerManager
import android.os.Process
import android.provider.Settings
import androidx.core.content.ContextCompat

/** Severity level for an actionable permission or OS bypass warning. */
enum class HealthSeverity { OK, WARN, CRITICAL }

/** One item shown in the permission-health banner and Settings diagnostics. */
data class HealthIssue(
    val id: String,
    val title: String,
    val detail: String,
    val severity: HealthSeverity,
    val actionLabel: String? = null,
)

/** Full snapshot of Android permissions, Private DNS, VPN conflict, Accessibility, and battery health. */
data class PermissionHealthSnapshot(
    val vpnConsentGranted: Boolean,
    val vpnRunning: Boolean,
    val otherVpnActive: Boolean,
    val usageStatsGranted: Boolean,
    val notificationsGranted: Boolean,
    val exactAlarmsGranted: Boolean,
    val ignoringBatteryOptimizations: Boolean,
    val privateDnsMode: String,
    val privateDnsSpecifier: String?,
    val vpnRevokedReason: String?,
    val issues: List<HealthIssue>,
    val accessibilityOptInEnabled: Boolean = false,
    val accessibilityEnabled: Boolean = false,
    val accessibilityConnected: Boolean = false,
    val restrictedSettingsStatus: RestrictedSettingsStatus = RestrictedSettingsStatus.NOT_APPLICABLE,
    val urlInspectionDegradedBrowser: String? = null,
) {
    val hasActionableWarnings: Boolean get() = issues.any { it.severity != HealthSeverity.OK }
}

/** Pure evaluator for opt-in AccessibilityService health, Restricted Settings, and degraded browser layouts. */
object AccessibilityHealthEvaluator {
    fun isServiceInEnabledList(
        enabledServices: String?,
        packageName: String,
        serviceClassName: String,
    ): Boolean {
        if (enabledServices.isNullOrBlank()) return false
        val fullName = "$packageName/$serviceClassName"
        val shortName = if (serviceClassName.startsWith(packageName)) {
            "$packageName/${serviceClassName.removePrefix(packageName)}"
        } else {
            fullName
        }
        return enabledServices
            .split(':')
            .map { it.trim() }
            .any { entry -> entry == fullName || entry == shortName }
    }

    fun evaluate(
        optInEnabled: Boolean,
        serviceEnabled: Boolean,
        serviceConnected: Boolean,
        restrictedStatus: RestrictedSettingsStatus,
        degradedBrowserFamily: String?,
        sdkInt: Int,
    ): List<HealthIssue> {
        if (!optInEnabled) return emptyList()
        val issues = mutableListOf<HealthIssue>()
        if (!serviceEnabled) {
            if (restrictedStatus == RestrictedSettingsStatus.LIKELY_RESTRICTED) {
                val label = if (sdkInt >= 35) "Enhanced Confirmation Mode" else "Restricted Settings"
                issues.add(
                    HealthIssue(
                        id = "accessibility_restricted",
                        title = "Accessibility may be restricted",
                        detail = "Sideloaded APKs hit $label on Android 13+. Open App Info, tap the menu icon, and choose Allow restricted settings before turning on Bastion.",
                        severity = HealthSeverity.WARN,
                        actionLabel = "Open App Info",
                    ),
                )
            }
            issues.add(
                HealthIssue(
                    id = "accessibility_disabled",
                    title = "Accessibility guard is turned off",
                    detail = "Instant app blocking and browser URL rules are paused. Usage Access polling and DNS blocking still apply.",
                    severity = HealthSeverity.WARN,
                    actionLabel = "Accessibility settings",
                ),
            )
            return issues
        }
        if (!serviceConnected) {
            issues.add(
                HealthIssue(
                    id = "accessibility_disconnected",
                    title = "Accessibility guard needs reconnect",
                    detail = "The service is enabled in Settings but not connected. Reopen Bastion or toggle the service off and back on.",
                    severity = HealthSeverity.WARN,
                    actionLabel = "Accessibility settings",
                ),
            )
        }
        if (!degradedBrowserFamily.isNullOrBlank()) {
            issues.add(
                HealthIssue(
                    id = "accessibility_url_degraded",
                    title = "URL inspection unavailable for $degradedBrowserFamily",
                    detail = "The browser address-bar layout could not be read. Domain-level DNS blocking stays active.",
                    severity = HealthSeverity.WARN,
                    actionLabel = null,
                ),
            )
        }
        return issues
    }
}

/** Pure helper evaluating Private DNS strict-mode state from `Settings.Global`. */
object PrivateDnsDetector {
    fun evaluate(mode: String?, specifier: String?): HealthIssue? = when (mode?.lowercase()) {
        "hostname" -> {
            val host = specifier?.takeIf { it.isNotBlank() } ?: "custom host"
            HealthIssue(
                id = "private_dns_strict",
                title = "Private DNS strict mode is on",
                detail = "System Private DNS ($host) encrypts DNS over port 853 and can bypass website blocking. Switch it to Off or Automatic when enforcing DNS rules.",
                severity = HealthSeverity.CRITICAL,
                actionLabel = "Network settings",
            )
        }
        "opportunistic" -> HealthIssue(
            id = "private_dns_auto",
            title = "Private DNS is set to Automatic",
            detail = "Android tries encrypted DNS over port 853 first. Bastion drops port 853 inside its tunnel, which can add brief lookup delay unless Private DNS is Off.",
            severity = HealthSeverity.WARN,
            actionLabel = "Network settings",
        )
        else -> null
    }
}

object PermissionHealthInspector {
    fun hasUsageStatsAccess(context: Context): Boolean {
        val appOps = context.getSystemService(AppOpsManager::class.java) ?: return false
        val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            appOps.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), context.packageName)
        } else {
            @Suppress("DEPRECATION")
            appOps.checkOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), context.packageName)
        }
        return if (mode == AppOpsManager.MODE_DEFAULT) {
            context.checkCallingOrSelfPermission(Manifest.permission.PACKAGE_USAGE_STATS) ==
                PackageManager.PERMISSION_GRANTED
        } else {
            mode == AppOpsManager.MODE_ALLOWED
        }
    }

    fun hasNotificationsPermission(context: Context): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return true
        return ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) ==
            PackageManager.PERMISSION_GRANTED
    }

    fun hasExactAlarmPermission(context: Context): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return true
        val alarmManager = context.getSystemService(AlarmManager::class.java) ?: return false
        return alarmManager.canScheduleExactAlarms()
    }

    fun isIgnoringBatteryOptimizations(context: Context): Boolean {
        val pm = context.getSystemService(PowerManager::class.java) ?: return true
        return pm.isIgnoringBatteryOptimizations(context.packageName)
    }

    // VpnService.prepare() is not a read-only check: it revokes another active VPN and disconnects
    // it before the user confirms consent. Read the ACTIVATE_VPN app-op instead so passive health
    // inspection never replaces another VPN.
    fun hasVpnConsent(context: Context): Boolean {
        val appOps = context.getSystemService(AppOpsManager::class.java) ?: return false
        val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            appOps.unsafeCheckOpNoThrow("android:activate_vpn", Process.myUid(), context.packageName)
        } else {
            @Suppress("DEPRECATION")
            appOps.checkOpNoThrow("android:activate_vpn", Process.myUid(), context.packageName)
        }
        return mode == AppOpsManager.MODE_ALLOWED
    }

    fun isOtherVpnActive(context: Context, bastionVpnRunning: Boolean): Boolean {
        if (bastionVpnRunning) return false
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return false
        return cm.allNetworks.any { network ->
            val caps = cm.getNetworkCapabilities(network)
            caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        }
    }

    fun hasAccessibilityEnabled(context: Context): Boolean {
        val enabled = try {
            Settings.Secure.getString(
                context.contentResolver,
                Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES,
            )
        } catch (_: Throwable) {
            null
        }
        return AccessibilityHealthEvaluator.isServiceInEnabledList(
            enabledServices = enabled,
            packageName = context.packageName,
            serviceClassName = "${context.packageName}.service.BastionAccessibilityService",
        )
    }

    fun resolveInstallerPackage(context: Context): String? = try {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            context.packageManager.getInstallSourceInfo(context.packageName).installingPackageName
        } else {
            @Suppress("DEPRECATION")
            context.packageManager.getInstallerPackageName(context.packageName)
        }
    } catch (_: Throwable) {
        null
    }

    fun inspect(
        context: Context,
        bastionVpnRunning: Boolean,
        vpnDesiredEnabled: Boolean,
        vpnRevokedReason: String?,
        hasWebRules: Boolean,
        hasAppRules: Boolean,
        accessibilityOptInEnabled: Boolean = false,
        accessibilityConnected: Boolean = false,
        urlInspectionDegradedBrowser: String? = null,
        appBlockingDesiredEnabled: Boolean = false,
        firefoxBridgeEnabled: Boolean = false,
        firefoxBridgeRunning: Boolean = false,
        firefoxBridgeHasToken: Boolean = false,
        firefoxBridgePairedOrigin: String? = null,
        firefoxBridgeLastHeartbeatAtSecs: Long? = null,
        nowEpochSecs: Long = System.currentTimeMillis() / 1000L,
    ): PermissionHealthSnapshot {
        val vpnConsent = try {
            hasVpnConsent(context)
        } catch (_: Throwable) {
            false
        }
        val otherVpn = isOtherVpnActive(context, bastionVpnRunning)
        val usageGranted = hasUsageStatsAccess(context)
        val notificationsGranted = hasNotificationsPermission(context)
        val exactAlarmsGranted = hasExactAlarmPermission(context)
        val ignoringBattery = isIgnoringBatteryOptimizations(context)

        val privateDnsMode = try {
            Settings.Global.getString(context.contentResolver, "private_dns_mode") ?: "off"
        } catch (_: Throwable) {
            "unknown"
        }
        val privateDnsSpecifier = try {
            Settings.Global.getString(context.contentResolver, "private_dns_specifier")
        } catch (_: Throwable) {
            null
        }

        val issues = mutableListOf<HealthIssue>()
        if (otherVpn && hasWebRules) {
            issues.add(
                HealthIssue(
                    id = "vpn_conflict",
                    title = "Another VPN is active",
                    detail = "Android allows one active VPN per profile. Starting Bastion replaces the other VPN (such as Tailscale or WireGuard).",
                    severity = HealthSeverity.CRITICAL,
                    actionLabel = "VPN settings",
                ),
            )
        }
        if (vpnRevokedReason != null && !bastionVpnRunning && hasWebRules) {
            issues.add(
                HealthIssue(
                    id = "vpn_revoked",
                    title = "VPN protection stopped",
                    detail = vpnRevokedReason,
                    severity = HealthSeverity.CRITICAL,
                    actionLabel = "Turn on VPN",
                ),
            )
        }
        if (!vpnConsent && hasWebRules) {
            issues.add(
                HealthIssue(
                    id = "vpn_consent",
                    title = "VPN permission required",
                    detail = "Grant local VPN consent to enforce website DNS blocking and drop DoT/DoH bypass traffic.",
                    severity = HealthSeverity.CRITICAL,
                    actionLabel = "Enable VPN",
                ),
            )
        }
        if (!usageGranted && (hasAppRules || appBlockingDesiredEnabled)) {
            issues.add(
                HealthIssue(
                    id = "usage_access",
                    title = "Usage access required",
                    detail = "Grant Usage Access so Bastion can detect blocked foreground apps and track allowances.",
                    severity = HealthSeverity.CRITICAL,
                    actionLabel = "Grant access",
                ),
            )
        }
        PrivateDnsDetector.evaluate(privateDnsMode, privateDnsSpecifier)?.let { issues.add(it) }
        if (!notificationsGranted) {
            issues.add(
                HealthIssue(
                    id = "notifications",
                    title = "Notifications disabled",
                    detail = "Allow notifications for block-start reminders, allowance warnings, and service status.",
                    severity = HealthSeverity.WARN,
                    actionLabel = "Allow alerts",
                ),
            )
        }
        if (!exactAlarmsGranted) {
            issues.add(
                HealthIssue(
                    id = "exact_alarms",
                    title = "Using inexact reminder alarms",
                    detail = "Exact alarms are denied, so block-start and break reminders fall back to inexact timing that Doze may delay.",
                    severity = HealthSeverity.WARN,
                    actionLabel = "Allow exact alarms",
                ),
            )
        }
        if (!ignoringBattery) {
            issues.add(
                HealthIssue(
                    id = "battery_optimization",
                    title = "Battery optimization is active",
                    detail = "Allow unrestricted background usage to reduce OS kills during active enforcement.",
                    severity = HealthSeverity.WARN,
                    actionLabel = "Battery settings",
                ),
            )
        }

        val accessibilityEnabled = hasAccessibilityEnabled(context)
        val restrictedStatus = RestrictedSettingsGuide.classifyInstallSource(
            installerPackageName = resolveInstallerPackage(context),
            sdkInt = Build.VERSION.SDK_INT,
        )
        issues.addAll(
            AccessibilityHealthEvaluator.evaluate(
                optInEnabled = accessibilityOptInEnabled,
                serviceEnabled = accessibilityEnabled,
                serviceConnected = accessibilityConnected,
                restrictedStatus = restrictedStatus,
                degradedBrowserFamily = urlInspectionDegradedBrowser,
                sdkInt = Build.VERSION.SDK_INT,
            ),
        )
        issues.addAll(
            FirefoxBridgeFallbackNotices.buildHealthIssues(
                bridgeEnabled = firefoxBridgeEnabled,
                bridgeRunning = firefoxBridgeRunning,
                hasToken = firefoxBridgeHasToken,
                pairedOrigin = firefoxBridgePairedOrigin,
                lastHeartbeatAtSecs = firefoxBridgeLastHeartbeatAtSecs,
                nowEpochSecs = nowEpochSecs,
            ),
        )

        return PermissionHealthSnapshot(
            vpnConsentGranted = vpnConsent,
            vpnRunning = bastionVpnRunning,
            otherVpnActive = otherVpn,
            usageStatsGranted = usageGranted,
            notificationsGranted = notificationsGranted,
            exactAlarmsGranted = exactAlarmsGranted,
            ignoringBatteryOptimizations = ignoringBattery,
            privateDnsMode = privateDnsMode,
            privateDnsSpecifier = privateDnsSpecifier,
            vpnRevokedReason = vpnRevokedReason,
            issues = issues,
            accessibilityOptInEnabled = accessibilityOptInEnabled,
            accessibilityEnabled = accessibilityEnabled,
            accessibilityConnected = accessibilityConnected,
            restrictedSettingsStatus = restrictedStatus,
            urlInspectionDegradedBrowser = urlInspectionDegradedBrowser,
        )
    }
}
