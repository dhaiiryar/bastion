package app.bastion.mobile.dpc

import android.app.admin.DeviceAdminReceiver
import android.content.Context
import android.content.Intent
import app.bastion.mobile.BastionApplication
import app.bastion.mobile.ui.MainActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/** Device Owner receiver used by QR provisioning and `adb shell dpm set-device-owner`. */
class BastionDeviceAdminReceiver : DeviceAdminReceiver() {
    override fun onProfileProvisioningComplete(context: Context, intent: Intent) {
        val launch = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        try {
            context.startActivity(launch)
        } catch (_: Throwable) {
        }
    }

    override fun onDisabled(context: Context, intent: Intent) {
        val app = context.applicationContext as? BastionApplication ?: return
        val pending = goAsync()
        CoroutineScope(SupervisorJob() + Dispatchers.IO).launch {
            try {
                app.repository.updatePreferences { prefs ->
                    prefs.copy(
                        deviceOwnerOptInEnabled = false,
                        deviceOwnerBlockUninstall = false,
                        deviceOwnerDisallowUninstallApps = false,
                        deviceOwnerDisallowSafeBoot = false,
                        deviceOwnerDisallowConfigDateTime = false,
                        deviceOwnerSuspendBlockedApps = false,
                        deviceOwnerAlwaysOnVpnLockdown = false,
                        deviceOwnerLockTaskEnabled = false,
                        deviceOwnerSuspendedPackagesCsv = "",
                    )
                }
            } catch (_: Throwable) {
            } finally {
                pending.finish()
            }
        }
    }
}
