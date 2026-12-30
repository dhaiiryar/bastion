package app.bastion.mobile.dpc

import android.app.Activity
import android.app.admin.DevicePolicyManager
import android.os.Build
import android.os.Bundle
import android.os.PersistableBundle
import app.bastion.mobile.BastionApplication
import app.bastion.mobile.core.deviceowner.DeviceOwnerConstants
import kotlinx.coroutines.runBlocking

/**
 * Handles `android.app.action.ADMIN_POLICY_COMPLIANCE` after ManagedProvisioning completes.
 * Leaves restrictive enforcement opt-in so a newly provisioned personal device is never locked
 * unexpectedly; only records `optInOnProvision` when explicitly set in admin extras.
 */
class AdminPolicyComplianceActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val dpm = getSystemService(DevicePolicyManager::class.java)
        val isOwner = dpm?.isDeviceOwnerApp(packageName) == true
        if (isOwner) {
            val extras = readAdminExtras()
            val optInRequested = extras?.getString(DeviceOwnerConstants.EXTRA_ADMIN_OPT_IN)
                ?.equals("true", ignoreCase = true) == true
            if (optInRequested) {
                val app = applicationContext as? BastionApplication
                if (app != null) {
                    runBlocking {
                        try {
                            app.repository.updatePreferences { it.copy(deviceOwnerOptInEnabled = true) }
                        } catch (_: Throwable) {
                        }
                    }
                }
            }
            setResult(RESULT_OK)
        } else {
            setResult(RESULT_CANCELED)
        }
        finish()
    }

    private fun readAdminExtras(): PersistableBundle? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent?.getParcelableExtra(
                DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE,
                PersistableBundle::class.java,
            )
        } else {
            @Suppress("DEPRECATION")
            intent?.getParcelableExtra(DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE)
        }
}
