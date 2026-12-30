package app.bastion.mobile.dpc

import android.app.Activity
import android.app.admin.DevicePolicyManager
import android.content.Intent
import android.os.Build
import android.os.Bundle
import app.bastion.mobile.core.deviceowner.DeviceOwnerConstants
import app.bastion.mobile.core.deviceowner.DeviceOwnerPolicyPlanner

/**
 * Handles `android.app.action.GET_PROVISIONING_MODE` during Android 10-16 QR provisioning.
 * Selects fully managed Device Owner mode only when offered in allowed modes on API 31+.
 */
class ProvisioningModeActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            setResult(RESULT_CANCELED)
            finish()
            return
        }

        val resolved = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            DeviceOwnerPolicyPlanner.resolveProvisioningMode(readAllowedProvisioningModes(intent))
        } else {
            Result.success(DeviceOwnerConstants.PROVISIONING_MODE_FULLY_MANAGED_DEVICE)
        }

        resolved.onSuccess { mode ->
            val result = Intent().putExtra(DevicePolicyManager.EXTRA_PROVISIONING_MODE, mode)
            setResult(RESULT_OK, result)
        }.onFailure {
            setResult(RESULT_CANCELED)
        }
        finish()
    }

    private fun readAllowedProvisioningModes(intent: Intent?): List<Int>? {
        if (intent == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return null
        val list = intent.getIntegerArrayListExtra(
            DevicePolicyManager.EXTRA_PROVISIONING_ALLOWED_PROVISIONING_MODES,
        )
        if (!list.isNullOrEmpty()) return list
        return intent.getIntArrayExtra(
            DevicePolicyManager.EXTRA_PROVISIONING_ALLOWED_PROVISIONING_MODES,
        )?.toList()
    }
}
