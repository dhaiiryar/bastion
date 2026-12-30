package app.bastion.mobile.ui.components

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.bastion.mobile.core.CoreLock
import app.bastion.mobile.core.SettingsHelpCatalog
import app.bastion.mobile.core.deviceowner.DeviceOwnerApplyResult
import app.bastion.mobile.core.deviceowner.DeviceOwnerConstants
import app.bastion.mobile.core.deviceowner.DeviceOwnerReleaseResult
import app.bastion.mobile.core.deviceowner.DeviceOwnerStepError
import app.bastion.mobile.core.deviceowner.EscapeHatchDecision
import app.bastion.mobile.core.deviceowner.EscapeHatchEvaluator
import app.bastion.mobile.core.deviceowner.EscapeHatchRequest
import app.bastion.mobile.core.deviceowner.LockEngagement
import app.bastion.mobile.core.deviceowner.QrProvisioningConfig
import app.bastion.mobile.core.deviceowner.QrProvisioningGenerator
import app.bastion.mobile.data.AppPreferencesEntity
import app.bastion.mobile.dpc.DeviceOwnerBackendFactory
import app.bastion.mobile.ui.theme.LocalBastionPalette
import kotlinx.coroutines.launch
import uniffi.bastion_mobile_ffi.FfiProof

@Composable
fun DeviceOwnerSection(
    prefs: AppPreferencesEntity,
    onUpdateDeviceOwnerPrefs: suspend ((AppPreferencesEntity) -> AppPreferencesEntity) -> DeviceOwnerApplyResult,
    onListEngagedLocks: suspend () -> List<LockEngagement>,
    onVerifyLockProof: suspend (String, FfiProof) -> Result<Boolean>,
    onGenerateChallenge: (Int) -> String,
    onReleaseDeviceOwner: suspend (Set<String>, Boolean) -> DeviceOwnerReleaseResult,
    onStartLockTask: () -> Result<Unit>,
    onStopLockTask: () -> Result<Unit>,
) {
    val p = LocalBastionPalette.current
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val backend = remember { DeviceOwnerBackendFactory.get() }

    SectionLabelWithInfo("Managed phone control (optional)", SettingsHelpCatalog.DEVICE_OWNER)

    if (!backend.flavorSupported) {
        SurfaceCard {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    "Standard build",
                    color = p.textPrimary,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.Medium,
                )
                PillBadge(text = "Not included", color = p.idle)
            }
            Text(
                text = "This Play and F-Droid build leaves out managed phone controls. To use managed Device Owner mode on a spare factory-reset Android 15 or 16 device, install the separate Device Owner build.",
                color = p.textMuted,
                fontSize = 12.sp,
            )
        }
        return
    }

    var isOwner by remember { mutableStateOf(backend.isDeviceOwnerActive(context)) }
    var policyErrors by remember { mutableStateOf<List<DeviceOwnerStepError>>(emptyList()) }
    var statusMessage by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }

    var showQrHelper by remember { mutableStateOf(false) }
    var apkUrl by remember { mutableStateOf("") }
    var apkChecksum by remember { mutableStateOf("") }
    var wifiSsid by remember { mutableStateOf("") }
    var wifiPassword by remember { mutableStateOf("") }
    var leaveSystemApps by remember { mutableStateOf(true) }
    var optInOnProvision by remember { mutableStateOf(false) }
    var generatedQrJson by remember { mutableStateOf<String?>(null) }
    var qrError by remember { mutableStateOf<String?>(null) }

    var allowlistInput by remember(prefs.deviceOwnerLockTaskAllowlistCsv) {
        mutableStateOf(prefs.deviceOwnerLockTaskAllowlistCsv)
    }
    var engagedLocks by remember { mutableStateOf<List<LockEngagement>>(emptyList()) }
    var verifiedLockIds by remember { mutableStateOf<Set<String>>(emptySet()) }
    var proofInputs by remember { mutableStateOf<Map<String, String>>(emptyMap()) }
    var challenges by remember { mutableStateOf<Map<String, String>>(emptyMap()) }
    var releaseConfirmed by remember { mutableStateOf(false) }
    var releaseError by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(isOwner, prefs.deviceOwnerOptInEnabled) {
        if (isOwner) {
            val loaded = onListEngagedLocks()
            engagedLocks = loaded
            val activeIds = loaded.map { it.blockId }.toSet()
            verifiedLockIds = verifiedLockIds.intersect(activeIds)
            val missing = loaded.filter { it.lockKind == "random_text" && it.blockId !in challenges }
            if (missing.isNotEmpty()) {
                val added = missing.associate { it.blockId to onGenerateChallenge(it.lockLength ?: 8) }
                challenges = challenges + added
            }
        }
    }

    fun applyChange(transform: (AppPreferencesEntity) -> AppPreferencesEntity) {
        if (busy) return
        scope.launch {
            busy = true
            statusMessage = null
            val res = onUpdateDeviceOwnerPrefs(transform)
            isOwner = res.activeDeviceOwner
            policyErrors = res.errors
            if (res.errors.isEmpty() && res.applied) {
                statusMessage = "Device Owner policies updated."
            }
            busy = false
        }
    }

    SurfaceCard {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    "Managed phone control",
                    color = p.textPrimary,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.Medium,
                )
                Text(
                    "Extra controls for a dedicated or spare factory-reset phone running Android 15 or 16.",
                    color = p.textMuted,
                    fontSize = 12.sp,
                )
            }
            val (badge, color) = when {
                isOwner && prefs.deviceOwnerOptInEnabled -> "Active" to p.ok
                isOwner -> "Standby" to p.warn
                else -> "Not provisioned" to p.idle
            }
            PillBadge(text = badge, color = color)
        }

        if (!isOwner) {
            Text(
                text = "Warning: Do not enroll your primary personal phone unless you accept managed restrictions. Device Owner requires zero accounts on a factory-reset device.",
                color = p.warn,
                fontSize = 12.sp,
            )
            Text(
                text = DeviceOwnerConstants.ADB_SET_DEVICE_OWNER_COMMAND,
                color = p.textSecondary,
                fontSize = 11.sp,
                fontFamily = FontFamily.Monospace,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                    onClick = {
                        copyText(context, "Bastion ADB command", DeviceOwnerConstants.ADB_SET_DEVICE_OWNER_COMMAND)
                        statusMessage = "ADB command copied."
                    },
                    modifier = Modifier.weight(1f),
                ) {
                    Text("Copy ADB command")
                }
                OutlinedButton(
                    onClick = { isOwner = backend.isDeviceOwnerActive(context) },
                    modifier = Modifier.weight(1f),
                ) {
                    Text("Refresh status")
                }
            }
            TextButton(onClick = { showQrHelper = !showQrHelper }) {
                Text(if (showQrHelper) "Hide QR provisioning JSON helper" else "Show QR provisioning JSON helper")
            }
            if (showQrHelper) {
                HorizontalDivider(color = p.border)
                OutlinedTextField(
                    value = apkUrl,
                    onValueChange = { apkUrl = it },
                    label = { Text("APK download link (HTTPS)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = apkChecksum,
                    onValueChange = { apkChecksum = it },
                    label = { Text("APK checksum (43 characters)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = wifiSsid,
                    onValueChange = { wifiSsid = it },
                    label = { Text("Wi-Fi SSID (optional)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                if (wifiSsid.isNotBlank()) {
                    OutlinedTextField(
                        value = wifiPassword,
                        onValueChange = { wifiPassword = it },
                        label = { Text("Wi-Fi password (optional)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("Keep system apps enabled", color = p.textPrimary, fontSize = 13.sp)
                    Switch(checked = leaveSystemApps, onCheckedChange = { leaveSystemApps = it })
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("Opt in automatically after provisioning", color = p.textPrimary, fontSize = 13.sp)
                    Switch(checked = optInOnProvision, onCheckedChange = { optInOnProvision = it })
                }
                Button(
                    onClick = {
                        QrProvisioningGenerator.generateJson(
                            QrProvisioningConfig(
                                downloadUrl = apkUrl,
                                checksumBase64Url = apkChecksum,
                                leaveAllSystemAppsEnabled = leaveSystemApps,
                                wifiSsid = wifiSsid.takeIf { it.isNotBlank() },
                                wifiPassword = wifiPassword.takeIf { it.isNotBlank() },
                                wifiSecurityType = if (wifiPassword.isNotBlank()) "WPA" else null,
                                optInOnProvision = optInOnProvision,
                            ),
                        ).onSuccess { json ->
                            generatedQrJson = json
                            qrError = null
                        }.onFailure { err ->
                            generatedQrJson = null
                            qrError = err.message ?: "Could not generate QR JSON."
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("Generate provisioning JSON")
                }
                qrError?.let { Text(it, color = p.danger, fontSize = 12.sp) }
                generatedQrJson?.let { json ->
                    Text(
                        text = json,
                        color = p.textSecondary,
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                    )
                    OutlinedButton(
                        onClick = {
                            copyText(context, "Bastion QR provisioning JSON", json)
                            statusMessage = "QR provisioning JSON copied."
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Copy JSON")
                    }
                }
            }
            statusMessage?.let { Text(it, color = p.ok, fontSize = 12.sp) }
        } else {
            HorizontalDivider(color = p.border)
            DeviceOwnerToggleRow(
                title = "Enable managed controls",
                subtitle = "Turns all managed controls on or off. Turning it off clears active restrictions and paused apps.",
                checked = prefs.deviceOwnerOptInEnabled,
                enabled = !busy,
                onCheckedChange = { on -> applyChange { it.copy(deviceOwnerOptInEnabled = on) } },
            )
            DeviceOwnerToggleRow(
                title = "Block uninstalling Bastion",
                subtitle = "Stops people from removing Bastion from this phone.",
                checked = prefs.deviceOwnerBlockUninstall,
                enabled = !busy && prefs.deviceOwnerOptInEnabled,
                onCheckedChange = { on -> applyChange { it.copy(deviceOwnerBlockUninstall = on) } },
            )
            DeviceOwnerToggleRow(
                title = "Block app uninstalls",
                subtitle = "Stops people from uninstalling any app.",
                checked = prefs.deviceOwnerDisallowUninstallApps,
                enabled = !busy && prefs.deviceOwnerOptInEnabled,
                onCheckedChange = { on -> applyChange { it.copy(deviceOwnerDisallowUninstallApps = on) } },
            )
            DeviceOwnerToggleRow(
                title = "Block Safe Mode",
                subtitle = "Stops the phone starting in Safe Mode.",
                checked = prefs.deviceOwnerDisallowSafeBoot,
                enabled = !busy && prefs.deviceOwnerOptInEnabled,
                onCheckedChange = { on -> applyChange { it.copy(deviceOwnerDisallowSafeBoot = on) } },
            )
            DeviceOwnerToggleRow(
                title = "Lock date and time",
                subtitle = "Stops people changing the date, time, or time zone.",
                checked = prefs.deviceOwnerDisallowConfigDateTime,
                enabled = !busy && prefs.deviceOwnerOptInEnabled,
                onCheckedChange = { on -> applyChange { it.copy(deviceOwnerDisallowConfigDateTime = on) } },
            )
            DeviceOwnerToggleRow(
                title = "Pause blocked apps",
                subtitle = "Pauses apps blocked by an active block. Settings, the home screen, and Bastion are never paused.",
                checked = prefs.deviceOwnerSuspendBlockedApps,
                enabled = !busy && prefs.deviceOwnerOptInEnabled,
                onCheckedChange = { on -> applyChange { it.copy(deviceOwnerSuspendBlockedApps = on) } },
            )
            DeviceOwnerToggleRow(
                title = "Always-on VPN",
                subtitle = "Sends all traffic through Bastion's VPN and blocks other traffic if the VPN stops.",
                checked = prefs.deviceOwnerAlwaysOnVpnLockdown,
                enabled = !busy && prefs.deviceOwnerOptInEnabled,
                onCheckedChange = { on -> applyChange { it.copy(deviceOwnerAlwaysOnVpnLockdown = on) } },
            )
            DeviceOwnerToggleRow(
                title = "Kiosk mode (optional)",
                subtitle = "Lets you pin Bastion and chosen apps to the screen for kiosk use.",
                checked = prefs.deviceOwnerLockTaskEnabled,
                enabled = !busy && prefs.deviceOwnerOptInEnabled,
                onCheckedChange = { on -> applyChange { it.copy(deviceOwnerLockTaskEnabled = on) } },
            )
            if (prefs.deviceOwnerOptInEnabled && prefs.deviceOwnerLockTaskEnabled) {
                OutlinedTextField(
                    value = allowlistInput,
                    onValueChange = { allowlistInput = it },
                    label = { Text("Extra apps allowed in kiosk mode") },
                    supportingText = { Text("Package names separated by commas.") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = {
                            applyChange { it.copy(deviceOwnerLockTaskAllowlistCsv = allowlistInput.trim()) }
                        },
                        enabled = !busy,
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("Save list")
                    }
                    OutlinedButton(
                        onClick = {
                            onStartLockTask().onFailure { err ->
                                statusMessage = null
                                releaseError = err.message
                            }
                        },
                        enabled = !busy,
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("Enter kiosk")
                    }
                    OutlinedButton(
                        onClick = {
                            onStopLockTask().onFailure { err ->
                                releaseError = err.message
                            }
                        },
                        enabled = !busy,
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("Exit kiosk")
                    }
                }
            }

            if (policyErrors.isNotEmpty()) {
                policyErrors.forEach { err ->
                    Text("${err.step}: ${err.message}", color = p.danger, fontSize = 11.sp)
                }
            }
            statusMessage?.let { Text(it, color = p.ok, fontSize = 12.sp) }

            HorizontalDivider(color = p.border)
            Text(
                "Release and recovery",
                color = p.textPrimary,
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold,
            )
            val decision = EscapeHatchEvaluator.evaluate(
                EscapeHatchRequest(
                    flavorSupported = true,
                    isDeviceOwner = isOwner,
                    engagedLocks = engagedLocks,
                    verifiedLockIds = verifiedLockIds,
                    userConfirmedRelease = releaseConfirmed,
                ),
            )

            if (decision is EscapeHatchDecision.Locked) {
                Text(decision.reason, color = p.warn, fontSize = 12.sp)
                decision.unverifiedLocks.forEach { lock ->
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(
                            "${lock.blockName} (${lockKindLabel(lock.lockKind)})",
                            color = p.textPrimary,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Medium,
                        )
                        when (lock.lockKind) {
                            "password" -> {
                                val typed = proofInputs[lock.blockId].orEmpty()
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    OutlinedTextField(
                                        value = typed,
                                        onValueChange = { proofInputs = proofInputs + (lock.blockId to it) },
                                        label = { Text("Password") },
                                        singleLine = true,
                                        modifier = Modifier.weight(1f),
                                    )
                                    OutlinedButton(
                                        onClick = {
                                            scope.launch {
                                                onVerifyLockProof(lock.blockId, FfiProof.Password(typed))
                                                    .onSuccess { ok ->
                                                        if (ok) {
                                                            verifiedLockIds = verifiedLockIds + lock.blockId
                                                            releaseError = null
                                                        } else {
                                                            releaseError = "Incorrect password for ${lock.blockName}."
                                                        }
                                                    }
                                                    .onFailure { releaseError = it.message }
                                            }
                                        },
                                    ) {
                                        Text("Verify")
                                    }
                                }
                            }
                            "random_text" -> {
                                val challenge = challenges[lock.blockId].orEmpty()
                                val typed = proofInputs[lock.blockId].orEmpty()
                                if (challenge.isNotEmpty()) {
                                    Text(
                                        "Type: $challenge",
                                        color = p.textSecondary,
                                        fontSize = 11.sp,
                                        fontFamily = FontFamily.Monospace,
                                    )
                                }
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    OutlinedTextField(
                                        value = typed,
                                        onValueChange = { proofInputs = proofInputs + (lock.blockId to it) },
                                        label = { Text("Challenge text") },
                                        singleLine = true,
                                        modifier = Modifier.weight(1f),
                                    )
                                    OutlinedButton(
                                        enabled = challenge.isNotEmpty(),
                                        onClick = {
                                            scope.launch {
                                                onVerifyLockProof(lock.blockId, FfiProof.RandomText(challenge, typed))
                                                    .onSuccess { ok ->
                                                        if (ok) {
                                                            verifiedLockIds = verifiedLockIds + lock.blockId
                                                            releaseError = null
                                                        } else {
                                                            releaseError = "Challenge text did not match for ${lock.blockName}."
                                                        }
                                                    }
                                                    .onFailure { releaseError = it.message }
                                            }
                                        },
                                    ) {
                                        Text("Verify")
                                    }
                                }
                            }
                            DeviceOwnerConstants.SCHEDULE_LOCK_KIND -> {
                                Text(
                                    "Wait for the current schedule slot to end before releasing Device Owner.",
                                    color = p.textMuted,
                                    fontSize = 11.sp,
                                )
                            }
                            else -> {
                                Text(
                                    "Wait for this lock to expire or restart before releasing Device Owner.",
                                    color = p.textMuted,
                                    fontSize = 11.sp,
                                )
                            }
                        }
                    }
                }
            }

            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(
                    checked = releaseConfirmed,
                    onCheckedChange = { releaseConfirmed = it },
                )
                Text(
                    "I understand releasing Device Owner clears all restrictions, paused apps, kiosk mode, and VPN settings first.",
                    color = p.textSecondary,
                    fontSize = 12.sp,
                    modifier = Modifier.weight(1f),
                )
            }

            OutlinedButton(
                onClick = {
                    scope.launch {
                        busy = true
                        releaseError = null
                        when (val res = onReleaseDeviceOwner(verifiedLockIds, releaseConfirmed)) {
                            DeviceOwnerReleaseResult.Released -> {
                                isOwner = false
                                releaseConfirmed = false
                                policyErrors = emptyList()
                                statusMessage = "Device Owner released and restrictions cleared."
                            }
                            is DeviceOwnerReleaseResult.Blocked -> {
                                releaseError = when (val d = res.decision) {
                                    is EscapeHatchDecision.Locked -> d.reason
                                    is EscapeHatchDecision.Unavailable -> d.reason
                                    EscapeHatchDecision.ConfirmationRequired -> "Confirm release before continuing."
                                    EscapeHatchDecision.Allowed -> null
                                }
                            }
                            is DeviceOwnerReleaseResult.RollbackFailed -> {
                                policyErrors = res.errors
                                releaseError = "Release stopped before removing Device Owner so stuck restrictions can be retried."
                            }
                        }
                        busy = false
                    }
                },
                enabled = !busy && decision == EscapeHatchDecision.Allowed,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text("Release Device Owner")
            }
            releaseError?.let { Text(it, color = p.danger, fontSize = 12.sp) }
        }
    }
}

@Composable
private fun DeviceOwnerToggleRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    enabled: Boolean,
    onCheckedChange: (Boolean) -> Unit,
) {
    val p = LocalBastionPalette.current
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(title, color = p.textPrimary, fontSize = 14.sp, fontWeight = FontWeight.Medium)
            Text(subtitle, color = p.textMuted, fontSize = 12.sp)
        }
        Switch(checked = checked, enabled = enabled, onCheckedChange = onCheckedChange)
    }
}

private fun lockKindLabel(kind: String): String = when (kind) {
    "password" -> "Password lock"
    "random_text" -> "Typing challenge"
    DeviceOwnerConstants.SCHEDULE_LOCK_KIND -> "Schedule lock"
    else -> CoreLock(kind = kind).label()
}

private fun copyText(context: Context, label: String, text: String) {
    val cm = context.getSystemService(ClipboardManager::class.java) ?: return
    cm.setPrimaryClip(ClipData.newPlainText(label, text))
}
