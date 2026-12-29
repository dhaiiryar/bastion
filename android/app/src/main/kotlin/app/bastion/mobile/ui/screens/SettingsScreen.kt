package app.bastion.mobile.ui.screens

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.os.Build
import android.os.PersistableBundle
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.bastion.mobile.BuildConfig
import app.bastion.mobile.core.AccessibilityDisclosurePolicy
import app.bastion.mobile.core.AccessibilityRuntimeSnapshot
import app.bastion.mobile.core.AppEnforcementPolicy
import app.bastion.mobile.core.AppGuardStatus
import app.bastion.mobile.core.CidrRouting
import app.bastion.mobile.core.DuplicateStrategy
import app.bastion.mobile.core.ExportImportSupport
import app.bastion.mobile.core.FirefoxBridgeFallbackNotices
import app.bastion.mobile.core.FirefoxBridgeSecurity
import app.bastion.mobile.core.ImportMode
import app.bastion.mobile.core.ImportPreview
import app.bastion.mobile.core.PermissionHealthSnapshot
import app.bastion.mobile.core.ReminderBounds
import app.bastion.mobile.core.SyncSupport
import app.bastion.mobile.core.RestrictedSettingsGuide
import app.bastion.mobile.core.RestrictedSettingsStatus
import app.bastion.mobile.core.deviceowner.DeviceOwnerApplyResult
import app.bastion.mobile.core.deviceowner.DeviceOwnerReleaseResult
import app.bastion.mobile.core.deviceowner.EscapeHatchDecision
import app.bastion.mobile.core.deviceowner.LockEngagement
import app.bastion.mobile.core.pluralize
import app.bastion.mobile.data.AppPreferencesEntity
import app.bastion.mobile.data.SyncPeerEntity
import app.bastion.mobile.service.FirefoxBridgeRuntimeSnapshot
import app.bastion.mobile.ui.components.DeviceOwnerSection
import app.bastion.mobile.ui.components.MetricPair
import app.bastion.mobile.ui.components.PageHeader
import app.bastion.mobile.ui.components.PillBadge
import app.bastion.mobile.ui.components.SectionLabel
import app.bastion.mobile.ui.components.SurfaceCard
import app.bastion.mobile.ui.theme.BastionThemePreset
import app.bastion.mobile.ui.theme.BastionUiScale
import app.bastion.mobile.ui.theme.LocalBastionPalette
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.bastion_mobile_ffi.FfiProof
import uniffi.bastion_mobile_ffi.FfiSyncResult
import uniffi.bastion_mobile_ffi.createPasswordLockJson
import uniffi.bastion_mobile_ffi.dohBlockedIpv4
import uniffi.bastion_mobile_ffi.dohBlockedIpv6
import uniffi.bastion_mobile_ffi.probeTimezone
import uniffi.bastion_mobile_ffi.verifyLockProof
import java.security.SecureRandom
import java.util.TimeZone

const val APP_GUARD_TOGGLE_TAG = "settings_app_guard_toggle"

@Composable
fun SettingsScreen(
    prefs: AppPreferencesEntity,
    health: PermissionHealthSnapshot,
    accessibilitySnapshot: AccessibilityRuntimeSnapshot,
    firefoxBridgeSnapshot: FirefoxBridgeRuntimeSnapshot = FirefoxBridgeRuntimeSnapshot(false, -1, null),
    nowEpochSecs: Long = System.currentTimeMillis() / 1000L,
    onUpdatePrefs: ((AppPreferencesEntity) -> AppPreferencesEntity) -> Unit,
    onSetFirefoxBridgeEnabled: (Boolean) -> Unit = {},
    onSetFirefoxBridgePort: (Int) -> Unit = {},
    onGenerateFirefoxBridgeToken: suspend () -> String = { "" },
    onRevokeFirefoxBridgePairing: () -> Unit = {},
    onRequestEnableAccessibility: () -> Unit,
    onOpenAccessibilitySettings: () -> Unit,
    onOpenAppInfo: () -> Unit,
    onWithdrawAccessibilityConsent: () -> Unit,
    onOpenNetworkSettings: () -> Unit,
    onOpenBatterySettings: () -> Unit,
    onOpenVpnSettings: () -> Unit,
    appGuardRunning: Boolean = false,
    onToggleAppGuard: (Boolean) -> Unit = {},
    onOpenUsageAccessSettings: () -> Unit = {},
    onExportBlocks: suspend () -> Result<Pair<String, Int>> = {
        Result.failure(UnsupportedOperationException("Export is unavailable."))
    },
    onPreviewImport: suspend (String, ImportMode, DuplicateStrategy) -> Result<ImportPreview> = { _, _, _ ->
        Result.failure(UnsupportedOperationException("Import is unavailable."))
    },
    onApplyImport: suspend (String, ImportMode, DuplicateStrategy) -> Result<ImportPreview> = { _, _, _ ->
        Result.failure(UnsupportedOperationException("Import is unavailable."))
    },
    onBlocksImported: () -> Unit = {},
    syncPeers: List<SyncPeerEntity> = emptyList(),
    onPairAndSync: suspend (String, String?) -> Result<FfiSyncResult> = { _, _ ->
        Result.failure(UnsupportedOperationException("LAN sync is unavailable."))
    },
    onSyncWithPeer: suspend (String, String?) -> Result<FfiSyncResult> = { _, _ ->
        Result.failure(UnsupportedOperationException("LAN sync is unavailable."))
    },
    onRemoveSyncPeer: suspend (String) -> Unit = {},
    onUpdateDeviceOwnerPrefs: suspend ((AppPreferencesEntity) -> AppPreferencesEntity) -> DeviceOwnerApplyResult = {
        DeviceOwnerApplyResult(false, false, emptySet(), emptyList())
    },
    onListEngagedLocks: suspend () -> List<LockEngagement> = { emptyList() },
    onVerifyLockProof: suspend (String, FfiProof) -> Result<Boolean> = { _, _ -> Result.success(false) },
    onGenerateChallenge: (Int) -> String = { "" },
    onReleaseDeviceOwner: suspend (Set<String>, Boolean) -> DeviceOwnerReleaseResult = { _, _ ->
        DeviceOwnerReleaseResult.Blocked(EscapeHatchDecision.Unavailable("Device Owner is unavailable."))
    },
    onStartLockTask: () -> Result<Unit> = {
        Result.failure(UnsupportedOperationException("LockTask is unavailable."))
    },
    onStopLockTask: () -> Result<Unit> = { Result.success(Unit) },
) {
    val p = LocalBastionPalette.current
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var leadInput by remember(prefs.reminderLeadMinutes) { mutableStateOf(prefs.reminderLeadMinutes.toString()) }
    var leadError by remember { mutableStateOf<String?>(null) }
    var upstreamInput by remember(prefs.upstreamDnsOverride) { mutableStateOf(prefs.upstreamDnsOverride) }
    var upstreamError by remember { mutableStateOf<String?>(null) }
    var showDiagnostics by remember { mutableStateOf(false) }
    var diagOutput by remember { mutableStateOf<String?>(null) }
    var diagRunning by remember { mutableStateOf(false) }

    var transferBusy by remember { mutableStateOf(false) }
    var transferStatus by remember { mutableStateOf<String?>(null) }
    var transferError by remember { mutableStateOf<String?>(null) }
    var importJson by remember { mutableStateOf<String?>(null) }
    var importMode by remember { mutableStateOf(ImportMode.MERGE) }
    var duplicateStrategy by remember { mutableStateOf(DuplicateStrategy.SKIP) }
    var importPreview by remember { mutableStateOf<ImportPreview?>(null) }

    var syncBusy by remember { mutableStateOf(false) }
    var syncUriInput by remember { mutableStateOf("") }
    var syncEndpointInput by remember { mutableStateOf("") }
    var syncStatus by remember { mutableStateOf<String?>(null) }
    var syncError by remember { mutableStateOf<String?>(null) }

    var bridgePortInput by remember(prefs.firefoxBridgePort) { mutableStateOf(prefs.firefoxBridgePort.toString()) }
    var bridgePortError by remember { mutableStateOf<String?>(null) }
    var freshlyGeneratedToken by remember { mutableStateOf<String?>(null) }
    var bridgeTokenCopied by remember { mutableStateOf(false) }

    fun refreshPreview(raw: String, mode: ImportMode, strategy: DuplicateStrategy) {
        scope.launch {
            transferBusy = true
            transferError = null
            onPreviewImport(raw, mode, strategy)
                .onSuccess { preview ->
                    importPreview = preview
                    transferError = null
                }
                .onFailure { err ->
                    importPreview = null
                    transferError = ExportImportSupport.formatErrorMessage(err)
                }
            transferBusy = false
        }
    }

    val exportLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/json"),
    ) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            transferBusy = true
            transferStatus = null
            transferError = null
            onExportBlocks()
                .onSuccess { (payload, count) ->
                    val writeRes = withContext(Dispatchers.IO) {
                        runCatching {
                            val stream = context.contentResolver.openOutputStream(uri, "wt")
                                ?: error("Could not open destination file for writing.")
                            stream.use { it.write(payload.toByteArray(Charsets.UTF_8)) }
                        }
                    }
                    writeRes
                        .onSuccess { transferStatus = "Exported ${pluralize(count, "block")}." }
                        .onFailure { err -> transferError = ExportImportSupport.formatErrorMessage(err) }
                }
                .onFailure { err -> transferError = ExportImportSupport.formatErrorMessage(err) }
            transferBusy = false
        }
    }

    val importLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            transferBusy = true
            transferStatus = null
            transferError = null
            importPreview = null
            val readRes = withContext(Dispatchers.IO) {
                runCatching {
                    val stream = context.contentResolver.openInputStream(uri)
                        ?: error("Could not open selected file.")
                    stream.use { ExportImportSupport.readBoundedUtf8(it).getOrThrow() }
                }
            }
            readRes
                .onSuccess { raw ->
                    importJson = raw
                    onPreviewImport(raw, importMode, duplicateStrategy)
                        .onSuccess { preview ->
                            importPreview = preview
                            transferError = null
                        }
                        .onFailure { err ->
                            importPreview = null
                            transferError = ExportImportSupport.formatErrorMessage(err)
                        }
                }
                .onFailure { err ->
                    importJson = null
                    transferError = ExportImportSupport.formatErrorMessage(err)
                }
            transferBusy = false
        }
    }

    val activeTheme = BastionThemePreset.fromId(prefs.themeId)
    val activeScale = BastionUiScale.fromId(prefs.uiScaleId)

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        PageHeader(
            title = "Settings",
            subtitle = "Saved locally on this device",
            trailing = { PillBadge(text = "Offline", color = p.ok) },
        )

        // Theme cards matching desktop Obsidian & Ember, Cold Steel, Basalt & Brass
        SectionLabel("Theme")
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            BastionThemePreset.entries.forEach { preset ->
                val selected = preset == activeTheme
                SurfaceCard(
                    modifier = Modifier.clickable { onUpdatePrefs { it.copy(themeId = preset.id) } },
                    borderColor = if (selected) p.accent else p.border,
                    backgroundColor = if (selected) p.bgElevated else p.bgSurface,
                    padding = 14.dp,
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(preset.label, color = p.textPrimary, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                            Text(preset.description, color = p.textSecondary, fontSize = 12.sp)
                        }
                        if (selected) {
                            PillBadge(text = "Active", color = p.accent)
                        }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        preset.swatches.forEach { swatch ->
                            Box(
                                modifier = Modifier
                                    .size(16.dp)
                                    .background(swatch, CircleShape)
                                    .border(1.dp, p.borderStrong, CircleShape),
                            )
                        }
                    }
                }
            }
        }

        // Display scale
        SectionLabel("Display scale")
        SurfaceCard {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                BastionUiScale.entries.forEach { scale ->
                    FilterChip(
                        selected = scale == activeScale,
                        onClick = { onUpdatePrefs { it.copy(uiScaleId = scale.id) } },
                        label = { Text(scale.label) },
                    )
                }
            }
        }

        // Block-start reminders
        SectionLabel("Block reminders")
        SurfaceCard {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("Remind before block starts", color = p.textPrimary, fontSize = 14.sp, fontWeight = FontWeight.Medium)
                    Text(
                        "Uses exact alarms when permitted; falls back to inexact timing otherwise.",
                        color = p.textMuted,
                        fontSize = 12.sp,
                    )
                }
                Switch(
                    checked = prefs.remindersEnabled,
                    onCheckedChange = { on -> onUpdatePrefs { it.copy(remindersEnabled = on) } },
                )
            }
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                ReminderBounds.PRESET_MINUTES.forEach { mins ->
                    FilterChip(
                        selected = prefs.reminderLeadMinutes == mins,
                        onClick = {
                            leadError = null
                            onUpdatePrefs { it.copy(reminderLeadMinutes = mins) }
                        },
                        label = { Text("${mins}m") },
                    )
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                OutlinedTextField(
                    value = leadInput,
                    onValueChange = { leadInput = it },
                    label = { Text("Custom minutes (1–1440)") },
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                )
                OutlinedButton(
                    onClick = {
                        ReminderBounds.parseLeadMinutes(leadInput)
                            .onSuccess { valid ->
                                leadError = null
                                onUpdatePrefs { it.copy(reminderLeadMinutes = valid) }
                            }
                            .onFailure { leadError = it.message }
                    },
                ) {
                    Text("Apply")
                }
            }
            leadError?.let { Text(it, color = p.danger, fontSize = 12.sp) }
        }

        // Allowance warnings
        SectionLabel("Allowance warnings")
        SurfaceCard {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("Warn before allowance expires", color = p.textPrimary, fontSize = 14.sp, fontWeight = FontWeight.Medium)
                    Text("Alerts at 5m and 1m remaining by default.", color = p.textMuted, fontSize = 12.sp)
                }
                Switch(
                    checked = prefs.allowanceWarningsEnabled,
                    onCheckedChange = { on -> onUpdatePrefs { it.copy(allowanceWarningsEnabled = on) } },
                )
            }
        }

        // Local VPN routing & DNS
        SectionLabel("Local VPN and DNS")
        SurfaceCard {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("Bypass LAN and captive portals", color = p.textPrimary, fontSize = 14.sp, fontWeight = FontWeight.Medium)
                    Text("Excludes private subnets while still routing active network DNS servers through Bastion.", color = p.textMuted, fontSize = 12.sp)
                }
                Switch(
                    checked = prefs.bypassLan,
                    onCheckedChange = { on -> onUpdatePrefs { it.copy(bypassLan = on) } },
                )
            }
            HorizontalDivider(color = p.border)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                OutlinedTextField(
                    value = upstreamInput,
                    onValueChange = { upstreamInput = it },
                    label = { Text("Upstream DNS override (optional)") },
                    placeholder = { Text("Auto active network DNS", fontFamily = FontFamily.Monospace) },
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                )
                OutlinedButton(
                    onClick = {
                        val trimmed = upstreamInput.trim()
                        if (trimmed.isNotEmpty() && !CidrRouting.isValidIpLiteral(trimmed)) {
                            upstreamError = "Enter an IPv4 or IPv6 address literal (for example 9.9.9.9), or leave blank for automatic."
                        } else {
                            upstreamError = null
                            onUpdatePrefs { it.copy(upstreamDnsOverride = trimmed) }
                        }
                    },
                ) {
                    Text("Save")
                }
            }
            upstreamError?.let { Text(it, color = p.danger, fontSize = 12.sp) }
            MetricPair("Known DoH IPv4 blocked", dohBlockedIpv4().size.toString(), monospace = true)
            MetricPair("Known DoH IPv6 blocked", dohBlockedIpv6().size.toString(), monospace = true)
            val privateDnsLabel = when (health.privateDnsMode.lowercase()) {
                "hostname" -> "Strict mode"
                "opportunistic" -> "Automatic"
                "off" -> "Off"
                else -> "Unknown"
            }
            MetricPair("Private DNS", privateDnsLabel)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = onOpenNetworkSettings, modifier = Modifier.weight(1f)) {
                    Text("Private DNS")
                }
                OutlinedButton(onClick = onOpenVpnSettings, modifier = Modifier.weight(1f)) {
                    Text("VPN settings")
                }
            }
            OutlinedButton(onClick = onOpenBatterySettings, modifier = Modifier.fillMaxWidth()) {
                Text("Battery optimization settings")
            }
        }

        // Block backup and transfer via Android SAF
        SectionLabel("Backup and transfer")
        SurfaceCard {
            Text(
                text = "Share blocks between desktop Bastion and Android as versioned JSON. Password hashes and device boot IDs are stripped on export.",
                color = p.textMuted,
                fontSize = 12.sp,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                    onClick = { exportLauncher.launch("bastion-blocks.json") },
                    enabled = !transferBusy,
                    modifier = Modifier.weight(1f),
                ) {
                    Text("Export JSON")
                }
                OutlinedButton(
                    onClick = {
                        importLauncher.launch(arrayOf("application/json", "text/plain", "*/*"))
                    },
                    enabled = !transferBusy,
                    modifier = Modifier.weight(1f),
                ) {
                    Text("Import JSON")
                }
            }
            transferStatus?.let { Text(it, color = p.ok, fontSize = 12.sp) }
            transferError?.let { Text(it, color = p.danger, fontSize = 12.sp) }

            val activePreview = importPreview
            val rawForImport = importJson
            if (activePreview != null && rawForImport != null) {
                HorizontalDivider(color = p.border)
                Text("Mode", color = p.textSecondary, fontSize = 12.sp, fontWeight = FontWeight.Medium)
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    ImportMode.entries.forEach { mode ->
                        FilterChip(
                            selected = importMode == mode,
                            enabled = !transferBusy,
                            onClick = {
                                if (importMode != mode && !transferBusy) {
                                    importMode = mode
                                    refreshPreview(rawForImport, mode, duplicateStrategy)
                                }
                            },
                            label = { Text(mode.label) },
                        )
                    }
                }
                Text("Duplicates", color = p.textSecondary, fontSize = 12.sp, fontWeight = FontWeight.Medium)
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    DuplicateStrategy.entries.forEach { strategy ->
                        FilterChip(
                            selected = duplicateStrategy == strategy,
                            enabled = !transferBusy,
                            onClick = {
                                if (duplicateStrategy != strategy && !transferBusy) {
                                    duplicateStrategy = strategy
                                    refreshPreview(rawForImport, importMode, strategy)
                                }
                            },
                            label = { Text(strategy.label) },
                        )
                    }
                }
                Text(
                    text = ExportImportSupport.formatPreviewCounts(activePreview),
                    color = if (activePreview.canApply) p.textPrimary else p.danger,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                )
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    activePreview.items.forEach { item ->
                        val badgeColor = when (item.action) {
                            "create" -> p.ok
                            "update", "rename" -> p.accent
                            "delete" -> p.warn
                            "reject" -> p.danger
                            else -> p.textMuted
                        }
                        val displayName = if (!item.targetName.isNullOrBlank() && item.targetName != item.name) {
                            "${item.name} -> ${item.targetName}"
                        } else {
                            item.name
                        }
                        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                PillBadge(text = ExportImportSupport.actionLabel(item.action), color = badgeColor)
                                Text(
                                    text = displayName,
                                    color = p.textPrimary,
                                    fontSize = 13.sp,
                                    fontWeight = FontWeight.Medium,
                                    modifier = Modifier.weight(1f),
                                )
                            }
                            Text(
                                text = "${pluralize(item.webRuleCount, "site")} · ${pluralize(item.appRuleCount, "app")} · ${item.lockLabel}",
                                color = p.textMuted,
                                fontSize = 11.sp,
                            )
                            item.reason?.let {
                                Text(
                                    text = it,
                                    color = if (item.action == "reject") p.danger else p.textMuted,
                                    fontSize = 11.sp,
                                )
                            }
                            item.warning?.let {
                                Text(text = it, color = p.warn, fontSize = 11.sp)
                            }
                        }
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.End,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    TextButton(
                        onClick = {
                            importPreview = null
                            importJson = null
                            transferError = null
                        },
                        enabled = !transferBusy,
                    ) {
                        Text("Cancel")
                    }
                    Button(
                        onClick = {
                            scope.launch {
                                transferBusy = true
                                transferError = null
                                onApplyImport(rawForImport, importMode, duplicateStrategy)
                                    .onSuccess { applied ->
                                        transferStatus = ExportImportSupport.formatAppliedSummary(applied)
                                        importPreview = null
                                        importJson = null
                                        onBlocksImported()
                                    }
                                    .onFailure { err ->
                                        transferError = ExportImportSupport.formatErrorMessage(err)
                                    }
                                transferBusy = false
                            }
                        },
                        enabled = activePreview.canApply && !transferBusy,
                    ) {
                        Text("Apply import")
                    }
                }
            }
        }

        // Standalone app guard (runs without local VPN)
        SectionLabel("App guard (without VPN)")
        val appGuardStatus = AppEnforcementPolicy.resolveStatus(
            appBlockingDesiredEnabled = prefs.appBlockingDesiredEnabled,
            appGuardRunning = appGuardRunning,
            vpnRunning = health.vpnRunning,
            usageStatsGranted = health.usageStatsGranted,
        )
        val (appGuardLabel, appGuardColor) = when (appGuardStatus) {
            AppGuardStatus.ACTIVE -> "Active" to p.ok
            AppGuardStatus.PAUSED_FOR_VPN -> "VPN active" to p.ok
            AppGuardStatus.NEEDS_USAGE_ACCESS -> "Needs access" to p.warn
            AppGuardStatus.STARTING -> "Starting" to p.warn
            AppGuardStatus.OFF -> "Off" to p.idle
        }
        SurfaceCard {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    "Run app guard without VPN",
                    color = p.textPrimary,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.Medium,
                    modifier = Modifier.weight(1f),
                )
                PillBadge(text = appGuardLabel, color = appGuardColor)
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = if (appGuardStatus == AppGuardStatus.PAUSED_FOR_VPN) {
                        "Local VPN already monitors app rules, allowances, and break cycles. Standalone mode resumes automatically if VPN stops."
                    } else {
                        "Monitors foreground app rules, time allowances, and break cycles when local VPN is off."
                    },
                    color = p.textMuted,
                    fontSize = 12.sp,
                    modifier = Modifier.weight(1f),
                )
                Switch(
                    checked = prefs.appBlockingDesiredEnabled,
                    onCheckedChange = onToggleAppGuard,
                    modifier = Modifier.testTag(APP_GUARD_TOGGLE_TAG),
                )
            }
            if (!health.usageStatsGranted) {
                Text(
                    text = "Usage access is needed to detect foreground apps and track allowances.",
                    color = p.warn,
                    fontSize = 12.sp,
                )
                OutlinedButton(onClick = onOpenUsageAccessSettings, modifier = Modifier.fillMaxWidth()) {
                    Text("Grant usage access")
                }
            }
        }

        // Optional AccessibilityService for instant app blocking & best-effort browser URL/path rules
        SectionLabel("Instant and URL blocking (optional)")
        val restrictedCopy = RestrictedSettingsGuide.copyFor(health.restrictedSettingsStatus, Build.VERSION.SDK_INT)
        val hasConsent = AccessibilityDisclosurePolicy.hasValidConsent(
            prefs.accessibilityDisclosureAccepted,
            prefs.accessibilityDisclosureVersion,
        )
        val (a11yStatusLabel, a11yStatusColor) = when {
            health.accessibilityEnabled && health.accessibilityConnected && health.urlInspectionDegradedBrowser != null ->
                "Degraded" to p.warn
            health.accessibilityEnabled && health.accessibilityConnected ->
                "Active" to p.ok
            health.accessibilityEnabled ->
                "Reconnect" to p.warn
            health.accessibilityOptInEnabled && health.restrictedSettingsStatus == RestrictedSettingsStatus.LIKELY_RESTRICTED ->
                "Restricted" to p.warn
            health.accessibilityOptInEnabled ->
                "Turned off" to p.warn
            else ->
                "Not enabled" to p.idle
        }
        SurfaceCard {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(
                        "Accessibility guard",
                        color = p.textPrimary,
                        fontSize = 14.sp,
                        fontWeight = FontWeight.Medium,
                    )
                    Text(
                        "Instant foreground app blocking and best-effort address-bar URL rules for Chrome, Brave, Edge, and Firefox.",
                        color = p.textMuted,
                        fontSize = 12.sp,
                    )
                }
                PillBadge(text = a11yStatusLabel, color = a11yStatusColor)
            }

            if (hasConsent) {
                HorizontalDivider(color = p.border)
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            "Inspect browser address-bar URLs",
                            color = p.textPrimary,
                            fontSize = 14.sp,
                            fontWeight = FontWeight.Medium,
                        )
                        Text(
                            "Strictly on-device in memory. Never logged, stored, or uploaded.",
                            color = p.textMuted,
                            fontSize = 12.sp,
                        )
                    }
                    Switch(
                        checked = prefs.accessibilityUrlInspectionEnabled,
                        onCheckedChange = { on ->
                            onUpdatePrefs { it.copy(accessibilityUrlInspectionEnabled = on) }
                        },
                    )
                }
                MetricPair("Instant app blocks", accessibilitySnapshot.instantBlocksCount.toString(), monospace = true)
                MetricPair("URL rule blocks", accessibilitySnapshot.urlBlocksCount.toString(), monospace = true)
                health.urlInspectionDegradedBrowser?.let { browser ->
                    Text(
                        text = "Address-bar layout unavailable for $browser. Domain-level DNS blocking still applies.",
                        color = p.warn,
                        fontSize = 12.sp,
                    )
                }
                OutlinedButton(onClick = onOpenAccessibilitySettings, modifier = Modifier.fillMaxWidth()) {
                    Text("Accessibility settings")
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    TextButton(onClick = onRequestEnableAccessibility) {
                        Text("Review disclosure")
                    }
                    TextButton(onClick = onWithdrawAccessibilityConsent) {
                        Text("Withdraw consent", color = p.danger)
                    }
                }
            } else {
                Text(
                    text = "Not a disability tool. Requires reading the standalone disclosure and giving consent before opening Android Accessibility settings.",
                    color = p.textSecondary,
                    fontSize = 12.sp,
                )
                OutlinedButton(onClick = onRequestEnableAccessibility, modifier = Modifier.fillMaxWidth()) {
                    Text("Enable Accessibility guard")
                }
            }

            if (restrictedCopy != null && !health.accessibilityEnabled) {
                HorizontalDivider(color = p.border)
                Text(
                    text = restrictedCopy.title,
                    color = p.warn,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                )
                Text(
                    text = restrictedCopy.summary,
                    color = p.textSecondary,
                    fontSize = 12.sp,
                )
                restrictedCopy.steps.forEachIndexed { idx, step ->
                    Text(
                        text = "${idx + 1}. $step",
                        color = p.textPrimary,
                        fontSize = 12.sp,
                    )
                }
                OutlinedButton(onClick = onOpenAppInfo, modifier = Modifier.fillMaxWidth()) {
                    Text("Open App Info")
                }
            }
        }

        // Opt-in Firefox for Android loopback companion bridge
        SectionLabel("Firefox for Android companion (optional)")
        val hasBridgeToken = !prefs.firefoxBridgeTokenHash.isNullOrBlank()
        val isBridgePaired = !prefs.firefoxBridgePairedOrigin.isNullOrBlank()
        val lastHeartbeat = prefs.firefoxBridgeLastHeartbeatAtSecs
        val heartbeatRecent = lastHeartbeat != null &&
            (nowEpochSecs - lastHeartbeat) <= FirefoxBridgeSecurity.STALE_HEARTBEAT_SECS
        val (bridgeBadgeText, bridgeBadgeColor) = when {
            !prefs.firefoxBridgeEnabled -> "Not enabled" to p.idle
            !firefoxBridgeSnapshot.running -> "Stopped" to p.warn
            !hasBridgeToken || !isBridgePaired -> "Not paired" to p.warn
            heartbeatRecent -> "Connected" to p.ok
            else -> "Waiting" to p.warn
        }
        SurfaceCard {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(
                        "Loopback companion bridge",
                        color = p.textPrimary,
                        fontSize = 14.sp,
                        fontWeight = FontWeight.Medium,
                    )
                    Text(
                        "Connects only inside this phone so Firefox can check page rules and track tab time. Other devices on your network cannot reach it.",
                        color = p.textMuted,
                        fontSize = 12.sp,
                    )
                }
                PillBadge(text = bridgeBadgeText, color = bridgeBadgeColor)
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    "Enable Firefox companion",
                    color = p.textPrimary,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.Medium,
                )
                Switch(
                    checked = prefs.firefoxBridgeEnabled,
                    onCheckedChange = { enabled ->
                        if (!enabled) {
                            freshlyGeneratedToken = null
                            bridgeTokenCopied = false
                        }
                        onSetFirefoxBridgeEnabled(enabled)
                    },
                )
            }
            if (prefs.firefoxBridgeEnabled) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(
                        value = bridgePortInput,
                        onValueChange = { bridgePortInput = it },
                        label = { Text("Local port (1024–65535)") },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                    )
                    OutlinedButton(
                        onClick = {
                            val parsed = bridgePortInput.trim().toIntOrNull()
                            if (parsed == null || !FirefoxBridgeSecurity.isValidLoopbackPort(parsed)) {
                                bridgePortError = "Enter a port from 1024 to 65535."
                            } else {
                                bridgePortError = null
                                onSetFirefoxBridgePort(parsed)
                            }
                        },
                    ) {
                        Text("Save")
                    }
                }
                bridgePortError?.let { Text(it, color = p.danger, fontSize = 12.sp) }
                MetricPair(
                    "Local address",
                    "http://127.0.0.1:${if (firefoxBridgeSnapshot.port > 0) firefoxBridgeSnapshot.port else prefs.firefoxBridgePort}",
                    monospace = true,
                )
                MetricPair(
                    "Pairing status",
                    when {
                        isBridgePaired -> "Paired"
                        hasBridgeToken -> "Waiting for Firefox"
                        else -> "Not paired"
                    },
                )
                if (lastHeartbeat != null) {
                    val ageSecs = (nowEpochSecs - lastHeartbeat).coerceAtLeast(0L)
                    MetricPair(
                        "Last check",
                        if (ageSecs < 5L) "Just now" else "${ageSecs}s ago",
                        monospace = ageSecs >= 5L,
                    )
                }
                firefoxBridgeSnapshot.lastError?.let {
                    Text("Bridge error: $it", color = p.danger, fontSize = 12.sp)
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = {
                            scope.launch {
                                val token = onGenerateFirefoxBridgeToken()
                                if (token.isNotEmpty()) {
                                    freshlyGeneratedToken = token
                                    bridgeTokenCopied = false
                                }
                            }
                        },
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("Generate pairing code")
                    }
                    if (hasBridgeToken || isBridgePaired) {
                        TextButton(
                            onClick = {
                                freshlyGeneratedToken = null
                                bridgeTokenCopied = false
                                onRevokeFirefoxBridgePairing()
                            },
                        ) {
                            Text("Unpair", color = p.danger)
                        }
                    }
                }
                freshlyGeneratedToken?.let { token ->
                    HorizontalDivider(color = p.border)
                    Text(
                        "One-time pairing code (shown once)",
                        color = p.warn,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Text(
                        text = token,
                        color = p.textPrimary,
                        fontSize = 12.sp,
                        fontFamily = FontFamily.Monospace,
                        modifier = Modifier
                            .fillMaxWidth()
                            .background(p.bgElevated, RoundedCornerShape(8.dp))
                            .border(1.dp, p.borderStrong, RoundedCornerShape(8.dp))
                            .padding(10.dp),
                    )
                    Text(
                        "Copy this code into the Bastion Firefox for Android extension. Bastion keeps only a hash of it.",
                        color = p.textMuted,
                        fontSize = 11.sp,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            onClick = {
                                val cm = context.getSystemService(ClipboardManager::class.java)
                                val clip = ClipData.newPlainText("Bastion pairing code", token)
                                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                                    clip.description.extras = PersistableBundle().apply {
                                        putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                                    }
                                }
                                cm?.setPrimaryClip(clip)
                                bridgeTokenCopied = true
                            },
                        ) {
                            Text(if (bridgeTokenCopied) "Copied" else "Copy code")
                        }
                        TextButton(
                            onClick = {
                                freshlyGeneratedToken = null
                                bridgeTokenCopied = false
                            },
                        ) {
                            Text("Hide")
                        }
                    }
                }
                HorizontalDivider(color = p.border)
                Text(
                    FirefoxBridgeFallbackNotices.PRIVATE_BROWSING_TITLE,
                    color = p.warn,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                )
                Text(
                    FirefoxBridgeFallbackNotices.PRIVATE_BROWSING_DETAIL,
                    color = p.textMuted,
                    fontSize = 12.sp,
                )
                Text(
                    FirefoxBridgeFallbackNotices.DISABLED_EXTENSION_TITLE,
                    color = p.textPrimary,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                )
                Text(
                    FirefoxBridgeFallbackNotices.DISABLED_EXTENSION_DETAIL,
                    color = p.textMuted,
                    fontSize = 12.sp,
                )
                Text(
                    FirefoxBridgeFallbackNotices.AMO_SIGNING_NOTE,
                    color = p.textMuted,
                    fontSize = 11.sp,
                )
            }
        }

        DeviceOwnerSection(
            prefs = prefs,
            onUpdateDeviceOwnerPrefs = onUpdateDeviceOwnerPrefs,
            onListEngagedLocks = onListEngagedLocks,
            onVerifyLockProof = onVerifyLockProof,
            onGenerateChallenge = onGenerateChallenge,
            onReleaseDeviceOwner = onReleaseDeviceOwner,
            onStartLockTask = onStartLockTask,
            onStopLockTask = onStopLockTask,
        )

        // Opt-in encrypted LAN sync (direct local TCP, no cloud relay)
        SectionLabel("Encrypted LAN sync")
        SurfaceCard {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(
                        "Enable encrypted LAN sync",
                        color = p.textPrimary,
                        fontSize = 14.sp,
                        fontWeight = FontWeight.Medium,
                    )
                    Text(
                        "Opt-in direct sync over local Wi-Fi with no cloud servers.",
                        color = p.textMuted,
                        fontSize = 12.sp,
                    )
                }
                Switch(
                    checked = prefs.syncEnabled,
                    onCheckedChange = { checked ->
                        syncError = null
                        onUpdatePrefs { it.copy(syncEnabled = checked) }
                    },
                )
            }
            if (prefs.syncEnabled) {
                HorizontalDivider(color = p.border)
                Text(
                    "Paste the pairing code from Bastion desktop Settings.",
                    color = p.textMuted,
                    fontSize = 12.sp,
                )
                OutlinedTextField(
                    value = syncUriInput,
                    onValueChange = {
                        syncUriInput = it
                        syncError = null
                    },
                    label = { Text("Pairing URI") },
                    placeholder = { Text("bastion-sync://v1?...") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = syncEndpointInput,
                    onValueChange = {
                        syncEndpointInput = it
                        syncError = null
                    },
                    label = { Text("Manual host:port (optional)") },
                    placeholder = { Text("192.168.1.10:${SyncSupport.DEFAULT_PORT}") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Button(
                    onClick = {
                        val uri = syncUriInput.trim()
                        if (!SyncSupport.looksLikePairingPayload(uri)) {
                            syncError = "Paste a valid bastion-sync://v1?... pairing URI."
                            return@Button
                        }
                        val endpointOverride = syncEndpointInput.trim().takeIf { it.isNotEmpty() }
                        if (endpointOverride != null) {
                            val check = SyncSupport.validateEndpoint(endpointOverride)
                            if (check.isFailure) {
                                syncError = check.exceptionOrNull()?.message
                                return@Button
                            }
                        }
                        syncBusy = true
                        syncStatus = null
                        syncError = null
                        scope.launch {
                            onPairAndSync(uri, endpointOverride)
                                .onSuccess { result ->
                                    syncUriInput = ""
                                    syncStatus = SyncSupport.formatSyncSummary(
                                        result.peerName,
                                        result.sas,
                                        result.createdCount.toInt(),
                                        result.updatedCount.toInt(),
                                        result.preservedLockCount.toInt(),
                                    )
                                    onBlocksImported()
                                }
                                .onFailure { err ->
                                    syncError = SyncSupport.formatErrorMessage(err)
                                }
                            syncBusy = false
                        }
                    },
                    enabled = !syncBusy,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(if (syncBusy) "Syncing..." else "Pair and sync")
                }
                syncStatus?.let { Text(it, color = p.ok, fontSize = 12.sp) }
                syncError?.let { Text(it, color = p.danger, fontSize = 12.sp) }

                if (syncPeers.isNotEmpty()) {
                    HorizontalDivider(color = p.border)
                    Text("Paired devices", color = p.textSecondary, fontSize = 12.sp, fontWeight = FontWeight.Medium)
                    syncPeers.forEach { peer ->
                        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        peer.peerName,
                                        color = p.textPrimary,
                                        fontSize = 13.sp,
                                        fontWeight = FontWeight.Medium,
                                    )
                                    Text(
                                        "${peer.endpoint} · code ${peer.lastSas.ifBlank { "pending" }}",
                                        color = p.textMuted,
                                        fontSize = 11.sp,
                                    )
                                }
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                OutlinedButton(
                                    onClick = {
                                        syncBusy = true
                                        syncStatus = null
                                        syncError = null
                                        scope.launch {
                                            onSyncWithPeer(peer.peerId, null)
                                                .onSuccess { result ->
                                                    syncStatus = SyncSupport.formatSyncSummary(
                                                        result.peerName,
                                                        result.sas,
                                                        result.createdCount.toInt(),
                                                        result.updatedCount.toInt(),
                                                        result.preservedLockCount.toInt(),
                                                    )
                                                    onBlocksImported()
                                                }
                                                .onFailure { err ->
                                                    syncError = SyncSupport.formatErrorMessage(err)
                                                }
                                            syncBusy = false
                                        }
                                    },
                                    enabled = !syncBusy,
                                ) {
                                    Text("Sync now")
                                }
                                TextButton(
                                    onClick = {
                                        scope.launch {
                                            onRemoveSyncPeer(peer.peerId)
                                            syncStatus = "Removed ${peer.peerName}."
                                        }
                                    },
                                    enabled = !syncBusy,
                                ) {
                                    Text("Remove")
                                }
                            }
                        }
                    }
                }
            }
        }

        // Privacy, limitations, and safe recovery
        SectionLabel("Privacy and recovery")
        SurfaceCard {
            MetricPair("Version", BuildConfig.VERSION_NAME, monospace = true)
            Text(
                text = "Zero remote servers, user accounts, or analytics SDKs. DNS queries and optional address-bar URL checks run strictly in memory and are never logged or uploaded.",
                color = p.textSecondary,
                fontSize = 12.sp,
            )
            HorizontalDivider(color = p.border)
            Text(
                text = "Known bypasses on non-root Android",
                color = p.textPrimary,
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold,
            )
            AccessibilityDisclosurePolicy.knownBypasses.forEach { bypass ->
                Text(
                    text = "${bypass.title}: ${bypass.detail}",
                    color = p.textMuted,
                    fontSize = 12.sp,
                )
            }
            HorizontalDivider(color = p.border)
            Text(
                text = "Other limits: one active VPN per profile, raw ICMP/ICMPv6 ping is dropped inside the relay, DoH to unlisted IPs can bypass DNS filtering, and clearing app data resets locks and clock anchors.",
                color = p.textMuted,
                fontSize = 12.sp,
            )
            Text(
                text = "Safe recovery: turn off VPN in Quick Settings, disable Accessibility, revoke Usage Access in Settings, Force Stop, or boot into Safe Mode to restore normal access immediately.",
                color = p.textMuted,
                fontSize = 12.sp,
            )
            TextButton(onClick = { showDiagnostics = !showDiagnostics }) {
                Text(if (showDiagnostics) "Hide diagnostics" else "Show diagnostics")
            }
            if (showDiagnostics) {
                OutlinedButton(
                    onClick = {
                        if (diagRunning) return@OutlinedButton
                        diagRunning = true
                        scope.launch {
                            diagOutput = withContext(Dispatchers.Default) {
                                try {
                                    val nowSecs = System.currentTimeMillis() / 1000L
                                    val probe = probeTimezone(nowSecs, TimeZone.getDefault().id)
                                    val salt = ByteArray(16).also { SecureRandom().nextBytes(it) }
                                    val t0 = System.nanoTime()
                                    val lockJson = createPasswordLockJson("bastion-diag-check", salt)
                                    val t1 = System.nanoTime()
                                    val ok = verifyLockProof(lockJson, FfiProof.Password("bastion-diag-check"))
                                    val t2 = System.nanoTime()
                                    "zone=${probe.resolvedIanaName} fallback=${probe.usedFallback} hash=${(t1 - t0) / 1_000_000L}ms verify=${(t2 - t1) / 1_000_000L}ms ok=$ok"
                                } catch (t: Throwable) {
                                    "Diagnostic check failed: ${t.message ?: t::class.java.simpleName}"
                                }
                            }
                            diagRunning = false
                        }
                    },
                    enabled = !diagRunning,
                ) {
                    Text(if (diagRunning) "Running check..." else "Run timezone and Argon2id check")
                }
                diagOutput?.let {
                    Text(it, color = p.textSecondary, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                }
            }
        }
    }
}
