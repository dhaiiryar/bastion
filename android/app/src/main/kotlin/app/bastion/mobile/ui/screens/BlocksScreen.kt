package app.bastion.mobile.ui.screens

import android.app.TimePickerDialog
import android.content.Context
import android.content.Intent
import android.text.format.DateFormat
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.MoreVert
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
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
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.bastion.mobile.core.CoreAllowance
import app.bastion.mobile.core.CoreBlockSettings
import app.bastion.mobile.core.CoreBreakConfig
import app.bastion.mobile.core.CoreLock
import app.bastion.mobile.core.CoreRefillPeriod
import app.bastion.mobile.core.CoreSchedule
import app.bastion.mobile.core.CoreTimeSlot
import app.bastion.mobile.core.CustomTimeRule
import app.bastion.mobile.core.ManagedBlock
import app.bastion.mobile.core.SavedBlockPermissionPolicy
import app.bastion.mobile.core.SchedulePreset
import app.bastion.mobile.core.SchedulePresets
import app.bastion.mobile.core.allowancePeriodLabel
import app.bastion.mobile.core.allowanceResetText
import app.bastion.mobile.core.blockPlainSummary
import app.bastion.mobile.core.formatCountdownClock
import app.bastion.mobile.core.formatDurationCompact
import app.bastion.mobile.core.formatMinuteOfDay12h
import app.bastion.mobile.core.partitionAppRules
import app.bastion.mobile.core.sentenceCaseMessage
import app.bastion.mobile.core.splitWebRuleEntries
import app.bastion.mobile.data.MutationResult
import app.bastion.mobile.ui.components.PageHeader
import app.bastion.mobile.ui.components.PillBadge
import app.bastion.mobile.ui.components.StatusDot
import app.bastion.mobile.ui.components.SurfaceCard
import app.bastion.mobile.ui.theme.LocalBastionPalette
import kotlinx.coroutines.launch
import uniffi.bastion_mobile_ffi.FfiProof

import java.text.SimpleDateFormat
import java.time.OffsetDateTime
import java.time.ZoneId
import java.util.Date
import java.util.Locale

internal data class InstalledAppItem(val label: String, val packageName: String)

private sealed interface PendingUnlock {
    data class Update(
        val block: ManagedBlock,
        val settings: CoreBlockSettings,
        val lock: CoreLock,
        val error: String,
    ) : PendingUnlock

    data class Delete(val block: ManagedBlock, val error: String) : PendingUnlock
}

private val ALLOWANCE_PRESETS = listOf(15L to "15 min", 30L to "30 min", 60L to "1 hour")

@Composable
fun BlocksScreen(
    blocks: List<ManagedBlock>,
    initialEditBlockId: String? = null,
    onInitialEditHandled: () -> Unit = {},
    onCreateBlock: suspend (CoreBlockSettings, CoreLock) -> MutationResult,
    onUpdateBlock: suspend (String, CoreBlockSettings, CoreLock, FfiProof) -> MutationResult,
    onDeleteBlock: suspend (String, FfiProof) -> MutationResult,
    onResetBreak: suspend (String) -> Unit,
    buildTimerLock: suspend (Long) -> CoreLock,
    buildRandomTextLock: (Int) -> CoreLock,
    buildRestartLock: suspend () -> CoreLock,
    buildPasswordLock: suspend (String) -> CoreLock,
    generateChallenge: (Int) -> String,
    usageAccessGranted: Boolean = true,
    onOpenUsageAccessSettings: () -> Unit = {},
    onRequestVpnForSavedBlock: () -> Unit = {},
) {
    val p = LocalBastionPalette.current
    val scope = rememberCoroutineScope()
    var showCreate by remember { mutableStateOf(false) }
    var editingBlock by remember { mutableStateOf<ManagedBlock?>(null) }
    var pendingUnlock by remember { mutableStateOf<PendingUnlock?>(null) }
    var deleteTarget by remember { mutableStateOf<ManagedBlock?>(null) }
    var notice by remember { mutableStateOf<String?>(null) }
    var showUsageAccessPrompt by remember { mutableStateOf(false) }
    var pendingVpnPrompt by remember { mutableStateOf(false) }

    LaunchedEffect(initialEditBlockId, blocks) {
        val targetId = initialEditBlockId ?: return@LaunchedEffect
        if (blocks.isNotEmpty()) {
            val target = blocks.firstOrNull { it.id == targetId }
            if (target != null) editingBlock = target
            onInitialEditHandled()
        }
    }

    fun askForPermissionsAfterSaving(settings: CoreBlockSettings) {
        val needsUsageAccess = SavedBlockPermissionPolicy.needsUsageAccess(settings, usageAccessGranted)
        val needsVpn = SavedBlockPermissionPolicy.needsVpnConsent(settings)
        if (needsUsageAccess) {
            pendingVpnPrompt = needsVpn
            showUsageAccessPrompt = true
        } else if (needsVpn) {
            onRequestVpnForSavedBlock()
        }
    }

    fun finishUsageAccessPrompt() {
        showUsageAccessPrompt = false
        if (pendingVpnPrompt) {
            pendingVpnPrompt = false
            onRequestVpnForSavedBlock()
        }
    }

    fun deleteBlock(managed: ManagedBlock) {
        scope.launch {
            when (val res = onDeleteBlock(managed.id, FfiProof.None)) {
                MutationResult.Success -> notice = null
                is MutationResult.Rejected -> pendingUnlock = PendingUnlock.Delete(managed, res.message)
                is MutationResult.Error -> notice = res.message
            }
        }
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        PageHeader(
            title = "Blocks",
            subtitle = "Apps and websites you block",
            trailing = {
                Button(
                    onClick = { showCreate = true },
                    colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.accentFg),
                ) {
                    Text("Add a block")
                }
            },
        )

        notice?.let {
            Text(it, color = p.warn, fontSize = 12.sp)
        }

        if (blocks.isEmpty()) {
            SurfaceCard {
                Text("No blocks yet", color = p.textPrimary, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                Text(
                    "Add a block to choose the apps and websites you want to block.",
                    color = p.textSecondary,
                    fontSize = 13.sp,
                )
            }
        } else {
            blocks.forEach { managed ->
                BlockCard(
                    managed = managed,
                    onOpen = { editingBlock = managed },
                    onToggle = { enabled ->
                        scope.launch {
                            val next = managed.block.settings.copy(enabled = enabled)
                            when (val res = onUpdateBlock(managed.id, next, managed.block.lock, FfiProof.None)) {
                                MutationResult.Success -> notice = null
                                is MutationResult.Rejected -> {
                                    pendingUnlock = PendingUnlock.Update(managed, next, managed.block.lock, res.message)
                                }
                                is MutationResult.Error -> notice = res.message
                            }
                        }
                    },
                    onRestartBreak = { scope.launch { onResetBreak(managed.id) } },
                    onDelete = { deleteTarget = managed },
                )
            }
        }
    }

    deleteTarget?.let { target ->
        AlertDialog(
            onDismissRequest = { deleteTarget = null },
            containerColor = p.bgElevated,
            title = { Text("Delete this block?") },
            text = { Text("This removes ${target.name} and its settings from this phone.") },
            confirmButton = {
                Button(
                    onClick = {
                        deleteTarget = null
                        deleteBlock(target)
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = p.danger, contentColor = p.accentFg),
                ) {
                    Text("Delete block")
                }
            },
            dismissButton = {
                TextButton(onClick = { deleteTarget = null }) {
                    Text("Cancel")
                }
            },
        )
    }

    if (showCreate) {
        BlockEditorDialog(
            title = "Add a block",
            initial = CoreBlockSettings(name = ""),
            initialLock = CoreLock(kind = "none"),
            usageAccessGranted = usageAccessGranted,
            buildTimerLock = buildTimerLock,
            buildRandomTextLock = buildRandomTextLock,
            buildRestartLock = buildRestartLock,
            buildPasswordLock = buildPasswordLock,
            onDismiss = { showCreate = false },
            onSave = { settings, lock, onError ->
                scope.launch {
                    when (val res = onCreateBlock(settings, lock)) {
                        MutationResult.Success -> {
                            showCreate = false
                            notice = null
                            askForPermissionsAfterSaving(settings)
                        }
                        is MutationResult.Rejected -> onError(res.message)
                        is MutationResult.Error -> onError(res.message)
                    }
                }
            },
        )
    }

    editingBlock?.let { target ->
        BlockEditorDialog(
            title = "Edit ${target.name}",
            initial = target.block.settings,
            initialLock = target.block.lock,
            usageAccessGranted = usageAccessGranted,
            buildTimerLock = buildTimerLock,
            buildRandomTextLock = buildRandomTextLock,
            buildRestartLock = buildRestartLock,
            buildPasswordLock = buildPasswordLock,
            onDismiss = { editingBlock = null },
            onSave = { settings, lock, onError ->
                scope.launch {
                    when (val res = onUpdateBlock(target.id, settings, lock, FfiProof.None)) {
                        MutationResult.Success -> {
                            editingBlock = null
                            notice = null
                            askForPermissionsAfterSaving(settings)
                        }
                        is MutationResult.Rejected -> {
                            editingBlock = null
                            pendingUnlock = PendingUnlock.Update(target, settings, lock, res.message)
                        }
                        is MutationResult.Error -> onError(res.message)
                    }
                }
            },
        )
    }

    pendingUnlock?.let { pending ->
        val block = when (pending) {
            is PendingUnlock.Update -> pending.block
            is PendingUnlock.Delete -> pending.block
        }
        val errMsg = when (pending) {
            is PendingUnlock.Update -> pending.error
            is PendingUnlock.Delete -> pending.error
        }
        UnlockProofDialog(
            block = block,
            initialError = errMsg,
            generateChallenge = generateChallenge,
            onDismiss = { pendingUnlock = null },
            onSubmit = { proof, onRejected ->
                scope.launch {
                    val res = when (pending) {
                        is PendingUnlock.Update -> onUpdateBlock(pending.block.id, pending.settings, pending.lock, proof)
                        is PendingUnlock.Delete -> onDeleteBlock(pending.block.id, proof)
                    }
                    when (res) {
                        MutationResult.Success -> {
                            val updatedSettings = (pending as? PendingUnlock.Update)?.settings
                            pendingUnlock = null
                            notice = null
                            if (updatedSettings != null) askForPermissionsAfterSaving(updatedSettings)
                        }
                        is MutationResult.Rejected -> onRejected(res.message)
                        is MutationResult.Error -> onRejected(res.message)
                    }
                }
            },
        )
    }

    if (showUsageAccessPrompt) {
        AlertDialog(
            onDismissRequest = { finishUsageAccessPrompt() },
            containerColor = p.bgElevated,
            title = { Text("Let Bastion see which app is open") },
            text = {
                Text(
                    "Bastion needs this to block apps and count time limits. It only sees the name of the app on screen, not what you do inside it.",
                    color = p.textPrimary,
                    fontSize = 14.sp,
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        finishUsageAccessPrompt()
                        onOpenUsageAccessSettings()
                    },
                ) {
                    Text("Open settings")
                }
            },
            dismissButton = {
                TextButton(onClick = { finishUsageAccessPrompt() }) {
                    Text("Not now")
                }
            },
        )
    }
}

@Composable
private fun BlockCard(
    managed: ManagedBlock,
    onOpen: () -> Unit,
    onToggle: (Boolean) -> Unit,
    onRestartBreak: () -> Unit,
    onDelete: () -> Unit,
) {
    val p = LocalBastionPalette.current
    val settings = managed.block.settings
    var menuOpen by remember(managed.id) { mutableStateOf(false) }
    val lock = managed.block.lock
    val statusColor = when {
        managed.lockedNow -> p.accent
        managed.activeNow -> p.ok
        managed.enabled -> p.warn
        else -> p.idle
    }
    SurfaceCard(modifier = Modifier.clickable(onClick = onOpen)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            StatusDot(color = statusColor, size = 8.dp)
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    text = managed.name,
                    color = p.textPrimary,
                    fontSize = 16.sp,
                    fontWeight = FontWeight.SemiBold,
                )
                Text(
                    text = blockPlainSummary(settings),
                    color = p.textSecondary,
                    fontSize = 12.sp,
                )
                managed.allowance?.let { allowance ->
                    val refillKind = settings.allowance?.refillPeriod?.kind ?: "daily"
                    val windowSecs = settings.allowance?.refillPeriod?.windowSecs
                    Text(
                        text = if (allowance.exhausted) {
                            "Time's up · ${allowanceResetText(refillKind, windowSecs)}"
                        } else {
                            "${formatDurationCompact(allowance.remainingSecs)} left · ${allowanceResetText(refillKind, windowSecs)}"
                        },
                        color = if (allowance.exhausted) p.danger else p.warn,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Medium,
                    )
                    val frac = (allowance.usedSecs.toFloat() / allowance.limitSecs.coerceAtLeast(1L).toFloat()).coerceIn(0f, 1f)
                    LinearProgressIndicator(
                        progress = { frac },
                        modifier = Modifier.fillMaxWidth(),
                        color = if (allowance.exhausted) p.danger else p.warn,
                        trackColor = p.bgHover,
                    )
                }
                managed.breakPhase?.let { phase ->
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        val remaining = managed.breakRemainingSecs?.let(::formatCountdownClock) ?: "00:00"
                        val breakEndLabel = formatClockTime(
                            System.currentTimeMillis() / 1000L + (managed.breakRemainingSecs ?: 0L),
                        )
                        Text(
                            text = if (phase == "break") "Break until $breakEndLabel" else "Focus time · $remaining left",
                            color = if (phase == "break") p.ok else p.textSecondary,
                            fontSize = 12.sp,
                        )
                        TextButton(onClick = onRestartBreak) {
                            Text("Restart break", fontSize = 12.sp)
                        }
                    }
                }
            }
            IconButton(onClick = { menuOpen = true }) {
                Icon(
                    imageVector = Icons.Outlined.MoreVert,
                    contentDescription = "More options for ${managed.name}",
                    tint = p.textSecondary,
                )
            }
            Switch(
                checked = managed.enabled,
                onCheckedChange = onToggle,
            )
        }
        if (managed.lockedNow || lock.kind != "none" || settings.scheduleLock) {
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                if (managed.lockedNow || lock.kind != "none") {
                    PillBadge(
                        text = plainLockLabel(managed),
                        color = if (managed.lockedNow) p.accent else p.idle,
                    )
                }
                if (settings.scheduleLock) {
                    PillBadge(text = "Schedule fixed", color = p.warn)
                }
            }
        }
        DropdownMenu(
            expanded = menuOpen,
            onDismissRequest = { menuOpen = false },
        ) {
            DropdownMenuItem(
                text = { Text("Delete block", color = p.danger) },
                onClick = {
                    menuOpen = false
                    onDelete()
                },
            )
        }
    }
}

private fun plainLockLabel(managed: ManagedBlock): String {
    val lock = managed.block.lock
    if (managed.lockedNow && lock.kind == "until") {
        return formatLockEnd(lock.end)?.let { "Locked until $it" } ?: "Locked"
    }
    if (managed.lockedNow) return "Locked"
    return when (lock.kind) {
        "until" -> "Locked for a set time"
        "random_text" -> "Typing challenge lock"
        "restart" -> "Locked until restart"
        "password" -> "Password lock"
        else -> "No lock"
    }
}

private fun formatClockTime(epochSecs: Long): String =
    SimpleDateFormat("h:mm a", Locale.getDefault()).format(Date(epochSecs * 1000L))

private fun formatLockEnd(end: String?): String? {
    if (end.isNullOrBlank()) return null
    return runCatching {
        OffsetDateTime.parse(end)
            .atZoneSameInstant(ZoneId.systemDefault())
            .format(java.time.format.DateTimeFormatter.ofPattern("h:mm a", Locale.getDefault()))
    }.getOrNull()
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun BlockEditorDialog(
    title: String,
    initial: CoreBlockSettings,
    initialLock: CoreLock,
    usageAccessGranted: Boolean,
    buildTimerLock: suspend (Long) -> CoreLock,
    buildRandomTextLock: (Int) -> CoreLock,
    buildRestartLock: suspend () -> CoreLock,
    buildPasswordLock: suspend (String) -> CoreLock,
    onDismiss: () -> Unit,
    onSave: (CoreBlockSettings, CoreLock, onError: (String) -> Unit) -> Unit,
) {
    val context = LocalContext.current
    val p = LocalBastionPalette.current
    val dialogScope = rememberCoroutineScope()
    var saving by remember { mutableStateOf(false) }
    var localError by remember { mutableStateOf<String?>(null) }

    var name by remember { mutableStateOf(initial.name) }
    var mode by remember { mutableStateOf(initial.mode) }
    var webText by remember { mutableStateOf(initial.webRules.joinToString("\n")) }
    val initialAppRules = remember(initial.appRules) { partitionAppRules(initial.appRules) }
    var appPackages by remember(initial.appRules) { mutableStateOf(initialAppRules.androidPackages) }
    var showAppPicker by remember { mutableStateOf(false) }

    var schedule by remember { mutableStateOf(initial.schedule) }
    var scheduleLock by remember { mutableStateOf(initial.scheduleLock) }
    var customRules by remember {
        mutableStateOf(
            SchedulePresets.rulesFrom(initial.schedule).ifEmpty { listOf(SchedulePresets.defaultCustomRule()) },
        )
    }
    val preset = SchedulePresets.detect(schedule)

    var allowanceEnabled by remember { mutableStateOf(initial.allowance != null) }
    val initialLimitMins = (initial.allowance?.dailyLimitSecs ?: 1800L) / 60L
    var allowanceMins by remember { mutableStateOf(initialLimitMins.toString()) }
    var allowanceCustom by remember {
        mutableStateOf(initial.allowance != null && ALLOWANCE_PRESETS.none { it.first == initialLimitMins })
    }
    var refillKind by remember { mutableStateOf(initial.allowance?.refillPeriod?.kind ?: "daily") }
    var rollingHours by remember {
        mutableStateOf(((initial.allowance?.refillPeriod?.windowSecs ?: 86_400L) / 3600L).toString())
    }

    var breaksEnabled by remember { mutableStateOf(initial.breaks != null) }
    var workMins by remember { mutableStateOf(((initial.breaks?.workSecs ?: 1500L) / 60L).toString()) }
    var breakMins by remember { mutableStateOf(((initial.breaks?.breakSecs ?: 300L) / 60L).toString()) }

    var lockKind by remember { mutableStateOf(initialLock.kind) }
    // Keep empty when editing an existing timer lock so strengthening edits preserve the active deadline.
    var timerMins by remember { mutableStateOf(if (initialLock.kind == "until") "" else "60") }
    var randomLen by remember { mutableStateOf((initialLock.length ?: 16).toString()) }
    var passwordInput by remember { mutableStateOf("") }
    var showMoreOptions by remember { mutableStateOf(false) }

    fun selectPreset(target: SchedulePreset) {
        when (target) {
            SchedulePreset.ALWAYS -> {
                schedule = SchedulePresets.forPreset(target)
                scheduleLock = false
            }
            SchedulePreset.CUSTOM -> {
                if (customRules.isEmpty()) customRules = listOf(SchedulePresets.defaultCustomRule())
                schedule = SchedulePresets.fromRules(customRules)
            }
            else -> {
                schedule = SchedulePresets.forPreset(target)
                customRules = SchedulePresets.rulesFrom(schedule)
                    .ifEmpty { listOf(SchedulePresets.defaultCustomRule()) }
            }
        }
    }

    fun applyAdvancedSchedule(next: CoreSchedule) {
        schedule = next
        customRules = SchedulePresets.rulesFrom(next)
            .ifEmpty { listOf(SchedulePresets.defaultCustomRule()) }
        if (next.kind == "always") scheduleLock = false
    }

    fun updateCustomRules(nextRules: List<CustomTimeRule>) {
        customRules = nextRules
        schedule = SchedulePresets.fromRules(nextRules)
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = p.bgElevated,
        title = { Text(title) },
        text = {
            Column(
                modifier = Modifier
                    .heightIn(max = 500.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = { Text("Name this block") },
                    placeholder = { Text("For example: Social media") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )

                HorizontalDivider(color = p.border)
                Text("What to block", color = p.textPrimary, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                OutlinedTextField(
                    value = webText,
                    onValueChange = { webText = it },
                    label = {
                        Text(if (mode == "allowlist") "Only allow these websites" else "Block these websites")
                    },
                    placeholder = { Text("instagram.com\nyoutube.com", fontFamily = FontFamily.Monospace) },
                    minLines = 3,
                    maxLines = 5,
                    modifier = Modifier.fillMaxWidth(),
                )
                Text(
                    text = "One per line, like instagram.com or youtube.com.",
                    color = p.textMuted,
                    fontSize = 11.sp,
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("Apps to block (${appPackages.size})", color = p.textSecondary, fontSize = 13.sp)
                    OutlinedButton(onClick = { showAppPicker = true }) {
                        Text("Choose apps")
                    }
                }
                if (appPackages.isNotEmpty()) {
                    val apps = remember(context) { queryLaunchableApps(context) }
                    val selectedLabels = appPackages
                        .map { pkg -> apps.firstOrNull { it.packageName == pkg }?.label ?: pkg }
                        .sorted()
                    Text(
                        text = selectedLabels.joinToString(", "),
                        color = p.textMuted,
                        fontSize = 12.sp,
                    )
                    if (!usageAccessGranted) {
                        Text(
                            text = "Android will ask you to let Bastion see which app is open after you save.",
                            color = p.warn,
                            fontSize = 12.sp,
                        )
                    }
                }

                HorizontalDivider(color = p.border)
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("Time limit", color = p.textPrimary, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                    Switch(
                        checked = allowanceEnabled && mode != "allowlist",
                        onCheckedChange = { allowanceEnabled = it },
                        enabled = mode != "allowlist",
                    )
                }
                if (mode == "allowlist") {
                    Text(
                        text = "Time limits are not used with Only allow these websites.",
                        color = p.textMuted,
                        fontSize = 11.sp,
                    )
                } else if (allowanceEnabled) {
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        ALLOWANCE_PRESETS.forEach { (mins, label) ->
                            FilterChip(
                                selected = !allowanceCustom && allowanceMins.trim() == mins.toString(),
                                onClick = {
                                    allowanceCustom = false
                                    allowanceMins = mins.toString()
                                    allowanceEnabled = true
                                },
                                label = { Text(label) },
                            )
                        }
                        FilterChip(
                            selected = allowanceCustom,
                            onClick = {
                                allowanceCustom = true
                                allowanceEnabled = true
                            },
                            label = { Text("Custom") },
                        )
                    }
                    if (allowanceCustom) {
                        OutlinedTextField(
                            value = allowanceMins,
                            onValueChange = { allowanceMins = it },
                            label = { Text("Minutes allowed") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                    val hours = rollingHours.toLongOrNull()?.coerceIn(1L, 168L) ?: 24L
                    Text(
                        text = "${allowancePeriodLabel(refillKind, hours * 3600L)} · ${allowanceResetText(refillKind, hours * 3600L)}",
                        color = p.textSecondary,
                        fontSize = 12.sp,
                    )
                } else {
                    Text(
                        text = "Limit how long the blocked apps and websites can be used each day.",
                        color = p.textMuted,
                        fontSize = 11.sp,
                    )
                }

                HorizontalDivider(color = p.border)
                Text("When should it block?", color = p.textPrimary, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    SchedulePreset.entries.forEach { option ->
                        FilterChip(
                            selected = preset == option,
                            onClick = { selectPreset(option) },
                            label = { Text(option.label) },
                        )
                    }
                }
                Text(
                    text = when (preset) {
                        SchedulePreset.ALWAYS -> "This block stays on all day."
                        SchedulePreset.WEEKDAYS_9_TO_5 -> "Turns on Monday to Friday, 9:00 AM to 5:00 PM."
                        SchedulePreset.BEDTIME_10_TO_7 -> "Turns on every night from 10:00 PM to 7:00 AM."
                        SchedulePreset.CUSTOM -> "Pick the days and times below. Times follow your phone's time zone."
                    },
                    color = p.textSecondary,
                    fontSize = 12.sp,
                )
                if (preset == SchedulePreset.CUSTOM) {
                    customRules.forEachIndexed { index, rule ->
                        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp),
                            ) {
                                OutlinedButton(
                                    onClick = {
                                        openTimePicker(context, rule.startMinute) { picked ->
                                            updateCustomRules(
                                                customRules.toMutableList().also {
                                                    it[index] = rule.copy(startMinute = picked)
                                                },
                                            )
                                        }
                                    },
                                ) {
                                    Text("Starts ${formatMinuteOfDay12h(rule.startMinute)}")
                                }
                                OutlinedButton(
                                    onClick = {
                                        openTimePicker(context, rule.endMinute) { picked ->
                                            updateCustomRules(
                                                customRules.toMutableList().also {
                                                    it[index] = rule.copy(endMinute = picked)
                                                },
                                            )
                                        }
                                    },
                                ) {
                                    Text("Ends ${formatMinuteOfDay12h(rule.endMinute)}")
                                }
                            }
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(4.dp),
                                verticalArrangement = Arrangement.spacedBy(2.dp),
                            ) {
                                CoreTimeSlot.WEEKDAY_LABELS.forEachIndexed { dayIdx, dayLabel ->
                                    FilterChip(
                                        selected = dayIdx in rule.days,
                                        onClick = {
                                            val nextDays = if (dayIdx in rule.days) {
                                                rule.days - dayIdx
                                            } else {
                                                rule.days + dayIdx
                                            }
                                            updateCustomRules(
                                                customRules.toMutableList().also {
                                                    it[index] = rule.copy(days = nextDays)
                                                },
                                            )
                                        },
                                        label = { Text(dayLabel) },
                                    )
                                }
                            }
                            if (customRules.size > 1) {
                                TextButton(
                                    onClick = {
                                        updateCustomRules(customRules.toMutableList().also { it.removeAt(index) })
                                    },
                                ) {
                                    Text("Remove this time", color = p.danger, fontSize = 12.sp)
                                }
                            }
                        }
                    }
                    TextButton(
                        onClick = {
                            val previous = customRules.lastOrNull() ?: SchedulePresets.defaultCustomRule()
                            updateCustomRules(customRules + previous.copy())
                        },
                    ) {
                        Text("Add another time")
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Keep this schedule fixed while it is on",
                            color = p.textPrimary,
                            fontSize = 13.sp,
                        )
                        Text(
                            text = "Stops changes while this schedule is running.",
                            color = p.textMuted,
                            fontSize = 11.sp,
                        )
                    }
                    Switch(
                        checked = scheduleLock,
                        onCheckedChange = { scheduleLock = it },
                        enabled = schedule.kind == "weekly" || scheduleLock,
                    )
                }

                HorizontalDivider(color = p.border)
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("Automatic breaks", color = p.textPrimary, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                    Switch(checked = breaksEnabled, onCheckedChange = { breaksEnabled = it })
                }
                if (breaksEnabled) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = workMins,
                            onValueChange = { workMins = it },
                            label = { Text("Use for (minutes)") },
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                        )
                        OutlinedTextField(
                            value = breakMins,
                            onValueChange = { breakMins = it },
                            label = { Text("Break for (minutes)") },
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                        )
                    }
                    Text(
                        text = "Bastion pauses for the break and starts again on its own.",
                        color = p.textMuted,
                        fontSize = 11.sp,
                    )
                } else {
                    Text(
                        text = "Pause this block for a few minutes after each session.",
                        color = p.textMuted,
                        fontSize = 11.sp,
                    )
                }

                HorizontalDivider(color = p.border)
                Text("Lock changes", color = p.textPrimary, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                Text(
                    text = "Stop yourself from undoing this block.",
                    color = p.textSecondary,
                    fontSize = 12.sp,
                )
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    listOf(
                        "none" to "No lock",
                        "until" to "For a set time",
                        "random_text" to "With a typing challenge",
                        "password" to "With a password",
                        "restart" to "Until phone restarts",
                    ).forEach { (kind, label) ->
                        FilterChip(
                            selected = lockKind == kind,
                            onClick = { lockKind = kind },
                            label = { Text(label) },
                        )
                    }
                }
                when (lockKind) {
                    "until" -> {
                        OutlinedTextField(
                            value = timerMins,
                            onValueChange = { timerMins = it },
                            label = { Text(if (initialLock.kind == "until") "New lock time (minutes)" else "Lock for (minutes)") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        if (initialLock.kind == "until") {
                            Text(
                                text = "Leave blank to keep the current lock time.",
                                color = p.textMuted,
                                fontSize = 11.sp,
                            )
                        }
                    }
                    "random_text" -> Text(
                        text = "You will type a random set of letters to unlock. Change its length in More options.",
                        color = p.textMuted,
                        fontSize = 12.sp,
                    )
                    "password" -> {
                        OutlinedTextField(
                            value = passwordInput,
                            onValueChange = { passwordInput = it },
                            label = { Text(if (initialLock.kind == "password") "New lock password" else "Lock password") },
                            visualTransformation = PasswordVisualTransformation(),
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        if (initialLock.kind == "password") {
                            Text(
                                text = "Leave blank to keep the current password.",
                                color = p.textMuted,
                                fontSize = 11.sp,
                            )
                        }
                    }
                    "restart" -> Text(
                        text = "Unlocks automatically when the phone restarts.",
                        color = p.textMuted,
                        fontSize = 12.sp,
                    )
                }

                TextButton(onClick = { showMoreOptions = !showMoreOptions }) {
                    Text(if (showMoreOptions) "Hide more options" else "More options")
                }
                if (showMoreOptions) {
                    HorizontalDivider(color = p.border)
                    Text("Website options", color = p.textPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Only allow these websites", color = p.textPrimary, fontSize = 13.sp)
                            Text(
                                text = "Block every other website instead of blocking this list.",
                                color = p.textMuted,
                                fontSize = 11.sp,
                            )
                        }
                        Switch(
                            checked = mode == "allowlist",
                            onCheckedChange = { allow ->
                                mode = if (allow) "allowlist" else "blocklist"
                                if (allow) allowanceEnabled = false
                            },
                        )
                    }
                    Text(
                        text = "Website pattern help: type a plain website like youtube.com, use *.youtube.com to include subdomains, or keyword:news to match a word in the address.",
                        color = p.textMuted,
                        fontSize = 11.sp,
                    )
                    if (initialAppRules.otherRules.isNotEmpty()) {
                        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(
                                text = "Other app rules kept unchanged (${initialAppRules.otherRules.size})",
                                color = p.textSecondary,
                                fontSize = 12.sp,
                            )
                            Text(
                                text = initialAppRules.otherRules.joinToString(", "),
                                color = p.textMuted,
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace,
                            )
                        }
                    }

                    HorizontalDivider(color = p.border)
                    Text(
                        text = "When the time limit resets",
                        color = p.textPrimary,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        listOf(
                            "daily" to "Each day",
                            "weekly" to "Each week",
                            "rolling_window" to "In any number of hours",
                            "per_block_session" to "Each session",
                        ).forEach { (kind, label) ->
                            FilterChip(
                                selected = refillKind == kind,
                                onClick = { refillKind = kind },
                                label = { Text(label) },
                            )
                        }
                    }
                    if (refillKind == "rolling_window") {
                        OutlinedTextField(
                            value = rollingHours,
                            onValueChange = { rollingHours = it },
                            label = { Text("Hours in the window (1–168)") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                    if (lockKind == "random_text") {
                        OutlinedTextField(
                            value = randomLen,
                            onValueChange = { randomLen = it },
                            label = { Text("Typing challenge length (8–4096)") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }

                    HorizontalDivider(color = p.border)
                    Text(
                        text = "Advanced schedule",
                        color = p.textPrimary,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                    AdvancedScheduleEditor(
                        schedule = schedule,
                        onScheduleChange = { applyAdvancedSchedule(it) },
                    )
                }

                localError?.let {
                    Text(it, color = p.danger, fontSize = 12.sp)
                }
            }
        },
        confirmButton = {
            Button(
                enabled = !saving,
                onClick = {
                    val trimmedName = name.trim()
                    if (trimmedName.isEmpty()) {
                        localError = "Enter a name for this block."
                        return@Button
                    }
                    if (schedule.kind == "weekly" && schedule.slots.orEmpty().isEmpty()) {
                        localError = "Pick at least one day and time for this block."
                        return@Button
                    }
                    val webRules = splitWebRuleEntries(webText)
                    val appRules = initialAppRules.mergeWith(appPackages)
                    val allowance = if (allowanceEnabled && mode != "allowlist") {
                        val mins = allowanceMins.trim().toLongOrNull() ?: 0L
                        if (mins <= 0L) {
                            localError = "Enter how many minutes are allowed."
                            return@Button
                        }
                        val refill = if (refillKind == "rolling_window") {
                            val hrs = rollingHours.trim().toLongOrNull()
                            if (hrs == null || hrs !in 1L..168L) {
                                localError = "Enter how many hours the window lasts (1 to 168)."
                                return@Button
                            }
                            CoreRefillPeriod(kind = refillKind, windowSecs = hrs * 3600L)
                        } else {
                            CoreRefillPeriod(kind = refillKind)
                        }
                        CoreAllowance(dailyLimitSecs = mins * 60L, countBackground = false, refillPeriod = refill)
                    } else {
                        null
                    }
                    val breaks = if (breaksEnabled) {
                        val w = workMins.trim().toLongOrNull() ?: 0L
                        val b = breakMins.trim().toLongOrNull() ?: 0L
                        if (w <= 0L || b <= 0L) {
                            localError = "Enter how many minutes each session and break last."
                            return@Button
                        }
                        CoreBreakConfig(workSecs = w * 60L, breakSecs = b * 60L)
                    } else {
                        null
                    }

                    saving = true
                    localError = null
                    dialogScope.launch {
                        val nextLock = try {
                            when (lockKind) {
                                "until" -> {
                                    if (timerMins.trim().isEmpty() && initialLock.kind == "until") {
                                        initialLock
                                    } else {
                                        val mins = timerMins.trim().toLongOrNull() ?: 0L
                                        if (mins <= 0L) {
                                            localError = "Enter how many minutes the lock should last."
                                            saving = false
                                            return@launch
                                        }
                                        buildTimerLock(mins * 60L)
                                    }
                                }
                                "random_text" -> {
                                    val len = randomLen.trim().toIntOrNull() ?: 16
                                    buildRandomTextLock(len)
                                }
                                "password" -> {
                                    if (passwordInput.isEmpty() && initialLock.kind == "password") {
                                        initialLock
                                    } else {
                                        if (passwordInput.isEmpty()) {
                                            localError = "Enter a password for this lock."
                                            saving = false
                                            return@launch
                                        }
                                        buildPasswordLock(passwordInput)
                                    }
                                }
                                "restart" -> {
                                    if (initialLock.kind == "restart") initialLock else buildRestartLock()
                                }
                                else -> CoreLock(kind = "none")
                            }
                        } catch (t: Throwable) {
                            localError = t.message ?: "Invalid lock configuration"
                            saving = false
                            return@launch
                        }

                        onSave(
                            initial.copy(
                                name = trimmedName,
                                mode = mode,
                                webRules = webRules,
                                appRules = appRules,
                                schedule = schedule,
                                scheduleLock = if (schedule.kind == "always") false else scheduleLock,
                                allowance = allowance,
                                breaks = breaks,
                            ),
                            nextLock,
                        ) { err ->
                            localError = err
                            saving = false
                        }
                    }
                },
            ) {
                Text(if (saving) "Saving..." else "Save block")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        },
    )

    if (showAppPicker) {
        val apps = remember(context) { queryLaunchableApps(context) }
        AlertDialog(
            onDismissRequest = { showAppPicker = false },
            title = { Text("Choose apps to block") },
            text = {
                LazyColumn(modifier = Modifier.heightIn(max = 360.dp)) {
                    items(apps, key = { it.packageName }) { item ->
                        val checked = item.packageName in appPackages
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable {
                                    appPackages = if (checked) appPackages - item.packageName else appPackages + item.packageName
                                }
                                .padding(vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Checkbox(
                                checked = checked,
                                onCheckedChange = { on ->
                                    appPackages = if (on) appPackages + item.packageName else appPackages - item.packageName
                                },
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                Text(item.label, color = p.textPrimary, fontSize = 14.sp)
                            }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showAppPicker = false }) { Text("Done") }
            },
        )
    }
}

private fun openTimePicker(
    context: Context,
    initialMinute: Int,
    onPicked: (Int) -> Unit,
) {
    val normalized = ((initialMinute % 1440) + 1440) % 1440
    TimePickerDialog(
        context,
        { _, hourOfDay, minute ->
            onPicked(hourOfDay * 60 + minute)
        },
        normalized / 60,
        normalized % 60,
        DateFormat.is24HourFormat(context),
    ).show()
}

@Composable
private fun UnlockProofDialog(
    block: ManagedBlock,
    initialError: String,
    generateChallenge: (Int) -> String,
    onDismiss: () -> Unit,
    onSubmit: (FfiProof, onRejected: (String) -> Unit) -> Unit,
) {
    val p = LocalBastionPalette.current
    val lock = block.block.lock
    val challenge = remember(block.id, lock.length) {
        if (lock.kind == "random_text") generateChallenge(lock.length ?: 8) else ""
    }
    var typed by remember { mutableStateOf("") }
    var error by remember { mutableStateOf(initialError) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Protected block") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(sentenceCaseMessage(error), color = p.danger, fontSize = 13.sp)
                when (lock.kind) {
                    "random_text" -> {
                        Text("Type this challenge exactly to proceed:", color = p.textSecondary, fontSize = 12.sp)
                        Text(challenge, color = p.accent, fontSize = 15.sp, fontFamily = FontFamily.Monospace)
                        OutlinedTextField(
                            value = typed,
                            onValueChange = { typed = it },
                            label = { Text("Typed challenge") },
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                    "password" -> {
                        OutlinedTextField(
                            value = typed,
                            onValueChange = { typed = it },
                            label = { Text("Lock password") },
                            visualTransformation = PasswordVisualTransformation(),
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                    else -> {
                        Text(
                            "This block cannot be weakened while its lock or schedule lock is active.",
                            color = p.textSecondary,
                            fontSize = 12.sp,
                        )
                    }
                }
            }
        },
        confirmButton = {
            if (lock.kind == "random_text" || lock.kind == "password") {
                Button(
                    onClick = {
                        val proof = if (lock.kind == "random_text") {
                            FfiProof.RandomText(expected = challenge, typed = typed)
                        } else {
                            FfiProof.Password(password = typed)
                        }
                        onSubmit(proof) { msg -> error = msg }
                    },
                ) {
                    Text("Unlock and apply")
                }
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Close") }
        },
    )
}

internal fun queryLaunchableApps(context: android.content.Context): List<InstalledAppItem> {
    val pm = context.packageManager
    val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
    return pm.queryIntentActivities(intent, 0)
        .mapNotNull { ri ->
            val pkg = ri.activityInfo?.packageName ?: return@mapNotNull null
            if (pkg == context.packageName) return@mapNotNull null
            InstalledAppItem(label = ri.loadLabel(pm).toString(), packageName = pkg)
        }
        .distinctBy { it.packageName }
        .sortedBy { it.label.lowercase() }
}
