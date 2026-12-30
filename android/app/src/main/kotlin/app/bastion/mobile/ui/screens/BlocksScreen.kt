package app.bastion.mobile.ui.screens

import android.content.Intent
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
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
import app.bastion.mobile.core.ManagedBlock
import app.bastion.mobile.core.UsageAccessOnboarding
import app.bastion.mobile.core.formatCountdownClock
import app.bastion.mobile.core.formatDurationShort
import app.bastion.mobile.core.partitionAppRules
import app.bastion.mobile.core.pluralize
import app.bastion.mobile.core.sentenceCaseMessage
import app.bastion.mobile.core.summarizeSchedule
import app.bastion.mobile.data.MutationResult
import app.bastion.mobile.ui.components.PageHeader
import app.bastion.mobile.ui.components.PillBadge
import app.bastion.mobile.ui.components.ScrollableChipRow
import app.bastion.mobile.ui.components.StatusDot
import app.bastion.mobile.ui.components.SurfaceCard
import app.bastion.mobile.ui.theme.LocalBastionPalette
import kotlinx.coroutines.launch
import uniffi.bastion_mobile_ffi.FfiProof

private data class InstalledAppItem(val label: String, val packageName: String)

private sealed interface PendingUnlock {
    data class Update(val block: ManagedBlock, val settings: CoreBlockSettings, val lock: CoreLock, val error: String) : PendingUnlock
    data class Delete(val block: ManagedBlock, val error: String) : PendingUnlock
}

@Composable
fun BlocksScreen(
    blocks: List<ManagedBlock>,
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
) {
    val p = LocalBastionPalette.current
    val scope = rememberCoroutineScope()
    var showCreate by remember { mutableStateOf(false) }
    var editingBlock by remember { mutableStateOf<ManagedBlock?>(null) }
    var pendingUnlock by remember { mutableStateOf<PendingUnlock?>(null) }
    var notice by remember { mutableStateOf<String?>(null) }
    var showUsageAccessPrompt by remember { mutableStateOf(false) }

    fun askForUsageAccessIfNeeded(appRules: List<String>) {
        if (UsageAccessOnboarding.shouldAskAfterSaving(appRules, usageAccessGranted)) {
            showUsageAccessPrompt = true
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
            subtitle = "Choose apps and websites to block, and when they are blocked",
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
                    "Add a block to choose apps or websites to block, and set when they are blocked.",
                    color = p.textSecondary,
                    fontSize = 13.sp,
                )
            }
        } else {
            blocks.forEach { managed ->
                val settings = managed.block.settings
                SurfaceCard {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        StatusDot(
                            color = when {
                                managed.lockedNow -> p.accent
                                managed.activeNow -> p.ok
                                managed.enabled -> p.warn
                                else -> p.idle
                            },
                            size = 8.dp,
                        )
                        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(
                                text = managed.name,
                                color = p.textPrimary,
                                fontSize = 16.sp,
                                fontWeight = FontWeight.SemiBold,
                            )
                            Text(
                                text = summarizeSchedule(settings.schedule),
                                color = p.textSecondary,
                                fontSize = 12.sp,
                            )
                        }
                        Switch(
                            checked = managed.enabled,
                            onCheckedChange = { enabled ->
                                scope.launch {
                                    val next = settings.copy(enabled = enabled)
                                    when (val res = onUpdateBlock(managed.id, next, managed.block.lock, FfiProof.None)) {
                                        MutationResult.Success -> notice = null
                                        is MutationResult.Rejected -> {
                                            pendingUnlock = PendingUnlock.Update(managed, next, managed.block.lock, res.message)
                                        }
                                        is MutationResult.Error -> notice = res.message
                                    }
                                }
                            },
                        )
                    }

                    ScrollableChipRow(fadeColor = p.bgSurface, horizontalSpacing = 6.dp) {
                        PillBadge(
                            text = if (settings.mode == "allowlist") "Allowlist" else "Blocklist",
                            color = if (settings.mode == "allowlist") p.warn else p.textSecondary,
                        )
                        PillBadge(text = "${settings.webRules.size} web", color = p.textSecondary)
                        PillBadge(text = pluralize(settings.appRules.size, "app"), color = p.textSecondary)
                        if (managed.lockedNow || managed.block.lock.kind != "none") {
                            PillBadge(text = managed.block.lock.label(), color = if (managed.lockedNow) p.accent else p.idle)
                        }
                        if (settings.scheduleLock) {
                            PillBadge(text = "Schedule lock", color = p.warn)
                        }
                    }

                    managed.allowance?.let { al ->
                        val frac = (al.usedSecs.toFloat() / al.limitSecs.coerceAtLeast(1L).toFloat()).coerceIn(0f, 1f)
                        LinearProgressIndicator(
                            progress = { frac },
                            modifier = Modifier.fillMaxWidth(),
                            color = if (al.exhausted) p.danger else p.warn,
                            trackColor = p.bgHover,
                        )
                        Text(
                            text = "${settings.allowance?.refillPeriod?.displayLabel() ?: "Daily"} budget: ${formatDurationShort(al.usedSecs)} of ${formatDurationShort(al.limitSecs)}",
                            color = p.textSecondary,
                            fontSize = 12.sp,
                        )
                    }

                    managed.breakPhase?.let { phase ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Row(
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = if (phase == "break") "Break" else "Focus",
                                    color = if (phase == "break") p.ok else p.textSecondary,
                                    fontSize = 12.sp,
                                )
                                Text(
                                    text = managed.breakRemainingSecs?.let(::formatCountdownClock) ?: "00:00",
                                    color = if (phase == "break") p.ok else p.textPrimary,
                                    fontSize = 12.sp,
                                    fontFamily = FontFamily.Monospace,
                                )
                            }
                            TextButton(onClick = { scope.launch { onResetBreak(managed.id) } }) {
                                Text("Restart cycle", fontSize = 12.sp)
                            }
                        }
                    }

                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(onClick = { editingBlock = managed }, modifier = Modifier.weight(1f)) {
                            Text("Edit")
                        }
                        TextButton(
                            onClick = {
                                scope.launch {
                                    when (val res = onDeleteBlock(managed.id, FfiProof.None)) {
                                        MutationResult.Success -> notice = null
                                        is MutationResult.Rejected -> pendingUnlock = PendingUnlock.Delete(managed, res.message)
                                        is MutationResult.Error -> notice = res.message
                                    }
                                }
                            },
                        ) {
                            Text("Delete", color = p.danger)
                        }
                    }
                }
            }
        }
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
                            askForUsageAccessIfNeeded(settings.appRules)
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
                            askForUsageAccessIfNeeded(settings.appRules)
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
                            val updatedRules = (pending as? PendingUnlock.Update)?.settings?.appRules
                            pendingUnlock = null
                            notice = null
                            if (updatedRules != null) askForUsageAccessIfNeeded(updatedRules)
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
            onDismissRequest = { showUsageAccessPrompt = false },
            containerColor = p.bgElevated,
            title = { Text("Allow Usage access") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "Bastion needs Usage access to see which app is open so it can block the apps you chose.",
                        color = p.textPrimary,
                        fontSize = 14.sp,
                    )
                    Text(
                        "Tap Open settings, find Bastion, and turn on Usage access.",
                        color = p.textSecondary,
                        fontSize = 13.sp,
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        showUsageAccessPrompt = false
                        onOpenUsageAccessSettings()
                    },
                ) {
                    Text("Open settings")
                }
            },
            dismissButton = {
                TextButton(onClick = { showUsageAccessPrompt = false }) {
                    Text("Later")
                }
            },
        )
    }
}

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
    var name by remember { mutableStateOf(initial.name) }
    var mode by remember { mutableStateOf(initial.mode) }
    var webText by remember { mutableStateOf(initial.webRules.joinToString("\n")) }
    val initialAppRules = remember(initial.appRules) { partitionAppRules(initial.appRules) }
    var appPackages by remember(initial.appRules) { mutableStateOf(initialAppRules.androidPackages) }
    var showAppPicker by remember { mutableStateOf(false) }

    var allowanceEnabled by remember { mutableStateOf(initial.allowance != null) }
    var allowanceMins by remember { mutableStateOf(((initial.allowance?.dailyLimitSecs ?: 1800L) / 60L).toString()) }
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
    var localError by remember { mutableStateOf<String?>(null) }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = p.bgElevated,
        title = { Text(title) },
        text = {
            Column(
                modifier = Modifier
                    .heightIn(max = 460.dp)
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

                Text("Websites", color = p.textSecondary, fontSize = 12.sp)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = mode == "blocklist",
                        onClick = { mode = "blocklist" },
                        label = { Text("Block listed sites") },
                    )
                    FilterChip(
                        selected = mode == "allowlist",
                        onClick = {
                            mode = "allowlist"
                            allowanceEnabled = false
                        },
                        label = { Text("Only allow listed sites") },
                    )
                }

                OutlinedTextField(
                    value = webText,
                    onValueChange = { webText = it },
                    label = {
                        Text(if (mode == "allowlist") "Websites to allow (one per line)" else "Websites to block (one per line)")
                    },
                    placeholder = { Text("reddit.com\n*.youtube.com\nkeyword:news", fontFamily = FontFamily.Monospace) },
                    minLines = 3,
                    maxLines = 5,
                    modifier = Modifier.fillMaxWidth(),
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
                            text = "Android will ask you to allow Usage access after you save.",
                            color = p.warn,
                            fontSize = 12.sp,
                        )
                    }
                }
                if (initialAppRules.otherRules.isNotEmpty()) {
                    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(
                            text = "Other app rules kept as they are (${initialAppRules.otherRules.size})",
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
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("Time limit", fontSize = 13.sp)
                    Switch(
                        checked = allowanceEnabled,
                        onCheckedChange = { allowanceEnabled = it },
                        enabled = mode != "allowlist",
                    )
                }
                if (allowanceEnabled && mode != "allowlist") {
                    ScrollableChipRow(fadeColor = p.bgElevated, horizontalSpacing = 6.dp) {
                        listOf(
                            "daily" to "Per day",
                            "weekly" to "Per week",
                            "rolling_window" to "Rolling window",
                            "per_block_session" to "Per session",
                        ).forEach { (k, lbl) ->
                            FilterChip(selected = refillKind == k, onClick = { refillKind = k }, label = { Text(lbl) })
                        }
                    }
                    OutlinedTextField(
                        value = allowanceMins,
                        onValueChange = { allowanceMins = it },
                        label = { Text("Time limit (minutes)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    if (refillKind == "rolling_window") {
                        OutlinedTextField(
                            value = rollingHours,
                            onValueChange = { rollingHours = it },
                            label = { Text("Rolling window size (hours)") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                }

                HorizontalDivider(color = p.border)
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("Focus breaks", fontSize = 13.sp)
                    Switch(checked = breaksEnabled, onCheckedChange = { breaksEnabled = it })
                }
                if (breaksEnabled) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = workMins,
                            onValueChange = { workMins = it },
                            label = { Text("Focus (min)") },
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                        )
                        OutlinedTextField(
                            value = breakMins,
                            onValueChange = { breakMins = it },
                            label = { Text("Break (min)") },
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                        )
                    }
                }

                HorizontalDivider(color = p.border)
                Text("Change lock", color = p.textSecondary, fontSize = 12.sp)
                ScrollableChipRow(fadeColor = p.bgElevated, horizontalSpacing = 6.dp) {
                    listOf(
                        "none" to "None",
                        "until" to "Timer",
                        "random_text" to "Random",
                        "password" to "Password",
                        "restart" to "Restart",
                    ).forEach { (k, lbl) ->
                        FilterChip(selected = lockKind == k, onClick = { lockKind = k }, label = { Text(lbl) })
                    }
                }
                when (lockKind) {
                    "until" -> OutlinedTextField(
                        value = timerMins,
                        onValueChange = { timerMins = it },
                        label = {
                            Text(if (initialLock.kind == "until") "New duration (blank keeps current)" else "Lock duration (minutes)")
                        },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    "random_text" -> OutlinedTextField(
                        value = randomLen,
                        onValueChange = { randomLen = it },
                        label = { Text("Challenge length (8–4096)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    "password" -> OutlinedTextField(
                        value = passwordInput,
                        onValueChange = { passwordInput = it },
                        label = { Text("New lock password") },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    "restart" -> Text(
                        "Unlocks automatically after the device restarts.",
                        color = p.textMuted,
                        fontSize = 12.sp,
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
                        localError = "Block name cannot be empty."
                        return@Button
                    }
                    val webRules = webText.lines().map { it.trim() }.filter { it.isNotEmpty() }
                    val appRules = initialAppRules.mergeWith(appPackages)
                    val allowance = if (allowanceEnabled && mode != "allowlist") {
                        val mins = allowanceMins.toLongOrNull() ?: 0L
                        if (mins <= 0L) {
                            localError = "Allowance minutes must be positive."
                            return@Button
                        }
                        val refill = if (refillKind == "rolling_window") {
                            val hrs = rollingHours.toLongOrNull() ?: 24L
                            CoreRefillPeriod(kind = refillKind, windowSecs = (hrs.coerceIn(1L, 168L)) * 3600L)
                        } else {
                            CoreRefillPeriod(kind = refillKind)
                        }
                        CoreAllowance(dailyLimitSecs = mins * 60L, countBackground = false, refillPeriod = refill)
                    } else {
                        null
                    }
                    val breaks = if (breaksEnabled) {
                        val w = workMins.toLongOrNull() ?: 0L
                        val b = breakMins.toLongOrNull() ?: 0L
                        if (w <= 0L || b <= 0L) {
                            localError = "Work and break durations must be positive."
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
                                        val mins = timerMins.toLongOrNull() ?: 0L
                                        if (mins <= 0L) {
                                            localError = "Timer lock minutes must be positive."
                                            saving = false
                                            return@launch
                                        }
                                        buildTimerLock(mins * 60L)
                                    }
                                }
                                "random_text" -> {
                                    val len = randomLen.toIntOrNull() ?: 16
                                    buildRandomTextLock(len)
                                }
                                "password" -> {
                                    if (passwordInput.isEmpty() && initialLock.kind == "password") {
                                        initialLock
                                    } else {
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

private fun queryLaunchableApps(context: android.content.Context): List<InstalledAppItem> {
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
