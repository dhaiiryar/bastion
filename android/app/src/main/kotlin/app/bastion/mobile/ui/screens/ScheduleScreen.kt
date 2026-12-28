package app.bastion.mobile.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.bastion.mobile.core.CoreBlockSettings
import app.bastion.mobile.core.CoreLock
import app.bastion.mobile.core.CoreSchedule
import app.bastion.mobile.core.CoreTimeSlot
import app.bastion.mobile.core.ManagedBlock
import app.bastion.mobile.core.pluralize
import app.bastion.mobile.core.sentenceCaseMessage
import app.bastion.mobile.data.MutationResult
import app.bastion.mobile.ui.components.HorizontalScrollFadeOverlay
import app.bastion.mobile.ui.components.HorizontalScrollIndicator
import app.bastion.mobile.ui.components.PageHeader
import app.bastion.mobile.ui.components.PillBadge
import app.bastion.mobile.ui.components.ScrollableChipRow
import app.bastion.mobile.ui.components.SectionLabel
import app.bastion.mobile.ui.components.SurfaceCard
import app.bastion.mobile.ui.theme.LocalBastionPalette
import kotlinx.coroutines.launch
import uniffi.bastion_mobile_ffi.FfiProof
import uniffi.bastion_mobile_ffi.parseScheduleJson
import uniffi.bastion_mobile_ffi.scheduleNextStartWithin
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

@Composable
fun ScheduleScreen(
    blocks: List<ManagedBlock>,
    nowEpochSecs: Long,
    onUpdateBlock: suspend (String, CoreBlockSettings, CoreLock, FfiProof) -> MutationResult,
) {
    val p = LocalBastionPalette.current
    val scope = rememberCoroutineScope()
    var selectedId by remember(blocks) { mutableStateOf(blocks.firstOrNull()?.id) }
    val selected = blocks.firstOrNull { it.id == selectedId } ?: blocks.firstOrNull()
    var specInput by remember { mutableStateOf("mon-fri 09:00-17:00") }
    var statusMessage by remember { mutableStateOf<String?>(null) }
    var errorMessage by remember { mutableStateOf<String?>(null) }
    val json = remember { Json { ignoreUnknownKeys = true; encodeDefaults = true } }
    val tzId = remember { TimeZone.getDefault().id }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        PageHeader(
            title = "Weekly schedule",
            subtitle = "DST-aware local wall-clock slots ($tzId)",
        )

        if (blocks.isEmpty()) {
            SurfaceCard {
                Text("No blocks yet. Create a block first to configure weekly time slots.", color = p.textSecondary)
            }
            return@Column
        }

        ScrollableChipRow(
            fadeColor = p.bgBase,
            horizontalSpacing = 8.dp,
        ) {
            blocks.forEach { block ->
                FilterChip(
                    selected = block.id == selected?.id,
                    onClick = {
                        selectedId = block.id
                        statusMessage = null
                        errorMessage = null
                    },
                    label = { Text(block.name) },
                )
            }
        }

        if (selected != null) {
            val schedule = selected.block.settings.schedule
            val nextStart = remember(schedule, nowEpochSecs) {
                if (schedule.kind == "always") {
                    null
                } else {
                    try {
                        scheduleNextStartWithin(
                            json.encodeToString(schedule),
                            nowEpochSecs,
                            tzId,
                            (7L * 86_400L).toULong(),
                        )
                    } catch (_: Throwable) {
                        null
                    }
                }
            }

            // Schedule summary & DST preview
            SurfaceCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(selected.name, color = p.textPrimary, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
                    PillBadge(
                        text = if (schedule.kind == "always") "Always" else pluralize(schedule.slots?.size ?: 0, "slot"),
                        color = if (schedule.kind == "always") p.ok else p.accent,
                    )
                }
                if (nextStart != null) {
                    val fmt = SimpleDateFormat("EEE MMM d, HH:mm", Locale.getDefault()).apply {
                        timeZone = TimeZone.getTimeZone(tzId)
                    }
                    Text(
                        text = "Next start: ${fmt.format(Date(nextStart * 1000L))}",
                        color = p.textSecondary,
                        fontSize = 12.sp,
                        fontFamily = FontFamily.Monospace,
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Schedule lock", color = p.textPrimary, fontSize = 14.sp, fontWeight = FontWeight.Medium)
                        Text(
                            "Prevents weakening edits while an active slot runs.",
                            color = p.textMuted,
                            fontSize = 12.sp,
                        )
                    }
                    Switch(
                        checked = selected.block.settings.scheduleLock,
                        onCheckedChange = { checked ->
                            scope.launch {
                                val nextSettings = selected.block.settings.copy(scheduleLock = checked)
                                handleMutation(
                                    onUpdateBlock(selected.id, nextSettings, selected.block.lock, FfiProof.None),
                                    onOk = { statusMessage = if (checked) "Schedule lock enabled." else "Schedule lock removed." },
                                    onErr = { errorMessage = it },
                                )
                            }
                        },
                        enabled = schedule.kind == "weekly" || selected.block.settings.scheduleLock,
                    )
                }
            }

            // 7x24 interactive visual schedule grid
            val hasNonHourAligned = remember(schedule) { hasSubHourOrOvernightSlots(schedule) }
            SectionLabel("7 x 24 grid (tap an hour to toggle)")
            SurfaceCard(padding = 12.dp) {
                val activeCells = remember(schedule) { buildActiveHourSet(schedule) }
                val gridScrollState = rememberScrollState()
                val density = LocalDensity.current.density
                if (hasNonHourAligned) {
                    Text(
                        text = "Contains sub-hour or overnight slots. Edit slots below to keep exact minute boundaries.",
                        color = p.warn,
                        fontSize = 12.sp,
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                        Box(modifier = Modifier.width(34.dp).height(20.dp))
                        CoreTimeSlot.WEEKDAY_LABELS.forEach { dayLabel ->
                            Box(
                                modifier = Modifier.width(34.dp).height(22.dp),
                                contentAlignment = Alignment.CenterStart,
                            ) {
                                Text(
                                    text = dayLabel,
                                    color = p.textSecondary,
                                    fontSize = 11.sp,
                                    maxLines = 1,
                                    softWrap = false,
                                )
                            }
                        }
                    }
                    Box(modifier = Modifier.weight(1f)) {
                        Column(
                            modifier = Modifier.horizontalScroll(gridScrollState),
                            verticalArrangement = Arrangement.spacedBy(3.dp),
                        ) {
                            Row(
                                modifier = Modifier.height(20.dp),
                                horizontalArrangement = Arrangement.spacedBy(2.dp),
                                verticalAlignment = Alignment.Bottom,
                            ) {
                                for (h in 0 until 24) {
                                    Text(
                                        text = if (h % 3 == 0) "%02d".format(h) else "",
                                        color = p.textMuted,
                                        fontSize = 9.sp,
                                        lineHeight = 12.sp,
                                        fontFamily = FontFamily.Monospace,
                                        maxLines = 1,
                                        softWrap = false,
                                        modifier = Modifier.width(20.dp),
                                    )
                                }
                            }
                            CoreTimeSlot.WEEKDAYS.forEachIndexed { dayIdx, _ ->
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(2.dp),
                                ) {
                                    for (h in 0 until 24) {
                                        val cellOn = (dayIdx to h) in activeCells
                                        Box(
                                            modifier = Modifier
                                                .width(20.dp)
                                                .height(22.dp)
                                                .background(
                                                    if (cellOn) p.accent else p.bgElevated,
                                                    RoundedCornerShape(3.dp),
                                                )
                                                .border(
                                                    0.5.dp,
                                                    if (cellOn) p.accent.copy(alpha = 0.7f) else p.border,
                                                    RoundedCornerShape(3.dp),
                                                )
                                                .clickable(enabled = !hasNonHourAligned) {
                                                    val updated = toggleHourInSchedule(activeCells, dayIdx, h)
                                                    scope.launch {
                                                        val nextSettings = selected.block.settings.copy(schedule = updated)
                                                        handleMutation(
                                                            onUpdateBlock(selected.id, nextSettings, selected.block.lock, FfiProof.None),
                                                            onOk = { statusMessage = "Updated ${CoreTimeSlot.WEEKDAY_LABELS[dayIdx]} %02d:00.".format(h) },
                                                            onErr = { errorMessage = it },
                                                        )
                                                    }
                                                },
                                        )
                                    }
                                }
                            }
                        }
                        HorizontalScrollFadeOverlay(
                            scrollState = gridScrollState,
                            fadeColor = p.bgSurface,
                        )
                    }
                }
                val visibleHours by remember(gridScrollState, density) {
                    derivedStateOf {
                        visibleHourRange(
                            scrollValuePx = gridScrollState.value,
                            viewportWidthPx = gridScrollState.viewportSize,
                            cellWidthPx = 20f * density,
                            gapPx = 2f * density,
                        )
                    }
                }
                HorizontalScrollIndicator(
                    scrollState = gridScrollState,
                    leadingText = visibleHours?.let { "%02d–%02d of 00–23".format(it.first, it.last) },
                    hintText = when {
                        gridScrollState.canScrollBackward && gridScrollState.canScrollForward -> "← Swipe →"
                        gridScrollState.canScrollForward -> "Swipe →"
                        gridScrollState.canScrollBackward -> "← Swipe"
                        else -> ""
                    },
                )
                Text(
                    text = "Midnight-wrapping slots (for example fri 22:00-06:00) highlight both days.",
                    color = p.textMuted,
                    fontSize = 11.sp,
                )
            }

            // Add slot by spec string (reuses bastion-core::schedule::parse_slots)
            SectionLabel("Add slot or switch mode")
            SurfaceCard {
                OutlinedTextField(
                    value = specInput,
                    onValueChange = { specInput = it },
                    label = { Text("Slot spec") },
                    placeholder = { Text("fri 22:00-06:00", fontFamily = FontFamily.Monospace) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    Button(
                        onClick = {
                            scope.launch {
                                try {
                                    val parsedJson = parseScheduleJson(specInput)
                                    val parsed = json.decodeFromString<CoreSchedule>(parsedJson)
                                    val nextSchedule = if (parsed.kind == "always") {
                                        parsed
                                    } else {
                                        val existing = if (schedule.kind == "weekly") schedule.slots.orEmpty() else emptyList()
                                        CoreSchedule(kind = "weekly", slots = (existing + parsed.slots.orEmpty()).distinct())
                                    }
                                    handleMutation(
                                        onUpdateBlock(
                                            selected.id,
                                            selected.block.settings.copy(schedule = nextSchedule),
                                            selected.block.lock,
                                            FfiProof.None,
                                        ),
                                        onOk = { statusMessage = "Added schedule slot." },
                                        onErr = { errorMessage = it },
                                    )
                                } catch (t: Throwable) {
                                    errorMessage = t.message ?: "Invalid schedule spec"
                                }
                            }
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.accentFg),
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("Add slot")
                    }
                    OutlinedButton(
                        onClick = {
                            scope.launch {
                                val nextSettings = selected.block.settings.copy(
                                    schedule = CoreSchedule(kind = "always"),
                                    scheduleLock = false,
                                )
                                handleMutation(
                                    onUpdateBlock(selected.id, nextSettings, selected.block.lock, FfiProof.None),
                                    onOk = { statusMessage = "Switched to Always schedule." },
                                    onErr = { errorMessage = it },
                                )
                            }
                        },
                    ) {
                        Text("Always")
                    }
                }
                val slots = schedule.slots.orEmpty()
                if (slots.isNotEmpty()) {
                    slots.forEachIndexed { idx, slot ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = slot.formatLabel() + if (slot.crossesMidnight()) " (overnight)" else "",
                                color = p.textPrimary,
                                fontSize = 13.sp,
                                fontFamily = FontFamily.Monospace,
                            )
                            TextButton(
                                onClick = {
                                    scope.launch {
                                        val remaining = slots.toMutableList().apply { removeAt(idx) }
                                        val nextSchedule = if (remaining.isEmpty()) {
                                            CoreSchedule(kind = "always")
                                        } else {
                                            CoreSchedule(kind = "weekly", slots = remaining)
                                        }
                                        val nextLock = if (nextSchedule.kind == "always") false else selected.block.settings.scheduleLock
                                        handleMutation(
                                            onUpdateBlock(
                                                selected.id,
                                                selected.block.settings.copy(schedule = nextSchedule, scheduleLock = nextLock),
                                                selected.block.lock,
                                                FfiProof.None,
                                            ),
                                            onOk = { statusMessage = "Removed slot." },
                                            onErr = { errorMessage = it },
                                        )
                                    }
                                },
                            ) {
                                Text("Remove", color = p.danger, fontSize = 12.sp)
                            }
                        }
                    }
                }
            }
        }

        statusMessage?.let { Text(it, color = p.ok, fontSize = 13.sp) }
        errorMessage?.let { Text(it, color = p.danger, fontSize = 13.sp) }
    }
}

private fun handleMutation(result: MutationResult, onOk: () -> Unit, onErr: (String) -> Unit) {
    when (result) {
        MutationResult.Success -> onOk()
        is MutationResult.Rejected -> onErr(sentenceCaseMessage(result.message))
        is MutationResult.Error -> onErr(sentenceCaseMessage(result.message))
    }
}

/** Returns hours whose cell is at least half visible inside the current scroll viewport. */
internal fun visibleHourRange(
    scrollValuePx: Int,
    viewportWidthPx: Int,
    cellWidthPx: Float,
    gapPx: Float,
    totalHours: Int = 24,
): IntRange? {
    if (viewportWidthPx <= 0 || cellWidthPx <= 0f || totalHours <= 0) return null
    val step = cellWidthPx + gapPx
    val viewStart = scrollValuePx.toFloat()
    val viewEnd = viewStart + viewportWidthPx.toFloat()
    var first: Int? = null
    var last: Int? = null
    for (h in 0 until totalHours) {
        val cellStart = h * step
        val cellEnd = cellStart + cellWidthPx
        val visiblePx = minOf(cellEnd, viewEnd) - maxOf(cellStart, viewStart)
        if (visiblePx >= cellWidthPx * 0.5f) {
            if (first == null) first = h
            last = h
        }
    }
    return if (first != null && last != null) first..last else null
}

private fun hasSubHourOrOvernightSlots(schedule: CoreSchedule): Boolean {
    if (schedule.kind != "weekly") return false
    return schedule.slots.orEmpty().any { slot ->
        slot.start % 60 != 0 || slot.end % 60 != 0 || slot.crossesMidnight()
    }
}

private fun buildActiveHourSet(schedule: CoreSchedule): Set<Pair<Int, Int>> {
    if (schedule.kind == "always") {
        return buildSet {
            for (d in 0..6) for (h in 0..23) add(d to h)
        }
    }
    val out = mutableSetOf<Pair<Int, Int>>()
    for (slot in schedule.slots.orEmpty()) {
        val dayIdx = CoreTimeSlot.WEEKDAYS.indexOf(slot.day)
        if (dayIdx < 0) continue
        val startWeek = dayIdx * 1440 + slot.start
        val len = if (slot.end <= slot.start) 1440 - slot.start + slot.end else slot.end - slot.start
        for (m in 0 until len step 60) {
            val total = (startWeek + m) % (7 * 1440)
            out.add((total / 1440) to ((total % 1440) / 60))
        }
        // Include partial final hour if slot does not end on the hour.
        val endTotal = (startWeek + len - 1) % (7 * 1440)
        out.add((endTotal / 1440) to ((endTotal % 1440) / 60))
    }
    return out
}

private fun toggleHourInSchedule(activeCells: Set<Pair<Int, Int>>, dayIdx: Int, hour: Int): CoreSchedule {
    val next = activeCells.toMutableSet()
    val key = dayIdx to hour
    if (key in next) next.remove(key) else next.add(key)
    if (next.isEmpty()) return CoreSchedule(kind = "always")
    val slots = mutableListOf<CoreTimeSlot>()
    for (d in 0..6) {
        var h = 0
        while (h < 24) {
            if ((d to h) !in next) {
                h += 1
                continue
            }
            val startH = h
            while (h < 24 && (d to h) in next) h += 1
            slots.add(CoreTimeSlot(day = CoreTimeSlot.WEEKDAYS[d], start = startH * 60, end = h * 60))
        }
    }
    return CoreSchedule(kind = "weekly", slots = slots)
}
