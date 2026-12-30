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
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.bastion.mobile.core.CoreSchedule
import app.bastion.mobile.core.CoreTimeSlot
import app.bastion.mobile.ui.components.HorizontalScrollFadeOverlay
import app.bastion.mobile.ui.components.HorizontalScrollIndicator
import app.bastion.mobile.ui.theme.LocalBastionPalette
import kotlinx.serialization.json.Json
import uniffi.bastion_mobile_ffi.parseScheduleJson

/**
 * Advanced schedule editor used inside each block's More options.
 * Edits flow back into the same schedule preset and day/time picker state.
 */
@Composable
internal fun AdvancedScheduleEditor(
    schedule: CoreSchedule,
    onScheduleChange: (CoreSchedule) -> Unit,
) {
    val p = LocalBastionPalette.current
    val json = remember { Json { ignoreUnknownKeys = true; encodeDefaults = true } }
    val activeCells = remember(schedule) { buildActiveHourSet(schedule) }
    val hasNonHourAligned = remember(schedule) { hasSubHourOrOvernightSlots(schedule) }
    val gridScrollState = rememberScrollState()
    val density = LocalDensity.current.density
    var specInput by remember { mutableStateOf("mon-fri 09:00-17:00") }
    var specError by remember { mutableStateOf<String?>(null) }

    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text("Hour-by-hour grid", color = p.textPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
        Text(
            text = "Tap an hour to turn it on or off. Times use your phone's time zone.",
            color = p.textMuted,
            fontSize = 11.sp,
        )
        if (hasNonHourAligned) {
            Text(
                text = "The hour grid is locked while this schedule has half-hour or overnight times. Edit those with Custom times or the time rule below.",
                color = p.warn,
                fontSize = 11.sp,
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
                                            onScheduleChange(toggleHourInSchedule(activeCells, dayIdx, h))
                                        },
                                )
                            }
                        }
                    }
                }
                HorizontalScrollFadeOverlay(
                    scrollState = gridScrollState,
                    fadeColor = p.bgElevated,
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

        Text("Typed time rule", color = p.textPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
        OutlinedTextField(
            value = specInput,
            onValueChange = { specInput = it },
            label = { Text("Time rule") },
            placeholder = { Text("mon-fri 09:00-17:00", fontFamily = FontFamily.Monospace) },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
            Button(
                onClick = {
                    try {
                        val parsedJson = parseScheduleJson(specInput)
                        val parsed = json.decodeFromString<CoreSchedule>(parsedJson)
                        val next = if (parsed.kind == "always") {
                            parsed
                        } else {
                            val existing = if (schedule.kind == "weekly") schedule.slots.orEmpty() else emptyList()
                            CoreSchedule(kind = "weekly", slots = (existing + parsed.slots.orEmpty()).distinct())
                        }
                        specError = null
                        onScheduleChange(next)
                    } catch (t: Throwable) {
                        specError = t.message ?: "Could not read that time rule."
                    }
                },
                colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.accentFg),
                modifier = Modifier.weight(1f),
            ) { Text("Add time rule") }
            OutlinedButton(
                onClick = {
                    specError = null
                    onScheduleChange(CoreSchedule(kind = "always"))
                },
            ) { Text("Always") }
        }
        specError?.let { Text(it, color = p.danger, fontSize = 11.sp) }
        val slots = if (schedule.kind == "weekly") schedule.slots.orEmpty() else emptyList()
        if (slots.isNotEmpty()) {
            Text("Current time rules", color = p.textSecondary, fontSize = 12.sp)
            slots.forEachIndexed { idx, slot ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = slot.formatLabel() + if (slot.crossesMidnight()) " (overnight)" else "",
                        color = p.textPrimary,
                        fontSize = 12.sp,
                        fontFamily = FontFamily.Monospace,
                    )
                    TextButton(
                        onClick = {
                            val remaining = slots.toMutableList().apply { removeAt(idx) }
                            val next = if (remaining.isEmpty()) {
                                CoreSchedule(kind = "always")
                            } else {
                                CoreSchedule(kind = "weekly", slots = remaining)
                            }
                            onScheduleChange(next)
                        },
                    ) {
                        Text("Remove", color = p.danger, fontSize = 11.sp)
                    }
                }
            }
        }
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
