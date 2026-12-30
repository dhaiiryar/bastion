package app.bastion.mobile.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.bastion.mobile.core.AccessibilityRuntimeSnapshot
import app.bastion.mobile.core.AccessibilityRuntimeState
import app.bastion.mobile.core.ClockGuardStatus
import app.bastion.mobile.core.HealthIssue
import app.bastion.mobile.core.HealthSeverity
import app.bastion.mobile.core.ManagedBlock
import app.bastion.mobile.core.PermissionHealthSnapshot
import app.bastion.mobile.core.allowanceResetText
import app.bastion.mobile.core.blockingAttentionIssues
import app.bastion.mobile.core.enabledBlocksSummary
import app.bastion.mobile.core.formatDurationCompact
import app.bastion.mobile.core.nextBlockStart
import app.bastion.mobile.service.VpnRuntimeSnapshot
import app.bastion.mobile.ui.components.BastionEmblem
import app.bastion.mobile.ui.components.PageHeader
import app.bastion.mobile.ui.components.PillBadge
import app.bastion.mobile.ui.components.SectionLabel
import app.bastion.mobile.ui.components.StatusDot
import app.bastion.mobile.ui.components.SurfaceCard
import app.bastion.mobile.ui.theme.LocalBastionPalette
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

@Composable
fun DashboardScreen(
    blocks: List<ManagedBlock>,
    vpnSnapshot: VpnRuntimeSnapshot,
    health: PermissionHealthSnapshot,
    clockStatus: ClockGuardStatus,
    onStartVpn: () -> Unit,
    onStopVpn: () -> Unit,
    onHealthAction: (HealthIssue) -> Unit,
    onManageBlocks: () -> Unit,
    appGuardRunning: Boolean = false,
    onStopAppGuard: () -> Unit = {},
    accessibilitySnapshot: AccessibilityRuntimeSnapshot = AccessibilityRuntimeState.snapshot(),
    nowEpochSecs: Long = System.currentTimeMillis() / 1000L,
) {
    val p = LocalBastionPalette.current
    val enabledBlocks = blocks.filter { it.enabled }
    val hasWebRules = enabledBlocks.any { it.block.settings.webRules.isNotEmpty() }
    val hasAppRules = enabledBlocks.any { it.block.settings.appRules.isNotEmpty() }
    val activeCount = blocks.count { it.activeNow }
    val attentionIssues = blockingAttentionIssues(health.issues, hasWebRules, hasAppRules)
    val allowances = enabledBlocks.filter { it.allowance != null }
    val nextStart = remember(blocks, nowEpochSecs) {
        nextBlockStart(blocks, nowEpochSecs, TimeZone.getDefault().id)
    }

    val (heroTitle, heroSub, heroColor) = when {
        vpnSnapshot.running && !hasWebRules && !hasAppRules -> Triple(
            "Protection is on",
            "No apps or websites are turned on yet.",
            p.ok,
        )
        vpnSnapshot.running -> Triple(
            "Protection is on",
            enabledBlocksSummary(blocks) + ".",
            p.ok,
        )
        appGuardRunning -> Triple(
            "App guard is active",
            if (enabledBlocks.isEmpty()) {
                "Add a block to choose apps and websites to block."
            } else {
                "App blocking is on. Website blocking needs protection."
            },
            p.warn,
        )
        else -> Triple(
            "Protection is off",
            if (blocks.isEmpty()) {
                "Add a block to choose apps and websites to block."
            } else {
                "Turn on protection so your blocks work."
            },
            p.idle,
        )
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        PageHeader(
            title = "Home",
            subtitle = "Your blocks at a glance",
        )

        val heroBg = Color(
            red = p.bgSurface.red * 0.90f + heroColor.red * 0.10f,
            green = p.bgSurface.green * 0.90f + heroColor.green * 0.10f,
            blue = p.bgSurface.blue * 0.90f + heroColor.blue * 0.10f,
            alpha = 1f,
        )
        SurfaceCard(
            backgroundColor = heroBg,
            borderColor = heroColor.copy(alpha = 0.30f),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(14.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                BastionEmblem(size = 48.dp)
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        StatusDot(color = heroColor, size = 7.dp)
                        Text(
                            text = heroTitle,
                            color = heroColor,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold,
                        )
                    }
                    Text(
                        text = heroSub,
                        color = p.textPrimary,
                        fontSize = 16.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
            }
            Row(
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.fillMaxWidth(),
            ) {
                if (!vpnSnapshot.running) {
                    Button(
                        onClick = onStartVpn,
                        colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.accentFg),
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("Start protection")
                    }
                } else {
                    OutlinedButton(
                        onClick = onStopVpn,
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("Stop protection")
                    }
                }
                OutlinedButton(
                    onClick = onManageBlocks,
                    modifier = if (!vpnSnapshot.running) Modifier.weight(1f) else Modifier,
                ) {
                    Text(if (blocks.isEmpty()) "Add a block" else "Manage blocks")
                }
            }
            if (!vpnSnapshot.running && appGuardRunning) {
                TextButton(onClick = onStopAppGuard) {
                    Text("Stop app guard")
                }
            }
        }

        if (attentionIssues.isNotEmpty()) {
            SectionLabel("Needs your attention")
            attentionIssues.forEach { issue ->
                AttentionCard(
                    title = issue.title,
                    detail = issue.detail,
                    severity = issue.severity,
                    actionLabel = issue.actionLabel,
                    onAction = { onHealthAction(issue) },
                )
            }
        }

        if (allowances.isNotEmpty()) {
            SectionLabel("Time left")
            allowances.forEach { block ->
                AllowanceCard(block)
            }
        }

        SectionLabel("Today")
        SurfaceCard {
            Row(modifier = Modifier.fillMaxWidth()) {
                TodayStat(
                    value = vpnSnapshot.blockedDns.toString(),
                    label = "visits blocked",
                    modifier = Modifier.weight(1f),
                )
                TodayStat(
                    value = accessibilitySnapshot.instantBlocksCount.toString(),
                    label = "app opens blocked",
                    modifier = Modifier.weight(1f),
                )
                TodayStat(
                    value = activeCount.toString(),
                    label = "blocks on now",
                    modifier = Modifier.weight(1f),
                )
            }
            Text(
                text = "Counts restart when protection stops.",
                color = p.textMuted,
                fontSize = 11.sp,
            )
        }

        if (nextStart != null) {
            SectionLabel("Next block")
            SurfaceCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = nextStart.blockName,
                        color = p.textPrimary,
                        fontSize = 15.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                    PillBadge(text = "Scheduled", color = p.accent)
                }
                Text(
                    text = "Starts ${formatStartTime(nextStart.startsAtEpochSecs)}",
                    color = p.textSecondary,
                    fontSize = 13.sp,
                )
            }
        }
    }
}

@Composable
private fun AllowanceCard(block: ManagedBlock) {
    val p = LocalBastionPalette.current
    val allowance = block.allowance ?: return
    val refillKind = block.block.settings.allowance?.refillPeriod?.kind ?: "daily"
    val windowSecs = block.block.settings.allowance?.refillPeriod?.windowSecs
    val frac = (allowance.usedSecs.toFloat() / allowance.limitSecs.coerceAtLeast(1L).toFloat()).coerceIn(0f, 1f)
    SurfaceCard {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = block.name,
                color = p.textPrimary,
                fontSize = 14.sp,
                fontWeight = FontWeight.Medium,
            )
            Text(
                text = if (allowance.exhausted) "Time's up" else "${formatDurationCompact(allowance.remainingSecs)} left",
                color = if (allowance.exhausted) p.danger else p.warn,
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold,
            )
        }
        LinearProgressIndicator(
            progress = { frac },
            modifier = Modifier.fillMaxWidth(),
            color = if (allowance.exhausted) p.danger else p.warn,
            trackColor = p.bgHover,
        )
        Text(
            text = if (allowance.exhausted) {
                allowanceResetText(refillKind, windowSecs)
            } else {
                "${formatDurationCompact(allowance.usedSecs)} used of ${formatDurationCompact(allowance.limitSecs)}"
            },
            color = p.textSecondary,
            fontSize = 12.sp,
        )
    }
}

@Composable
private fun TodayStat(value: String, label: String, modifier: Modifier = Modifier) {
    val p = LocalBastionPalette.current
    Column(
        modifier = modifier.padding(horizontal = 4.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(2.dp),
    ) {
        Text(
            text = value,
            color = p.textPrimary,
            fontSize = 20.sp,
            fontWeight = FontWeight.Bold,
        )
        Text(
            text = label,
            color = p.textSecondary,
            fontSize = 11.sp,
        )
    }
}

@Composable
private fun AttentionCard(
    title: String,
    detail: String,
    severity: HealthSeverity,
    actionLabel: String?,
    onAction: () -> Unit,
) {
    val p = LocalBastionPalette.current
    val tone = if (severity == HealthSeverity.CRITICAL) p.danger else p.warn
    SurfaceCard(
        padding = 14.dp,
        backgroundColor = tone.copy(alpha = 0.09f),
        borderColor = tone.copy(alpha = 0.34f),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            StatusDot(color = tone, size = 7.dp)
            Text(
                text = title,
                color = tone,
                fontSize = 14.sp,
                fontWeight = FontWeight.SemiBold,
                modifier = Modifier.weight(1f),
            )
            if (actionLabel != null) {
                TextButton(onClick = onAction) {
                    Text(actionLabel, color = tone, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                }
            }
        }
        Text(text = detail, color = p.textSecondary, fontSize = 12.sp)
    }
}

private fun formatStartTime(epochSecs: Long): String {
    val formatter = SimpleDateFormat("EEEE 'at' h:mm a", Locale.getDefault())
    return formatter.format(Date(epochSecs * 1000L))
}
