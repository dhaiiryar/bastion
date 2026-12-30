package app.bastion.mobile.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.bastion.mobile.core.ClockGuardStatus
import app.bastion.mobile.core.HealthIssue
import app.bastion.mobile.core.HealthSeverity
import app.bastion.mobile.core.ManagedBlock
import app.bastion.mobile.core.PermissionHealthSnapshot
import app.bastion.mobile.core.formatCountdownClock
import app.bastion.mobile.core.formatDurationShort
import app.bastion.mobile.core.pluralize
import app.bastion.mobile.service.VpnRuntimeSnapshot
import app.bastion.mobile.ui.components.BastionEmblem
import app.bastion.mobile.ui.components.MetricPair
import app.bastion.mobile.ui.components.PageHeader
import app.bastion.mobile.ui.components.PillBadge
import app.bastion.mobile.ui.components.SectionLabel
import app.bastion.mobile.ui.components.StatusDot
import app.bastion.mobile.ui.components.SurfaceCard
import app.bastion.mobile.ui.theme.LocalBastionPalette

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
) {
    val p = LocalBastionPalette.current
    val activeCount = blocks.count { it.activeNow }
    val lockedCount = blocks.count { it.lockedNow }
    val allowanceCount = blocks.count { it.allowance != null && it.enabled }
    val breakCount = blocks.count { it.breakPhase != null && it.enabled }

    val (heroStatus, heroTitle, heroSub, heroColor) = when {
        lockedCount > 0 && vpnSnapshot.running -> Quad(
            "Locked",
            "$lockedCount locked, $activeCount active",
            "Active locks prevent weakening changes until proof or timer expiry.",
            p.accent,
        )
        vpnSnapshot.running && activeCount > 0 -> Quad(
            "Guarding",
            "${pluralize(activeCount, "active block")} enforcing",
            "Local DNS sinkhole and foreground app checks are running.",
            p.ok,
        )
        vpnSnapshot.running -> Quad(
            "Tunnel ready",
            "Local VPN active, no blocks enforcing",
            "Add or enable a block to start filtering domains and apps.",
            p.ok,
        )
        appGuardRunning -> Quad(
            "App guard",
            if (activeCount > 0) "${pluralize(activeCount, "active block")} monitored" else "App guard is active",
            "Monitoring foreground app rules, allowances, and break cycles without VPN.",
            p.ok,
        )
        else -> Quad(
            "Standby",
            "Protection is stopped",
            "Start local VPN protection to enforce website rules and DoT/DoH filtering.",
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
            title = "Overview",
            subtitle = "On-device blocking status and guardrails",
        )

        // Hero status card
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
                        Text(text = heroStatus, color = heroColor, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                    }
                    Text(
                        text = heroTitle,
                        color = p.textPrimary,
                        fontSize = 18.sp,
                        fontWeight = FontWeight.Bold,
                    )
                    Text(
                        text = heroSub,
                        color = p.textSecondary,
                        fontSize = 13.sp,
                    )
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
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
                if (!vpnSnapshot.running && appGuardRunning) {
                    OutlinedButton(onClick = onStopAppGuard) {
                        Text("Stop app guard")
                    }
                } else {
                    OutlinedButton(onClick = onManageBlocks) {
                        Text("Blocks")
                    }
                }
            }
        }

        // Hairline KPI strip (single outer frame, divider gaps between cells)
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(p.bgSurface, RoundedCornerShape(12.dp))
                .border(1.dp, p.border, RoundedCornerShape(12.dp))
                .padding(vertical = 12.dp),
        ) {
            KpiCell("Active", "$activeCount/${blocks.size}", if (activeCount > 0) p.ok else p.idle, Modifier.weight(1f))
            KpiCell("Locked", lockedCount.toString(), if (lockedCount > 0) p.accent else p.idle, Modifier.weight(1f))
            KpiCell("Budgets", allowanceCount.toString(), if (allowanceCount > 0) p.warn else p.idle, Modifier.weight(1f))
            KpiCell("Cycles", breakCount.toString(), if (breakCount > 0) p.ok else p.idle, Modifier.weight(1f))
        }

        // Actionable permission-health banner (Private DNS, VPN conflict, revoked permissions)
        if (health.hasActionableWarnings || clockStatus.tamperDetected) {
            SectionLabel("Health notices")
            if (clockStatus.tamperDetected) {
                HealthNoticeCard(
                    title = "Clock jump detected",
                    detail = "Wall clock drifted ${clockStatus.clockSkewSecs}s from monotonic uptime. Locks stay anchored to elapsed uptime.",
                    severity = HealthSeverity.CRITICAL,
                    actionLabel = null,
                    onAction = {},
                )
            }
            for (issue in health.issues) {
                HealthNoticeCard(
                    title = issue.title,
                    detail = issue.detail,
                    severity = issue.severity,
                    actionLabel = issue.actionLabel,
                    onAction = { onHealthAction(issue) },
                )
            }
        }

        // Local enforcement counters
        SectionLabel("Local traffic summary")
        SurfaceCard {
            MetricPair("DNS blocked locally", vpnSnapshot.blockedDns.toString(), monospace = true)
            MetricPair("DNS forwarded", vpnSnapshot.forwardedDns.toString(), monospace = true)
            MetricPair(
                "Upstream DNS errors",
                vpnSnapshot.upstreamErrors.toString(),
                monospace = true,
                valueColor = if (vpnSnapshot.upstreamErrors > 0L) p.danger else null,
            )
            MetricPair("DoT / DoQ drops", vpnSnapshot.droppedDot.toString(), monospace = true)
            MetricPair("DoH drops", vpnSnapshot.droppedDoh.toString(), monospace = true)
            MetricPair("Direct TCP/53 drops", vpnSnapshot.droppedTcpDns.toString(), monospace = true)
            MetricPair("Direct IPv4 DNS drops", vpnSnapshot.droppedDirectDnsIpv4.toString(), monospace = true)
            MetricPair("Direct IPv6 DNS drops", vpnSnapshot.droppedDirectDnsIpv6.toString(), monospace = true)
            MetricPair("Active TCP relay flows", vpnSnapshot.tcpActiveSessions.toString(), monospace = true)
            MetricPair("Active UDP relay flows", vpnSnapshot.udpActiveSessions.toString(), monospace = true)
            vpnSnapshot.lastBlockedDomain?.let {
                MetricPair("Last blocked host", it, monospace = true)
            }
            vpnSnapshot.activeUpstreamHost?.let {
                MetricPair("Upstream resolver", it, monospace = true)
            }
            vpnSnapshot.lastError?.let {
                Text(text = "Last error: $it", color = p.danger, fontSize = 12.sp)
            }
        }

        // Active allowances & Pomodoro cycles
        val activeTimers = blocks.filter { it.enabled && (it.allowance != null || it.breakPhase != null) }
        if (activeTimers.isNotEmpty()) {
            SectionLabel("Allowances and breaks")
            SurfaceCard {
                activeTimers.forEachIndexed { idx, block ->
                    if (idx > 0) HorizontalDivider(color = p.border)
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(block.name, color = p.textPrimary, fontSize = 14.sp, fontWeight = FontWeight.Medium)
                            block.breakPhase?.let { phase ->
                                val color = if (phase == "break") p.ok else p.accent
                                val rem = block.breakRemainingSecs?.let(::formatCountdownClock) ?: ""
                                PillBadge(
                                    text = "${if (phase == "break") "Break" else "Focus"} $rem",
                                    color = color,
                                )
                            }
                        }
                        block.allowance?.let { al ->
                            val frac = (al.usedSecs.toFloat() / al.limitSecs.coerceAtLeast(1L).toFloat()).coerceIn(0f, 1f)
                            LinearProgressIndicator(
                                progress = { frac },
                                modifier = Modifier.fillMaxWidth(),
                                color = if (al.exhausted) p.danger else p.warn,
                                trackColor = p.bgHover,
                            )
                            Text(
                                text = "${formatDurationShort(al.usedSecs)} used of ${formatDurationShort(al.limitSecs)} (${formatDurationShort(al.remainingSecs)} left)",
                                color = p.textSecondary,
                                fontSize = 12.sp,
                            )
                        }
                    }
                }
            }
        }

        // System guardrail note
        SurfaceCard {
            MetricPair("Clock guard", if (clockStatus.tamperDetected) "Anchored" else "Verified")
            Text(
                text = "Personal profile only. Android isolates Work Profiles and Private Space; install Bastion inside them if needed.",
                color = p.textMuted,
                fontSize = 12.sp,
            )
        }
    }
}

private data class Quad(val a: String, val b: String, val c: String, val d: Color)

@Composable
private fun KpiCell(label: String, value: String, color: Color, modifier: Modifier = Modifier) {
    val p = LocalBastionPalette.current
    Column(
        modifier = modifier.padding(horizontal = 8.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(2.dp),
    ) {
        Text(
            text = value,
            color = p.textPrimary,
            fontSize = 20.sp,
            fontWeight = FontWeight.Bold,
            fontFamily = FontFamily.Monospace,
        )
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(5.dp)) {
            StatusDot(color = color, size = 6.dp)
            Text(text = label, color = p.textSecondary, fontSize = 11.sp)
        }
    }
}

@Composable
private fun HealthNoticeCard(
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
