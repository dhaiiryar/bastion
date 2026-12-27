package app.bastion.mobile

import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.bastion_mobile_ffi.TimezoneProbe
import uniffi.bastion_mobile_ffi.createPasswordLockJson
import uniffi.bastion_mobile_ffi.probeTimezone
import uniffi.bastion_mobile_ffi.verifyLockProof
import uniffi.bastion_mobile_ffi.FfiProof
import java.security.SecureRandom
import java.util.TimeZone

private val BgObsidian = Color(0xFF0E1116)
private val SurfaceObsidian = Color(0xFF161B22)
private val BorderSubtle = Color(0xFF2B313B)
private val EmberAccent = Color(0xFFE06C44)
private val TextPrimary = Color(0xFFE6EDF3)
private val TextSecondary = Color(0xFF9AA4B2)

private val ObsidianScheme = darkColorScheme(
    primary = EmberAccent,
    onPrimary = Color(0xFF120C0A),
    background = BgObsidian,
    onBackground = TextPrimary,
    surface = SurfaceObsidian,
    onSurface = TextPrimary,
    outline = BorderSubtle,
)

class MainActivity : ComponentActivity() {
    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            startSpikeVpn()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme(colorScheme = ObsidianScheme) {
                SpikeScreen(
                    onStartVpn = {
                        val prepareIntent = VpnService.prepare(this)
                        if (prepareIntent != null) {
                            vpnPermissionLauncher.launch(prepareIntent)
                        } else {
                            startSpikeVpn()
                        }
                    },
                    onStopVpn = {
                        startService(
                            Intent(this, BastionSpikeVpnService::class.java).apply {
                                action = BastionSpikeVpnService.ACTION_STOP
                            },
                        )
                    },
                )
            }
        }
    }

    private fun startSpikeVpn() {
        val intent = Intent(this, BastionSpikeVpnService::class.java).apply {
            action = BastionSpikeVpnService.ACTION_START
            putStringArrayListExtra(BastionSpikeVpnService.EXTRA_BLOCKED_RULES, arrayListOf("blocked.test"))
        }
        startForegroundService(intent)
    }
}

@Composable
private fun SpikeScreen(
    onStartVpn: () -> Unit,
    onStopVpn: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    var tzProbe by remember { mutableStateOf<TimezoneProbe?>(null) }
    var tzError by remember { mutableStateOf<String?>(null) }
    var argonSummary by remember { mutableStateOf("Not measured yet") }
    var argonRunning by remember { mutableStateOf(false) }
    var vpnSnapshot by remember { mutableStateOf(SpikeVpnState.snapshot()) }

    LaunchedEffect(Unit) {
        try {
            val nowSecs = System.currentTimeMillis() / 1000L
            tzProbe = withContext(Dispatchers.Default) {
                probeTimezone(nowSecs, TimeZone.getDefault().id)
            }
        } catch (t: Throwable) {
            tzError = t.message ?: t::class.java.simpleName
        }
    }

    LaunchedEffect(Unit) {
        while (true) {
            vpnSnapshot = SpikeVpnState.snapshot()
            delay(500)
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(BgObsidian)
            .safeDrawingPadding()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp, vertical = 20.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(
                text = "Bastion Android Spike",
                color = TextPrimary,
                fontSize = 24.sp,
                fontWeight = FontWeight.SemiBold,
            )
            Text(
                text = "Phase 0 UniFFI bridge targeting API 36",
                color = TextSecondary,
                fontSize = 13.sp,
            )
        }

        SpikeCard(title = "Timezone and DST resolution") {
            val probe = tzProbe
            when {
                tzError != null -> Text(text = "Error: $tzError", color = EmberAccent, fontSize = 13.sp)
                probe == null -> Text(text = "Probing jiff tzdb...", color = TextSecondary, fontSize = 13.sp)
                else -> {
                    MetricLine("System IANA", probe.systemIanaName ?: "unknown", monospace = true)
                    MetricLine("Fallback used", if (probe.usedFallback) "yes" else "no", monospace = false)
                    MetricLine("Resolved zone", probe.resolvedIanaName ?: "unknown", monospace = true)
                    MetricLine("Local time", probe.localIso, monospace = true)
                }
            }
        }

        SpikeCard(title = "Argon2id lock latency") {
            Text(
                text = argonSummary,
                color = TextSecondary,
                fontSize = 13.sp,
                fontFamily = if (argonSummary == "Not measured yet") FontFamily.Default else FontFamily.Monospace,
            )
            Spacer(modifier = Modifier.height(8.dp))
            OutlinedButton(
                onClick = {
                    if (argonRunning) return@OutlinedButton
                    argonRunning = true
                    scope.launch {
                        argonSummary = withContext(Dispatchers.Default) {
                            val salt = ByteArray(16).also { SecureRandom().nextBytes(it) }
                            val t0 = System.nanoTime()
                            val lockJson = createPasswordLockJson("bastion-spike-pass", salt)
                            val t1 = System.nanoTime()
                            val ok = verifyLockProof(lockJson, FfiProof.Password("bastion-spike-pass"))
                            val t2 = System.nanoTime()
                            val hashMs = (t1 - t0) / 1_000_000L
                            val verifyMs = (t2 - t1) / 1_000_000L
                            "hash=${hashMs}ms  verify=${verifyMs}ms  ok=$ok"
                        }
                        argonRunning = false
                    }
                },
                enabled = !argonRunning,
            ) {
                Text(if (argonRunning) "Measuring..." else "Run Argon2id check")
            }
        }

        SpikeCard(title = "Local DNS TUN loop") {
            MetricLine("Status", if (vpnSnapshot.running) "Running" else "Stopped", monospace = false)
            MetricLine("Blocked local", vpnSnapshot.blockedCount.toString(), monospace = true)
            MetricLine("Forwarded DNS", vpnSnapshot.forwardedCount.toString(), monospace = true)
            MetricLine("DoT drops", vpnSnapshot.droppedDotCount.toString(), monospace = true)
            MetricLine("DoH drops", vpnSnapshot.droppedDohCount.toString(), monospace = true)
            MetricLine("Direct IPv4 DNS drops", vpnSnapshot.droppedDirectDnsIpv4Count.toString(), monospace = true)
            MetricLine("Direct IPv6 DNS drops", vpnSnapshot.droppedDirectDnsIpv6Count.toString(), monospace = true)
            MetricLine("Other IPv6 drops", vpnSnapshot.droppedIpv6Count.toString(), monospace = true)
            vpnSnapshot.lastBlockedDomain?.let { MetricLine("Last blocked", it, monospace = true) }
            vpnSnapshot.lastError?.let { Text(text = "Last error: $it", color = EmberAccent, fontSize = 12.sp) }
            Spacer(modifier = Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Button(
                    onClick = onStartVpn,
                    enabled = !vpnSnapshot.running,
                    colors = ButtonDefaults.buttonColors(containerColor = EmberAccent),
                ) {
                    Text("Start TUN")
                }
                OutlinedButton(
                    onClick = onStopVpn,
                    enabled = vpnSnapshot.running,
                ) {
                    Text("Stop TUN")
                }
            }
        }
    }
}

@Composable
private fun SpikeCard(
    title: String,
    content: @Composable () -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(SurfaceObsidian, RoundedCornerShape(12.dp))
            .border(1.dp, BorderSubtle, RoundedCornerShape(12.dp))
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Text(
            text = title,
            color = TextPrimary,
            fontSize = 15.sp,
            fontWeight = FontWeight.Medium,
        )
        content()
    }
}

@Composable
private fun MetricLine(label: String, value: String, monospace: Boolean) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text(
            text = label,
            color = TextSecondary,
            fontSize = 13.sp,
            modifier = Modifier.weight(1f),
        )
        Text(
            text = value,
            color = TextPrimary,
            fontSize = 13.sp,
            fontFamily = if (monospace) FontFamily.Monospace else FontFamily.Default,
            textAlign = TextAlign.End,
        )
    }
}
