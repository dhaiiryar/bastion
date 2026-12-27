package app.bastion.mobile.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.bastion.mobile.ui.components.PageHeader
import app.bastion.mobile.ui.components.PillBadge
import app.bastion.mobile.ui.components.SurfaceCard
import app.bastion.mobile.ui.theme.LocalBastionPalette
import kotlinx.coroutines.launch
import uniffi.bastion_mobile_ffi.PolicyMatchResult

private enum class TesterTab(val label: String) {
    DOMAIN("Domain"),
    URL("URL"),
    APP("App"),
}

@Composable
fun TesterScreen(
    onTestDomain: suspend (String) -> PolicyMatchResult,
    onTestUrl: suspend (String) -> PolicyMatchResult,
    onTestApp: suspend (String) -> PolicyMatchResult,
) {
    val p = LocalBastionPalette.current
    val scope = rememberCoroutineScope()
    var tab by remember { mutableStateOf(TesterTab.DOMAIN) }
    var input by remember { mutableStateOf("") }
    var lastQuery by remember { mutableStateOf<String?>(null) }
    var result by remember { mutableStateOf<PolicyMatchResult?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var running by remember { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        PageHeader(
            title = "Rule tester",
            subtitle = "Check whether a domain, URL, or Android package matches an active block",
        )

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            TesterTab.entries.forEach { candidate ->
                FilterChip(
                    selected = tab == candidate,
                    onClick = {
                        tab = candidate
                        error = null
                    },
                    label = { Text(candidate.label) },
                )
            }
        }

        SurfaceCard {
            val placeholder = when (tab) {
                TesterTab.DOMAIN -> "www.reddit.com"
                TesterTab.URL -> "https://youtube.com/shorts/123"
                TesterTab.APP -> "com.example.app"
            }
            val label = when (tab) {
                TesterTab.DOMAIN -> "Domain host"
                TesterTab.URL -> "Full URL"
                TesterTab.APP -> "Android package name"
            }
            OutlinedTextField(
                value = input,
                onValueChange = { input = it },
                label = { Text(label) },
                placeholder = { Text(placeholder, fontFamily = FontFamily.Monospace) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            Button(
                onClick = {
                    val trimmed = input.trim()
                    if (trimmed.isEmpty()) {
                        error = "Enter a value to test."
                        return@Button
                    }
                    running = true
                    error = null
                    scope.launch {
                        try {
                            val res = when (tab) {
                                TesterTab.DOMAIN -> onTestDomain(trimmed)
                                TesterTab.URL -> onTestUrl(trimmed)
                                TesterTab.APP -> onTestApp(trimmed)
                            }
                            lastQuery = trimmed
                            result = res
                        } catch (t: Throwable) {
                            error = t.message ?: t::class.java.simpleName
                        } finally {
                            running = false
                        }
                    }
                },
                enabled = !running,
                colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.accentFg),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(if (running) "Checking..." else "Run check")
            }
            if (tab == TesterTab.URL) {
                Text(
                    text = "Path rules match here in Rule tester. DNS blocking on non-root Android sees hostnames only in Phase 1.",
                    color = p.textMuted,
                    fontSize = 12.sp,
                )
            }
        }

        error?.let {
            SurfaceCard(borderColor = p.danger.copy(alpha = 0.4f)) {
                Text(it, color = p.danger, fontSize = 13.sp)
            }
        }

        result?.let { res ->
            val tone = if (res.blocked) p.danger else p.ok
            SurfaceCard(borderColor = tone.copy(alpha = 0.4f)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(
                            text = if (res.blocked) "Blocked" else "Allowed",
                            color = tone,
                            fontSize = 16.sp,
                            fontWeight = FontWeight.Bold,
                        )
                        lastQuery?.let {
                            Text(it, color = p.textPrimary, fontSize = 13.sp, fontFamily = FontFamily.Monospace)
                        }
                    }
                    PillBadge(text = if (res.blocked) "Enforced" else "Clear", color = tone)
                }
                if (res.matchedBlockNames.isNotEmpty()) {
                    HorizontalDivider(color = p.border)
                    Text(
                        text = "Matched blocks: ${res.matchedBlockNames.joinToString(", ")}",
                        color = p.textPrimary,
                        fontSize = 13.sp,
                    )
                    Text(
                        text = res.matchedBlockIds.joinToString(", "),
                        color = p.textMuted,
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                    )
                }
            }
        }
    }
}
