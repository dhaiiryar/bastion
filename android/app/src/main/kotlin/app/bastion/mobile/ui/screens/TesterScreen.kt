package app.bastion.mobile.ui.screens

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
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
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.bastion.mobile.core.ManagedBlock
import app.bastion.mobile.core.isWebsiteLinkInput
import app.bastion.mobile.core.matchReasonSentence
import app.bastion.mobile.ui.components.PillBadge
import app.bastion.mobile.ui.components.SurfaceCard
import app.bastion.mobile.ui.theme.LocalBastionPalette
import kotlinx.coroutines.launch
import uniffi.bastion_mobile_ffi.PolicyMatchResult

private enum class CheckTab(val label: String) {
    WEBSITE("Website or link"),
    APP("App"),
}

/** Settings > Advanced > Check a site or app: tells you whether something would be blocked now. */
@Composable
fun CheckSiteOrAppSection(
    blocks: List<ManagedBlock>,
    onTestDomain: suspend (String) -> PolicyMatchResult,
    onTestUrl: suspend (String) -> PolicyMatchResult,
    onTestApp: suspend (String) -> PolicyMatchResult,
) {
    val p = LocalBastionPalette.current
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var tab by remember { mutableStateOf(CheckTab.WEBSITE) }
    var input by remember { mutableStateOf("") }
    var showAppPicker by remember { mutableStateOf(false) }
    var lastQuery by remember { mutableStateOf<String?>(null) }
    var result by remember { mutableStateOf<PolicyMatchResult?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var running by remember { mutableStateOf(false) }

    SurfaceCard {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            CheckTab.entries.forEach { candidate ->
                FilterChip(
                    selected = tab == candidate,
                    onClick = {
                        tab = candidate
                        error = null
                        result = null
                        lastQuery = null
                    },
                    label = { Text(candidate.label) },
                )
            }
        }
        val label = when (tab) {
            CheckTab.WEBSITE -> "Website or link"
            CheckTab.APP -> "App ID (package name)"
        }
        val placeholder = when (tab) {
            CheckTab.WEBSITE -> "youtube.com or https://youtube.com/shorts/123"
            CheckTab.APP -> "com.instagram.android"
        }
        OutlinedTextField(
            value = input,
            onValueChange = { input = it },
            label = { Text(label) },
            placeholder = { Text(placeholder, fontFamily = FontFamily.Monospace) },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        if (tab == CheckTab.APP) {
            OutlinedButton(onClick = { showAppPicker = true }, modifier = Modifier.fillMaxWidth()) {
                Text("Choose an app")
            }
        }
        Button(
            onClick = {
                val trimmed = input.trim()
                if (trimmed.isEmpty()) {
                    error = "Type a website, link or app ID first."
                    return@Button
                }
                running = true
                error = null
                result = null
                scope.launch {
                    try {
                        val res = when (tab) {
                            CheckTab.WEBSITE -> {
                                if (isWebsiteLinkInput(trimmed)) onTestUrl(trimmed) else onTestDomain(trimmed)
                            }
                            CheckTab.APP -> onTestApp(trimmed)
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
            Text(if (running) "Checking..." else "Check")
        }
        Text(
            text = if (tab == CheckTab.WEBSITE) {
                "Works for a website name or a full web link. Page rules need the optional browser check in Extra app and website blocking."
            } else {
                "Pick an app from your phone, or type its app ID."
            },
            color = p.textMuted,
            fontSize = 11.sp,
        )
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
                        text = if (res.blocked) "Blocked right now" else "Not blocked right now",
                        color = tone,
                        fontSize = 16.sp,
                        fontWeight = FontWeight.Bold,
                    )
                    lastQuery?.let {
                        Text(it, color = p.textPrimary, fontSize = 13.sp, fontFamily = FontFamily.Monospace)
                    }
                }
                PillBadge(text = if (res.blocked) "Blocked" else "Allowed", color = tone)
            }
            if (res.blocked) {
                HorizontalDivider(color = p.border)
                if (res.matchedBlockNames.isEmpty()) {
                    Text(
                        text = "One of your blocks matches this right now.",
                        color = p.textPrimary,
                        fontSize = 13.sp,
                    )
                } else {
                    res.matchedBlockNames.forEach { name ->
                        Text(
                            text = matchReasonSentence(listOf(name), blocks) ?: "By your “$name” block.",
                            color = p.textPrimary,
                            fontSize = 13.sp,
                        )
                    }
                }
            } else {
                Text(
                    text = if (tab == CheckTab.APP) {
                        "No block is stopping this app right now."
                    } else {
                        "No block is stopping this website right now."
                    },
                    color = p.textSecondary,
                    fontSize = 13.sp,
                )
            }
        }
    }

    if (showAppPicker) {
        val apps = remember(context) { queryLaunchableApps(context) }
        AlertDialog(
            onDismissRequest = { showAppPicker = false },
            containerColor = p.bgElevated,
            title = { Text("Choose an app") },
            text = {
                if (apps.isEmpty()) {
                    Text("No apps found on this phone.")
                } else {
                    LazyColumn(modifier = Modifier.heightIn(max = 360.dp)) {
                        items(apps, key = { it.packageName }) { app ->
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable {
                                        input = app.packageName
                                        showAppPicker = false
                                        result = null
                                        error = null
                                    }
                                    .padding(vertical = 8.dp),
                                verticalArrangement = Arrangement.spacedBy(2.dp),
                            ) {
                                Text(
                                    text = app.label,
                                    color = p.textPrimary,
                                    fontSize = 14.sp,
                                    fontWeight = FontWeight.Medium,
                                )
                                Text(
                                    text = app.packageName,
                                    color = p.textMuted,
                                    fontSize = 11.sp,
                                    fontFamily = FontFamily.Monospace,
                                )
                            }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showAppPicker = false }) {
                    Text("Close")
                }
            },
        )
    }
}
