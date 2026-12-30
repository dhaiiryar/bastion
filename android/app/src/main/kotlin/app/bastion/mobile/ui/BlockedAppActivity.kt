package app.bastion.mobile.ui

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.OnBackPressedCallback
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.bastion.mobile.BastionApplication
import app.bastion.mobile.core.BlockScreenCopy
import app.bastion.mobile.core.BlockedAlertCoordinator
import app.bastion.mobile.core.ManagedBlock
import app.bastion.mobile.core.blockCauseFromWire
import app.bastion.mobile.service.BastionAccessibilityService
import app.bastion.mobile.service.NotificationHelper
import app.bastion.mobile.ui.components.BastionEmblem
import app.bastion.mobile.ui.components.PillBadge
import app.bastion.mobile.ui.components.SurfaceCard
import app.bastion.mobile.ui.theme.BastionTheme
import app.bastion.mobile.ui.theme.BastionThemePreset
import app.bastion.mobile.ui.theme.BastionUiScale
import app.bastion.mobile.ui.theme.LocalBastionPalette
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/** Non-deceptive block screen displayed when Usage Access or Accessibility detects a blocked app or URL rule. */
class BlockedAppActivity : ComponentActivity() {
    companion object {
        const val EXTRA_PACKAGE_NAME = "blocked_package"
        const val EXTRA_APP_LABEL = "blocked_app_label"
        const val EXTRA_BLOCK_NAMES = "blocked_block_names"
        const val EXTRA_BLOCK_REASON = "blocked_reason"
        const val EXTRA_BLOCK_CAUSE = "blocked_cause"
        const val EXTRA_ALLOWANCE_LIMIT_SECS = "blocked_allowance_limit_secs"
        const val EXTRA_REFILL_KIND = "blocked_refill_kind"
        const val EXTRA_REFILL_WINDOW_SECS = "blocked_refill_window_secs"

        private val showing = AtomicBoolean(false)
        private val showingPackage = AtomicReference<String?>(null)

        fun isShowing(): Boolean = showing.get()

        fun isShowingFor(packageName: String): Boolean =
            showing.get() && showingPackage.get() == packageName
    }

    private val pkgState = mutableStateOf("Unknown app")
    private val labelState = mutableStateOf("Unknown app")
    private val blockNamesState = mutableStateOf<List<String>>(emptyList())
    private val causeState = mutableStateOf("schedule")
    private val allowanceLimitState = mutableStateOf<Long?>(null)
    private val refillKindState = mutableStateOf<String?>(null)
    private val refillWindowState = mutableStateOf<Long?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        applyIntentExtras(intent)
        onBackPressedDispatcher.addCallback(
            this,
            object : OnBackPressedCallback(true) {
                override fun handleOnBackPressed() {
                    goHome()
                }
            },
        )

        setContent {
            val app = application as BastionApplication
            val scope = rememberCoroutineScope()
            var theme by remember { mutableStateOf(BastionThemePreset.OBSIDIAN_EMBER) }
            var scale by remember { mutableStateOf(BastionUiScale.DEFAULT) }
            LaunchedEffect(Unit) {
                val prefs = app.repository.getPreferences()
                theme = BastionThemePreset.fromId(prefs.themeId)
                scale = BastionUiScale.fromId(prefs.uiScaleId)
            }
            val label = labelState.value
            val blockNames = blockNamesState.value
            val cause = blockCauseFromWire(causeState.value)
            var matchedBlocks by remember { mutableStateOf<List<ManagedBlock>>(emptyList()) }

            LaunchedEffect(blockNames) {
                matchedBlocks = runCatching {
                    app.repository.loadRuntimeBundle().managedBlocks.filter { it.name in blockNames }
                }.getOrDefault(emptyList())
            }

            val primary = matchedBlocks.firstOrNull()
            val allowanceLimitSecs = allowanceLimitState.value ?: primary?.allowance?.limitSecs
            val refillKind = refillKindState.value
                ?: primary?.block?.settings?.allowance?.refillPeriod?.kind
            val refillWindowSecs = refillWindowState.value
                ?: primary?.block?.settings?.allowance?.refillPeriod?.windowSecs
            val schedule = primary?.block?.settings?.schedule
            val bodyLines = BlockScreenCopy.lines(
                cause = cause,
                blockNames = blockNames,
                allowanceLimitSecs = allowanceLimitSecs,
                refillKind = refillKind,
                windowSecs = refillWindowSecs,
                schedule = schedule,
            )

            BastionTheme(preset = theme, uiScale = scale) {
                val p = LocalBastionPalette.current
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .background(p.bgBase)
                        .safeDrawingPadding()
                        .padding(horizontal = 24.dp, vertical = 32.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.Center,
                ) {
                    BastionEmblem(size = 64.dp)
                    Spacer(modifier = Modifier.height(16.dp))
                    PillBadge(text = "Blocked", color = p.danger)
                    Spacer(modifier = Modifier.height(12.dp))
                    Text(
                        text = BlockScreenCopy.heading(label, cause),
                        color = p.textPrimary,
                        fontSize = 24.sp,
                        fontWeight = FontWeight.Bold,
                        textAlign = TextAlign.Center,
                    )
                    Spacer(modifier = Modifier.height(20.dp))
                    if (bodyLines.isNotEmpty()) {
                        SurfaceCard {
                            bodyLines.forEachIndexed { index, line ->
                                Text(
                                    text = line,
                                    color = if (index == 0) p.textPrimary else p.textSecondary,
                                    fontSize = if (index == 0) 15.sp else 13.sp,
                                    fontWeight = if (index == 0) FontWeight.Medium else FontWeight.Normal,
                                )
                            }
                        }
                        Spacer(modifier = Modifier.height(24.dp))
                    }
                    Button(
                        onClick = { goHome() },
                        modifier = Modifier.fillMaxWidth(),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = p.accent,
                            contentColor = p.accentFg,
                        ),
                    ) {
                        Text("Back to home")
                    }
                    Spacer(modifier = Modifier.height(10.dp))
                    OutlinedButton(
                        onClick = {
                            scope.launch {
                                val target = runCatching {
                                    app.repository.loadRuntimeBundle().managedBlocks
                                        .firstOrNull { it.name in blockNames }
                                }.getOrNull()
                                val editIntent = Intent(this@BlockedAppActivity, MainActivity::class.java).apply {
                                    flags = Intent.FLAG_ACTIVITY_NEW_TASK or
                                        Intent.FLAG_ACTIVITY_CLEAR_TOP or
                                        Intent.FLAG_ACTIVITY_SINGLE_TOP
                                    putExtra(
                                        MainActivity.EXTRA_EDIT_BLOCK_ID,
                                        target?.id ?: blockNames.firstOrNull() ?: "__missing__",
                                    )
                                }
                                try {
                                    startActivity(editIntent)
                                } catch (_: Throwable) {
                                }
                                finish()
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Change this block")
                    }
                }
            }
        }
    }

    override fun onStart() {
        super.onStart()
        val pkg = pkgState.value
        showing.set(true)
        showingPackage.set(pkg)
        NotificationHelper.cancelAlert(this, BlockedAlertCoordinator.accessibilityAppNotificationId(pkg))
        NotificationHelper.cancelAlert(this, BlockedAlertCoordinator.enforcementAppNotificationId(pkg))
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        applyIntentExtras(intent)
    }

    override fun onStop() {
        if (showing.compareAndSet(true, false)) {
            showingPackage.set(null)
            BastionAccessibilityService.resetBlockDebounce()
        }
        super.onStop()
    }

    override fun onDestroy() {
        showing.set(false)
        showingPackage.set(null)
        super.onDestroy()
    }

    private fun applyIntentExtras(intent: Intent?) {
        val pkg = intent?.getStringExtra(EXTRA_PACKAGE_NAME) ?: "Unknown app"
        val label = intent?.getStringExtra(EXTRA_APP_LABEL)?.takeIf { it.isNotBlank() } ?: pkg
        val blockNames = intent?.getStringArrayListExtra(EXTRA_BLOCK_NAMES)?.filter { it.isNotBlank() }
            ?: emptyList()
        pkgState.value = pkg
        labelState.value = label
        blockNamesState.value = blockNames
        causeState.value = intent?.getStringExtra(EXTRA_BLOCK_CAUSE) ?: "schedule"
        allowanceLimitState.value = intent?.getLongExtra(EXTRA_ALLOWANCE_LIMIT_SECS, -1L)?.takeIf { it > 0L }
        refillKindState.value = intent?.getStringExtra(EXTRA_REFILL_KIND)?.takeIf { it.isNotBlank() }
        refillWindowState.value = intent?.getLongExtra(EXTRA_REFILL_WINDOW_SECS, -1L)?.takeIf { it > 0L }
        if (showing.get()) {
            showingPackage.set(pkg)
        }
    }

    private fun goHome() {
        val home = Intent(Intent.ACTION_MAIN).apply {
            addCategory(Intent.CATEGORY_HOME)
            flags = Intent.FLAG_ACTIVITY_NEW_TASK
        }
        try {
            startActivity(home)
        } catch (_: Throwable) {
        }
        finish()
    }
}
