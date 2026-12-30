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
import androidx.compose.material3.Text
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.bastion.mobile.BastionApplication
import app.bastion.mobile.core.BlockedAlertCoordinator
import app.bastion.mobile.service.BastionAccessibilityService
import app.bastion.mobile.service.NotificationHelper
import app.bastion.mobile.ui.components.BastionEmblem
import app.bastion.mobile.ui.components.PillBadge
import app.bastion.mobile.ui.components.SurfaceCard
import app.bastion.mobile.ui.theme.BastionTheme
import app.bastion.mobile.ui.theme.BastionThemePreset
import app.bastion.mobile.ui.theme.BastionUiScale
import app.bastion.mobile.ui.theme.LocalBastionPalette
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/** Non-deceptive block screen displayed when Usage Access or Accessibility detects a blocked app or URL rule. */
class BlockedAppActivity : ComponentActivity() {
    companion object {
        const val EXTRA_PACKAGE_NAME = "blocked_package"
        const val EXTRA_APP_LABEL = "blocked_app_label"
        const val EXTRA_BLOCK_NAMES = "blocked_block_names"
        const val EXTRA_BLOCK_REASON = "blocked_reason"

        private val showing = AtomicBoolean(false)
        private val showingPackage = AtomicReference<String?>(null)

        fun isShowing(): Boolean = showing.get()

        fun isShowingFor(packageName: String): Boolean =
            showing.get() && showingPackage.get() == packageName
    }

    private val pkgState = mutableStateOf("Unknown app")
    private val labelState = mutableStateOf("Unknown app")
    private val blockNamesState = mutableStateOf<List<String>>(emptyList())
    private val reasonState = mutableStateOf<String?>(null)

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
            var theme by remember { mutableStateOf(BastionThemePreset.OBSIDIAN_EMBER) }
            var scale by remember { mutableStateOf(BastionUiScale.DEFAULT) }
            LaunchedEffect(Unit) {
                val prefs = app.repository.getPreferences()
                theme = BastionThemePreset.fromId(prefs.themeId)
                scale = BastionUiScale.fromId(prefs.uiScaleId)
            }
            val pkg = pkgState.value
            val label = labelState.value
            val blockNames = blockNamesState.value
            val reason = reasonState.value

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
                        text = if (reason != null) "Blocked page in $label" else "$label is blocked right now",
                        color = p.textPrimary,
                        fontSize = 22.sp,
                        fontWeight = FontWeight.Bold,
                        textAlign = TextAlign.Center,
                    )
                    if (reason != null) {
                        Spacer(modifier = Modifier.height(6.dp))
                        Text(
                            text = reason,
                            color = p.textSecondary,
                            fontSize = 14.sp,
                            textAlign = TextAlign.Center,
                        )
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        text = pkg,
                        color = p.textMuted,
                        fontSize = 12.sp,
                        fontFamily = FontFamily.Monospace,
                    )
                    Spacer(modifier = Modifier.height(20.dp))
                    if (blockNames.isNotEmpty()) {
                        SurfaceCard {
                            Text(text = "Enforced by", color = p.textMuted, fontSize = 12.sp)
                            Text(
                                text = blockNames.joinToString(", "),
                                color = p.textPrimary,
                                fontSize = 15.sp,
                                fontWeight = FontWeight.Medium,
                            )
                            Text(
                                text = "Close this screen to return home. You can adjust unlocked blocks inside Bastion.",
                                color = p.textSecondary,
                                fontSize = 13.sp,
                            )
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
        val reason = intent?.getStringExtra(EXTRA_BLOCK_REASON)?.takeIf { it.isNotBlank() }
        pkgState.value = pkg
        labelState.value = label
        blockNamesState.value = blockNames
        reasonState.value = reason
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
