package app.bastion.mobile.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import app.bastion.mobile.core.AccessibilityDisclosurePolicy
import app.bastion.mobile.core.RestrictedSettingsCopy
import app.bastion.mobile.ui.theme.LocalBastionPalette

/**
 * Standalone full-screen prominent disclosure required before opening Android Accessibility
 * settings. Consent starts unchecked and must be affirmatively granted by the user.
 */
@Composable
fun AccessibilityDisclosureDialog(
    restrictedCopy: RestrictedSettingsCopy?,
    onOpenAppInfo: () -> Unit,
    onAgreeAndOpenSettings: () -> Unit,
    onDecline: () -> Unit,
) {
    val p = LocalBastionPalette.current
    var agreed by remember { mutableStateOf(false) }
    var showLearnMore by remember { mutableStateOf(restrictedCopy != null) }

    Dialog(
        onDismissRequest = onDecline,
        properties = DialogProperties(
            dismissOnBackPress = true,
            dismissOnClickOutside = false,
            usePlatformDefaultWidth = false,
        ),
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .background(p.bgBase)
                .safeDrawingPadding(),
        ) {
            Column(
                modifier = Modifier
                    .weight(1f)
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 20.dp, vertical = 20.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    BastionEmblem(size = 40.dp)
                    Text(
                        text = AccessibilityDisclosurePolicy.DISCLOSURE_TITLE,
                        color = p.textPrimary,
                        fontSize = 22.sp,
                        fontWeight = FontWeight.Bold,
                    )
                }

                Text(
                    text = AccessibilityDisclosurePolicy.DISCLOSURE_LEAD,
                    color = p.textSecondary,
                    fontSize = 14.sp,
                    lineHeight = 20.sp,
                )

                SurfaceCard {
                    BulletRow(AccessibilityDisclosurePolicy.dataReadSummary)
                    BulletRow(AccessibilityDisclosurePolicy.privacySummary)
                    BulletRow(AccessibilityDisclosurePolicy.disableSummary)
                }

                OutlinedButton(
                    onClick = { showLearnMore = !showLearnMore },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(text = AccessibilityDisclosurePolicy.LEARN_MORE_LABEL)
                }

                if (showLearnMore) {
                    if (restrictedCopy != null) {
                        SurfaceCard(
                            borderColor = p.warn.copy(alpha = 0.40f),
                            backgroundColor = p.warn.copy(alpha = 0.08f),
                        ) {
                            Text(
                                text = restrictedCopy.title,
                                color = p.warn,
                                fontSize = 14.sp,
                                fontWeight = FontWeight.SemiBold,
                            )
                            Text(
                                text = restrictedCopy.summary,
                                color = p.textSecondary,
                                fontSize = 12.sp,
                                lineHeight = 18.sp,
                            )
                            restrictedCopy.steps.forEachIndexed { idx, step ->
                                Text(
                                    text = (idx + 1).toString() + ". " + step,
                                    color = p.textPrimary,
                                    fontSize = 12.sp,
                                )
                            }
                            OutlinedButton(
                                onClick = onOpenAppInfo,
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text("Open app info")
                            }
                        }
                    }

                    SectionLabel("Known limits on Android")
                    SurfaceCard {
                        AccessibilityDisclosurePolicy.knownBypasses.forEachIndexed { idx, bypass ->
                            if (idx > 0) HorizontalDivider(color = p.border)
                            DisclosureRow(bypass.title, bypass.detail)
                        }
                    }
                }

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { agreed = !agreed }
                        .padding(vertical = 4.dp),
                    verticalAlignment = Alignment.Top,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Checkbox(
                        checked = agreed,
                        onCheckedChange = { agreed = it },
                        colors = CheckboxDefaults.colors(
                            checkedColor = p.accent,
                            checkmarkColor = p.accentFg,
                            uncheckedColor = p.textSecondary,
                        ),
                    )
                    Text(
                        text = AccessibilityDisclosurePolicy.DISCLOSURE_CHECKBOX_LABEL,
                        color = p.textPrimary,
                        fontSize = 13.sp,
                        lineHeight = 18.sp,
                        modifier = Modifier.padding(top = 12.dp),
                    )
                }
                Spacer(modifier = Modifier.height(4.dp))
            }

            HorizontalDivider(color = p.border)
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(p.bgNav)
                    .padding(horizontal = 20.dp, vertical = 14.dp),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                OutlinedButton(
                    onClick = onDecline,
                    modifier = Modifier.weight(1f),
                ) {
                    Text(AccessibilityDisclosurePolicy.DECLINE_LABEL)
                }
                Button(
                    onClick = onAgreeAndOpenSettings,
                    enabled = agreed,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = p.accent,
                        contentColor = p.accentFg,
                        disabledContainerColor = p.bgHover,
                        disabledContentColor = p.textMuted,
                    ),
                    modifier = Modifier.weight(1.4f),
                ) {
                    Text(AccessibilityDisclosurePolicy.CONFIRM_LABEL)
                }
            }
        }
    }
}

@Composable
private fun BulletRow(text: String) {
    val p = LocalBastionPalette.current
    Row(
        verticalAlignment = Alignment.Top,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Box(
            modifier = Modifier
                .padding(top = 6.dp)
                .size(5.dp)
                .background(p.accent, CircleShape),
        )
        Text(text = text, color = p.textPrimary, fontSize = 13.sp, lineHeight = 18.sp)
    }
}

@Composable
private fun DisclosureRow(title: String, detail: String) {
    val p = LocalBastionPalette.current
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(text = title, color = p.textPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
        Text(text = detail, color = p.textSecondary, fontSize = 12.sp, lineHeight = 17.sp)
    }
}
