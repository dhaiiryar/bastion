package app.bastion.mobile.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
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
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.DialogProperties
import app.bastion.mobile.core.VpnDisclosureCopy
import app.bastion.mobile.ui.theme.LocalBastionPalette

const val VPN_DISCLOSURE_DIALOG_TAG = "vpn_disclosure_dialog"
const val VPN_DISCLOSURE_ACCEPT_TAG = "vpn_disclosure_accept"
const val VPN_DISCLOSURE_DECLINE_TAG = "vpn_disclosure_decline"

@Composable
fun VpnDisclosureDialog(
    otherVpnActive: Boolean,
    onAccept: () -> Unit,
    onDecline: () -> Unit,
) {
    val p = LocalBastionPalette.current
    var showFiltering by remember { mutableStateOf(false) }
    val scrollState = rememberScrollState()
    val showTopFade by remember(scrollState) { derivedStateOf { scrollState.canScrollBackward } }
    val showBottomFade by remember(scrollState) { derivedStateOf { scrollState.canScrollForward } }
    AlertDialog(
        onDismissRequest = onDecline,
        modifier = Modifier.testTag(VPN_DISCLOSURE_DIALOG_TAG),
        properties = DialogProperties(
            dismissOnBackPress = true,
            dismissOnClickOutside = true,
        ),
        containerColor = p.bgElevated,
        titleContentColor = p.textPrimary,
        textContentColor = p.textSecondary,
        title = {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                BastionEmblem(size = 28.dp)
                Text(
                    text = VpnDisclosureCopy.TITLE,
                    color = p.textPrimary,
                    fontSize = 18.sp,
                    lineHeight = 23.sp,
                    fontWeight = FontWeight.Bold,
                )
            }
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Box(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier
                            .heightIn(max = 520.dp)
                            .verticalScroll(scrollState),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        if (otherVpnActive) {
                            Text(
                                text = VpnDisclosureCopy.OTHER_VPN_WARNING,
                                color = p.warn,
                                fontSize = 12.sp,
                                lineHeight = 17.sp,
                                fontWeight = FontWeight.Medium,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .background(p.warn.copy(alpha = 0.12f), RoundedCornerShape(8.dp))
                                    .padding(horizontal = 12.dp, vertical = 9.dp),
                            )
                        }
                        Text(
                            text = VpnDisclosureCopy.SUMMARY,
                            color = p.textPrimary,
                            fontSize = 13.sp,
                            lineHeight = 19.sp,
                        )
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            for (bullet in VpnDisclosureCopy.BULLETS) {
                                Row(
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    verticalAlignment = Alignment.Top,
                                ) {
                                    StatusDot(
                                        color = p.accent,
                                        size = 5.dp,
                                        modifier = Modifier.padding(top = 7.dp),
                                    )
                                    Text(
                                        text = bullet,
                                        color = p.textPrimary,
                                        fontSize = 13.sp,
                                        lineHeight = 18.sp,
                                    )
                                }
                            }
                        }
                        TextButton(
                            onClick = { showFiltering = !showFiltering },
                            contentPadding = PaddingValues(0.dp),
                        ) {
                            Text(
                                text = VpnDisclosureCopy.HOW_FILTERING_HEADING,
                                color = p.accent,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.SemiBold,
                            )
                        }
                        if (showFiltering) {
                            Column(verticalArrangement = Arrangement.spacedBy(9.dp)) {
                                for (point in VpnDisclosureCopy.HOW_FILTERING_POINTS) {
                                    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                        Text(
                                            text = point.heading,
                                            color = p.textPrimary,
                                            fontSize = 12.sp,
                                            lineHeight = 17.sp,
                                            fontWeight = FontWeight.SemiBold,
                                        )
                                        Text(
                                            text = point.detail,
                                            color = p.textSecondary,
                                            fontSize = 12.sp,
                                            lineHeight = 17.sp,
                                        )
                                    }
                                }
                            }
                        }
                        Text(
                            text = VpnDisclosureCopy.NEXT_STEP,
                            color = p.textMuted,
                            fontSize = 12.sp,
                            lineHeight = 17.sp,
                        )
                    }
                    if (showTopFade || showBottomFade) {
                        Box(
                            modifier = Modifier
                                .matchParentSize()
                                .drawBehind {
                                    val fadePx = 28.dp.toPx().coerceAtMost(size.height / 2f)
                                    if (showTopFade) {
                                        drawRect(
                                            brush = Brush.verticalGradient(
                                                colors = listOf(p.bgElevated, Color.Transparent),
                                                startY = 0f,
                                                endY = fadePx,
                                            ),
                                            size = Size(size.width, fadePx),
                                        )
                                    }
                                    if (showBottomFade) {
                                        val startY = (size.height - fadePx).coerceAtLeast(0f)
                                        drawRect(
                                            brush = Brush.verticalGradient(
                                                colors = listOf(Color.Transparent, p.bgElevated),
                                                startY = startY,
                                                endY = size.height,
                                            ),
                                            topLeft = Offset(0f, startY),
                                            size = Size(size.width, fadePx),
                                        )
                                    }
                                },
                        )
                    }
                }
                if (showBottomFade) {
                    Text(
                        text = "Scroll to read more ↓",
                        color = p.textMuted,
                        fontSize = 11.sp,
                    )
                }
            }
        },
        confirmButton = {
            Button(
                onClick = onAccept,
                modifier = Modifier.testTag(VPN_DISCLOSURE_ACCEPT_TAG),
                colors = ButtonDefaults.buttonColors(
                    containerColor = p.accent,
                    contentColor = p.accentFg,
                ),
            ) {
                Text(VpnDisclosureCopy.CONFIRM_LABEL)
            }
        },
        dismissButton = {
            TextButton(
                onClick = onDecline,
                modifier = Modifier.testTag(VPN_DISCLOSURE_DECLINE_TAG),
            ) {
                Text(
                    text = VpnDisclosureCopy.DECLINE_LABEL,
                    color = p.textSecondary,
                )
            }
        },
    )
}
