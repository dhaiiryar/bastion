package app.bastion.mobile.ui.components

import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.bastion.mobile.core.SettingsHelp
import app.bastion.mobile.ui.theme.LocalBastionPalette

const val SETTINGS_INFO_TAG_PREFIX = "settings_info_"

/** Small info icon that opens a plain-language explanation of one setting. */
@Composable
fun SettingsInfoIcon(
    help: SettingsHelp,
    modifier: Modifier = Modifier,
) {
    val p = LocalBastionPalette.current
    var showDialog by remember { mutableStateOf(false) }
    val description = "About ${help.title}"

    IconButton(
        onClick = { showDialog = true },
        modifier = modifier
            .size(32.dp)
            .testTag(SETTINGS_INFO_TAG_PREFIX + help.id)
            .semantics { contentDescription = description },
    ) {
        Icon(
            imageVector = Icons.Outlined.Info,
            contentDescription = null,
            tint = p.textMuted,
            modifier = Modifier.size(18.dp),
        )
    }

    if (showDialog) {
        AlertDialog(
            onDismissRequest = { showDialog = false },
            containerColor = p.bgElevated,
            title = { Text(help.title) },
            text = {
                Text(
                    text = help.explanation,
                    color = p.textSecondary,
                    fontSize = 14.sp,
                )
            },
            confirmButton = {
                TextButton(onClick = { showDialog = false }) {
                    Text("Got it")
                }
            },
        )
    }
}

/** Section label with an info icon for the option it introduces. */
@Composable
fun SectionLabelWithInfo(
    text: String,
    help: SettingsHelp,
    modifier: Modifier = Modifier,
) {
    Row(
        modifier = modifier,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        SectionLabel(text)
        SettingsInfoIcon(help = help)
    }
}
