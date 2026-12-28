package app.bastion.mobile.ui.components

import androidx.compose.foundation.Image
import androidx.compose.foundation.ScrollState
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.bastion.mobile.R
import app.bastion.mobile.ui.theme.LocalBastionPalette

@Composable
fun BastionEmblem(size: Dp = 40.dp, modifier: Modifier = Modifier) {
    Image(
        painter = painterResource(id = R.drawable.bastion_emblem),
        contentDescription = "Bastion emblem",
        modifier = modifier
            .size(size)
            .clip(RoundedCornerShape(10.dp)),
    )
}

@Composable
fun StatusDot(color: Color, size: Dp = 7.dp, modifier: Modifier = Modifier) {
    Box(
        modifier = modifier
            .size(size)
            .background(color, CircleShape),
    )
}

@Composable
fun PillBadge(text: String, color: Color, modifier: Modifier = Modifier) {
    Box(
        modifier = modifier
            .background(color.copy(alpha = 0.14f), RoundedCornerShape(999.dp))
            .border(1.dp, color.copy(alpha = 0.34f), RoundedCornerShape(999.dp))
            .padding(horizontal = 9.dp, vertical = 3.dp),
    ) {
        Text(
            text = text,
            color = color,
            fontSize = 11.sp,
            fontWeight = FontWeight.Medium,
            maxLines = 1,
        )
    }
}

@Composable
fun SurfaceCard(
    modifier: Modifier = Modifier,
    padding: Dp = 16.dp,
    borderColor: Color? = null,
    backgroundColor: Color? = null,
    content: @Composable ColumnScope.() -> Unit,
) {
    val p = LocalBastionPalette.current
    Column(
        modifier = modifier
            .fillMaxWidth()
            .background(backgroundColor ?: p.bgSurface, RoundedCornerShape(12.dp))
            .border(1.dp, borderColor ?: p.border, RoundedCornerShape(12.dp))
            .padding(padding),
        verticalArrangement = Arrangement.spacedBy(10.dp),
        content = content,
    )
}

@Composable
fun SectionLabel(text: String, modifier: Modifier = Modifier) {
    val p = LocalBastionPalette.current
    Text(
        text = text,
        color = p.textMuted,
        fontSize = 12.sp,
        fontWeight = FontWeight.SemiBold,
        modifier = modifier,
    )
}

@Composable
fun PageHeader(title: String, subtitle: String? = null, trailing: @Composable (() -> Unit)? = null) {
    val p = LocalBastionPalette.current
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(
                text = title,
                color = p.textPrimary,
                fontSize = 24.sp,
                fontWeight = FontWeight.Bold,
            )
            if (subtitle != null) {
                Text(
                    text = subtitle,
                    color = p.textSecondary,
                    fontSize = 13.sp,
                )
            }
        }
        trailing?.invoke()
    }
}

@Composable
fun MetricPair(label: String, value: String, monospace: Boolean = false, valueColor: Color? = null) {
    val p = LocalBastionPalette.current
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text = label,
            color = p.textSecondary,
            fontSize = 13.sp,
            modifier = Modifier.weight(1f),
        )
        Text(
            text = value,
            color = valueColor ?: p.textPrimary,
            fontSize = 13.sp,
            fontFamily = if (monospace) FontFamily.Monospace else FontFamily.Default,
        )
    }
}

data class HorizontalScrollMetrics(
    val isScrollable: Boolean,
    val thumbFraction: Float,
    val thumbOffsetFraction: Float,
    val canScrollBackward: Boolean,
    val canScrollForward: Boolean,
)

fun computeHorizontalScrollMetrics(
    scrollValuePx: Int,
    maxValuePx: Int,
    viewportWidthPx: Int,
): HorizontalScrollMetrics {
    if (maxValuePx <= 0 || viewportWidthPx <= 0) {
        return HorizontalScrollMetrics(
            isScrollable = false,
            thumbFraction = 1f,
            thumbOffsetFraction = 0f,
            canScrollBackward = false,
            canScrollForward = false,
        )
    }
    val totalPx = (viewportWidthPx + maxValuePx).toFloat()
    val thumbFraction = (viewportWidthPx.toFloat() / totalPx).coerceIn(0.16f, 1f)
    val progress = (scrollValuePx.toFloat() / maxValuePx.toFloat()).coerceIn(0f, 1f)
    return HorizontalScrollMetrics(
        isScrollable = true,
        thumbFraction = thumbFraction,
        thumbOffsetFraction = progress * (1f - thumbFraction),
        canScrollBackward = scrollValuePx > 0,
        canScrollForward = scrollValuePx < maxValuePx,
    )
}

fun scrollCueText(canScrollBackward: Boolean, canScrollForward: Boolean): String = when {
    canScrollBackward && canScrollForward -> "← Swipe →"
    canScrollForward -> "Swipe for more →"
    canScrollBackward -> "← Swipe back"
    else -> ""
}

@Composable
fun BoxScope.HorizontalScrollFadeOverlay(
    scrollState: ScrollState,
    fadeColor: Color,
    fadeWidth: Dp = 24.dp,
) {
    val showLeft by remember(scrollState) { derivedStateOf { scrollState.canScrollBackward } }
    val showRight by remember(scrollState) { derivedStateOf { scrollState.canScrollForward } }
    if (!showLeft && !showRight) return
    Box(
        modifier = Modifier
            .matchParentSize()
            .drawBehind {
                val fadePx = fadeWidth.toPx().coerceAtMost(size.width / 2f)
                if (fadePx <= 0f) return@drawBehind
                if (showLeft) {
                    drawRect(
                        brush = Brush.horizontalGradient(
                            colors = listOf(fadeColor, Color.Transparent),
                            startX = 0f,
                            endX = fadePx,
                        ),
                        size = Size(fadePx, size.height),
                    )
                }
                if (showRight) {
                    val startX = (size.width - fadePx).coerceAtLeast(0f)
                    drawRect(
                        brush = Brush.horizontalGradient(
                            colors = listOf(Color.Transparent, fadeColor),
                            startX = startX,
                            endX = size.width,
                        ),
                        topLeft = Offset(startX, 0f),
                        size = Size(fadePx, size.height),
                    )
                }
            },
    )
}

@Composable
fun HorizontalScrollIndicator(
    scrollState: ScrollState,
    modifier: Modifier = Modifier,
    leadingText: String? = null,
    hintText: String? = null,
) {
    val p = LocalBastionPalette.current
    val metrics by remember(scrollState) {
        derivedStateOf {
            computeHorizontalScrollMetrics(
                scrollValuePx = scrollState.value,
                maxValuePx = scrollState.maxValue,
                viewportWidthPx = scrollState.viewportSize,
            )
        }
    }
    if (!metrics.isScrollable) return
    val cue = hintText ?: scrollCueText(metrics.canScrollBackward, metrics.canScrollForward)
    Column(modifier = modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        BoxWithConstraints(
            modifier = Modifier
                .fillMaxWidth()
                .height(4.dp)
                .background(p.borderStrong, RoundedCornerShape(999.dp)),
        ) {
            val thumbWidth = maxWidth * metrics.thumbFraction
            val offsetX = maxWidth * metrics.thumbOffsetFraction
            Box(
                modifier = Modifier
                    .padding(start = offsetX)
                    .width(thumbWidth)
                    .height(4.dp)
                    .background(p.textSecondary.copy(alpha = 0.78f), RoundedCornerShape(999.dp)),
            )
        }
        if (!leadingText.isNullOrEmpty() || cue.isNotEmpty()) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = leadingText.orEmpty(),
                    color = p.textMuted,
                    fontSize = 11.sp,
                    fontFamily = if (!leadingText.isNullOrEmpty()) FontFamily.Monospace else FontFamily.Default,
                    maxLines = 1,
                )
                Text(
                    text = cue,
                    color = p.textMuted,
                    fontSize = 11.sp,
                    maxLines = 1,
                )
            }
        }
    }
}

@Composable
fun ScrollableChipRow(
    fadeColor: Color,
    modifier: Modifier = Modifier,
    horizontalSpacing: Dp = 6.dp,
    content: @Composable RowScope.() -> Unit,
) {
    val scrollState = rememberScrollState()
    Column(modifier = modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Box(modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(scrollState),
                horizontalArrangement = Arrangement.spacedBy(horizontalSpacing),
                content = content,
            )
            HorizontalScrollFadeOverlay(scrollState = scrollState, fadeColor = fadeColor)
        }
        HorizontalScrollIndicator(scrollState = scrollState)
    }
}
