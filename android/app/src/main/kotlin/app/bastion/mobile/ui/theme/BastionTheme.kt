package app.bastion.mobile.ui.theme

import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.Density

/** Runtime themes mirroring `crates/gui/src/settings.rs` and `crates/gui/src/theme.rs`. */
enum class BastionThemePreset(
    val id: String,
    val label: String,
    val description: String,
    val swatches: List<Color>,
) {
    OBSIDIAN_EMBER(
        id = "obsidian_ember",
        label = "Obsidian & Ember",
        description = "Graphite neutrals with vermilion accent. Default brand theme.",
        swatches = listOf(Color(0xFF0C0D0F), Color(0xFF1A1D22), Color(0xFFE8503A)),
    ),
    COLD_STEEL(
        id = "cold_steel",
        label = "Cold Steel",
        description = "Cool gunmetal neutrals with calm steel-cyan accent.",
        swatches = listOf(Color(0xFF0D1014), Color(0xFF1B222C), Color(0xFF67B7DC)),
    ),
    BASALT_BRASS(
        id = "basalt_brass",
        label = "Basalt & Brass",
        description = "Warm basalt neutrals with burnished brass accent.",
        swatches = listOf(Color(0xFF11100E), Color(0xFF221F1B), Color(0xFFD4A14A)),
    ),
    ;

    companion object {
        fun fromId(id: String?): BastionThemePreset = entries.firstOrNull { it.id == id } ?: OBSIDIAN_EMBER
    }
}

/** UI scale presets mirroring desktop `UiScale`. */
enum class BastionUiScale(
    val id: String,
    val label: String,
    val factor: Float,
) {
    COMPACT("compact", "90%", 0.90f),
    DEFAULT("default", "100%", 1.00f),
    LARGE("large", "115%", 1.15f),
    EXTRA_LARGE("extra_large", "125%", 1.25f),
    ;

    companion object {
        fun fromId(id: String?): BastionUiScale = entries.firstOrNull { it.id == id } ?: DEFAULT
    }
}

data class BastionPalette(
    val bgBase: Color,
    val bgNav: Color,
    val bgSurface: Color,
    val bgElevated: Color,
    val bgHover: Color,
    val border: Color,
    val borderStrong: Color,
    val textPrimary: Color,
    val textSecondary: Color,
    val textMuted: Color,
    val accent: Color,
    val accentFg: Color,
    val ok: Color,
    val warn: Color,
    val danger: Color,
    val idle: Color,
)

fun paletteFor(preset: BastionThemePreset): BastionPalette = when (preset) {
    BastionThemePreset.OBSIDIAN_EMBER -> BastionPalette(
        bgBase = Color(0xFF0C0D0F),
        bgNav = Color(0xFF101215),
        bgSurface = Color(0xFF14161A),
        bgElevated = Color(0xFF1A1D22),
        bgHover = Color(0xFF21252C),
        border = Color.White.copy(alpha = 0.08f),
        borderStrong = Color.White.copy(alpha = 0.14f),
        textPrimary = Color(0xFFECEEF2),
        textSecondary = Color(0xFF9AA0AB),
        textMuted = Color(0xFF666C78),
        accent = Color(0xFFE8503A),
        accentFg = Color(0xFFFFFFFF),
        ok = Color(0xFF2DA675),
        warn = Color(0xFFD99126),
        danger = Color(0xFFE8503A),
        idle = Color(0xFF5D6470),
    )
    BastionThemePreset.COLD_STEEL -> BastionPalette(
        bgBase = Color(0xFF0D1014),
        bgNav = Color(0xFF11151B),
        bgSurface = Color(0xFF151A22),
        bgElevated = Color(0xFF1B222C),
        bgHover = Color(0xFF232C39),
        border = Color(0xFFE2ECFA).copy(alpha = 0.08f),
        borderStrong = Color(0xFFE2ECFA).copy(alpha = 0.14f),
        textPrimary = Color(0xFFEEF2F7),
        textSecondary = Color(0xFF94A0B2),
        textMuted = Color(0xFF5F6C80),
        accent = Color(0xFF67B7DC),
        accentFg = Color(0xFF0B0C0E),
        ok = Color(0xFF34A889),
        warn = Color(0xFFD89B3C),
        danger = Color(0xFFDF5B5B),
        idle = Color(0xFF5D697A),
    )
    BastionThemePreset.BASALT_BRASS -> BastionPalette(
        bgBase = Color(0xFF11100E),
        bgNav = Color(0xFF151311),
        bgSurface = Color(0xFF1A1815),
        bgElevated = Color(0xFF221F1B),
        bgHover = Color(0xFF2A2621),
        border = Color(0xFFF4EBDC).copy(alpha = 0.08f),
        borderStrong = Color(0xFFF4EBDC).copy(alpha = 0.14f),
        textPrimary = Color(0xFFF2EFE9),
        textSecondary = Color(0xFFA69F93),
        textMuted = Color(0xFF6F685E),
        accent = Color(0xFFD4A14A),
        accentFg = Color(0xFF0B0C0E),
        ok = Color(0xFF4D9E77),
        warn = Color(0xFFD4A14A),
        danger = Color(0xFFD45D4A),
        idle = Color(0xFF6E685F),
    )
}

val LocalBastionPalette = staticCompositionLocalOf { paletteFor(BastionThemePreset.OBSIDIAN_EMBER) }

internal fun colorSchemeFor(palette: BastionPalette): ColorScheme = darkColorScheme(
    primary = palette.accent,
    onPrimary = palette.accentFg,
    primaryContainer = palette.accent.copy(alpha = 0.22f),
    onPrimaryContainer = palette.textPrimary,
    secondary = palette.accent,
    onSecondary = palette.accentFg,
    secondaryContainer = palette.bgElevated,
    onSecondaryContainer = palette.accent,
    background = palette.bgBase,
    onBackground = palette.textPrimary,
    surface = palette.bgSurface,
    onSurface = palette.textPrimary,
    surfaceVariant = palette.bgElevated,
    onSurfaceVariant = palette.textSecondary,
    surfaceContainerLowest = palette.bgBase,
    surfaceContainerLow = palette.bgNav,
    surfaceContainer = palette.bgSurface,
    surfaceContainerHigh = palette.bgElevated,
    surfaceContainerHighest = palette.bgHover,
    outline = palette.borderStrong,
    outlineVariant = palette.border,
    error = palette.danger,
    onError = Color.White,
)

@Composable
fun BastionTheme(
    preset: BastionThemePreset,
    uiScale: BastionUiScale = BastionUiScale.DEFAULT,
    content: @Composable () -> Unit,
) {
    val palette = paletteFor(preset)
    val baseDensity = LocalDensity.current
    val scaledDensity = Density(
        density = baseDensity.density,
        fontScale = baseDensity.fontScale * uiScale.factor,
    )
    val colorScheme = colorSchemeFor(palette)
    CompositionLocalProvider(
        LocalBastionPalette provides palette,
        LocalDensity provides scaledDensity,
    ) {
        MaterialTheme(
            colorScheme = colorScheme,
            content = content,
        )
    }
}
