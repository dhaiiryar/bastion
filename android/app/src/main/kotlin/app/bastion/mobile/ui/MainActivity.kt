package app.bastion.mobile.ui

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.core.net.toUri
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.VisibleForTesting
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Home
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import app.bastion.mobile.BastionApplication
import app.bastion.mobile.core.AccessibilityDisclosurePolicy
import app.bastion.mobile.core.AccessibilityRuntimeState
import app.bastion.mobile.core.AppEnforcementPolicy
import app.bastion.mobile.core.HealthIssue
import app.bastion.mobile.core.ManagedBlock
import app.bastion.mobile.core.PermissionHealthInspector
import app.bastion.mobile.core.ProtectionRoute
import app.bastion.mobile.core.ProtectionRoutingPolicy
import app.bastion.mobile.core.RestrictedSettingsGuide
import app.bastion.mobile.core.VpnDisclosureGate
import app.bastion.mobile.core.VpnDisclosureState
import app.bastion.mobile.data.AppPreferencesEntity
import app.bastion.mobile.dpc.DeviceOwnerBackendFactory
import app.bastion.mobile.service.BastionEnforcementService
import app.bastion.mobile.service.BastionFirefoxBridgeService
import app.bastion.mobile.service.BastionFirefoxBridgeState
import app.bastion.mobile.service.BastionVpnService
import app.bastion.mobile.service.BastionVpnState
import app.bastion.mobile.ui.components.AccessibilityDisclosureDialog
import app.bastion.mobile.ui.components.VpnDisclosureDialog
import app.bastion.mobile.ui.screens.BlocksScreen
import app.bastion.mobile.ui.screens.DashboardScreen
import app.bastion.mobile.ui.screens.SettingsScreen
import app.bastion.mobile.ui.theme.BastionTheme
import app.bastion.mobile.ui.theme.BastionThemePreset
import app.bastion.mobile.ui.theme.BastionUiScale
import app.bastion.mobile.ui.theme.LocalBastionPalette
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

private enum class NavTab(val label: String, val icon: ImageVector) {
    HOME("Home", Icons.Outlined.Home),
    BLOCKS("Blocks", Icons.Outlined.Shield),
    SETTINGS("Settings", Icons.Outlined.Settings),
}

class MainActivity : ComponentActivity() {
    companion object {
        const val EXTRA_PROMPT_VPN = "prompt_vpn"
        const val EXTRA_EDIT_BLOCK_ID = "edit_block_id"
        private const val KEY_VPN_DISCLOSURE_VISIBLE = "vpn_disclosure_visible"
        private const val KEY_VPN_DISCLOSURE_OTHER_ACTIVE = "vpn_disclosure_other_active"

        @VisibleForTesting
        internal var vpnPrepareLauncherForTest: ((Activity) -> Unit)? = null
    }

    private val pendingEditBlockId = mutableStateOf<String?>(null)
    private var vpnDisclosureState by mutableStateOf(VpnDisclosureState())
    private val vpnDisclosureGate = VpnDisclosureGate(
        isOtherVpnActive = { PermissionHealthInspector.isOtherVpnActive(this, BastionVpnState.running.get()) },
        prepareAndStartVpn = { invokeVpnPrepareAndStart() },
        onStateChanged = { vpnDisclosureState = it },
    )

    private val vpnConsentLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            startVpnService()
        }
    }

    private val notifPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { _ -> }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (savedInstanceState != null) {
            vpnDisclosureGate.restore(
                visible = savedInstanceState.getBoolean(KEY_VPN_DISCLOSURE_VISIBLE, false),
                otherVpnActive = savedInstanceState.getBoolean(KEY_VPN_DISCLOSURE_OTHER_ACTIVE, false),
            )
        }
        if (intent?.getBooleanExtra(EXTRA_PROMPT_VPN, false) == true) {
            intent.removeExtra(EXTRA_PROMPT_VPN)
            requestAndStartVpn(fromExplicitAction = false)
        }
        intent?.getStringExtra(EXTRA_EDIT_BLOCK_ID)?.takeIf { it.isNotBlank() }?.let { blockId ->
            pendingEditBlockId.value = blockId
            intent.removeExtra(EXTRA_EDIT_BLOCK_ID)
        }

        setContent {
            val app = application as BastionApplication
            val scope = rememberCoroutineScope()
            val prefs by app.repository.observePreferences().collectAsState(initial = AppPreferencesEntity())
            val syncPeers by app.repository.observeSyncPeers().collectAsState(initial = emptyList())
            var currentTab by remember { mutableStateOf(NavTab.HOME) }
            var blocks by remember { mutableStateOf<List<ManagedBlock>>(emptyList()) }
            var hasWebRules by remember { mutableStateOf(false) }
            var hasAppRules by remember { mutableStateOf(false) }
            var nowEpochSecs by remember { mutableStateOf(app.clockGuard.effectiveNowSecs()) }
            var vpnSnapshot by remember { mutableStateOf(BastionVpnState.snapshot()) }
            var appGuardRunning by remember { mutableStateOf(BastionEnforcementService.running.get()) }
            var accessibilitySnapshot by remember { mutableStateOf(AccessibilityRuntimeState.snapshot()) }
            var firefoxBridgeSnapshot by remember { mutableStateOf(BastionFirefoxBridgeState.snapshot()) }
            var clockStatus by remember { mutableStateOf(app.clockGuard.status()) }
            var refreshToken by remember { mutableStateOf(0) }
            var showAccessibilityDisclosure by remember { mutableStateOf(false) }

            val theme = BastionThemePreset.fromId(prefs.themeId)
            val uiScale = BastionUiScale.fromId(prefs.uiScaleId)
            val pendingEditId = pendingEditBlockId.value

            LaunchedEffect(pendingEditId) {
                if (pendingEditId != null) {
                    currentTab = NavTab.BLOCKS
                }
            }

            LaunchedEffect(Unit) {
                while (true) {
                    vpnSnapshot = BastionVpnState.snapshot()
                    appGuardRunning = BastionEnforcementService.running.get()
                    accessibilitySnapshot = AccessibilityRuntimeState.snapshot()
                    firefoxBridgeSnapshot = BastionFirefoxBridgeState.snapshot()
                    clockStatus = app.clockGuard.status()
                    nowEpochSecs = clockStatus.effectiveNowSecs
                    delay(1000L)
                }
            }

            LaunchedEffect(prefs, refreshToken, nowEpochSecs / 10L, vpnSnapshot.running) {
                val bundle = app.repository.loadRuntimeBundle()
                blocks = bundle.managedBlocks
                hasWebRules = bundle.hasWebRules
                hasAppRules = bundle.hasAppRules
                if (ProtectionRoutingPolicy.shouldMigrateFromVpnPrefs(prefs.vpnDesiredEnabled, bundle.hasWebRules)) {
                    app.repository.updatePreferences { current ->
                        if (!ProtectionRoutingPolicy.shouldMigrateFromVpnPrefs(current.vpnDesiredEnabled, bundle.hasWebRules)) {
                            current
                        } else {
                            current.copy(
                                vpnDesiredEnabled = false,
                                appBlockingDesiredEnabled = ProtectionRoutingPolicy.appBlockingDesiredAfterWebRuleRemoval(
                                    currentAppBlockingDesired = current.appBlockingDesiredEnabled,
                                    protectionRequested = current.vpnDesiredEnabled,
                                    hasAppRules = bundle.hasAppRules,
                                ),
                            )
                        }
                    }
                }
                val appGuardDesired = prefs.appBlockingDesiredEnabled ||
                    (prefs.vpnDesiredEnabled && bundle.hasAppRules && !bundle.hasWebRules)
                if (AppEnforcementPolicy.shouldRunStandaloneService(
                        appBlockingDesiredEnabled = appGuardDesired,
                        vpnRunning = vpnSnapshot.running,
                    )
                ) {
                    ensureAppEnforcementRunning()
                }
                if (prefs.firefoxBridgeEnabled && !firefoxBridgeSnapshot.running && firefoxBridgeSnapshot.lastError == null) {
                    startFirefoxBridgeService()
                } else if (!prefs.firefoxBridgeEnabled && firefoxBridgeSnapshot.running) {
                    stopFirefoxBridgeService()
                }
            }

            val health = PermissionHealthInspector.inspect(
                context = this,
                bastionVpnRunning = vpnSnapshot.running,
                vpnDesiredEnabled = prefs.vpnDesiredEnabled,
                vpnRevokedReason = prefs.lastVpnRevokedReason,
                hasWebRules = hasWebRules,
                hasAppRules = hasAppRules,
                accessibilityOptInEnabled = prefs.accessibilityOptInEnabled,
                accessibilityConnected = accessibilitySnapshot.serviceConnected,
                urlInspectionDegradedBrowser = accessibilitySnapshot.degradedBrowserFamily,
                appBlockingDesiredEnabled = prefs.appBlockingDesiredEnabled,
                firefoxBridgeEnabled = prefs.firefoxBridgeEnabled,
                firefoxBridgeRunning = firefoxBridgeSnapshot.running,
                firefoxBridgeHasToken = !prefs.firefoxBridgeTokenHash.isNullOrBlank(),
                firefoxBridgePairedOrigin = prefs.firefoxBridgePairedOrigin,
                firefoxBridgeLastHeartbeatAtSecs = prefs.firefoxBridgeLastHeartbeatAtSecs,
                nowEpochSecs = nowEpochSecs,
            )

            val startProtection: () -> Unit = {
                when (ProtectionRoutingPolicy.routeFor(hasWebRules, hasAppRules)) {
                    ProtectionRoute.VPN -> requestAndStartVpn(fromExplicitAction = true)
                    ProtectionRoute.APP_GUARD -> {
                        scope.launch {
                            setStandaloneAppGuard(app, enabled = true)
                            refreshToken += 1
                        }
                    }
                    ProtectionRoute.NONE -> currentTab = NavTab.BLOCKS
                }
            }

            BastionTheme(preset = theme, uiScale = uiScale) {
                val p = LocalBastionPalette.current
                Scaffold(
                    containerColor = p.bgBase,
                    bottomBar = {
                        NavigationBar(containerColor = p.bgNav) {
                            NavTab.entries.forEach { tab ->
                                NavigationBarItem(
                                    selected = currentTab == tab,
                                    onClick = { currentTab = tab },
                                    icon = { Icon(tab.icon, contentDescription = tab.label) },
                                    label = { Text(tab.label, maxLines = 1) },
                                    colors = NavigationBarItemDefaults.colors(
                                        selectedIconColor = p.accent,
                                        selectedTextColor = p.accent,
                                        indicatorColor = p.bgElevated,
                                        unselectedIconColor = p.textSecondary,
                                        unselectedTextColor = p.textSecondary,
                                    ),
                                )
                            }
                        }
                    },
                ) { innerPadding ->
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .background(p.bgBase)
                            .padding(innerPadding),
                    ) {
                        when (currentTab) {
                            NavTab.HOME -> DashboardScreen(
                                blocks = blocks,
                                vpnSnapshot = vpnSnapshot,
                                appGuardRunning = appGuardRunning,
                                health = health,
                                clockStatus = clockStatus,
                                accessibilitySnapshot = accessibilitySnapshot,
                                nowEpochSecs = nowEpochSecs,
                                onStartVpn = startProtection,
                                onStopVpn = {
                                    scope.launch { stopVpnService(app) }
                                },
                                onStopAppGuard = {
                                    scope.launch { setStandaloneAppGuard(app, enabled = false) }
                                },
                                onHealthAction = { issue ->
                                    handleHealthAction(issue, prefs) { showAccessibilityDisclosure = true }
                                },
                                onManageBlocks = { currentTab = NavTab.BLOCKS },
                            )
                            NavTab.BLOCKS -> BlocksScreen(
                                blocks = blocks,
                                initialEditBlockId = pendingEditId,
                                onInitialEditHandled = { pendingEditBlockId.value = null },
                                onCreateBlock = { settings, lock ->
                                    app.repository.createBlock(settings, lock).also { refreshToken += 1 }
                                },
                                onUpdateBlock = { id, settings, lock, proof ->
                                    app.repository.updateBlock(id, settings, lock, proof).also { refreshToken += 1 }
                                },
                                onDeleteBlock = { id, proof ->
                                    app.repository.deleteBlock(id, proof).also { refreshToken += 1 }
                                },
                                onResetBreak = { id ->
                                    app.repository.resetBreakAnchor(id)
                                    refreshToken += 1
                                },
                                buildTimerLock = { secs -> app.repository.buildTimerLock(secs) },
                                buildRandomTextLock = { len -> app.repository.buildRandomTextLock(len) },
                                buildRestartLock = { app.repository.buildRestartLock() },
                                buildPasswordLock = { pw -> app.repository.buildPasswordLock(pw) },
                                generateChallenge = { len -> app.repository.generateChallenge(len) },
                                usageAccessGranted = health.usageStatsGranted,
                                onOpenUsageAccessSettings = { openSettingsSafe(Settings.ACTION_USAGE_ACCESS_SETTINGS) },
                                onRequestVpnForSavedBlock = {
                                    if (!BastionVpnState.running.get()) {
                                        requestAndStartVpn(fromExplicitAction = true)
                                    }
                                },
                            )
                            NavTab.SETTINGS -> SettingsScreen(
                                prefs = prefs,
                                health = health,
                                accessibilitySnapshot = accessibilitySnapshot,
                                appGuardRunning = appGuardRunning,
                                firefoxBridgeSnapshot = firefoxBridgeSnapshot,
                                nowEpochSecs = nowEpochSecs,
                                vpnSnapshot = vpnSnapshot,
                                clockStatus = clockStatus,
                                blocks = blocks,
                                onTestDomain = { host -> app.repository.testDomain(host) },
                                onTestUrl = { url -> app.repository.testUrl(url) },
                                onTestApp = { pkg -> app.repository.testApp(pkg) },
                                onUpdatePrefs = { transform ->
                                    scope.launch {
                                        app.repository.updatePreferences(transform)
                                        refreshToken += 1
                                    }
                                },
                                onToggleAppGuard = { enabled ->
                                    scope.launch {
                                        setStandaloneAppGuard(app, enabled)
                                        refreshToken += 1
                                    }
                                },
                                onOpenUsageAccessSettings = { openSettingsSafe(Settings.ACTION_USAGE_ACCESS_SETTINGS) },
                                onOpenNotificationSettings = {
                                    try {
                                        startActivity(
                                            Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                                                .putExtra(Settings.EXTRA_APP_PACKAGE, app.packageName),
                                        )
                                    } catch (_: Throwable) {
                                        openSettingsSafe(
                                            Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                                            "package:${app.packageName}".toUri(),
                                        )
                                    }
                                },
                                onSetFirefoxBridgeEnabled = { enabled ->
                                    scope.launch {
                                        BastionFirefoxBridgeState.lastError.set(null)
                                        app.repository.updatePreferences { it.copy(firefoxBridgeEnabled = enabled) }
                                        if (enabled) startFirefoxBridgeService() else stopFirefoxBridgeService()
                                        refreshToken += 1
                                    }
                                },
                                onSetFirefoxBridgePort = { port ->
                                    scope.launch {
                                        BastionFirefoxBridgeState.lastError.set(null)
                                        app.repository.updatePreferences { it.copy(firefoxBridgePort = port) }
                                        if (prefs.firefoxBridgeEnabled) startFirefoxBridgeService()
                                        refreshToken += 1
                                    }
                                },
                                onGenerateFirefoxBridgeToken = {
                                    app.repository.generateFirefoxBridgeToken().also {
                                        refreshToken += 1
                                    }
                                },
                                onRevokeFirefoxBridgePairing = {
                                    scope.launch {
                                        app.repository.revokeFirefoxBridgePairing()
                                        refreshToken += 1
                                    }
                                },
                                onRequestEnableAccessibility = { showAccessibilityDisclosure = true },
                                onOpenAccessibilitySettings = {
                                    openAccessibilitySettingsWithConsentCheck(prefs) {
                                        showAccessibilityDisclosure = true
                                    }
                                },
                                onOpenAppInfo = {
                                    openSettingsSafe(
                                        Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                                        "package:$packageName".toUri(),
                                    )
                                },
                                onWithdrawAccessibilityConsent = {
                                    scope.launch {
                                        app.repository.withdrawAccessibilityConsent()
                                        refreshToken += 1
                                    }
                                },
                                onOpenNetworkSettings = { openSettingsSafe(Settings.ACTION_WIRELESS_SETTINGS) },
                                onOpenBatterySettings = { openSettingsSafe(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS) },
                                onOpenVpnSettings = { openSettingsSafe(Settings.ACTION_VPN_SETTINGS) },
                                onExportBlocks = { app.repository.exportBlocks() },
                                onPreviewImport = { raw, mode, strategy ->
                                    app.repository.previewImport(raw, mode, strategy)
                                },
                                onApplyImport = { raw, mode, strategy ->
                                    app.repository.applyImport(raw, mode, strategy)
                                },
                                onBlocksImported = { refreshToken += 1 },
                                onUpdateDeviceOwnerPrefs = { transform ->
                                    app.repository.updateDeviceOwnerPreferences(transform).also {
                                        refreshToken += 1
                                    }
                                },
                                onListEngagedLocks = { app.repository.listEngagedLocks() },
                                onVerifyLockProof = { id, proof -> app.repository.verifyBlockLockProof(id, proof) },
                                onGenerateChallenge = { len -> app.repository.generateChallenge(len) },
                                onReleaseDeviceOwner = { verifiedIds, confirmed ->
                                    app.repository.releaseDeviceOwner(verifiedIds, confirmed).also {
                                        refreshToken += 1
                                    }
                                },
                                onStartLockTask = { DeviceOwnerBackendFactory.get().startLockTaskIfAllowed(this@MainActivity) },
                                onStopLockTask = { DeviceOwnerBackendFactory.get().stopLockTaskIfActive(this@MainActivity) },
                                syncPeers = syncPeers,
                                onPairAndSync = { uri, endpoint ->
                                    app.repository.pairAndSyncWithDesktop(uri, endpoint)
                                },
                                onSyncWithPeer = { peerId, endpoint ->
                                    app.repository.syncWithPeer(peerId, endpoint)
                                },
                                onRemoveSyncPeer = { peerId ->
                                    app.repository.removeSyncPeer(peerId)
                                },
                            )
                        }
                    }
                }
                if (vpnDisclosureState.visible) {
                    VpnDisclosureDialog(
                        otherVpnActive = vpnDisclosureState.otherVpnActive,
                        onAccept = { vpnDisclosureGate.accept() },
                        onDecline = { vpnDisclosureGate.decline() },
                    )
                }

                if (showAccessibilityDisclosure) {
                    val restrictedCopy = if (!health.accessibilityEnabled) {
                        RestrictedSettingsGuide.copyFor(health.restrictedSettingsStatus, Build.VERSION.SDK_INT)
                    } else {
                        null
                    }
                    AccessibilityDisclosureDialog(
                        restrictedCopy = restrictedCopy,
                        onOpenAppInfo = {
                            openSettingsSafe(
                                Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                                "package:$packageName".toUri(),
                            )
                        },
                        onAgreeAndOpenSettings = {
                            showAccessibilityDisclosure = false
                            scope.launch {
                                app.repository.recordAccessibilityConsent()
                                refreshToken += 1
                                openSettingsSafe(Settings.ACTION_ACCESSIBILITY_SETTINGS)
                            }
                        },
                        onDecline = { showAccessibilityDisclosure = false },
                    )
                }
            }
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putBoolean(KEY_VPN_DISCLOSURE_VISIBLE, vpnDisclosureGate.state.visible)
        outState.putBoolean(KEY_VPN_DISCLOSURE_OTHER_ACTIVE, vpnDisclosureGate.state.otherVpnActive)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        if (intent.getBooleanExtra(EXTRA_PROMPT_VPN, false)) {
            intent.removeExtra(EXTRA_PROMPT_VPN)
            requestAndStartVpn(fromExplicitAction = false)
        }
        intent.getStringExtra(EXTRA_EDIT_BLOCK_ID)?.takeIf { it.isNotBlank() }?.let { blockId ->
            pendingEditBlockId.value = blockId
            intent.removeExtra(EXTRA_EDIT_BLOCK_ID)
        }
    }

    private fun requestAndStartVpn(fromExplicitAction: Boolean) {
        vpnDisclosureGate.request(fromExplicitAction)
    }

    private fun invokeVpnPrepareAndStart() {
        val testLauncher = vpnPrepareLauncherForTest
        if (testLauncher != null) {
            testLauncher(this)
            return
        }
        val prepare = VpnService.prepare(this)
        if (prepare != null) {
            vpnConsentLauncher.launch(prepare)
        } else {
            startVpnService()
        }
    }

    private fun startVpnService() {
        startForegroundService(
            Intent(this, BastionVpnService::class.java).apply { action = BastionVpnService.ACTION_START },
        )
    }

    private suspend fun stopVpnService(app: BastionApplication) {
        startService(Intent(this, BastionVpnService::class.java).apply { action = BastionVpnService.ACTION_STOP })
        startService(
            Intent(this, BastionEnforcementService::class.java).apply {
                action = BastionEnforcementService.ACTION_STOP
            },
        )
        app.repository.updatePreferences {
            it.copy(vpnDesiredEnabled = false, appBlockingDesiredEnabled = false)
        }
    }

    private suspend fun setStandaloneAppGuard(app: BastionApplication, enabled: Boolean) {
        app.repository.updatePreferences { it.copy(appBlockingDesiredEnabled = enabled) }
        if (enabled) {
            if (AppEnforcementPolicy.shouldRunStandaloneService(enabled, BastionVpnState.running.get())) {
                ensureAppEnforcementRunning()
            }
        } else {
            stopAppEnforcementService()
        }
    }

    private fun stopAppEnforcementService() {
        try {
            startService(
                Intent(this, BastionEnforcementService::class.java).apply {
                    action = BastionEnforcementService.ACTION_STOP
                },
            )
        } catch (_: Throwable) {
        }
    }

    private fun ensureAppEnforcementRunning() {
        try {
            startForegroundService(
                Intent(this, BastionEnforcementService::class.java).apply {
                    action = BastionEnforcementService.ACTION_START
                },
            )
        } catch (_: Throwable) {
        }
    }

    private fun startFirefoxBridgeService() {
        try {
            startForegroundService(
                Intent(this, BastionFirefoxBridgeService::class.java).apply {
                    action = BastionFirefoxBridgeService.ACTION_START
                },
            )
        } catch (_: Throwable) {
        }
    }

    private fun stopFirefoxBridgeService() {
        try {
            startService(
                Intent(this, BastionFirefoxBridgeService::class.java).apply {
                    action = BastionFirefoxBridgeService.ACTION_STOP
                },
            )
        } catch (_: Throwable) {
        }
    }

    private fun openAccessibilitySettingsWithConsentCheck(
        prefs: AppPreferencesEntity,
        showDisclosure: () -> Unit,
    ) {
        if (AccessibilityDisclosurePolicy.hasValidConsent(
                prefs.accessibilityDisclosureAccepted,
                prefs.accessibilityDisclosureVersion,
            )
        ) {
            openSettingsSafe(Settings.ACTION_ACCESSIBILITY_SETTINGS)
        } else {
            showDisclosure()
        }
    }

    private fun handleHealthAction(
        issue: HealthIssue,
        prefs: AppPreferencesEntity,
        showDisclosure: () -> Unit,
    ) {
        when (issue.id) {
            "vpn_consent", "vpn_revoked", "vpn_conflict" -> requestAndStartVpn(fromExplicitAction = true)
            "usage_access" -> openSettingsSafe(Settings.ACTION_USAGE_ACCESS_SETTINGS)
            "private_dns_strict", "private_dns_auto" -> openSettingsSafe(Settings.ACTION_WIRELESS_SETTINGS)
            "battery_optimization" -> openSettingsSafe(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
            "exact_alarms" -> {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    openSettingsSafe(
                        Settings.ACTION_REQUEST_SCHEDULE_EXACT_ALARM,
                        "package:$packageName".toUri(),
                    )
                }
            }
            "notifications" -> {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                }
            }
            "accessibility_disabled", "accessibility_disconnected" -> {
                openAccessibilitySettingsWithConsentCheck(prefs, showDisclosure)
            }
            "accessibility_restricted" -> {
                openSettingsSafe(
                    Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                    "package:$packageName".toUri(),
                )
            }
        }
    }

    private fun openSettingsSafe(action: String, data: Uri? = null) {
        try {
            val intent = Intent(action).apply {
                if (data != null) setData(data)
            }
            startActivity(intent)
        } catch (_: Throwable) {
            try {
                startActivity(Intent(Settings.ACTION_SETTINGS))
            } catch (_: Throwable) {
            }
        }
    }
}
