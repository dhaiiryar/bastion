import {
  DEFAULT_BRIDGE_PORT,
  isValidBridgePort,
  LoopbackBridgeClient,
  LoopbackBridgeError,
  type LoopbackConfig,
} from "./loopback.js";
import type {
  AllowanceStatus,
  AndroidExtensionState,
  AndroidPopupMessage,
  AndroidPopupResponse,
  GoBackMessage,
  GoBackResponse,
} from "./types.js";
import { buildBlockedPageUrl, extractHostname, shouldCheckUrl } from "./url.js";

const HEARTBEAT_ALARM_NAME = "bastion-android-heartbeat";
const DEFAULT_NEXT_HEARTBEAT_SECS = 5;
const MAX_USAGE_CHUNK_SECS = 3600;
const MAX_SUSPEND_JUMP_SECS = 120;
const USAGE_TRACKING_STORAGE_KEY = "androidUsageTracking";
const BRIDGE_PORT_KEY = "bridgePort";
const BRIDGE_TOKEN_KEY = "bridgeToken";

const STORAGE_KEYS = [
  "profileId",
  "connected",
  "activeWebBlocks",
  "lastHeartbeatAt",
  "lastError",
  "nextHeartbeatSecs",
  "daemonVersion",
  "activeBlockCount",
  "lockedBlockCount",
  "allowances",
  BRIDGE_PORT_KEY,
  BRIDGE_TOKEN_KEY,
  "privateBrowsingAllowed",
  "vpnRunning",
  "accessibilityActive",
  "authFailed",
  "originRejected",
] as const;

interface AndroidUsageTrackingState {
  activeDomain: string | null;
  activeUrl: string | null;
  activeSinceMs: number | null;
  activeTabId: number | null;
}

let activeDomain: string | null = null;
let activeUrl: string | null = null;
let activeSinceMs: number | null = null;
let activeTabId: number | null = null;
let trackingHydrated = false;
let heartbeatTimer: ReturnType<typeof setTimeout> | null = null;
let pairingGeneration = 0;

const inFlightChecks = new Map<number, string>();
const checkGeneration = new Map<number, number>();
const lastSafeUrlByTab = new Map<number, string>();
const committedUrlByTab = new Map<number, string>();

async function loadBridgeConfig(): Promise<LoopbackConfig | null> {
  const stored = await chrome.storage.local.get([BRIDGE_PORT_KEY, BRIDGE_TOKEN_KEY]);
  const rawToken = stored[BRIDGE_TOKEN_KEY];
  if (typeof rawToken !== "string" || rawToken.trim().length === 0) {
    return null;
  }
  const rawPort = stored[BRIDGE_PORT_KEY];
  const port =
    typeof rawPort === "number" && isValidBridgePort(rawPort) ? rawPort : DEFAULT_BRIDGE_PORT;
  return { port, token: rawToken.trim() };
}

let bridgeClient = new LoopbackBridgeClient({
  getConfig: loadBridgeConfig,
});

function setBridgeClientForTest(client: LoopbackBridgeClient): void {
  bridgeClient = client;
}

async function checkPrivateBrowsingAccess(): Promise<boolean | null> {
  try {
    const browserApi = (
      globalThis as {
        browser?: { extension?: { isAllowedIncognitoAccess?: () => Promise<boolean> } };
      }
    ).browser;
    if (typeof browserApi?.extension?.isAllowedIncognitoAccess === "function") {
      return Boolean(await browserApi.extension.isAllowedIncognitoAccess());
    }
    if (
      typeof chrome !== "undefined" &&
      typeof chrome.extension?.isAllowedIncognitoAccess === "function"
    ) {
      return await new Promise<boolean>((resolve) => {
        try {
          chrome.extension.isAllowedIncognitoAccess((allowed) => resolve(Boolean(allowed)));
        } catch {
          resolve(false);
        }
      });
    }
  } catch {
    return null;
  }
  return null;
}

async function ensureProfileId(): Promise<string> {
  const stored = await chrome.storage.local.get("profileId");
  if (typeof stored["profileId"] === "string" && stored["profileId"].length > 0) {
    return stored["profileId"];
  }
  const profileId = crypto.randomUUID();
  await chrome.storage.local.set({ profileId });
  return profileId;
}

async function loadState(): Promise<AndroidExtensionState> {
  const profileId = await ensureProfileId();
  const stored = await chrome.storage.local.get([...STORAGE_KEYS]);
  const rawPort = stored[BRIDGE_PORT_KEY];
  const bridgePort =
    typeof rawPort === "number" && isValidBridgePort(rawPort) ? rawPort : DEFAULT_BRIDGE_PORT;
  const hasToken =
    typeof stored[BRIDGE_TOKEN_KEY] === "string" && stored[BRIDGE_TOKEN_KEY].trim().length > 0;

  return {
    profileId,
    paired: hasToken,
    bridgePort,
    connected: typeof stored["connected"] === "boolean" ? stored["connected"] : false,
    activeWebBlocks:
      typeof stored["activeWebBlocks"] === "boolean" ? stored["activeWebBlocks"] : false,
    lastHeartbeatAt:
      typeof stored["lastHeartbeatAt"] === "string" ? stored["lastHeartbeatAt"] : null,
    lastError: typeof stored["lastError"] === "string" ? stored["lastError"] : null,
    nextHeartbeatSecs:
      typeof stored["nextHeartbeatSecs"] === "number" && stored["nextHeartbeatSecs"] > 0
        ? stored["nextHeartbeatSecs"]
        : DEFAULT_NEXT_HEARTBEAT_SECS,
    daemonVersion:
      typeof stored["daemonVersion"] === "string" ? stored["daemonVersion"] : null,
    activeBlockCount:
      typeof stored["activeBlockCount"] === "number" ? stored["activeBlockCount"] : null,
    lockedBlockCount:
      typeof stored["lockedBlockCount"] === "number" ? stored["lockedBlockCount"] : null,
    allowances: Array.isArray(stored["allowances"])
      ? (stored["allowances"] as AllowanceStatus[])
      : [],
    privateBrowsingAllowed:
      typeof stored["privateBrowsingAllowed"] === "boolean"
        ? stored["privateBrowsingAllowed"]
        : null,
    vpnRunning: typeof stored["vpnRunning"] === "boolean" ? stored["vpnRunning"] : null,
    accessibilityActive:
      typeof stored["accessibilityActive"] === "boolean" ? stored["accessibilityActive"] : null,
    authFailed: typeof stored["authFailed"] === "boolean" ? stored["authFailed"] : false,
    originRejected:
      typeof stored["originRejected"] === "boolean" ? stored["originRejected"] : false,
  };
}

async function saveStatePatch(
  patch: Partial<AndroidExtensionState>,
): Promise<AndroidExtensionState> {
  await chrome.storage.local.set(patch);
  const nextState = await loadState();
  await updateBadge(nextState);
  return nextState;
}

async function updateBadge(state: AndroidExtensionState): Promise<void> {
  try {
    if (!state.paired || !state.connected || state.authFailed || state.originRejected) {
      await chrome.action.setBadgeText({ text: "!" });
      await chrome.action.setBadgeBackgroundColor({ color: "#f59e0b" });
    } else if (state.activeWebBlocks) {
      await chrome.action.setBadgeText({ text: "ON" });
      await chrome.action.setBadgeBackgroundColor({ color: "#ef4444" });
    } else {
      await chrome.action.setBadgeText({ text: "" });
    }
  } catch {
    // Ignore badge API errors on mobile browsers where badge surfaces differ.
  }
}

function scheduleNextHeartbeatTick(delaySecs: number): void {
  if (heartbeatTimer !== null) {
    clearTimeout(heartbeatTimer);
    heartbeatTimer = null;
  }
  const boundedMs = Math.max(1, delaySecs) * 1000;
  heartbeatTimer = setTimeout(() => {
    heartbeatTimer = null;
    void runHeartbeat(false);
  }, boundedMs);
}

async function ensureHeartbeatAlarm(): Promise<void> {
  await chrome.alarms.create(HEARTBEAT_ALARM_NAME, { periodInMinutes: 1 });
}

async function persistTrackingState(): Promise<void> {
  const state: AndroidUsageTrackingState = {
    activeDomain,
    activeUrl,
    activeSinceMs,
    activeTabId,
  };
  try {
    await chrome.storage.local.set({ [USAGE_TRACKING_STORAGE_KEY]: state });
  } catch {
    // Ignore transient storage write errors.
  }
}

async function ensureTrackingHydrated(): Promise<void> {
  if (trackingHydrated) {
    return;
  }
  try {
    const stored = await chrome.storage.local.get(USAGE_TRACKING_STORAGE_KEY);
    const raw = stored[USAGE_TRACKING_STORAGE_KEY] as Partial<AndroidUsageTrackingState> | undefined;
    if (raw && typeof raw === "object") {
      activeDomain = typeof raw.activeDomain === "string" ? raw.activeDomain : null;
      activeUrl = typeof raw.activeUrl === "string" ? raw.activeUrl : null;
      activeSinceMs =
        typeof raw.activeSinceMs === "number" && Number.isFinite(raw.activeSinceMs)
          ? raw.activeSinceMs
          : null;
      activeTabId =
        typeof raw.activeTabId === "number" && Number.isFinite(raw.activeTabId)
          ? raw.activeTabId
          : null;
    }
  } catch {
    // Fall back to empty in-memory state.
  }
  trackingHydrated = true;
}

async function flushUsage(now = Date.now(), recheckOnTrigger = true): Promise<string[]> {
  await ensureTrackingHydrated();
  if (activeDomain === null || activeSinceMs === null) {
    return [];
  }
  if (now < activeSinceMs) {
    activeSinceMs = now;
    await persistTrackingState();
    return [];
  }
  const rawElapsedSecs = Math.floor((now - activeSinceMs) / 1000);
  if (rawElapsedSecs <= 0) {
    return [];
  }
  if (rawElapsedSecs > MAX_SUSPEND_JUMP_SECS) {
    activeSinceMs = now;
    await persistTrackingState();
    return [];
  }

  const domain = activeDomain;
  const url = activeUrl;
  const durationSecs = Math.min(rawElapsedSecs, MAX_USAGE_CHUNK_SECS);
  const previousSinceMs = activeSinceMs;
  activeSinceMs += durationSecs * 1000;
  await persistTrackingState();

  const config = await loadBridgeConfig();
  if (!config) {
    return [];
  }

  try {
    const ack = await bridgeClient.reportUsage(domain, durationSecs, url ?? undefined);
    if (recheckOnTrigger && ack.triggered_blocks.length > 0) {
      await recheckActiveTabs();
    }
    return ack.triggered_blocks;
  } catch {
    if (activeDomain === domain && activeUrl === url && activeSinceMs !== null) {
      activeSinceMs = Math.min(activeSinceMs, previousSinceMs);
      await persistTrackingState();
    }
    return [];
  }
}

async function transitionActiveTab(
  tabId: number | null,
  url: string | null,
  now = Date.now(),
): Promise<void> {
  await ensureTrackingHydrated();
  const nextUrl = url && shouldCheckUrl(url) ? url : null;
  const nextDomain = nextUrl !== null ? extractHostname(nextUrl) : null;

  if (tabId === activeTabId && nextDomain === activeDomain && nextUrl === activeUrl) {
    if (activeSinceMs === null && nextDomain !== null) {
      activeSinceMs = now;
      await persistTrackingState();
    }
    return;
  }

  await flushUsage(now, true);
  activeTabId = tabId;
  activeDomain = nextDomain;
  activeUrl = nextDomain !== null ? nextUrl : null;
  activeSinceMs = nextDomain !== null ? now : null;
  await persistTrackingState();
}

async function recheckActiveTabs(): Promise<void> {
  try {
    const tabs = await chrome.tabs.query({ active: true });
    for (const tab of tabs) {
      if (tab.id !== undefined && typeof tab.url === "string") {
        await checkAndEnforceTab(tab.id, tab.url);
      }
    }
  } catch {
    // Ignore tab query errors if no active tab exists.
  }
}

function errorFlags(err: unknown): {
  message: string;
  authFailed: boolean;
  originRejected: boolean;
} {
  if (err instanceof LoopbackBridgeError) {
    return {
      message: err.message,
      authFailed: err.isUnauthorized,
      originRejected: err.isOriginRejected,
    };
  }
  return {
    message: err instanceof Error ? err.message : String(err),
    authFailed: false,
    originRejected: false,
  };
}

async function runHeartbeat(includeStatus: boolean): Promise<AndroidExtensionState> {
  const gen = pairingGeneration;
  const privateBrowsingAllowed = await checkPrivateBrowsingAccess();
  const config = await loadBridgeConfig();
  if (gen !== pairingGeneration) {
    return loadState();
  }
  if (!config) {
    return saveStatePatch({
      connected: false,
      lastError: null,
      authFailed: false,
      originRejected: false,
      privateBrowsingAllowed,
    });
  }

  const profileId = await ensureProfileId();
  const manifest = chrome.runtime.getManifest();

  try {
    const ack = await bridgeClient.sendHeartbeat({
      browser: "firefox-android",
      extensionVersion: manifest.version,
      profileId,
    });
    if (gen !== pairingGeneration) {
      return loadState();
    }

    const triggered = await flushUsage(Date.now(), false);
    if (gen !== pairingGeneration) {
      return loadState();
    }

    const patch: Partial<AndroidExtensionState> = {
      connected: true,
      activeWebBlocks: ack.active_web_blocks,
      lastHeartbeatAt: ack.server_time,
      lastError: null,
      authFailed: false,
      originRejected: false,
      nextHeartbeatSecs: ack.next_heartbeat_secs,
      privateBrowsingAllowed,
      vpnRunning: typeof ack.vpn_running === "boolean" ? ack.vpn_running : null,
      accessibilityActive:
        typeof ack.accessibility_active === "boolean" ? ack.accessibility_active : null,
    };

    if (includeStatus) {
      try {
        const status = await bridgeClient.getStatus();
        if (gen !== pairingGeneration) {
          return loadState();
        }
        patch.daemonVersion = status.daemon_version;
        patch.activeBlockCount = status.active_block_count;
        patch.lockedBlockCount = status.locked_block_count;
        if (Array.isArray(status.allowances)) {
          patch.allowances = status.allowances;
        }
        if (typeof status.vpn_running === "boolean") {
          patch.vpnRunning = status.vpn_running;
        }
        if (typeof status.accessibility_active === "boolean") {
          patch.accessibilityActive = status.accessibility_active;
        }
      } catch {
        // Keep heartbeat success even if optional status fetch fails.
      }
    }

    if (gen !== pairingGeneration) {
      return loadState();
    }
    const updated = await saveStatePatch(patch);
    if (triggered.length > 0 || ack.active_web_blocks) {
      await recheckActiveTabs();
    }
    if (gen === pairingGeneration) {
      scheduleNextHeartbeatTick(updated.nextHeartbeatSecs);
    }
    return updated;
  } catch (err) {
    if (gen !== pairingGeneration) {
      return loadState();
    }
    const info = errorFlags(err);
    const updated = await saveStatePatch({
      connected: false,
      lastError: info.message,
      authFailed: info.authFailed,
      originRejected: info.originRejected,
      privateBrowsingAllowed,
    });
    if (gen === pairingGeneration) {
      scheduleNextHeartbeatTick(updated.nextHeartbeatSecs);
    }
    return updated;
  }
}

async function checkAndEnforceTab(tabId: number, url: string): Promise<void> {
  if (tabId < 0 || !shouldCheckUrl(url)) {
    return;
  }
  const gen = pairingGeneration;
  const config = await loadBridgeConfig();
  if (!config || gen !== pairingGeneration) {
    return;
  }
  if (inFlightChecks.get(tabId) === url) {
    return;
  }

  const nextGen = (checkGeneration.get(tabId) ?? 0) + 1;
  checkGeneration.set(tabId, nextGen);
  inFlightChecks.set(tabId, url);

  try {
    const result = await bridgeClient.checkUrl(url);
    if (gen !== pairingGeneration || checkGeneration.get(tabId) !== nextGen) {
      return;
    }
    if (result.blocked) {
      const committed = committedUrlByTab.get(tabId) === url;
      committedUrlByTab.delete(tabId);
      const targetUrl = buildBlockedPageUrl(
        chrome.runtime.getURL(""),
        url,
        result.matched_block_names,
        committed,
      );
      try {
        await chrome.tabs.update(tabId, { url: targetUrl });
      } catch {
        // Tab may have closed before redirect completed.
      }
    } else {
      lastSafeUrlByTab.set(tabId, url);
    }
  } catch (err) {
    if (gen !== pairingGeneration) {
      return;
    }
    const info = errorFlags(err);
    await saveStatePatch({
      connected: false,
      lastError: info.message,
      authFailed: info.authFailed,
      originRejected: info.originRejected,
    });
  } finally {
    if (checkGeneration.get(tabId) === nextGen) {
      inFlightChecks.delete(tabId);
    }
  }
}

async function handlePairBridge(port: number, token: string): Promise<AndroidPopupResponse> {
  const trimmed = token.trim();
  if (!isValidBridgePort(port)) {
    const state = await loadState();
    return { ok: false, error: "Enter a local port from 1024 to 65535.", state };
  }
  if (!trimmed) {
    const state = await loadState();
    return { ok: false, error: "Enter the pairing code shown in Bastion Android.", state };
  }

  pairingGeneration += 1;
  const gen = pairingGeneration;
  if (heartbeatTimer !== null) {
    clearTimeout(heartbeatTimer);
    heartbeatTimer = null;
  }

  try {
    await bridgeClient.pair(port, trimmed);
    if (gen !== pairingGeneration) {
      return { ok: false, error: "Pairing was cancelled.", state: await loadState() };
    }
    await chrome.storage.local.set({
      [BRIDGE_PORT_KEY]: port,
      [BRIDGE_TOKEN_KEY]: trimmed,
      authFailed: false,
      originRejected: false,
      lastError: null,
    });
    const state = await runHeartbeat(true);
    return state.connected
      ? { ok: true, state }
      : { ok: false, error: state.lastError ?? "Could not reach Bastion Android.", state };
  } catch (err) {
    if (gen !== pairingGeneration) {
      return { ok: false, error: "Pairing was cancelled.", state: await loadState() };
    }
    const info = errorFlags(err);
    const state = await saveStatePatch({
      connected: false,
      lastError: info.message,
      authFailed: info.authFailed,
      originRejected: info.originRejected,
    });
    return { ok: false, error: info.message, state };
  }
}

async function handleUnpairBridge(): Promise<AndroidPopupResponse> {
  pairingGeneration += 1;
  if (heartbeatTimer !== null) {
    clearTimeout(heartbeatTimer);
    heartbeatTimer = null;
  }
  activeDomain = null;
  activeUrl = null;
  activeSinceMs = null;
  activeTabId = null;
  inFlightChecks.clear();
  checkGeneration.clear();
  lastSafeUrlByTab.clear();
  committedUrlByTab.clear();
  await chrome.storage.local.remove([BRIDGE_TOKEN_KEY, USAGE_TRACKING_STORAGE_KEY]);
  const state = await saveStatePatch({
    connected: false,
    activeWebBlocks: false,
    lastHeartbeatAt: null,
    daemonVersion: null,
    vpnRunning: null,
    accessibilityActive: null,
    lastError: null,
    authFailed: false,
    originRejected: false,
    allowances: [],
    activeBlockCount: null,
    lockedBlockCount: null,
  });
  return { ok: true, state };
}

function isGoBackMessage(value: unknown): value is GoBackMessage {
  return (
    typeof value === "object" &&
    value !== null &&
    (value as Record<string, unknown>)["type"] === "go_back"
  );
}

function isAndroidPopupMessage(value: unknown): value is AndroidPopupMessage {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const type = (value as Record<string, unknown>)["type"];
  return (
    type === "get_state" ||
    type === "ping_daemon" ||
    type === "pair_bridge" ||
    type === "unpair_bridge"
  );
}

chrome.runtime.onInstalled.addListener(() => {
  void (async () => {
    await ensureProfileId();
    await ensureHeartbeatAlarm();
    await runHeartbeat(true);
  })();
});

chrome.runtime.onStartup.addListener(() => {
  void (async () => {
    await ensureProfileId();
    await ensureHeartbeatAlarm();
    await runHeartbeat(true);
  })();
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === HEARTBEAT_ALARM_NAME) {
    void runHeartbeat(false);
  }
});

chrome.webNavigation.onBeforeNavigate.addListener((details) => {
  if (details.frameId === 0) {
    committedUrlByTab.delete(details.tabId);
    void checkAndEnforceTab(details.tabId, details.url);
  }
});

chrome.webNavigation.onCommitted.addListener((details) => {
  if (details.frameId === 0) {
    const blockedPagePrefix = chrome.runtime.getURL("blocked.html");
    if (!details.url.startsWith(blockedPagePrefix)) {
      committedUrlByTab.set(details.tabId, details.url);
    }
  }
});

chrome.webNavigation.onHistoryStateUpdated.addListener((details) => {
  if (details.frameId === 0) {
    void checkAndEnforceTab(details.tabId, details.url);
  }
});

chrome.tabs.onActivated.addListener((activeInfo) => {
  void (async () => {
    try {
      const tab = await chrome.tabs.get(activeInfo.tabId);
      await transitionActiveTab(activeInfo.tabId, typeof tab.url === "string" ? tab.url : null);
      if (typeof tab.url === "string") {
        await checkAndEnforceTab(activeInfo.tabId, tab.url);
      }
    } catch {
      // Tab may have closed before lookup completed.
    }
  })();
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (typeof changeInfo.url === "string") {
    void checkAndEnforceTab(tabId, changeInfo.url);
    if (tab.active) {
      void transitionActiveTab(tabId, changeInfo.url);
    }
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  inFlightChecks.delete(tabId);
  checkGeneration.delete(tabId);
  lastSafeUrlByTab.delete(tabId);
  committedUrlByTab.delete(tabId);
  if (tabId === activeTabId) {
    void transitionActiveTab(null, null);
  }
});

chrome.runtime.onMessage.addListener((message: unknown, sender, sendResponse) => {
  if (isGoBackMessage(message)) {
    const tabId = sender.tab?.id;
    const safeUrl = tabId !== undefined ? lastSafeUrlByTab.get(tabId) : undefined;
    if (tabId !== undefined && safeUrl !== undefined && safeUrl !== message.blockedUrl) {
      void (async () => {
        try {
          await chrome.tabs.update(tabId, { url: safeUrl });
          sendResponse({ handled: true } satisfies GoBackResponse);
        } catch {
          sendResponse({ handled: false } satisfies GoBackResponse);
        }
      })();
      return true;
    }
    sendResponse({ handled: false } satisfies GoBackResponse);
    return false;
  }

  if (!isAndroidPopupMessage(message)) {
    return false;
  }

  (async () => {
    try {
      if (message.type === "get_state") {
        const privateBrowsingAllowed = await checkPrivateBrowsingAccess();
        const state = await saveStatePatch({ privateBrowsingAllowed });
        sendResponse({ ok: true, state } satisfies AndroidPopupResponse);
        return;
      }
      if (message.type === "pair_bridge") {
        sendResponse(await handlePairBridge(message.port, message.token));
        return;
      }
      if (message.type === "unpair_bridge") {
        sendResponse(await handleUnpairBridge());
        return;
      }
      const state = await runHeartbeat(true);
      const response: AndroidPopupResponse = state.connected
        ? { ok: true, state }
        : { ok: false, error: state.lastError ?? "Bastion Android bridge unreachable", state };
      sendResponse(response);
    } catch (err) {
      const state = await loadState();
      const info = errorFlags(err);
      sendResponse({ ok: false, error: info.message, state } satisfies AndroidPopupResponse);
    }
  })();

  return true;
});

void (async () => {
  await ensureTrackingHydrated();
  const state = await loadState();
  await updateBadge(state);
  await ensureHeartbeatAlarm();
  await runHeartbeat(true);
})();

export {
  checkAndEnforceTab,
  flushUsage,
  handlePairBridge,
  handleUnpairBridge,
  loadState,
  recheckActiveTabs,
  runHeartbeat,
  setBridgeClientForTest,
  transitionActiveTab,
};
