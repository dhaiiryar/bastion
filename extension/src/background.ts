import { NativeHostClient } from "./native.js";
import type { ExtensionState, PopupMessage, PopupResponse } from "./types.js";
import { buildBlockedPageUrl, extractHostname, shouldCheckUrl } from "./url.js";

const HEARTBEAT_ALARM_NAME = "bastion-heartbeat";
const DEFAULT_NEXT_HEARTBEAT_SECS = 5;
const MAX_USAGE_CHUNK_SECS = 3600;
const USAGE_TRACKING_STORAGE_KEY = "usageTracking";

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
] as const;

const nativeClient = new NativeHostClient();

let heartbeatTimer: ReturnType<typeof setTimeout> | null = null;

interface UsageTrackingState {
  activeDomain: string | null;
  activeSinceMs: number | null;
  windowFocused: boolean;
}

let activeDomain: string | null = null;
let activeSinceMs: number | null = null;
let windowFocused = true;
let trackingInitialized = false;
let hydratePromise: Promise<void> | null = null;

function detectBrowserName(): string {
  const baseUrl = chrome.runtime.getURL("");
  if (baseUrl.startsWith("moz-extension://")) {
    return "firefox";
  }
  const ua = typeof navigator !== "undefined" ? navigator.userAgent : "";
  if (ua.includes("Edg/")) {
    return "edge";
  }
  if (ua.includes("Brave")) {
    return "brave";
  }
  if (ua.includes("Vivaldi")) {
    return "vivaldi";
  }
  if (ua.includes("Firefox/")) {
    return "firefox";
  }
  return "chrome";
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

async function loadState(): Promise<ExtensionState> {
  const profileId = await ensureProfileId();
  const stored = await chrome.storage.local.get([...STORAGE_KEYS]);

  return {
    profileId,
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
  };
}

async function saveStatePatch(patch: Partial<ExtensionState>): Promise<ExtensionState> {
  await chrome.storage.local.set(patch);
  const nextState = await loadState();
  await updateBadge(nextState);
  return nextState;
}

async function updateBadge(state: ExtensionState): Promise<void> {
  try {
    if (!state.connected) {
      await chrome.action.setBadgeText({ text: "!" });
      await chrome.action.setBadgeBackgroundColor({ color: "#f59e0b" });
    } else if (state.activeWebBlocks) {
      await chrome.action.setBadgeText({ text: "ON" });
      await chrome.action.setBadgeBackgroundColor({ color: "#ef4444" });
    } else {
      await chrome.action.setBadgeText({ text: "" });
    }

    if (typeof chrome.action.setBadgeTextColor === "function") {
      await chrome.action.setBadgeTextColor({ color: "#ffffff" });
    }
  } catch {
    // Ignore action badge errors if browser action is temporarily unavailable.
  }
}

function scheduleNextHeartbeatTick(delaySecs: number): void {
  if (heartbeatTimer !== null) {
    clearTimeout(heartbeatTimer);
    heartbeatTimer = null;
  }
  const boundedDelayMs = Math.max(1, delaySecs) * 1000;
  heartbeatTimer = setTimeout(() => {
    heartbeatTimer = null;
    void runHeartbeat(false);
  }, boundedDelayMs);
}

async function ensureHeartbeatAlarm(): Promise<void> {
  await chrome.alarms.create(HEARTBEAT_ALARM_NAME, { periodInMinutes: 1 });
}

async function persistTrackingState(): Promise<void> {
  const state: UsageTrackingState = {
    activeDomain,
    activeSinceMs,
    windowFocused,
  };
  try {
    await chrome.storage.local.set({ [USAGE_TRACKING_STORAGE_KEY]: state });
  } catch {
    // Ignore transient storage write errors.
  }
}

async function ensureTrackingHydrated(): Promise<void> {
  if (trackingInitialized) {
    return;
  }
  if (!hydratePromise) {
    hydratePromise = (async () => {
      try {
        const stored = await chrome.storage.local.get(USAGE_TRACKING_STORAGE_KEY);
        const raw = stored[USAGE_TRACKING_STORAGE_KEY] as Partial<UsageTrackingState> | undefined;
        if (raw && typeof raw === "object" && !trackingInitialized) {
          activeDomain = typeof raw.activeDomain === "string" ? raw.activeDomain : null;
          activeSinceMs =
            typeof raw.activeSinceMs === "number" && Number.isFinite(raw.activeSinceMs)
              ? raw.activeSinceMs
              : null;
          windowFocused = typeof raw.windowFocused === "boolean" ? raw.windowFocused : true;
          trackingInitialized = true;
        }
      } catch {
        // Ignore storage read errors and fall back to in-memory state.
      }
    })();
  }
  await hydratePromise;
}

async function resetUsageTrackingFromActiveTab(): Promise<void> {
  const now = Date.now();
  try {
    const win = await chrome.windows.getLastFocused({ populate: true });
    const focused = Boolean(win.focused);
    const activeTab = win.tabs?.find((tab) => tab.active);
    const domain =
      activeTab && typeof activeTab.url === "string" ? extractHostname(activeTab.url) : null;
    windowFocused = focused;
    activeDomain = domain;
    activeSinceMs = focused && domain !== null ? now : null;
  } catch {
    windowFocused = true;
    activeDomain = null;
    activeSinceMs = null;
  }
  trackingInitialized = true;
  await persistTrackingState();
}

async function initUsageTracking(): Promise<void> {
  await ensureTrackingHydrated();
  if (!trackingInitialized) {
    await resetUsageTrackingFromActiveTab();
  }
}

function takePendingUsageChunk(
  now: number,
): { domain: string; durationSecs: number } | null {
  if (!windowFocused || activeDomain === null || activeSinceMs === null) {
    return null;
  }
  if (now < activeSinceMs) {
    activeSinceMs = now;
    return null;
  }
  const rawElapsedSecs = Math.floor((now - activeSinceMs) / 1000);
  if (rawElapsedSecs <= 0) {
    return null;
  }
  const elapsedSecs = Math.min(rawElapsedSecs, MAX_USAGE_CHUNK_SECS);
  activeSinceMs += elapsedSecs * 1000;
  return { domain: activeDomain, durationSecs: elapsedSecs };
}

async function recheckActiveTabs(): Promise<void> {
  try {
    const activeTabs = await chrome.tabs.query({ active: true });
    for (const tab of activeTabs) {
      if (tab.id !== undefined && typeof tab.url === "string") {
        await checkAndEnforceTab(tab.id, tab.url);
      }
    }
  } catch {
    // Ignore tab query errors if no active window is available.
  }
}

async function sendUsageReport(
  domain: string,
  durationSecs: number,
  recheckOnTrigger = true,
): Promise<string[]> {
  try {
    const ack = await nativeClient.reportUsage(domain, durationSecs);
    if (recheckOnTrigger && ack.triggered_blocks.length > 0) {
      await recheckActiveTabs();
    }
    return ack.triggered_blocks;
  } catch {
    // Swallow transient native host disconnect errors so tracking does not crash the worker.
    return [];
  }
}

async function flushUsage(now = Date.now(), recheckOnTrigger = true): Promise<string[]> {
  await ensureTrackingHydrated();
  const chunk = takePendingUsageChunk(now);
  if (!chunk) {
    return [];
  }
  await persistTrackingState();
  return sendUsageReport(chunk.domain, chunk.durationSecs, recheckOnTrigger);
}

async function transitionTracking(
  nextDomain: string | null,
  focused: boolean,
  now: number,
): Promise<void> {
  await ensureTrackingHydrated();
  trackingInitialized = true;

  if (focused && windowFocused && nextDomain === activeDomain) {
    if (activeSinceMs === null && nextDomain !== null) {
      activeSinceMs = now;
      await persistTrackingState();
    }
    return;
  }

  const chunk = takePendingUsageChunk(now);
  windowFocused = focused;
  activeDomain = nextDomain;
  activeSinceMs = focused && nextDomain !== null ? now : null;
  await persistTrackingState();

  if (chunk) {
    await sendUsageReport(chunk.domain, chunk.durationSecs);
  }
}

async function handleTabActivated(tabId: number, windowId: number): Promise<void> {
  const now = Date.now();
  try {
    const [tab, win] = await Promise.all([
      chrome.tabs.get(tabId),
      chrome.windows.get(windowId),
    ]);
    if (!tab.active) {
      return;
    }
    if (!win.focused) {
      if (windowFocused) {
        await transitionTracking(activeDomain, false, now);
      }
    } else {
      const nextDomain = typeof tab.url === "string" ? extractHostname(tab.url) : null;
      await transitionTracking(nextDomain, true, now);
    }

    if (typeof tab.url === "string") {
      await checkAndEnforceTab(tabId, tab.url);
    }
  } catch {
    // Tab or window may have closed before inspection completed.
  }
}

async function handleActiveTabUrlUpdated(windowId: number, url: string): Promise<void> {
  const now = Date.now();
  try {
    const win = await chrome.windows.get(windowId);
    if (!win.focused) {
      return;
    }
    await transitionTracking(extractHostname(url), true, now);
  } catch {
    // Window may have closed mid-event.
  }
}

async function handleWindowFocusChanged(windowId: number): Promise<void> {
  const now = Date.now();
  if (windowId === chrome.windows.WINDOW_ID_NONE) {
    await transitionTracking(activeDomain, false, now);
    return;
  }

  try {
    const [activeTab] = await chrome.tabs.query({ active: true, windowId });
    const nextDomain =
      activeTab && typeof activeTab.url === "string" ? extractHostname(activeTab.url) : null;
    await transitionTracking(nextDomain, true, now);
  } catch {
    await transitionTracking(null, true, now);
  }
}

async function runHeartbeat(includeStatus: boolean): Promise<ExtensionState> {
  const profileId = await ensureProfileId();
  const manifest = chrome.runtime.getManifest();
  const browser = detectBrowserName();

  try {
    const ack = await nativeClient.sendHeartbeat({
      browser,
      extensionVersion: manifest.version,
      profileId,
    });

    const triggeredBlocks = await flushUsage(Date.now(), false);

    const patch: Partial<ExtensionState> = {
      connected: true,
      activeWebBlocks: ack.active_web_blocks,
      lastHeartbeatAt: ack.server_time,
      lastError: null,
      nextHeartbeatSecs: ack.next_heartbeat_secs,
    };

    if (includeStatus) {
      try {
        const status = await nativeClient.getStatus();
        patch.daemonVersion = status.daemon_version;
        patch.activeBlockCount = status.active_block_count;
        patch.lockedBlockCount = status.locked_block_count;
      } catch {
        // Keep heartbeat success even if optional status query fails.
      }
    }

    const updated = await saveStatePatch(patch);
    if (triggeredBlocks.length > 0 || ack.active_web_blocks) {
      await recheckActiveTabs();
    }
    scheduleNextHeartbeatTick(updated.nextHeartbeatSecs);
    return updated;
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    const updated = await saveStatePatch({
      connected: false,
      lastError: message,
    });
    scheduleNextHeartbeatTick(updated.nextHeartbeatSecs);
    return updated;
  }
}

async function checkAndEnforceTab(tabId: number, url: string): Promise<void> {
  if (tabId < 0 || !shouldCheckUrl(url)) {
    return;
  }

  try {
    const result = await nativeClient.checkUrl(url);
    if (result.blocked) {
      const targetUrl = buildBlockedPageUrl(
        chrome.runtime.getURL(""),
        url,
        result.matched_block_names,
      );
      try {
        await chrome.tabs.update(tabId, { url: targetUrl });
      } catch {
        // Tab may have been closed or navigated away before redirect completed.
      }
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    await saveStatePatch({
      connected: false,
      lastError: message,
    });
  }
}

function isPopupMessage(value: unknown): value is PopupMessage {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const msg = value as Record<string, unknown>;
  return msg["type"] === "get_state" || msg["type"] === "ping_daemon";
}

chrome.runtime.onInstalled.addListener(() => {
  void (async () => {
    await ensureProfileId();
    await ensureHeartbeatAlarm();
    await resetUsageTrackingFromActiveTab();
    await runHeartbeat(true);
  })();
});

chrome.runtime.onStartup.addListener(() => {
  void (async () => {
    await ensureProfileId();
    await ensureHeartbeatAlarm();
    await resetUsageTrackingFromActiveTab();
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
    void checkAndEnforceTab(details.tabId, details.url);
  }
});

chrome.webNavigation.onHistoryStateUpdated.addListener((details) => {
  if (details.frameId === 0) {
    void checkAndEnforceTab(details.tabId, details.url);
  }
});

chrome.tabs.onActivated.addListener((activeInfo) => {
  void handleTabActivated(activeInfo.tabId, activeInfo.windowId);
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (typeof changeInfo.url === "string") {
    void checkAndEnforceTab(tabId, changeInfo.url);
    if (tab.active) {
      void handleActiveTabUrlUpdated(tab.windowId, changeInfo.url);
    }
  }
});

chrome.windows.onFocusChanged.addListener((windowId) => {
  void handleWindowFocusChanged(windowId);
});

chrome.runtime.onMessage.addListener((message: unknown, _sender, sendResponse) => {
  if (!isPopupMessage(message)) {
    return false;
  }

  (async () => {
    try {
      if (message.type === "get_state") {
        const state = await loadState();
        const response: PopupResponse = { ok: true, state };
        sendResponse(response);
        return;
      }

      const state = await runHeartbeat(true);
      const response: PopupResponse = state.connected
        ? { ok: true, state }
        : {
            ok: false,
            error: state.lastError ?? "Daemon unreachable",
            state,
          };
      sendResponse(response);
    } catch (err) {
      const state = await loadState();
      const errorMessage = err instanceof Error ? err.message : String(err);
      const response: PopupResponse = { ok: false, error: errorMessage, state };
      sendResponse(response);
    }
  })();

  return true;
});

void (async () => {
  const state = await loadState();
  await updateBadge(state);
  await ensureHeartbeatAlarm();
  await initUsageTracking();
  await runHeartbeat(true);
})();

export { handleTabActivated, recheckActiveTabs, runHeartbeat };
