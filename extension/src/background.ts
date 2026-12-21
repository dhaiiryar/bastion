import { NativeHostClient } from "./native.js";
import type {
  AllowanceStatus,
  ExtensionState,
  GoBackMessage,
  GoBackResponse,
  PopupMessage,
  PopupResponse,
  WebUsageTarget,
} from "./types.js";
import { buildBlockedPageUrl, extractHostname, shouldCheckUrl } from "./url.js";

const HEARTBEAT_ALARM_NAME = "bastion-heartbeat";
const DEFAULT_NEXT_HEARTBEAT_SECS = 5;
const MAX_USAGE_CHUNK_SECS = 3600;
const IDLE_DETECTION_INTERVAL_SECS = 180;
const MAX_SUSPEND_JUMP_SECS = 120;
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
  "allowances",
] as const;

const nativeClient = new NativeHostClient();

let heartbeatTimer: ReturnType<typeof setTimeout> | null = null;

interface UsageTrackingState {
  activeDomain: string | null;
  activeUrl: string | null;
  activeSinceMs: number | null;
  activeTabId: number | null;
  activeTabAudible: boolean;
  windowFocused: boolean;
  idleState: chrome.idle.IdleState;
  backgroundAllowanceTracking: boolean;
  backgroundSinceMs: number | null;
}

interface UsageChunk {
  domain: string;
  url: string | null;
  durationSecs: number;
  previousSinceMs: number;
}

let activeDomain: string | null = null;
let activeUrl: string | null = null;
let activeSinceMs: number | null = null;
let activeTabId: number | null = null;
let activeTabAudible = false;
let windowFocused = true;
let idleState: chrome.idle.IdleState = "active";
let backgroundAllowanceTracking = false;
let backgroundSinceMs: number | null = null;
let trackingInitialized = false;
let hydratePromise: Promise<void> | null = null;
let activeTabAllowanceRemainingSecs: number | null = null;

function isTrackingActive(): boolean {
  if (!windowFocused || idleState === "locked") {
    return false;
  }
  if (idleState === "active") {
    return true;
  }
  return activeTabAudible;
}

function isValidIdleState(value: unknown): value is chrome.idle.IdleState {
  return value === "active" || value === "idle" || value === "locked";
}

const inFlightChecks = new Map<number, string>();
const checkGeneration = new Map<number, number>();
const lastSafeUrlByTab = new Map<number, string>();
const committedUrlByTab = new Map<number, string>();
const allowanceRemainingByTab = new Map<number, number | null>();

function formatAllowanceBadge(remainingSecs: number): string {
  if (remainingSecs <= 0) {
    return "";
  }
  if (remainingSecs < 60) {
    return "<1m";
  }
  if (remainingSecs < 6000) {
    return `${Math.floor(remainingSecs / 60)}m`;
  }
  return `${Math.floor(remainingSecs / 3600)}h`;
}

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
    allowances: Array.isArray(stored["allowances"])
      ? (stored["allowances"] as AllowanceStatus[])
      : [],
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
    let textColor = "#ffffff";
    if (!state.connected) {
      await chrome.action.setBadgeText({ text: "!" });
      await chrome.action.setBadgeBackgroundColor({ color: "#f59e0b" });
    } else if (
      activeTabAllowanceRemainingSecs !== null &&
      activeTabAllowanceRemainingSecs > 0
    ) {
      await chrome.action.setBadgeText({
        text: formatAllowanceBadge(activeTabAllowanceRemainingSecs),
      });
      await chrome.action.setBadgeBackgroundColor({ color: "#eab308" });
      textColor = "#111827";
    } else if (state.activeWebBlocks) {
      await chrome.action.setBadgeText({ text: "ON" });
      await chrome.action.setBadgeBackgroundColor({ color: "#ef4444" });
    } else {
      await chrome.action.setBadgeText({ text: "" });
    }

    if (typeof chrome.action.setBadgeTextColor === "function") {
      await chrome.action.setBadgeTextColor({ color: textColor });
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
    activeUrl,
    activeSinceMs,
    activeTabId,
    activeTabAudible,
    windowFocused,
    idleState,
    backgroundAllowanceTracking,
    backgroundSinceMs,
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
          activeUrl = typeof raw.activeUrl === "string" ? raw.activeUrl : null;
          activeSinceMs =
            typeof raw.activeSinceMs === "number" && Number.isFinite(raw.activeSinceMs)
              ? raw.activeSinceMs
              : null;
          activeTabId =
            typeof raw.activeTabId === "number" && Number.isFinite(raw.activeTabId)
              ? raw.activeTabId
              : null;
          activeTabAudible =
            typeof raw.activeTabAudible === "boolean" ? raw.activeTabAudible : false;
          windowFocused = typeof raw.windowFocused === "boolean" ? raw.windowFocused : true;
          idleState = isValidIdleState(raw.idleState) ? raw.idleState : "active";
          backgroundAllowanceTracking =
            typeof raw.backgroundAllowanceTracking === "boolean"
              ? raw.backgroundAllowanceTracking
              : false;
          backgroundSinceMs =
            typeof raw.backgroundSinceMs === "number" && Number.isFinite(raw.backgroundSinceMs)
              ? raw.backgroundSinceMs
              : null;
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
  if (typeof chrome.idle?.queryState === "function") {
    try {
      const queried = await chrome.idle.queryState(IDLE_DETECTION_INTERVAL_SECS);
      idleState = isValidIdleState(queried) ? queried : "active";
    } catch {
      idleState = "active";
    }
  }
  try {
    const win = await chrome.windows.getLastFocused({ populate: true });
    const focused = Boolean(win.focused);
    const activeTab = win.tabs?.find((tab) => tab.active);
    const url =
      activeTab && typeof activeTab.url === "string" && shouldCheckUrl(activeTab.url)
        ? activeTab.url
        : null;
    const domain = url !== null ? extractHostname(url) : null;
    activeTabId = activeTab && typeof activeTab.id === "number" ? activeTab.id : null;
    activeTabAudible = Boolean(activeTab?.audible);
    windowFocused = focused;
    activeDomain = domain;
    activeUrl = domain !== null ? url : null;
    activeSinceMs = isTrackingActive() && domain !== null ? now : null;
  } catch {
    activeTabId = null;
    activeTabAudible = false;
    windowFocused = true;
    activeDomain = null;
    activeUrl = null;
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

function takePendingUsageChunk(now: number): UsageChunk | null {
  if (!isTrackingActive() || activeDomain === null || activeSinceMs === null) {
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
  if (rawElapsedSecs > MAX_SUSPEND_JUMP_SECS) {
    activeSinceMs = now;
    return null;
  }
  const previousSinceMs = activeSinceMs;
  const elapsedSecs = Math.min(rawElapsedSecs, MAX_USAGE_CHUNK_SECS);
  activeSinceMs += elapsedSecs * 1000;
  return {
    domain: activeDomain,
    url: activeUrl,
    durationSecs: elapsedSecs,
    previousSinceMs,
  };
}

async function recheckActiveTabs(allTabs = false): Promise<void> {
  try {
    const tabs = await chrome.tabs.query(allTabs ? {} : { active: true });
    for (const tab of tabs) {
      if (tab.id !== undefined && typeof tab.url === "string") {
        await checkAndEnforceTab(tab.id, tab.url);
      }
    }
  } catch {
    // Ignore tab query errors if no active window is available.
  }
}

async function sendUsageReport(
  chunk: UsageChunk,
  recheckOnTrigger = true,
): Promise<{ ok: boolean; triggeredBlocks: string[] }> {
  try {
    const ack = await nativeClient.reportUsage(
      chunk.domain,
      chunk.durationSecs,
      chunk.url ?? undefined,
    );
    if (chunk.domain === activeDomain && chunk.url === activeUrl) {
      activeTabAllowanceRemainingSecs =
        typeof ack.allowance_remaining_secs === "number"
          ? ack.allowance_remaining_secs
          : null;
      if (activeTabId !== null) {
        allowanceRemainingByTab.set(activeTabId, activeTabAllowanceRemainingSecs);
      }
      await updateBadge(await loadState());
    }
    if (recheckOnTrigger && ack.triggered_blocks.length > 0) {
      await recheckActiveTabs(true);
    }
    return { ok: true, triggeredBlocks: ack.triggered_blocks };
  } catch {
    // Swallow transient native host disconnect errors so tracking does not crash the worker.
    return { ok: false, triggeredBlocks: [] };
  }
}

async function restoreUsageChunkIfCurrent(chunk: UsageChunk): Promise<void> {
  if (
    isTrackingActive() &&
    activeDomain === chunk.domain &&
    activeUrl === chunk.url &&
    activeSinceMs !== null
  ) {
    const earliestAllowed = Date.now() - MAX_USAGE_CHUNK_SECS * 1000;
    const restored = Math.max(Math.min(activeSinceMs, chunk.previousSinceMs), earliestAllowed);
    if (restored < activeSinceMs) {
      activeSinceMs = restored;
      await persistTrackingState();
    }
  }
}

async function flushUsage(
  now = Date.now(),
  recheckOnTrigger = true,
): Promise<{ triggeredBlocks: string[]; chunk: UsageChunk | null }> {
  await ensureTrackingHydrated();
  const beforeSinceMs = activeSinceMs;
  const chunk = takePendingUsageChunk(now);
  if (!chunk) {
    if (activeSinceMs !== beforeSinceMs) {
      await persistTrackingState();
    }
    return { triggeredBlocks: [], chunk: null };
  }
  await persistTrackingState();
  const result = await sendUsageReport(chunk, recheckOnTrigger);
  if (!result.ok) {
    await restoreUsageChunkIfCurrent(chunk);
  }
  return {
    triggeredBlocks: result.triggeredBlocks,
    chunk: result.ok ? chunk : null,
  };
}

async function flushBackgroundUsage(
  now = Date.now(),
  recheckOnTrigger = true,
  foregroundTarget?: WebUsageTarget,
): Promise<string[]> {
  await ensureTrackingHydrated();
  if (!backgroundAllowanceTracking || idleState === "locked") {
    if (backgroundSinceMs !== null) {
      backgroundSinceMs = null;
      await persistTrackingState();
    }
    return [];
  }
  if (backgroundSinceMs === null) {
    backgroundSinceMs = now;
    await persistTrackingState();
    return [];
  }
  if (now < backgroundSinceMs) {
    backgroundSinceMs = now;
    await persistTrackingState();
    return [];
  }
  const rawElapsedSecs = Math.floor((now - backgroundSinceMs) / 1000);
  if (rawElapsedSecs <= 0) {
    return [];
  }
  if (rawElapsedSecs > MAX_SUSPEND_JUMP_SECS) {
    backgroundSinceMs = now;
    await persistTrackingState();
    return [];
  }
  const elapsedSecs = Math.min(rawElapsedSecs, MAX_USAGE_CHUNK_SECS);
  backgroundSinceMs += elapsedSecs * 1000;
  await persistTrackingState();

  const foregroundTracked = isTrackingActive();
  const seenUrls = new Set<string>();
  const targets: WebUsageTarget[] = [];

  try {
    const tabs = await chrome.tabs.query({});
    for (const tab of tabs) {
      if (typeof tab.url !== "string" || !shouldCheckUrl(tab.url)) {
        continue;
      }
      if (foregroundTracked && tab.id !== undefined && tab.id === activeTabId) {
        continue;
      }
      if (idleState === "idle" && tab.audible !== true) {
        continue;
      }
      if (seenUrls.has(tab.url)) {
        continue;
      }
      const domain = extractHostname(tab.url);
      if (!domain) {
        continue;
      }
      seenUrls.add(tab.url);
      targets.push({ domain, url: tab.url });
    }
  } catch {
    return [];
  }

  if (targets.length === 0) {
    return [];
  }

  try {
    const ack = await nativeClient.reportBackgroundUsage(
      targets,
      elapsedSecs,
      foregroundTarget,
    );
    if (recheckOnTrigger && ack.triggered_blocks.length > 0) {
      await recheckActiveTabs(true);
    }
    return ack.triggered_blocks;
  } catch {
    // Swallow transient native host disconnect errors so tracking does not crash the worker.
    return [];
  }
}

async function transitionTracking(
  nextDomain: string | null,
  nextUrl: string | null,
  focused: boolean,
  now: number,
  nextTabId: number | null = activeTabId,
  nextAudible: boolean = activeTabAudible,
): Promise<void> {
  await ensureTrackingHydrated();
  trackingInitialized = true;

  const normalizedUrl = nextDomain !== null ? nextUrl : null;
  const nextActive =
    focused && (idleState === "active" || (idleState === "idle" && nextAudible));
  if (
    focused &&
    windowFocused &&
    nextTabId === activeTabId &&
    nextDomain === activeDomain &&
    normalizedUrl === activeUrl &&
    nextAudible === activeTabAudible &&
    (idleState === "active" || (idleState === "idle" && activeTabAudible))
  ) {
    if (activeSinceMs === null && nextDomain !== null) {
      activeSinceMs = now;
      await persistTrackingState();
    }
    return;
  }

  const chunk = takePendingUsageChunk(now);
  windowFocused = focused;
  activeTabId = nextTabId;
  activeTabAudible = nextAudible;
  activeDomain = nextDomain;
  activeUrl = normalizedUrl;
  activeSinceMs = nextActive && nextDomain !== null ? now : null;
  await persistTrackingState();

  if (chunk) {
    const result = await sendUsageReport(chunk);
    if (!result.ok) {
      await restoreUsageChunkIfCurrent(chunk);
    }
  }
}

async function handleActiveTabAudibleChanged(
  tabId: number,
  windowId: number,
  audible: boolean,
  now = Date.now(),
): Promise<void> {
  await ensureTrackingHydrated();
  trackingInitialized = true;
  try {
    const win = await chrome.windows.get(windowId);
    if (!win.focused) {
      return;
    }
  } catch {
    return;
  }

  if (activeTabId !== null && tabId !== activeTabId) {
    return;
  }

  if (idleState === "idle") {
    if (!audible && activeTabAudible) {
      const chunk = takePendingUsageChunk(now);
      activeTabAudible = false;
      activeSinceMs = null;
      await persistTrackingState();
      if (chunk) {
        const result = await sendUsageReport(chunk);
        if (!result.ok) {
          await restoreUsageChunkIfCurrent(chunk);
        }
      }
    } else if (audible && !activeTabAudible) {
      activeTabAudible = true;
      activeSinceMs = windowFocused && activeDomain !== null ? now : null;
      await persistTrackingState();
    }
    return;
  }

  if (activeTabAudible !== audible) {
    activeTabAudible = audible;
    await persistTrackingState();
  }
}

let idleTransitionQueue: Promise<void> = Promise.resolve();

function handleIdleStateChanged(
  nextState: chrome.idle.IdleState,
  now = Date.now(),
): Promise<void> {
  const run = idleTransitionQueue.then(() =>
    applyIdleStateChanged(nextState, now),
  );
  idleTransitionQueue = run.catch(() => {
    // Keep the queue healthy for subsequent idle transitions.
  });
  return run;
}

async function applyIdleStateChanged(
  nextState: chrome.idle.IdleState,
  now: number,
): Promise<void> {
  await ensureTrackingHydrated();
  trackingInitialized = true;
  if (nextState === idleState) {
    return;
  }
  if (nextState === "idle") {
    if (activeTabId !== null && typeof chrome.tabs?.get === "function") {
      try {
        const tab = await chrome.tabs.get(activeTabId);
        if (tab && typeof tab.audible === "boolean") {
          activeTabAudible = tab.audible;
        }
      } catch {
        // Fall back to cached activeTabAudible if tab lookup fails.
      }
    }
    if (windowFocused && activeTabAudible && activeDomain !== null) {
      if (backgroundAllowanceTracking) {
        await flushBackgroundUsage(now, false);
      }
      idleState = "idle";
      if (activeSinceMs === null) {
        activeSinceMs = now;
      }
      await persistTrackingState();
      return;
    }
    const chunk = takePendingUsageChunk(now);
    let foregroundTarget: WebUsageTarget | undefined;
    if (chunk) {
      activeSinceMs = null;
      await persistTrackingState();
      const result = await sendUsageReport(chunk);
      if (result.ok) {
        foregroundTarget = {
          domain: chunk.domain,
          ...(chunk.url ? { url: chunk.url } : {}),
        };
      }
    }
    if (backgroundAllowanceTracking) {
      await flushBackgroundUsage(now, false, foregroundTarget);
    }
    idleState = "idle";
    activeSinceMs = null;
    await persistTrackingState();
  } else if (nextState === "locked") {
    const chunk = takePendingUsageChunk(now);
    let foregroundTarget: WebUsageTarget | undefined;
    if (chunk) {
      activeSinceMs = null;
      await persistTrackingState();
      const result = await sendUsageReport(chunk);
      if (result.ok) {
        foregroundTarget = {
          domain: chunk.domain,
          ...(chunk.url ? { url: chunk.url } : {}),
        };
      }
    }
    if (backgroundAllowanceTracking) {
      await flushBackgroundUsage(now, false, foregroundTarget);
    }
    idleState = "locked";
    activeSinceMs = null;
    backgroundSinceMs = null;
    await persistTrackingState();
  } else {
    idleState = "active";
    if (activeSinceMs === null && windowFocused && activeDomain !== null) {
      activeSinceMs = now;
    }
    if (backgroundAllowanceTracking && backgroundSinceMs === null) {
      backgroundSinceMs = now;
    }
    await persistTrackingState();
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
        activeTabAllowanceRemainingSecs = null;
        await transitionTracking(activeDomain, activeUrl, false, now);
        await updateBadge(await loadState());
      }
    } else {
      const nextUrl =
        typeof tab.url === "string" && shouldCheckUrl(tab.url) ? tab.url : null;
      const nextDomain = nextUrl !== null ? extractHostname(nextUrl) : null;
      activeTabAllowanceRemainingSecs =
        nextUrl !== null ? (allowanceRemainingByTab.get(tabId) ?? null) : null;
      await transitionTracking(nextDomain, nextUrl, true, now, tabId, Boolean(tab.audible));
      await updateBadge(await loadState());
    }

    if (typeof tab.url === "string") {
      await checkAndEnforceTab(tabId, tab.url);
    }
  } catch {
    // Tab or window may have closed before inspection completed.
  }
}

async function handleActiveTabUrlUpdated(
  windowId: number,
  url: string,
  tabId?: number,
  audible?: boolean,
): Promise<void> {
  const now = Date.now();
  try {
    const win = await chrome.windows.get(windowId);
    if (!win.focused) {
      return;
    }
    const nextUrl = shouldCheckUrl(url) ? url : null;
    const nextDomain = nextUrl !== null ? extractHostname(nextUrl) : null;
    if (nextUrl === null) {
      if (tabId !== undefined) {
        allowanceRemainingByTab.delete(tabId);
      }
      activeTabAllowanceRemainingSecs = null;
      await updateBadge(await loadState());
    }
    await transitionTracking(nextDomain, nextUrl, true, now, tabId, audible);
  } catch {
    // Window may have closed mid-event.
  }
}

async function handleWindowFocusChanged(windowId: number): Promise<void> {
  const now = Date.now();
  if (windowId === chrome.windows.WINDOW_ID_NONE) {
    activeTabAllowanceRemainingSecs = null;
    await transitionTracking(activeDomain, activeUrl, false, now);
    await updateBadge(await loadState());
    return;
  }

  try {
    const [activeTab] = await chrome.tabs.query({ active: true, windowId });
    const nextUrl =
      activeTab && typeof activeTab.url === "string" && shouldCheckUrl(activeTab.url)
        ? activeTab.url
        : null;
    const nextDomain = nextUrl !== null ? extractHostname(nextUrl) : null;
    const tabId = activeTab && typeof activeTab.id === "number" ? activeTab.id : null;
    activeTabAllowanceRemainingSecs =
      tabId !== null && nextUrl !== null ? (allowanceRemainingByTab.get(tabId) ?? null) : null;
    await transitionTracking(nextDomain, nextUrl, true, now, tabId, Boolean(activeTab?.audible));
    await updateBadge(await loadState());
  } catch {
    activeTabAllowanceRemainingSecs = null;
    await transitionTracking(null, null, true, now, null, false);
    await updateBadge(await loadState());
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

    const nextBackgroundTracking = Boolean(ack.background_allowance_tracking);
    await ensureTrackingHydrated();
    if (nextBackgroundTracking !== backgroundAllowanceTracking) {
      backgroundAllowanceTracking = nextBackgroundTracking;
      if (!backgroundAllowanceTracking) {
        backgroundSinceMs = null;
      }
      await persistTrackingState();
    }

    const now = Date.now();
    const { triggeredBlocks: foregroundTriggered, chunk: foregroundChunk } = await flushUsage(
      now,
      false,
    );
    const foregroundTarget: WebUsageTarget | undefined = foregroundChunk
      ? {
          domain: foregroundChunk.domain,
          ...(foregroundChunk.url ? { url: foregroundChunk.url } : {}),
        }
      : undefined;
    const backgroundTriggered = await flushBackgroundUsage(now, false, foregroundTarget);
    const triggeredBlocks = [...foregroundTriggered, ...backgroundTriggered];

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
      try {
        const allowancesRes = await nativeClient.getAllowances();
        patch.allowances = allowancesRes.allowances;
      } catch {
        // Keep heartbeat success even if optional allowances query fails.
      }
    }

    const updated = await saveStatePatch(patch);
    if (triggeredBlocks.length > 0) {
      await recheckActiveTabs(true);
    } else if (ack.active_web_blocks) {
      await recheckActiveTabs(false);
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
  if (inFlightChecks.get(tabId) === url) {
    return;
  }

  const nextGen = (checkGeneration.get(tabId) ?? 0) + 1;
  checkGeneration.set(tabId, nextGen);
  inFlightChecks.set(tabId, url);

  try {
    const result = await nativeClient.checkUrl(url);
    if (checkGeneration.get(tabId) !== nextGen) {
      return;
    }
    if (result.blocked) {
      allowanceRemainingByTab.delete(tabId);
      if (tabId === activeTabId) {
        activeTabAllowanceRemainingSecs = null;
        await updateBadge(await loadState());
      }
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
        // Tab may have been closed or navigated away before redirect completed.
      }
    } else {
      lastSafeUrlByTab.set(tabId, url);
      const rem =
        typeof result.allowance_remaining_secs === "number"
          ? result.allowance_remaining_secs
          : null;
      allowanceRemainingByTab.set(tabId, rem);
      if (tabId === activeTabId) {
        activeTabAllowanceRemainingSecs = rem;
        await updateBadge(await loadState());
      }
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    await saveStatePatch({
      connected: false,
      lastError: message,
    });
  } finally {
    if (checkGeneration.get(tabId) === nextGen) {
      inFlightChecks.delete(tabId);
    }
  }
}

function isGoBackMessage(value: unknown): value is GoBackMessage {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const msg = value as Record<string, unknown>;
  return msg["type"] === "go_back";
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
  void handleTabActivated(activeInfo.tabId, activeInfo.windowId);
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (typeof changeInfo.url === "string") {
    void checkAndEnforceTab(tabId, changeInfo.url);
    if (tab.active) {
      void handleActiveTabUrlUpdated(tab.windowId, changeInfo.url, tab.id, tab.audible);
    }
  }
  if (typeof changeInfo.audible === "boolean" && tab.active) {
    void handleActiveTabAudibleChanged(tabId, tab.windowId, changeInfo.audible);
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  inFlightChecks.delete(tabId);
  checkGeneration.delete(tabId);
  lastSafeUrlByTab.delete(tabId);
  committedUrlByTab.delete(tabId);
  allowanceRemainingByTab.delete(tabId);
  if (tabId === activeTabId) {
    activeTabAllowanceRemainingSecs = null;
    void loadState().then((state) => updateBadge(state));
    void transitionTracking(null, null, windowFocused, Date.now(), null, false);
  }
});

chrome.windows.onFocusChanged.addListener((windowId) => {
  void handleWindowFocusChanged(windowId);
});

if (typeof chrome.idle !== "undefined") {
  if (typeof chrome.idle.setDetectionInterval === "function") {
    chrome.idle.setDetectionInterval(IDLE_DETECTION_INTERVAL_SECS);
  }
  if (chrome.idle.onStateChanged) {
    chrome.idle.onStateChanged.addListener((state) => {
      void handleIdleStateChanged(state);
    });
  }
}

chrome.runtime.onMessage.addListener((message: unknown, sender, sendResponse) => {
  if (isGoBackMessage(message)) {
    const tabId = sender.tab?.id;
    const safeUrl = tabId !== undefined ? lastSafeUrlByTab.get(tabId) : undefined;
    if (
      tabId !== undefined &&
      safeUrl !== undefined &&
      safeUrl !== message.blockedUrl
    ) {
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

  if (!isPopupMessage(message)) {
    return false;
  }

  (async () => {
    try {
      if (message.type === "get_state") {
        let state = await loadState();
        if (state.connected) {
          try {
            const allowancesRes = await nativeClient.getAllowances();
            state = await saveStatePatch({ allowances: allowancesRes.allowances });
          } catch {
            // Fall back to cached allowances if refresh fails.
          }
        }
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

export {
  checkAndEnforceTab,
  flushBackgroundUsage,
  flushUsage,
  formatAllowanceBadge,
  handleActiveTabAudibleChanged,
  handleActiveTabUrlUpdated,
  handleIdleStateChanged,
  handleTabActivated,
  handleWindowFocusChanged,
  IDLE_DETECTION_INTERVAL_SECS,
  MAX_SUSPEND_JUMP_SECS,
  recheckActiveTabs,
  runHeartbeat,
};
