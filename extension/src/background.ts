import { NativeHostClient } from "./native.js";
import type { ExtensionState, PopupMessage, PopupResponse } from "./types.js";
import { buildBlockedPageUrl, shouldCheckUrl } from "./url.js";

const HEARTBEAT_ALARM_NAME = "bastion-heartbeat";
const DEFAULT_NEXT_HEARTBEAT_SECS = 5;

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

async function handleNavigation(tabId: number, url: string): Promise<void> {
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
    void handleNavigation(details.tabId, details.url);
  }
});

chrome.webNavigation.onHistoryStateUpdated.addListener((details) => {
  if (details.frameId === 0) {
    void handleNavigation(details.tabId, details.url);
  }
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (typeof changeInfo.url === "string") {
    void handleNavigation(tabId, changeInfo.url);
  }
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
  await runHeartbeat(true);
})();
