import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { NativePort } from "../src/native.js";
import type { AllowanceStatus, PopupResponse } from "../src/types.js";

type NativeRequestPayload =
  | { id: number; type: "heartbeat" }
  | { id: number; type: "status" }
  | { id: number; type: "get_allowances" }
  | { id: number; type: "check_url"; url: string }
  | {
      id: number;
      type: "report_usage";
      domain: string;
      duration_secs: number;
      url?: string;
      background?: boolean;
    }
  | {
      id: number;
      type: "report_background_usage";
      targets: Array<{ domain: string; url?: string }>;
      foreground_target?: { domain: string; url?: string };
      duration_secs: number;
    };

interface TestHarness {
  bg: typeof import("../src/background.js");
  tabsGet: ReturnType<typeof vi.fn>;
  tabsQuery: ReturnType<typeof vi.fn>;
  tabsUpdate: ReturnType<typeof vi.fn>;
  windowsGet: ReturnType<typeof vi.fn>;
  windowsGetLastFocused: ReturnType<typeof vi.fn>;
  idleSetDetectionInterval: ReturnType<typeof vi.fn>;
  setBadgeText: ReturnType<typeof vi.fn>;
  setBadgeBackgroundColor: ReturnType<typeof vi.fn>;
  setBadgeTextColor: ReturnType<typeof vi.fn>;
  storage: Map<string, unknown>;
  sentRequests: NativeRequestPayload[];
  setBlockedUrls: (urls: Record<string, string[]>) => void;
  setUrlAllowanceRemaining: (url: string, remainingSecs: number | null) => void;
  setAllowances: (allowances: AllowanceStatus[]) => void;
  setFailGetAllowances: (fail: boolean) => void;
  setNextUsageAllowanceRemaining: (remainingSecs: number | null | undefined) => void;
  setHeartbeatAck: (
    ack: Partial<{
      active_web_blocks: boolean;
      next_heartbeat_secs: number;
      background_allowance_tracking: boolean;
    }>,
  ) => void;
  setTriggeredBlocks: (blocks: string[]) => void;
  setFailNextReportUsage: (fail: boolean) => void;
  emitBeforeNavigate: (details: { tabId: number; url: string; frameId: number }) => void;
  emitCommitted: (details: { tabId: number; url: string; frameId: number }) => void;
  emitTabUpdated: (
    tabId: number,
    changeInfo: { url?: string; audible?: boolean },
    tab: { id: number; active: boolean; windowId: number; url?: string; audible?: boolean },
  ) => void;
  emitTabRemoved: (tabId: number) => void;
  emitIdleStateChanged: (state: chrome.idle.IdleState) => void;
  sendRuntimeMessage: (
    message: unknown,
    sender: { tab?: { id?: number } },
  ) => Promise<unknown>;
  resetRecordedCalls: () => void;
}

async function flushMicrotasks(): Promise<void> {
  for (let i = 0; i < 10; i += 1) {
    await Promise.resolve();
  }
}

async function setupBackgroundHarness(options?: {
  initialActiveTab?: {
    id: number;
    url?: string;
    active: boolean;
    windowId: number;
    audible?: boolean;
  };
  initialWindowFocused?: boolean;
  initialIdleState?: unknown;
}): Promise<TestHarness> {
  vi.resetModules();

  const storage = new Map<string, unknown>();
  const sentRequests: NativeRequestPayload[] = [];
  let blockedUrls: Record<string, string[]> = {};
  const urlAllowanceRemaining = new Map<string, number | null>();
  let allowances: AllowanceStatus[] = [];
  let failGetAllowances = false;
  let nextUsageAllowanceRemaining: number | null | undefined = undefined;
  let heartbeatAck = {
    active_web_blocks: false,
    next_heartbeat_secs: 5,
    background_allowance_tracking: false,
  };
  let triggeredBlocks: string[] = [];
  let failNextReportUsage = false;

  const beforeNavigateListeners: Array<(details: { tabId: number; url: string; frameId: number }) => void> = [];
  const committedListeners: Array<(details: { tabId: number; url: string; frameId: number }) => void> = [];
  const tabUpdatedListeners: Array<
    (
      tabId: number,
      changeInfo: { url?: string; audible?: boolean },
      tab: { id: number; active: boolean; windowId: number; url?: string; audible?: boolean },
    ) => void
  > = [];
  const tabRemovedListeners: Array<(tabId: number) => void> = [];
  const idleStateChangedListeners: Array<(state: chrome.idle.IdleState) => void> = [];
  const runtimeMessageListeners: Array<
    (
      message: unknown,
      sender: { tab?: { id?: number } },
      sendResponse: (response: unknown) => void,
    ) => boolean
  > = [];

  const tabsGet = vi.fn();
  const tabsQuery = vi.fn(async () => []);
  const tabsUpdate = vi.fn(async () => ({}));
  const windowsGet = vi.fn(async (windowId: number) => ({ id: windowId, focused: true }));
  const windowsGetLastFocused = vi.fn(async () => ({
    id: 1,
    focused: options?.initialWindowFocused ?? true,
    tabs: options?.initialActiveTab ? [options.initialActiveTab] : [],
  }));
  const idleSetDetectionInterval = vi.fn();
  const idleQueryState = vi.fn(async () =>
    (options && "initialIdleState" in options
      ? options.initialIdleState
      : "active") as chrome.idle.IdleState,
  );

  const createMockPort = (): NativePort => {
    const messageListeners: Array<(msg: unknown) => void> = [];
    const disconnectListeners: Array<() => void> = [];

    return {
      onMessage: {
        addListener(cb: (msg: unknown) => void) {
          messageListeners.push(cb);
        },
      },
      onDisconnect: {
        addListener(cb: () => void) {
          disconnectListeners.push(cb);
        },
      },
      postMessage(raw: unknown) {
        const req = raw as NativeRequestPayload;
        sentRequests.push(req);

        queueMicrotask(() => {
          let response: unknown;
          if (req.type === "heartbeat") {
            response = {
              id: req.id,
              type: "heartbeat_ack",
              server_time: "2026-12-18T16:00:00Z",
              active_web_blocks: heartbeatAck.active_web_blocks,
              next_heartbeat_secs: heartbeatAck.next_heartbeat_secs,
              background_allowance_tracking: heartbeatAck.background_allowance_tracking,
            };
          } else if (req.type === "status") {
            response = {
              id: req.id,
              type: "status",
              daemon_version: "0.1.0",
              active_block_count: 1,
              locked_block_count: 0,
            };
          } else if (req.type === "get_allowances") {
            if (failGetAllowances) {
              response = {
                id: req.id,
                type: "error",
                code: "daemon_unavailable",
                message: "Allowances unavailable",
              };
            } else {
              response = {
                id: req.id,
                type: "allowances",
                allowances,
              };
            }
          } else if (req.type === "report_usage") {
            if (failNextReportUsage) {
              failNextReportUsage = false;
              response = {
                id: req.id,
                type: "error",
                code: "daemon_unavailable",
                message: "Temporary disconnect",
              };
            } else {
              response = {
                id: req.id,
                type: "usage_ack",
                recorded_secs: req.duration_secs,
                triggered_blocks: triggeredBlocks,
                ...(nextUsageAllowanceRemaining !== undefined
                  ? { allowance_remaining_secs: nextUsageAllowanceRemaining }
                  : {}),
              };
            }
          } else if (req.type === "report_background_usage") {
            response = {
              id: req.id,
              type: "usage_ack",
              recorded_secs: req.duration_secs,
              triggered_blocks: triggeredBlocks,
            };
          } else if (req.type === "check_url") {
            const matchedNames = blockedUrls[req.url] ?? [];
            const remaining = urlAllowanceRemaining.get(req.url);
            response = {
              id: req.id,
              type: "url_check",
              url: req.url,
              blocked: matchedNames.length > 0,
              matched_blocks: matchedNames.map((_, idx) => `blk-${idx + 1}`),
              matched_block_names: matchedNames,
              ...(remaining !== undefined ? { allowance_remaining_secs: remaining } : {}),
            };
          }

          for (const listener of messageListeners) {
            listener(response);
          }
        });
      },
      disconnect() {
        for (const listener of disconnectListeners) {
          listener();
        }
      },
    };
  };

  const noopListener = { addListener: vi.fn() };

  const setBadgeText = vi.fn(async () => undefined);
  const setBadgeBackgroundColor = vi.fn(async () => undefined);
  const setBadgeTextColor = vi.fn(async () => undefined);

  const mockChrome = {
    runtime: {
      getURL: (path: string) => `chrome-extension://test-ext-id/${path}`,
      getManifest: () => ({ version: "0.1.0" }),
      connectNative: vi.fn(() => createMockPort()),
      onInstalled: noopListener,
      onStartup: noopListener,
      onMessage: {
        addListener: (
          cb: (
            message: unknown,
            sender: { tab?: { id?: number } },
            sendResponse: (response: unknown) => void,
          ) => boolean,
        ) => {
          runtimeMessageListeners.push(cb);
        },
      },
      lastError: undefined,
    },
    storage: {
      local: {
        get: vi.fn(async (keys: string | string[]) => {
          const keyList = Array.isArray(keys) ? keys : [keys];
          const result: Record<string, unknown> = {};
          for (const key of keyList) {
            if (storage.has(key)) {
              result[key] = storage.get(key);
            }
          }
          return result;
        }),
        set: vi.fn(async (items: Record<string, unknown>) => {
          for (const [key, value] of Object.entries(items)) {
            storage.set(key, value);
          }
        }),
      },
    },
    action: {
      setBadgeText,
      setBadgeBackgroundColor,
      setBadgeTextColor,
    },
    alarms: {
      create: vi.fn(async () => undefined),
      onAlarm: noopListener,
    },
    windows: {
      WINDOW_ID_NONE: -1,
      get: windowsGet,
      getLastFocused: windowsGetLastFocused,
      onFocusChanged: noopListener,
    },
    idle: {
      setDetectionInterval: idleSetDetectionInterval,
      queryState: idleQueryState,
      onStateChanged: {
        addListener: (cb: (state: chrome.idle.IdleState) => void) => {
          idleStateChangedListeners.push(cb);
        },
      },
    },
    tabs: {
      get: tabsGet,
      query: tabsQuery,
      update: tabsUpdate,
      onActivated: noopListener,
      onUpdated: {
        addListener: (
          cb: (
            tabId: number,
            changeInfo: { url?: string; audible?: boolean },
            tab: { id: number; active: boolean; windowId: number; url?: string; audible?: boolean },
          ) => void,
        ) => {
          tabUpdatedListeners.push(cb);
        },
      },
      onRemoved: {
        addListener: (cb: (tabId: number) => void) => {
          tabRemovedListeners.push(cb);
        },
      },
    },
    webNavigation: {
      onBeforeNavigate: {
        addListener: (cb: (details: { tabId: number; url: string; frameId: number }) => void) => {
          beforeNavigateListeners.push(cb);
        },
      },
      onCommitted: {
        addListener: (cb: (details: { tabId: number; url: string; frameId: number }) => void) => {
          committedListeners.push(cb);
        },
      },
      onHistoryStateUpdated: noopListener,
    },
  };

  vi.stubGlobal("chrome", mockChrome);

  const bg = await import("../src/background.js");
  await vi.waitFor(() => {
    expect(sentRequests.some((r) => r.type === "get_allowances")).toBe(true);
  });
  await flushMicrotasks();

  const resetRecordedCalls = () => {
    sentRequests.length = 0;
    tabsGet.mockClear();
    tabsQuery.mockClear();
    tabsUpdate.mockClear();
    windowsGet.mockClear();
    setBadgeText.mockClear();
    setBadgeBackgroundColor.mockClear();
    setBadgeTextColor.mockClear();
  };

  resetRecordedCalls();

  return {
    bg,
    tabsGet,
    tabsQuery,
    tabsUpdate,
    windowsGet,
    windowsGetLastFocused,
    idleSetDetectionInterval,
    setBadgeText,
    setBadgeBackgroundColor,
    setBadgeTextColor,
    storage,
    sentRequests,
    setBlockedUrls: (urls) => {
      blockedUrls = urls;
    },
    setUrlAllowanceRemaining: (url, remainingSecs) => {
      urlAllowanceRemaining.set(url, remainingSecs);
    },
    setAllowances: (next) => {
      allowances = next;
    },
    setFailGetAllowances: (fail) => {
      failGetAllowances = fail;
    },
    setNextUsageAllowanceRemaining: (remainingSecs) => {
      nextUsageAllowanceRemaining = remainingSecs;
    },
    setHeartbeatAck: (ack) => {
      heartbeatAck = { ...heartbeatAck, ...ack };
    },
    setTriggeredBlocks: (blocks) => {
      triggeredBlocks = blocks;
    },
    setFailNextReportUsage: (fail) => {
      failNextReportUsage = fail;
    },
    emitBeforeNavigate: (details) => {
      for (const listener of beforeNavigateListeners) {
        listener(details);
      }
    },
    emitCommitted: (details) => {
      for (const listener of committedListeners) {
        listener(details);
      }
    },
    emitTabUpdated: (tabId, changeInfo, tab) => {
      for (const listener of tabUpdatedListeners) {
        listener(tabId, changeInfo, tab);
      }
    },
    emitTabRemoved: (tabId) => {
      for (const listener of tabRemovedListeners) {
        listener(tabId);
      }
    },
    emitIdleStateChanged: (state) => {
      for (const listener of idleStateChangedListeners) {
        listener(state);
      }
    },
    sendRuntimeMessage: (message, sender) =>
      new Promise((resolve) => {
        for (const listener of runtimeMessageListeners) {
          listener(message, sender, (response) => {
            resolve(response);
          });
        }
      }),
    resetRecordedCalls,
  };
}

describe("background enforcement", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-12-18T16:00:00Z"));
  });

  afterEach(() => {
    vi.clearAllTimers();
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it("enforces blocks on newly activated tabs after updating usage tracking", async () => {
    const harness = await setupBackgroundHarness();
    harness.setBlockedUrls({ "https://reddit.com/r/rust": ["Focus"] });
    harness.tabsGet.mockResolvedValue({
      id: 42,
      windowId: 1,
      active: true,
      url: "https://reddit.com/r/rust",
    });
    harness.windowsGet.mockResolvedValue({ id: 1, focused: true });

    await harness.bg.handleTabActivated(42, 1);

    expect(harness.tabsGet).toHaveBeenCalledTimes(1);
    expect(harness.tabsGet).toHaveBeenCalledWith(42);
    expect(harness.sentRequests.some((r) => r.type === "check_url" && r.url === "https://reddit.com/r/rust")).toBe(true);
    expect(harness.tabsUpdate).toHaveBeenCalledTimes(1);
    expect(harness.tabsUpdate).toHaveBeenCalledWith(42, {
      url: "chrome-extension://test-ext-id/blocked.html?url=https%3A%2F%2Freddit.com%2Fr%2Frust&blocks=Focus",
    });
  });

  it("enforces blocks on newly activated tabs even in unfocused windows and skips undefined URLs", async () => {
    const harness = await setupBackgroundHarness();
    harness.setBlockedUrls({ "https://x.com/home": ["Social"] });

    // Unfocused window still enforces if tab is active and has string url.
    harness.tabsGet.mockResolvedValueOnce({
      id: 10,
      windowId: 2,
      active: true,
      url: "https://x.com/home",
    });
    harness.windowsGet.mockResolvedValueOnce({ id: 2, focused: false });

    await harness.bg.handleTabActivated(10, 2);

    expect(harness.tabsUpdate).toHaveBeenCalledTimes(1);
    expect(harness.tabsUpdate).toHaveBeenCalledWith(10, {
      url: "chrome-extension://test-ext-id/blocked.html?url=https%3A%2F%2Fx.com%2Fhome&blocks=Social",
    });

    harness.resetRecordedCalls();

    // Restricted tab with undefined url skips enforcement safely.
    harness.tabsGet.mockResolvedValueOnce({
      id: 11,
      windowId: 1,
      active: true,
      url: undefined,
    });
    harness.windowsGet.mockResolvedValueOnce({ id: 1, focused: true });

    await harness.bg.handleTabActivated(11, 1);

    expect(harness.tabsGet).toHaveBeenCalledTimes(1);
    expect(harness.sentRequests.filter((r) => r.type === "check_url")).toHaveLength(0);
    expect(harness.tabsUpdate).not.toHaveBeenCalled();
  });

  it("recheckActiveTabs queries active tabs across all windows and enforces each eligible tab", async () => {
    const harness = await setupBackgroundHarness();
    harness.setBlockedUrls({
      "https://reddit.com/": ["Focus"],
      "https://youtube.com/watch?v=1": ["Video"],
    });
    harness.tabsQuery.mockResolvedValue([
      { id: 1, windowId: 1, active: true, url: "https://reddit.com/" },
      { id: 2, windowId: 2, active: true, url: "https://youtube.com/watch?v=1" },
      { id: 3, windowId: 3, active: true, url: "chrome-extension://test-ext-id/blocked.html?url=https%3A%2F%2Fx.com" },
      { id: 4, windowId: 4, active: true, url: undefined },
      { windowId: 5, active: true, url: "https://reddit.com/" },
    ]);

    await harness.bg.recheckActiveTabs();

    expect(harness.tabsQuery).toHaveBeenCalledWith({ active: true });
    expect(harness.sentRequests.filter((r) => r.type === "check_url")).toHaveLength(2);
    expect(harness.tabsUpdate).toHaveBeenCalledTimes(2);
    expect(harness.tabsUpdate).toHaveBeenCalledWith(1, {
      url: "chrome-extension://test-ext-id/blocked.html?url=https%3A%2F%2Freddit.com%2F&blocks=Focus",
    });
    expect(harness.tabsUpdate).toHaveBeenCalledWith(2, {
      url: "chrome-extension://test-ext-id/blocked.html?url=https%3A%2F%2Fyoutube.com%2Fwatch%3Fv%3D1&blocks=Video",
    });
  });

  it("runHeartbeat rechecks active tabs across windows when active_web_blocks is true", async () => {
    const harness = await setupBackgroundHarness({
      initialActiveTab: { id: 1, url: "https://docs.rs/", active: true, windowId: 1 },
    });
    harness.setBlockedUrls({ "https://reddit.com/": ["Work Block"] });
    harness.setHeartbeatAck({ active_web_blocks: true });
    harness.tabsQuery.mockResolvedValue([
      { id: 1, windowId: 1, active: true, url: "https://docs.rs/" },
      { id: 7, windowId: 2, active: true, url: "https://reddit.com/" },
    ]);

    await harness.bg.runHeartbeat(false);

    expect(harness.tabsQuery).toHaveBeenCalledTimes(1);
    expect(harness.tabsQuery).toHaveBeenCalledWith({ active: true });
    expect(harness.tabsUpdate).toHaveBeenCalledTimes(1);
    expect(harness.tabsUpdate).toHaveBeenCalledWith(7, {
      url: "chrome-extension://test-ext-id/blocked.html?url=https%3A%2F%2Freddit.com%2F&blocks=Work+Block",
    });
  });

  it("runHeartbeat rechecks active tabs once when usage flush triggers a block even if active_web_blocks is false", async () => {
    const harness = await setupBackgroundHarness({
      initialActiveTab: { id: 5, url: "https://youtube.com/", active: true, windowId: 1 },
      initialWindowFocused: true,
    });
    harness.setBlockedUrls({ "https://youtube.com/": ["Allowance"] });
    harness.setHeartbeatAck({ active_web_blocks: false });
    harness.setTriggeredBlocks(["blk-allow-1"]);
    harness.tabsQuery.mockResolvedValue([
      { id: 5, windowId: 1, active: true, url: "https://youtube.com/" },
    ]);

    // Advance 10 seconds so flushUsage sends a usage chunk and receives triggered_blocks.
    vi.setSystemTime(new Date("2026-12-18T16:00:10Z"));
    await harness.bg.runHeartbeat(false);

    expect(
      harness.sentRequests.some(
        (r) =>
          r.type === "report_usage" &&
          r.domain === "youtube.com" &&
          r.url === "https://youtube.com/",
      ),
    ).toBe(true);
    expect(harness.tabsQuery).toHaveBeenCalledTimes(1);
    expect(harness.tabsQuery).toHaveBeenCalledWith({});
    expect(harness.tabsUpdate).toHaveBeenCalledTimes(1);
    expect(harness.tabsUpdate).toHaveBeenCalledWith(5, {
      url: "chrome-extension://test-ext-id/blocked.html?url=https%3A%2F%2Fyoutube.com%2F&blocks=Allowance",
    });
  });

  it("runHeartbeat rechecks ALL tabs across windows once when both triggeredBlocks and active_web_blocks are truthy", async () => {
    const harness = await setupBackgroundHarness({
      initialActiveTab: { id: 5, url: "https://youtube.com/", active: true, windowId: 1 },
      initialWindowFocused: true,
    });
    harness.setBlockedUrls({ "https://youtube.com/": ["Allowance"] });
    harness.setHeartbeatAck({ active_web_blocks: true });
    harness.setTriggeredBlocks(["blk-allow-1"]);
    harness.tabsQuery.mockResolvedValue([
      { id: 5, windowId: 1, active: true, url: "https://youtube.com/" },
      { id: 9, windowId: 1, active: false, url: "https://youtube.com/" },
    ]);

    vi.setSystemTime(new Date("2026-12-18T16:00:10Z"));
    await harness.bg.runHeartbeat(false);

    expect(harness.tabsQuery).toHaveBeenCalledTimes(1);
    expect(harness.tabsQuery).toHaveBeenCalledWith({});
    expect(harness.tabsUpdate).toHaveBeenCalledTimes(2);
    expect(harness.tabsUpdate).toHaveBeenCalledWith(5, {
      url: "chrome-extension://test-ext-id/blocked.html?url=https%3A%2F%2Fyoutube.com%2F&blocks=Allowance",
    });
    expect(harness.tabsUpdate).toHaveBeenCalledWith(9, {
      url: "chrome-extension://test-ext-id/blocked.html?url=https%3A%2F%2Fyoutube.com%2F&blocks=Allowance",
    });
  });

  it("runHeartbeat does not recheck active tabs when active_web_blocks is false and no blocks triggered", async () => {
    const harness = await setupBackgroundHarness({
      initialActiveTab: { id: 5, url: "https://youtube.com/", active: true, windowId: 1 },
      initialWindowFocused: true,
    });
    harness.setHeartbeatAck({ active_web_blocks: false });
    harness.setTriggeredBlocks([]);

    vi.setSystemTime(new Date("2026-12-18T16:00:10Z"));
    await harness.bg.runHeartbeat(false);

    expect(harness.tabsQuery).not.toHaveBeenCalled();
    expect(harness.tabsUpdate).not.toHaveBeenCalled();
  });

  it("deduplicates concurrent onBeforeNavigate and tabs.onUpdated checks for the same tab and url", async () => {
    const harness = await setupBackgroundHarness();
    harness.setBlockedUrls({ "https://reddit.com/r/rust": ["Focus"] });

    harness.emitBeforeNavigate({
      tabId: 12,
      url: "https://reddit.com/r/rust",
      frameId: 0,
    });
    harness.emitTabUpdated(
      12,
      { url: "https://reddit.com/r/rust" },
      { id: 12, active: true, windowId: 1, url: "https://reddit.com/r/rust" },
    );

    await flushMicrotasks();

    const checkRequests = harness.sentRequests.filter((r) => r.type === "check_url");
    expect(checkRequests).toHaveLength(1);
    expect(harness.tabsUpdate).toHaveBeenCalledTimes(1);
    expect(harness.tabsUpdate).toHaveBeenCalledWith(12, {
      url: "chrome-extension://test-ext-id/blocked.html?url=https%3A%2F%2Freddit.com%2Fr%2Frust&blocks=Focus",
    });
  });

  it("returns to last safe url in one click via go_back message and sets committed=1 when committed", async () => {
    const harness = await setupBackgroundHarness();
    harness.setBlockedUrls({ "https://x.com/": ["Social"] });

    await harness.bg.checkAndEnforceTab(20, "https://docs.rs/");
    harness.emitCommitted({ tabId: 20, url: "https://x.com/", frameId: 0 });
    await harness.bg.checkAndEnforceTab(20, "https://x.com/");

    expect(harness.tabsUpdate).toHaveBeenCalledWith(20, {
      url: "chrome-extension://test-ext-id/blocked.html?url=https%3A%2F%2Fx.com%2F&blocks=Social&committed=1",
    });

    harness.tabsUpdate.mockClear();

    const res = await harness.sendRuntimeMessage(
      { type: "go_back", blockedUrl: "https://x.com/" },
      { tab: { id: 20 } },
    );
    expect(res).toEqual({ handled: true });
    expect(harness.tabsUpdate).toHaveBeenCalledTimes(1);
    expect(harness.tabsUpdate).toHaveBeenCalledWith(20, { url: "https://docs.rs/" });

    harness.emitTabRemoved(20);
    const afterClose = await harness.sendRuntimeMessage(
      { type: "go_back", blockedUrl: "https://x.com/" },
      { tab: { id: 20 } },
    );
    expect(afterClose).toEqual({ handled: false });
  });

  it("clears committedUrlByTab after redirecting so a subsequent pre-commit block omits committed=1", async () => {
    const harness = await setupBackgroundHarness();
    harness.setBlockedUrls({ "https://x.com/": ["Social"] });

    harness.emitCommitted({ tabId: 21, url: "https://x.com/", frameId: 0 });
    await harness.bg.checkAndEnforceTab(21, "https://x.com/");

    expect(harness.tabsUpdate).toHaveBeenCalledWith(21, {
      url: "chrome-extension://test-ext-id/blocked.html?url=https%3A%2F%2Fx.com%2F&blocks=Social&committed=1",
    });

    harness.tabsUpdate.mockClear();

    harness.emitBeforeNavigate({ tabId: 21, url: "https://x.com/", frameId: 0 });
    await flushMicrotasks();

    expect(harness.tabsUpdate).toHaveBeenCalledWith(21, {
      url: "chrome-extension://test-ext-id/blocked.html?url=https%3A%2F%2Fx.com%2F&blocks=Social",
    });
  });

  it("flushes previous url chunk when path changes on the same domain", async () => {
    const harness = await setupBackgroundHarness({
      initialActiveTab: {
        id: 5,
        url: "https://youtube.com/watch?v=1",
        active: true,
        windowId: 1,
      },
      initialWindowFocused: true,
    });

    const baseMs = Date.now();
    vi.setSystemTime(baseMs + 15_000);
    await harness.bg.handleActiveTabUrlUpdated(1, "https://youtube.com/shorts/abc");

    const usageReports = harness.sentRequests.filter((r) => r.type === "report_usage");
    expect(usageReports).toHaveLength(1);
    expect(usageReports[0]).toMatchObject({
      type: "report_usage",
      domain: "youtube.com",
      url: "https://youtube.com/watch?v=1",
      duration_secs: 15,
    });

    vi.setSystemTime(baseMs + 25_000);
    await harness.bg.flushUsage(Date.now(), false);

    const updatedReports = harness.sentRequests.filter((r) => r.type === "report_usage");
    expect(updatedReports).toHaveLength(2);
    expect(updatedReports[1]).toMatchObject({
      type: "report_usage",
      domain: "youtube.com",
      url: "https://youtube.com/shorts/abc",
      duration_secs: 10,
    });
  });

  it("preserves elapsed usage time when report_usage transiently fails on the same url", async () => {
    const harness = await setupBackgroundHarness({
      initialActiveTab: {
        id: 5,
        url: "https://youtube.com/shorts/abc",
        active: true,
        windowId: 1,
      },
      initialWindowFocused: true,
    });

    const baseMs = Date.now();
    harness.setFailNextReportUsage(true);
    vi.setSystemTime(baseMs + 12_000);
    await harness.bg.flushUsage(Date.now(), false);

    vi.setSystemTime(baseMs + 20_000);
    await harness.bg.flushUsage(Date.now(), false);

    const usageReports = harness.sentRequests.filter((r) => r.type === "report_usage");
    expect(usageReports).toHaveLength(2);
    expect(usageReports[0]).toMatchObject({
      domain: "youtube.com",
      url: "https://youtube.com/shorts/abc",
      duration_secs: 12,
    });
    expect(usageReports[1]).toMatchObject({
      domain: "youtube.com",
      url: "https://youtube.com/shorts/abc",
      duration_secs: 20,
    });
  });

  it("configures chrome.idle detection interval to 180 seconds on startup", async () => {
    const harness = await setupBackgroundHarness();
    expect(harness.idleSetDetectionInterval).toHaveBeenCalledTimes(1);
    expect(harness.idleSetDetectionInterval).toHaveBeenCalledWith(180);
  });

  it("flushes pending usage when entering idle and ignores subsequent flush ticks while idle", async () => {
    const harness = await setupBackgroundHarness({
      initialActiveTab: {
        id: 5,
        url: "https://youtube.com/watch?v=1",
        active: true,
        windowId: 1,
      },
      initialWindowFocused: true,
    });

    const baseMs = Date.now();
    vi.setSystemTime(baseMs + 25_000);
    harness.emitIdleStateChanged("idle");
    await flushMicrotasks();

    const afterIdle = harness.sentRequests.filter((r) => r.type === "report_usage");
    expect(afterIdle).toHaveLength(1);
    expect(afterIdle[0]).toMatchObject({
      type: "report_usage",
      domain: "youtube.com",
      url: "https://youtube.com/watch?v=1",
      duration_secs: 25,
    });

    harness.resetRecordedCalls();
    vi.setSystemTime(baseMs + 60_000);
    await harness.bg.flushUsage(Date.now(), false);
    vi.setSystemTime(baseMs + 100_000);
    await harness.bg.flushUsage(Date.now(), false);

    expect(harness.sentRequests.filter((r) => r.type === "report_usage")).toHaveLength(0);
  });

  it("pauses usage on locked and resets anchor on return to active without counting locked duration", async () => {
    const harness = await setupBackgroundHarness({
      initialActiveTab: {
        id: 5,
        url: "https://reddit.com/r/rust",
        active: true,
        windowId: 1,
      },
      initialWindowFocused: true,
    });

    const baseMs = Date.now();
    vi.setSystemTime(baseMs + 18_000);
    harness.emitIdleStateChanged("locked");
    await flushMicrotasks();

    const onLock = harness.sentRequests.filter((r) => r.type === "report_usage");
    expect(onLock).toHaveLength(1);
    expect(onLock[0]).toMatchObject({
      domain: "reddit.com",
      url: "https://reddit.com/r/rust",
      duration_secs: 18,
    });

    harness.resetRecordedCalls();
    // Stay locked for 5 minutes.
    vi.setSystemTime(baseMs + 318_000);
    await harness.bg.flushUsage(Date.now(), false);
    expect(harness.sentRequests.filter((r) => r.type === "report_usage")).toHaveLength(0);

    // Return to active and browse for 12 seconds.
    harness.emitIdleStateChanged("active");
    await flushMicrotasks();
    vi.setSystemTime(baseMs + 330_000);
    await harness.bg.flushUsage(Date.now(), false);

    const afterResume = harness.sentRequests.filter((r) => r.type === "report_usage");
    expect(afterResume).toHaveLength(1);
    expect(afterResume[0]).toMatchObject({
      domain: "reddit.com",
      url: "https://reddit.com/r/rust",
      duration_secs: 12,
    });
  });

  it("discards a suspend/wake jump greater than 120s and resumes cleanly on subsequent normal ticks", async () => {
    const harness = await setupBackgroundHarness({
      initialActiveTab: {
        id: 5,
        url: "https://news.ycombinator.com/",
        active: true,
        windowId: 1,
      },
      initialWindowFocused: true,
    });

    const baseMs = Date.now();
    // Simulate a 10-minute system suspend/wake jump.
    const jumpMs = baseMs + 600_000;
    vi.setSystemTime(jumpMs);
    await harness.bg.flushUsage(Date.now(), false);
    expect(harness.sentRequests.filter((r) => r.type === "report_usage")).toHaveLength(0);
    expect(harness.storage.get("usageTracking")).toMatchObject({
      activeDomain: "news.ycombinator.com",
      activeSinceMs: jumpMs,
      idleState: "active",
    });

    // Next normal 15-second tick should be reported cleanly.
    vi.setSystemTime(baseMs + 615_000);
    await harness.bg.flushUsage(Date.now(), false);

    const reports = harness.sentRequests.filter((r) => r.type === "report_usage");
    expect(reports).toHaveLength(1);
    expect(reports[0]).toMatchObject({
      domain: "news.ycombinator.com",
      url: "https://news.ycombinator.com/",
      duration_secs: 15,
    });
  });

  it("falls back to active when chrome.idle.queryState returns an invalid or undefined value", async () => {
    const harness = await setupBackgroundHarness({
      initialActiveTab: {
        id: 5,
        url: "https://docs.rs/",
        active: true,
        windowId: 1,
      },
      initialWindowFocused: true,
      initialIdleState: undefined,
    });

    expect(harness.storage.get("usageTracking")).toMatchObject({
      activeDomain: "docs.rs",
      idleState: "active",
    });

    const baseMs = Date.now();
    vi.setSystemTime(baseMs + 10_000);
    await harness.bg.flushUsage(Date.now(), false);

    const reports = harness.sentRequests.filter((r) => r.type === "report_usage");
    expect(reports).toHaveLength(1);
    expect(reports[0]).toMatchObject({
      domain: "docs.rs",
      url: "https://docs.rs/",
      duration_secs: 10,
    });
  });

  it("keeps draining allowance for an audible active tab across active -> idle transition", async () => {
    const harness = await setupBackgroundHarness({
      initialActiveTab: {
        id: 5,
        url: "https://youtube.com/watch?v=1",
        active: true,
        windowId: 1,
        audible: true,
      },
      initialWindowFocused: true,
    });
    harness.tabsGet.mockResolvedValue({
      id: 5,
      windowId: 1,
      active: true,
      url: "https://youtube.com/watch?v=1",
      audible: true,
    });

    const baseMs = Date.now();
    vi.setSystemTime(baseMs + 20_000);
    harness.emitIdleStateChanged("idle");
    await flushMicrotasks();

    // Should NOT flush or pause on transition to idle while audible.
    expect(harness.sentRequests.filter((r) => r.type === "report_usage")).toHaveLength(0);

    vi.setSystemTime(baseMs + 50_000);
    await harness.bg.flushUsage(Date.now(), false);

    const reports = harness.sentRequests.filter((r) => r.type === "report_usage");
    expect(reports).toHaveLength(1);
    expect(reports[0]).toMatchObject({
      domain: "youtube.com",
      url: "https://youtube.com/watch?v=1",
      duration_secs: 50,
    });
  });

  it("stops draining immediately when an audible active tab in idle becomes inaudible", async () => {
    const harness = await setupBackgroundHarness({
      initialActiveTab: {
        id: 5,
        url: "https://youtube.com/watch?v=1",
        active: true,
        windowId: 1,
        audible: true,
      },
      initialWindowFocused: true,
    });
    harness.tabsGet.mockResolvedValue({
      id: 5,
      windowId: 1,
      active: true,
      url: "https://youtube.com/watch?v=1",
      audible: true,
    });

    const baseMs = Date.now();
    vi.setSystemTime(baseMs + 10_000);
    harness.emitIdleStateChanged("idle");
    await flushMicrotasks();

    vi.setSystemTime(baseMs + 35_000);
    harness.emitTabUpdated(
      5,
      { audible: false },
      { id: 5, active: true, windowId: 1, url: "https://youtube.com/watch?v=1", audible: false },
    );
    await flushMicrotasks();

    const onPause = harness.sentRequests.filter((r) => r.type === "report_usage");
    expect(onPause).toHaveLength(1);
    expect(onPause[0]).toMatchObject({
      domain: "youtube.com",
      url: "https://youtube.com/watch?v=1",
      duration_secs: 35,
    });

    harness.resetRecordedCalls();
    vi.setSystemTime(baseMs + 70_000);
    await harness.bg.flushUsage(Date.now(), false);
    expect(harness.sentRequests.filter((r) => r.type === "report_usage")).toHaveLength(0);
  });

  it("stops draining immediately when an audible active tab in idle transitions to locked", async () => {
    const harness = await setupBackgroundHarness({
      initialActiveTab: {
        id: 5,
        url: "https://youtube.com/watch?v=1",
        active: true,
        windowId: 1,
        audible: true,
      },
      initialWindowFocused: true,
    });
    harness.tabsGet.mockResolvedValue({
      id: 5,
      windowId: 1,
      active: true,
      url: "https://youtube.com/watch?v=1",
      audible: true,
    });

    const baseMs = Date.now();
    vi.setSystemTime(baseMs + 10_000);
    harness.emitIdleStateChanged("idle");
    await flushMicrotasks();

    vi.setSystemTime(baseMs + 42_000);
    harness.emitIdleStateChanged("locked");
    await flushMicrotasks();

    const onLock = harness.sentRequests.filter((r) => r.type === "report_usage");
    expect(onLock).toHaveLength(1);
    expect(onLock[0]).toMatchObject({
      domain: "youtube.com",
      url: "https://youtube.com/watch?v=1",
      duration_secs: 42,
    });

    harness.resetRecordedCalls();
    vi.setSystemTime(baseMs + 90_000);
    await harness.bg.flushUsage(Date.now(), false);
    expect(harness.sentRequests.filter((r) => r.type === "report_usage")).toHaveLength(0);
  });

  it("batches unfocused/inactive tabs into report_background_usage when background_allowance_tracking is enabled", async () => {
    const harness = await setupBackgroundHarness({
      initialActiveTab: {
        id: 1,
        url: "https://youtube.com/watch?v=fg",
        active: true,
        windowId: 1,
        audible: false,
      },
      initialWindowFocused: false,
    });
    harness.setHeartbeatAck({ background_allowance_tracking: true });
    harness.tabsQuery.mockResolvedValue([
      { id: 1, windowId: 1, active: true, url: "https://youtube.com/watch?v=fg" },
      { id: 2, windowId: 1, active: false, url: "https://reddit.com/r/rust" },
      { id: 3, windowId: 1, active: false, url: "https://reddit.com/r/rust" }, // duplicate url
      { id: 4, windowId: 2, active: true, url: "chrome://settings" }, // non-checkable
    ]);

    const baseMs = Date.now();
    await harness.bg.runHeartbeat(false);
    harness.resetRecordedCalls();

    vi.setSystemTime(baseMs + 15_000);
    await harness.bg.runHeartbeat(false);

    expect(harness.sentRequests.filter((r) => r.type === "report_usage")).toHaveLength(0);
    const bgReports = harness.sentRequests.filter((r) => r.type === "report_background_usage");
    expect(bgReports).toHaveLength(1);
    expect(bgReports[0]).toMatchObject({
      type: "report_background_usage",
      duration_secs: 15,
      targets: [
        { domain: "youtube.com", url: "https://youtube.com/watch?v=fg" },
        { domain: "reddit.com", url: "https://reddit.com/r/rust" },
      ],
    });
    expect("foreground_target" in bgReports[0]!).toBe(false);
  });

  it("does not double-count the actively tracked foreground tab and forwards foreground_target", async () => {
    const harness = await setupBackgroundHarness({
      initialActiveTab: {
        id: 1,
        url: "https://youtube.com/watch?v=fg",
        active: true,
        windowId: 1,
      },
      initialWindowFocused: true,
    });
    harness.setHeartbeatAck({ background_allowance_tracking: true });
    harness.tabsQuery.mockResolvedValue([
      { id: 1, windowId: 1, active: true, url: "https://youtube.com/watch?v=fg" },
      { id: 2, windowId: 1, active: false, url: "https://reddit.com/" },
    ]);

    const baseMs = Date.now();
    await harness.bg.runHeartbeat(false);
    harness.resetRecordedCalls();

    vi.setSystemTime(baseMs + 12_000);
    await harness.bg.runHeartbeat(false);

    const fgReports = harness.sentRequests.filter((r) => r.type === "report_usage");
    expect(fgReports).toHaveLength(1);
    expect(fgReports[0]).toMatchObject({
      domain: "youtube.com",
      url: "https://youtube.com/watch?v=fg",
      duration_secs: 12,
    });
    expect(fgReports[0]?.background).toBeUndefined();

    const bgReports = harness.sentRequests.filter((r) => r.type === "report_background_usage");
    expect(bgReports).toHaveLength(1);
    expect(bgReports[0]).toMatchObject({
      type: "report_background_usage",
      duration_secs: 12,
      targets: [{ domain: "reddit.com", url: "https://reddit.com/" }],
      foreground_target: { domain: "youtube.com", url: "https://youtube.com/watch?v=fg" },
    });
  });

  it("only counts audible background tabs while idle when background_allowance_tracking is enabled", async () => {
    const harness = await setupBackgroundHarness({
      initialActiveTab: {
        id: 1,
        url: "https://docs.rs/",
        active: true,
        windowId: 1,
        audible: false,
      },
      initialWindowFocused: true,
    });
    harness.setHeartbeatAck({ background_allowance_tracking: true });
    harness.tabsGet.mockResolvedValue({
      id: 1,
      windowId: 1,
      active: true,
      url: "https://docs.rs/",
      audible: false,
    });
    harness.tabsQuery.mockResolvedValue([
      { id: 2, windowId: 1, active: false, url: "https://youtube.com/watch?v=music", audible: true },
      { id: 3, windowId: 1, active: false, url: "https://reddit.com/", audible: false },
    ]);

    const baseMs = Date.now();
    await harness.bg.runHeartbeat(false);
    harness.emitIdleStateChanged("idle");
    await flushMicrotasks();
    harness.resetRecordedCalls();

    vi.setSystemTime(baseMs + 20_000);
    await harness.bg.flushBackgroundUsage(Date.now(), false);

    const bgReports = harness.sentRequests.filter((r) => r.type === "report_background_usage");
    expect(bgReports).toHaveLength(1);
    expect(bgReports[0]).toMatchObject({
      type: "report_background_usage",
      duration_secs: 20,
      targets: [{ domain: "youtube.com", url: "https://youtube.com/watch?v=music" }],
    });
  });

  it("pauses background tab tracking completely while locked", async () => {
    const harness = await setupBackgroundHarness({
      initialActiveTab: {
        id: 1,
        url: "https://docs.rs/",
        active: true,
        windowId: 1,
      },
      initialWindowFocused: true,
    });
    harness.setHeartbeatAck({ background_allowance_tracking: true });
    harness.tabsQuery.mockResolvedValue([
      { id: 2, windowId: 1, active: false, url: "https://youtube.com/watch?v=1", audible: true },
    ]);

    const baseMs = Date.now();
    await harness.bg.runHeartbeat(false);
    harness.emitIdleStateChanged("locked");
    await flushMicrotasks();
    harness.resetRecordedCalls();

    vi.setSystemTime(baseMs + 30_000);
    await harness.bg.flushBackgroundUsage(Date.now(), false);

    expect(harness.sentRequests.filter((r) => r.type === "report_background_usage")).toHaveLength(0);
    expect(harness.tabsQuery).not.toHaveBeenCalled();
  });

  it("does not report unfocused/inactive tabs when background_allowance_tracking is false", async () => {
    const harness = await setupBackgroundHarness({
      initialActiveTab: {
        id: 1,
        url: "https://youtube.com/",
        active: true,
        windowId: 1,
      },
      initialWindowFocused: false,
    });
    harness.setHeartbeatAck({ background_allowance_tracking: false });
    harness.tabsQuery.mockResolvedValue([
      { id: 1, windowId: 1, active: true, url: "https://youtube.com/" },
      { id: 2, windowId: 1, active: false, url: "https://reddit.com/" },
    ]);

    const baseMs = Date.now();
    vi.setSystemTime(baseMs + 20_000);
    await harness.bg.runHeartbeat(false);

    expect(harness.sentRequests.filter((r) => r.type === "report_background_usage")).toHaveLength(0);
    expect(harness.tabsQuery).not.toHaveBeenCalled();
  });

  it("flushes pending background usage before clearing backgroundSinceMs on transition to locked", async () => {
    const harness = await setupBackgroundHarness({
      initialActiveTab: {
        id: 1,
        url: "https://docs.rs/",
        active: true,
        windowId: 1,
      },
      initialWindowFocused: true,
    });
    harness.setHeartbeatAck({ background_allowance_tracking: true });
    harness.tabsQuery.mockResolvedValue([
      { id: 1, windowId: 1, active: true, url: "https://docs.rs/" },
      { id: 2, windowId: 1, active: false, url: "https://reddit.com/r/rust", audible: false },
    ]);

    const baseMs = Date.now();
    await harness.bg.runHeartbeat(false);
    harness.resetRecordedCalls();

    vi.setSystemTime(baseMs + 18_000);
    await harness.bg.handleIdleStateChanged("locked", baseMs + 18_000);

    const fgReports = harness.sentRequests.filter((r) => r.type === "report_usage");
    expect(fgReports).toHaveLength(1);
    expect(fgReports[0]).toMatchObject({
      domain: "docs.rs",
      url: "https://docs.rs/",
      duration_secs: 18,
    });

    const bgReports = harness.sentRequests.filter((r) => r.type === "report_background_usage");
    expect(bgReports).toHaveLength(1);
    expect(bgReports[0]).toMatchObject({
      type: "report_background_usage",
      duration_secs: 18,
      targets: [{ domain: "reddit.com", url: "https://reddit.com/r/rust" }],
      foreground_target: { domain: "docs.rs", url: "https://docs.rs/" },
    });

    expect(harness.storage.get("usageTracking")).toMatchObject({
      idleState: "locked",
      backgroundSinceMs: null,
    });
  });

  it("flushes pre-idle background usage for non-audible background tabs on transition to idle", async () => {
    const harness = await setupBackgroundHarness({
      initialActiveTab: {
        id: 1,
        url: "https://docs.rs/",
        active: true,
        windowId: 1,
        audible: false,
      },
      initialWindowFocused: true,
    });
    harness.setHeartbeatAck({ background_allowance_tracking: true });
    harness.tabsGet.mockResolvedValue({
      id: 1,
      windowId: 1,
      active: true,
      url: "https://docs.rs/",
      audible: false,
    });
    harness.tabsQuery.mockResolvedValue([
      { id: 1, windowId: 1, active: true, url: "https://docs.rs/", audible: false },
      { id: 2, windowId: 1, active: false, url: "https://reddit.com/", audible: false },
      { id: 3, windowId: 1, active: false, url: "https://youtube.com/watch?v=music", audible: true },
    ]);

    const baseMs = Date.now();
    await harness.bg.runHeartbeat(false);
    harness.resetRecordedCalls();

    vi.setSystemTime(baseMs + 22_000);
    await harness.bg.handleIdleStateChanged("idle", baseMs + 22_000);

    const bgReports = harness.sentRequests.filter((r) => r.type === "report_background_usage");
    expect(bgReports).toHaveLength(1);
    expect(bgReports[0]).toMatchObject({
      type: "report_background_usage",
      duration_secs: 22,
      targets: [
        { domain: "reddit.com", url: "https://reddit.com/" },
        { domain: "youtube.com", url: "https://youtube.com/watch?v=music" },
      ],
      foreground_target: { domain: "docs.rs", url: "https://docs.rs/" },
    });

    // After switching to idle, subsequent background flush only includes audible tabs.
    harness.resetRecordedCalls();
    vi.setSystemTime(baseMs + 37_000);
    await harness.bg.flushBackgroundUsage(baseMs + 37_000, false);

    const idleBgReports = harness.sentRequests.filter((r) => r.type === "report_background_usage");
    expect(idleBgReports).toHaveLength(1);
    expect(idleBgReports[0]).toMatchObject({
      type: "report_background_usage",
      duration_secs: 15,
      targets: [{ domain: "youtube.com", url: "https://youtube.com/watch?v=music" }],
    });
  });

  it("flushes pending usage when closing an active audible tab during idle", async () => {
    const harness = await setupBackgroundHarness({
      initialActiveTab: {
        id: 5,
        url: "https://youtube.com/watch?v=1",
        active: true,
        windowId: 1,
        audible: true,
      },
      initialWindowFocused: true,
    });
    harness.tabsGet.mockResolvedValue({
      id: 5,
      windowId: 1,
      active: true,
      url: "https://youtube.com/watch?v=1",
      audible: true,
    });

    const baseMs = Date.now();
    vi.setSystemTime(baseMs + 10_000);
    harness.emitIdleStateChanged("idle");
    await flushMicrotasks();

    vi.setSystemTime(baseMs + 35_000);
    harness.emitTabRemoved(5);
    await flushMicrotasks();

    const reports = harness.sentRequests.filter((r) => r.type === "report_usage");
    expect(reports).toHaveLength(1);
    expect(reports[0]).toMatchObject({
      domain: "youtube.com",
      url: "https://youtube.com/watch?v=1",
      duration_secs: 35,
    });
    expect(harness.storage.get("usageTracking")).toMatchObject({
      activeTabId: null,
      activeTabAudible: false,
      activeDomain: null,
      activeSinceMs: null,
    });
  });
});

describe("allowance badge and state refresh", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-12-20T11:00:00Z"));
  });

  afterEach(() => {
    vi.clearAllTimers();
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it("formats allowance badge text for all boundary values", async () => {
    const harness = await setupBackgroundHarness();
    const { formatAllowanceBadge } = harness.bg;

    expect(formatAllowanceBadge(0)).toBe("");
    expect(formatAllowanceBadge(-5)).toBe("");
    expect(formatAllowanceBadge(1)).toBe("<1m");
    expect(formatAllowanceBadge(59)).toBe("<1m");
    expect(formatAllowanceBadge(60)).toBe("1m");
    expect(formatAllowanceBadge(720)).toBe("12m");
    expect(formatAllowanceBadge(5999)).toBe("99m");
    expect(formatAllowanceBadge(6000)).toBe("1h");
    expect(formatAllowanceBadge(7200)).toBe("2h");
  });

  it("shows yellow badge with dark text on allowance-limited active tab and updates after report_usage", async () => {
    const harness = await setupBackgroundHarness({
      initialActiveTab: {
        id: 5,
        url: "https://youtube.com/watch?v=1",
        active: true,
        windowId: 1,
      },
      initialWindowFocused: true,
    });
    harness.setUrlAllowanceRemaining("https://youtube.com/watch?v=1", 720);

    await harness.bg.checkAndEnforceTab(5, "https://youtube.com/watch?v=1");
    expect(harness.setBadgeText).toHaveBeenLastCalledWith({ text: "12m" });
    expect(harness.setBadgeBackgroundColor).toHaveBeenLastCalledWith({ color: "#eab308" });
    expect(harness.setBadgeTextColor).toHaveBeenLastCalledWith({ color: "#111827" });

    harness.setNextUsageAllowanceRemaining(45);
    vi.setSystemTime(Date.now() + 15_000);
    await harness.bg.flushUsage(Date.now(), false);

    expect(harness.setBadgeText).toHaveBeenLastCalledWith({ text: "<1m" });
    expect(harness.setBadgeBackgroundColor).toHaveBeenLastCalledWith({ color: "#eab308" });
    expect(harness.setBadgeTextColor).toHaveBeenLastCalledWith({ color: "#111827" });
  });

  it("clears badge on non-limited, internal, blocked, unfocused, and removed tabs and restores on tab switch", async () => {
    const harness = await setupBackgroundHarness({
      initialActiveTab: {
        id: 5,
        url: "https://youtube.com/watch?v=1",
        active: true,
        windowId: 1,
      },
      initialWindowFocused: true,
    });
    harness.setUrlAllowanceRemaining("https://youtube.com/watch?v=1", 900);
    harness.setUrlAllowanceRemaining("https://docs.rs/", null);

    await harness.bg.checkAndEnforceTab(5, "https://youtube.com/watch?v=1");
    expect(harness.setBadgeText).toHaveBeenLastCalledWith({ text: "15m" });

    // Switching to an internal URL clears the badge immediately.
    harness.tabsGet.mockResolvedValueOnce({
      id: 6,
      windowId: 1,
      active: true,
      url: "chrome://settings",
    });
    harness.windowsGet.mockResolvedValueOnce({ id: 1, focused: true });
    await harness.bg.handleTabActivated(6, 1);
    expect(harness.setBadgeText).toHaveBeenLastCalledWith({ text: "" });
    expect(harness.setBadgeTextColor).toHaveBeenLastCalledWith({ color: "#ffffff" });

    // Switching back to cached tab 5 restores its badge even before check_url returns.
    harness.tabsGet.mockResolvedValueOnce({
      id: 5,
      windowId: 1,
      active: true,
      url: "https://youtube.com/watch?v=1",
    });
    harness.windowsGet.mockResolvedValueOnce({ id: 1, focused: true });
    await harness.bg.handleTabActivated(5, 1);
    expect(harness.setBadgeText).toHaveBeenLastCalledWith({ text: "15m" });
    expect(harness.setBadgeBackgroundColor).toHaveBeenLastCalledWith({ color: "#eab308" });

    // Losing window focus clears the badge.
    await harness.bg.handleWindowFocusChanged(-1);
    expect(harness.setBadgeText).toHaveBeenLastCalledWith({ text: "" });

    // Regaining focus restores tab 5 badge.
    harness.tabsQuery.mockResolvedValueOnce([
      { id: 5, windowId: 1, active: true, url: "https://youtube.com/watch?v=1" },
    ]);
    await harness.bg.handleWindowFocusChanged(1);
    expect(harness.setBadgeText).toHaveBeenLastCalledWith({ text: "15m" });

    // Non-limited URL clears badge.
    await harness.bg.checkAndEnforceTab(5, "https://docs.rs/");
    expect(harness.setBadgeText).toHaveBeenLastCalledWith({ text: "" });

    // Blocked URL clears badge.
    harness.setUrlAllowanceRemaining("https://youtube.com/watch?v=2", 60);
    await harness.bg.checkAndEnforceTab(5, "https://youtube.com/watch?v=2");
    expect(harness.setBadgeText).toHaveBeenLastCalledWith({ text: "1m" });
    harness.setBlockedUrls({ "https://youtube.com/watch?v=2": ["Daily Limit"] });
    await harness.bg.checkAndEnforceTab(5, "https://youtube.com/watch?v=2");
    expect(harness.setBadgeText).toHaveBeenLastCalledWith({ text: "" });

    // Closing the active tab clears the badge.
    harness.setUrlAllowanceRemaining("https://youtube.com/watch?v=3", 300);
    await harness.bg.checkAndEnforceTab(5, "https://youtube.com/watch?v=3");
    expect(harness.setBadgeText).toHaveBeenLastCalledWith({ text: "5m" });
    harness.emitTabRemoved(5);
    await flushMicrotasks();
    expect(harness.setBadgeText).toHaveBeenLastCalledWith({ text: "" });
  });

  it("runHeartbeat(true) fetches and persists allowances and tolerates get_allowances errors", async () => {
    const harness = await setupBackgroundHarness();
    const expected: AllowanceStatus[] = [
      {
        block_id: "blk-1",
        block_name: "YouTube",
        date: "2026-12-20",
        daily_limit_secs: 1800,
        used_secs: 300,
        remaining_secs: 1500,
        exhausted: false,
      },
    ];
    harness.setAllowances(expected);

    const state = await harness.bg.runHeartbeat(true);
    expect(state.connected).toBe(true);
    expect(state.allowances).toEqual(expected);
    expect(harness.storage.get("allowances")).toEqual(expected);

    harness.setFailGetAllowances(true);
    const afterFailure = await harness.bg.runHeartbeat(true);
    expect(afterFailure.connected).toBe(true);
    expect(afterFailure.allowances).toEqual(expected);
  });

  it("get_state refreshes allowances when connected and falls back to cached on error", async () => {
    const harness = await setupBackgroundHarness();
    const initial: AllowanceStatus[] = [
      {
        block_id: "blk-1",
        block_name: "Reddit",
        date: "2026-12-20",
        daily_limit_secs: 900,
        used_secs: 100,
        remaining_secs: 800,
        exhausted: false,
      },
    ];
    harness.setAllowances(initial);

    const first = (await harness.sendRuntimeMessage(
      { type: "get_state" },
      {},
    )) as PopupResponse;
    expect(first.ok).toBe(true);
    expect(first.state.allowances).toEqual(initial);

    harness.setFailGetAllowances(true);
    const fallback = (await harness.sendRuntimeMessage(
      { type: "get_state" },
      {},
    )) as PopupResponse;
    expect(fallback.ok).toBe(true);
    expect(fallback.state.allowances).toEqual(initial);
  });
});
