import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { NativePort } from "../src/native.js";

type NativeRequestPayload =
  | { id: number; type: "heartbeat" }
  | { id: number; type: "status" }
  | { id: number; type: "check_url"; url: string }
  | { id: number; type: "report_usage"; domain: string; duration_secs: number };

interface TestHarness {
  bg: typeof import("../src/background.js");
  tabsGet: ReturnType<typeof vi.fn>;
  tabsQuery: ReturnType<typeof vi.fn>;
  tabsUpdate: ReturnType<typeof vi.fn>;
  windowsGet: ReturnType<typeof vi.fn>;
  windowsGetLastFocused: ReturnType<typeof vi.fn>;
  sentRequests: NativeRequestPayload[];
  setBlockedUrls: (urls: Record<string, string[]>) => void;
  setHeartbeatAck: (ack: Partial<{ active_web_blocks: boolean; next_heartbeat_secs: number }>) => void;
  setTriggeredBlocks: (blocks: string[]) => void;
  resetRecordedCalls: () => void;
}

async function flushMicrotasks(): Promise<void> {
  for (let i = 0; i < 10; i += 1) {
    await Promise.resolve();
  }
}

async function setupBackgroundHarness(options?: {
  initialActiveTab?: { id: number; url?: string; active: boolean; windowId: number };
  initialWindowFocused?: boolean;
}): Promise<TestHarness> {
  vi.resetModules();

  const storage = new Map<string, unknown>();
  const sentRequests: NativeRequestPayload[] = [];
  let blockedUrls: Record<string, string[]> = {};
  let heartbeatAck = { active_web_blocks: false, next_heartbeat_secs: 5 };
  let triggeredBlocks: string[] = [];

  const tabsGet = vi.fn();
  const tabsQuery = vi.fn(async () => []);
  const tabsUpdate = vi.fn(async () => ({}));
  const windowsGet = vi.fn(async (windowId: number) => ({ id: windowId, focused: true }));
  const windowsGetLastFocused = vi.fn(async () => ({
    id: 1,
    focused: options?.initialWindowFocused ?? true,
    tabs: options?.initialActiveTab ? [options.initialActiveTab] : [],
  }));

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
            };
          } else if (req.type === "status") {
            response = {
              id: req.id,
              type: "status",
              daemon_version: "0.1.0",
              active_block_count: 1,
              locked_block_count: 0,
            };
          } else if (req.type === "report_usage") {
            response = {
              id: req.id,
              type: "usage_ack",
              recorded_secs: req.duration_secs,
              triggered_blocks: triggeredBlocks,
            };
          } else if (req.type === "check_url") {
            const matchedNames = blockedUrls[req.url] ?? [];
            response = {
              id: req.id,
              type: "url_check",
              url: req.url,
              blocked: matchedNames.length > 0,
              matched_blocks: matchedNames.map((_, idx) => `blk-${idx + 1}`),
              matched_block_names: matchedNames,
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

  const mockChrome = {
    runtime: {
      getURL: (path: string) => `chrome-extension://test-ext-id/${path}`,
      getManifest: () => ({ version: "0.1.0" }),
      connectNative: vi.fn(() => createMockPort()),
      onInstalled: noopListener,
      onStartup: noopListener,
      onMessage: noopListener,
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
      setBadgeText: vi.fn(async () => undefined),
      setBadgeBackgroundColor: vi.fn(async () => undefined),
      setBadgeTextColor: vi.fn(async () => undefined),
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
    tabs: {
      get: tabsGet,
      query: tabsQuery,
      update: tabsUpdate,
      onActivated: noopListener,
      onUpdated: noopListener,
    },
    webNavigation: {
      onBeforeNavigate: noopListener,
      onHistoryStateUpdated: noopListener,
    },
  };

  vi.stubGlobal("chrome", mockChrome);

  const bg = await import("../src/background.js");
  await vi.waitFor(() => {
    expect(sentRequests.some((r) => r.type === "status")).toBe(true);
  });
  await flushMicrotasks();

  const resetRecordedCalls = () => {
    sentRequests.length = 0;
    tabsGet.mockClear();
    tabsQuery.mockClear();
    tabsUpdate.mockClear();
    windowsGet.mockClear();
  };

  resetRecordedCalls();

  return {
    bg,
    tabsGet,
    tabsQuery,
    tabsUpdate,
    windowsGet,
    windowsGetLastFocused,
    sentRequests,
    setBlockedUrls: (urls) => {
      blockedUrls = urls;
    },
    setHeartbeatAck: (ack) => {
      heartbeatAck = { ...heartbeatAck, ...ack };
    },
    setTriggeredBlocks: (blocks) => {
      triggeredBlocks = blocks;
    },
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

    expect(harness.sentRequests.some((r) => r.type === "report_usage" && r.domain === "youtube.com")).toBe(true);
    expect(harness.tabsQuery).toHaveBeenCalledTimes(1);
    expect(harness.tabsUpdate).toHaveBeenCalledTimes(1);
    expect(harness.tabsUpdate).toHaveBeenCalledWith(5, {
      url: "chrome-extension://test-ext-id/blocked.html?url=https%3A%2F%2Fyoutube.com%2F&blocks=Allowance",
    });
  });

  it("runHeartbeat rechecks active tabs only once when both triggeredBlocks and active_web_blocks are truthy", async () => {
    const harness = await setupBackgroundHarness({
      initialActiveTab: { id: 5, url: "https://youtube.com/", active: true, windowId: 1 },
      initialWindowFocused: true,
    });
    harness.setBlockedUrls({ "https://youtube.com/": ["Allowance"] });
    harness.setHeartbeatAck({ active_web_blocks: true });
    harness.setTriggeredBlocks(["blk-allow-1"]);
    harness.tabsQuery.mockResolvedValue([
      { id: 5, windowId: 1, active: true, url: "https://youtube.com/" },
    ]);

    vi.setSystemTime(new Date("2026-12-18T16:00:10Z"));
    await harness.bg.runHeartbeat(false);

    expect(harness.tabsQuery).toHaveBeenCalledTimes(1);
    expect(harness.tabsUpdate).toHaveBeenCalledTimes(1);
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
});
