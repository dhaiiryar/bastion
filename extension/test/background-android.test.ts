import { afterEach, describe, expect, it, vi } from "vitest";
import type { LoopbackBridgeClient } from "../src/loopback.js";

function makeChromeMock(privateAllowed = false) {
  const storage = new Map<string, unknown>();
  const tabsUpdate = vi.fn(async () => ({}));
  const setBadgeText = vi.fn(async () => undefined);
  const setBadgeBackgroundColor = vi.fn(async () => undefined);

  const mock = {
    runtime: {
      getURL: (path: string) => `moz-extension://11111111-1111-1111-1111-111111111111/${path}`,
      getManifest: () => ({ version: "0.1.0" }),
      onInstalled: { addListener: vi.fn() },
      onStartup: { addListener: vi.fn() },
      onMessage: { addListener: vi.fn() },
    },
    storage: {
      local: {
        get: vi.fn(async (keys: string | string[]) => {
          const list = Array.isArray(keys) ? keys : [keys];
          const out: Record<string, unknown> = {};
          for (const key of list) {
            if (storage.has(key)) {
              out[key] = storage.get(key);
            }
          }
          return out;
        }),
        set: vi.fn(async (values: Record<string, unknown>) => {
          for (const [k, v] of Object.entries(values)) {
            storage.set(k, v);
          }
        }),
        remove: vi.fn(async (keys: string | string[]) => {
          const list = Array.isArray(keys) ? keys : [keys];
          for (const key of list) {
            storage.delete(key);
          }
        }),
      },
    },
    alarms: {
      create: vi.fn(async () => undefined),
      onAlarm: { addListener: vi.fn() },
    },
    webNavigation: {
      onBeforeNavigate: { addListener: vi.fn() },
      onCommitted: { addListener: vi.fn() },
      onHistoryStateUpdated: { addListener: vi.fn() },
    },
    tabs: {
      get: vi.fn(async (id: number) => ({ id, url: "https://example.com" })),
      query: vi.fn(async () => []),
      update: tabsUpdate,
      onActivated: { addListener: vi.fn() },
      onUpdated: { addListener: vi.fn() },
      onRemoved: { addListener: vi.fn() },
    },
    action: {
      setBadgeText,
      setBadgeBackgroundColor,
    },
    extension: {
      isAllowedIncognitoAccess: vi.fn((cb: (allowed: boolean) => void) => cb(privateAllowed)),
    },
  };

  return { mock, storage, tabsUpdate, setBadgeText, setBadgeBackgroundColor };
}

describe("firefox-android background enforcement", () => {
  afterEach(async () => {
    await new Promise((resolve) => setTimeout(resolve, 0));
    vi.useRealTimers();
    vi.unstubAllGlobals();
    vi.resetModules();
  });

  it("blocks matching URL paths by redirecting to shared blocked.html and allows non-matching paths", async () => {
    const { mock, storage, tabsUpdate } = makeChromeMock(true);
    storage.set("bridgePort", 47831);
    storage.set("bridgeToken", "paired-token");
    vi.stubGlobal("chrome", mock);

    const bg = await import("../src/background-android.js");
    const fakeClient = {
      checkUrl: vi.fn(async (url: string) => ({
        id: 1,
        type: "url_check" as const,
        url,
        blocked: url.includes("/shorts"),
        matched_blocks: url.includes("/shorts") ? ["blk-shorts"] : [],
        matched_block_names: url.includes("/shorts") ? ["No Shorts"] : [],
      })),
      sendHeartbeat: vi.fn(),
      getStatus: vi.fn(),
      pair: vi.fn(),
      reportUsage: vi.fn(),
    } as unknown as LoopbackBridgeClient;

    bg.setBridgeClientForTest(fakeClient);

    await bg.checkAndEnforceTab(10, "https://youtube.com/watch?v=safe");
    expect(tabsUpdate).not.toHaveBeenCalled();

    await bg.checkAndEnforceTab(10, "https://youtube.com/shorts/abc123");
    expect(tabsUpdate).toHaveBeenCalledTimes(1);
    const updateArg = (tabsUpdate.mock.calls[0] as unknown as [number, { url: string }])[1];
    expect(updateArg.url).toContain("blocked.html");
    expect(updateArg.url).toContain("No+Shorts");
  });

  it("pairs, stores credentials, records private browsing state, and unpairs cleanly", async () => {
    const { mock, storage } = makeChromeMock(false);
    vi.stubGlobal("chrome", mock);

    const bg = await import("../src/background-android.js");
    const fakeClient = {
      pair: vi.fn(async () => ({
        ok: true,
        paired_origin: "moz-extension://11111111-1111-1111-1111-111111111111",
        bridge_version: "1",
        active_web_blocks: true,
        active_block_count: 2,
        locked_block_count: 1,
        server_time: "2026-12-30T00:00:00Z",
        next_heartbeat_secs: 60,
      })),
      sendHeartbeat: vi.fn(async () => ({
        id: 1,
        type: "heartbeat_ack" as const,
        server_time: "2026-12-30T00:00:00Z",
        active_web_blocks: true,
        next_heartbeat_secs: 60,
        vpn_running: true,
        accessibility_active: false,
      })),
      getStatus: vi.fn(async () => ({
        id: 2,
        type: "status" as const,
        daemon_version: "0.1.0-mvp",
        active_block_count: 2,
        locked_block_count: 1,
        vpn_running: true,
        accessibility_active: false,
        allowances: [],
      })),
      checkUrl: vi.fn(),
      reportUsage: vi.fn(),
    } as unknown as LoopbackBridgeClient;

    bg.setBridgeClientForTest(fakeClient);

    const pairRes = await bg.handlePairBridge(47831, "tok-abc");
    expect(pairRes.ok).toBe(true);
    expect(pairRes.state.connected).toBe(true);
    expect(pairRes.state.paired).toBe(true);
    expect(pairRes.state.privateBrowsingAllowed).toBe(false);
    expect(pairRes.state.vpnRunning).toBe(true);
    expect(storage.get("bridgeToken")).toBe("tok-abc");

    const unpairRes = await bg.handleUnpairBridge();
    expect(unpairRes.ok).toBe(true);
    expect(unpairRes.state.paired).toBe(false);
    expect(unpairRes.state.connected).toBe(false);
    expect(unpairRes.state.vpnRunning).toBeNull();
    expect(unpairRes.state.accessibilityActive).toBeNull();
    expect(unpairRes.state.daemonVersion).toBeNull();
    expect(unpairRes.state.lastHeartbeatAt).toBeNull();
    expect(storage.has("bridgeToken")).toBe(false);
    expect(storage.has("androidUsageTracking")).toBe(false);
  });

  it("discards in-flight heartbeat writes after unpairing finishes", async () => {
    const { mock, storage } = makeChromeMock(true);
    storage.set("bridgePort", 47831);
    storage.set("bridgeToken", "tok-race");
    vi.stubGlobal("chrome", mock);

    let resolveHeartbeat!: (value: unknown) => void;
    let markStarted!: () => void;
    const started = new Promise<void>((resolve) => {
      markStarted = resolve;
    });
    const bg = await import("../src/background-android.js");
    bg.setBridgeClientForTest({
      sendHeartbeat: vi.fn(
        () =>
          new Promise((resolve) => {
            resolveHeartbeat = resolve;
            markStarted();
          }),
      ),
      getStatus: vi.fn(),
      checkUrl: vi.fn(),
      reportUsage: vi.fn(),
    } as unknown as LoopbackBridgeClient);

    const pendingHb = bg.runHeartbeat(false);
    await started;
    await bg.handleUnpairBridge();
    resolveHeartbeat({
      id: 1,
      type: "heartbeat_ack",
      server_time: "2026-12-30T00:00:00Z",
      active_web_blocks: true,
      next_heartbeat_secs: 60,
      vpn_running: true,
      accessibility_active: false,
    });
    const afterHb = await pendingHb;
    expect(afterHb.connected).toBe(false);
    expect(afterHb.paired).toBe(false);
  });

  it("sets authFailed on 401 and originRejected on 403 without crashing", async () => {
    const { mock, storage } = makeChromeMock(true);
    storage.set("bridgePort", 47831);
    storage.set("bridgeToken", "bad-tok");
    vi.stubGlobal("chrome", mock);

    const bg = await import("../src/background-android.js");
    const { LoopbackBridgeError } = await import("../src/loopback.js");
    bg.setBridgeClientForTest({
      sendHeartbeat: vi.fn(async () => {
        throw new LoopbackBridgeError("unauthorized", "Token rejected", 401);
      }),
      checkUrl: vi.fn(async () => {
        throw new LoopbackBridgeError("origin_mismatch", "Wrong origin", 403);
      }),
    } as unknown as LoopbackBridgeClient);

    const stateAfter401 = await bg.runHeartbeat(false);
    expect(stateAfter401.connected).toBe(false);
    expect(stateAfter401.authFailed).toBe(true);
    expect(stateAfter401.originRejected).toBe(false);

    await bg.checkAndEnforceTab(1, "https://example.com");
    const stateAfter403 = await bg.loadState();
    expect(stateAfter403.originRejected).toBe(true);
    expect(stateAfter403.authFailed).toBe(false);
  });

  it("reports elapsed active tab usage to loopback bridge", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-12-30T00:00:00Z"));
    const { mock, storage } = makeChromeMock(true);
    storage.set("bridgePort", 47831);
    storage.set("bridgeToken", "tok");
    vi.stubGlobal("chrome", mock);

    const reportUsage = vi.fn(async () => ({
      id: 1,
      type: "usage_ack" as const,
      recorded_secs: 10,
      triggered_blocks: [],
    }));
    const bg = await import("../src/background-android.js");
    bg.setBridgeClientForTest({
      reportUsage,
      sendHeartbeat: vi.fn(),
      checkUrl: vi.fn(),
    } as unknown as LoopbackBridgeClient);

    await bg.transitionActiveTab(7, "https://youtube.com/watch?v=1", Date.now());
    vi.advanceTimersByTime(10_000);
    await bg.flushUsage(Date.now(), false);
    vi.useRealTimers();

    expect(reportUsage).toHaveBeenCalledWith(
      "youtube.com",
      10,
      "https://youtube.com/watch?v=1",
    );
  });
});
