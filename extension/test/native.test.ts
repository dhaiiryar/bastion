import { afterEach, describe, expect, it, vi } from "vitest";
import { NativeHostClient, NativeHostError, type NativePort } from "../src/native.js";

class MockPort implements NativePort {
  readonly posted: unknown[] = [];
  disconnected = false;
  private messageListeners: Array<(msg: unknown) => void> = [];
  private disconnectListeners: Array<(port?: { error?: { message?: string } }) => void> = [];

  readonly onMessage = {
    addListener: (callback: (message: unknown) => void) => {
      this.messageListeners.push(callback);
    },
  };

  readonly onDisconnect = {
    addListener: (callback: (port?: { error?: { message?: string } }) => void) => {
      this.disconnectListeners.push(callback);
    },
  };

  postMessage(message: unknown): void {
    this.posted.push(message);
  }

  disconnect(): void {
    this.disconnected = true;
  }

  emitMessage(message: unknown): void {
    for (const listener of this.messageListeners) {
      listener(message);
    }
  }

  emitDisconnect(disconnectedPort?: { error?: { message?: string } }): void {
    this.disconnected = true;
    for (const listener of this.disconnectListeners) {
      listener(disconnectedPort);
    }
  }
}

describe("NativeHostClient", () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it("correlates request and response IDs even when responses arrive out of order", async () => {
    const port = new MockPort();
    const client = new NativeHostClient({ connectFn: () => port, timeoutMs: 1000 });

    const firstPromise = client.checkUrl("https://first.example");
    const secondPromise = client.checkUrl("https://second.example");

    expect(port.posted).toHaveLength(2);
    const firstReq = port.posted[0] as { id: number; type: string; url: string };
    const secondReq = port.posted[1] as { id: number; type: string; url: string };
    expect(firstReq.id).not.toBe(secondReq.id);

    port.emitMessage({
      id: secondReq.id,
      type: "url_check",
      url: "https://second.example",
      blocked: true,
      matched_blocks: ["blk-2"],
      matched_block_names: ["Focus"],
    });

    port.emitMessage({
      id: firstReq.id,
      type: "url_check",
      url: "https://first.example",
      blocked: false,
      matched_blocks: [],
      matched_block_names: [],
    });

    const [firstRes, secondRes] = await Promise.all([firstPromise, secondPromise]);
    expect(firstRes.url).toBe("https://first.example");
    expect(firstRes.blocked).toBe(false);
    expect(secondRes.url).toBe("https://second.example");
    expect(secondRes.blocked).toBe(true);
    expect(secondRes.matched_block_names).toEqual(["Focus"]);
  });

  it("rejects pending requests when the timeout elapses", async () => {
    vi.useFakeTimers();
    const port = new MockPort();
    const client = new NativeHostClient({ connectFn: () => port, timeoutMs: 250 });

    const pending = client.getStatus();
    const expectation = expect(pending).rejects.toThrow(/timed out/i);
    await vi.advanceTimersByTimeAsync(250);
    await expectation;
  });

  it("rejects pending requests on disconnect and reconnects on the next request", async () => {
    const ports: MockPort[] = [];
    const connectFn = vi.fn(() => {
      const port = new MockPort();
      ports.push(port);
      return port;
    });

    const client = new NativeHostClient({ connectFn, timeoutMs: 1000 });

    const pending = client.sendHeartbeat({
      browser: "chrome",
      extensionVersion: "0.1.0",
      profileId: "profile-1",
    });

    expect(connectFn).toHaveBeenCalledTimes(1);
    ports[0]?.emitDisconnect();
    await expect(pending).rejects.toThrow(/disconnected/i);

    const statusPromise = client.getStatus();
    expect(connectFn).toHaveBeenCalledTimes(2);
    const secondPort = ports[1];
    expect(secondPort).toBeDefined();
    const req = secondPort?.posted[0] as { id: number };

    secondPort?.emitMessage({
      id: req.id,
      type: "status",
      daemon_version: "0.1.0",
      active_block_count: 2,
      locked_block_count: 1,
    });

    const status = await statusPromise;
    expect(status.daemon_version).toBe("0.1.0");
    expect(status.active_block_count).toBe(2);
    expect(status.locked_block_count).toBe(1);
  });

  it("includes disconnect error details from Firefox port.error and Chrome runtime.lastError", async () => {
    const ffPort = new MockPort();
    const ffClient = new NativeHostClient({ connectFn: () => ffPort, timeoutMs: 1000 });
    const ffPending = ffClient.getStatus();
    ffPort.emitDisconnect({ error: { message: "No such native application com.bastion.nmh" } });
    await expect(ffPending).rejects.toThrow(
      "Native host disconnected: No such native application com.bastion.nmh",
    );

    vi.stubGlobal("chrome", {
      runtime: { lastError: { message: "Specified native messaging host not found." } },
    });
    const chromePort = new MockPort();
    const chromeClient = new NativeHostClient({ connectFn: () => chromePort, timeoutMs: 1000 });
    const chromePending = chromeClient.getStatus();
    chromePort.emitDisconnect();
    await expect(chromePending).rejects.toThrow(
      "Native host disconnected: Specified native messaging host not found.",
    );
  });

  it("rejects with NativeHostError when the host responds with an error payload", async () => {
    const port = new MockPort();
    const client = new NativeHostClient({ connectFn: () => port, timeoutMs: 1000 });

    const promise = client.checkUrl("https://bad.example");
    const req = port.posted[0] as { id: number };

    port.emitMessage({
      id: req.id,
      type: "error",
      code: "daemon_unavailable",
      message: "Bastion daemon is not running",
    });

    await expect(promise).rejects.toBeInstanceOf(NativeHostError);
    await expect(promise).rejects.toMatchObject({
      code: "daemon_unavailable",
      message: "Bastion daemon is not running",
    });
  });

  it("sends report_usage requests with optional url and resolves usage_ack responses", async () => {
    const port = new MockPort();
    const client = new NativeHostClient({ connectFn: () => port, timeoutMs: 1000 });

    const promise = client.reportUsage("youtube.com", 45);
    expect(port.posted).toHaveLength(1);
    const req = port.posted[0] as {
      id: number;
      type: string;
      domain: string;
      duration_secs: number;
      url?: string;
    };
    expect(req.type).toBe("report_usage");
    expect(req.domain).toBe("youtube.com");
    expect(req.duration_secs).toBe(45);
    expect("url" in req).toBe(false);

    port.emitMessage({
      id: req.id,
      type: "usage_ack",
      recorded_secs: 45,
      triggered_blocks: ["blk-allow-1"],
    });

    const ack = await promise;
    expect(ack).toEqual({
      id: req.id,
      type: "usage_ack",
      recorded_secs: 45,
      triggered_blocks: ["blk-allow-1"],
    });

    const promiseWithUrl = client.reportUsage(
      "youtube.com",
      30,
      "https://youtube.com/shorts/abc123",
    );
    expect(port.posted).toHaveLength(2);
    const reqWithUrl = port.posted[1] as {
      id: number;
      type: string;
      domain: string;
      duration_secs: number;
      url?: string;
    };
    expect(reqWithUrl.type).toBe("report_usage");
    expect(reqWithUrl.domain).toBe("youtube.com");
    expect(reqWithUrl.duration_secs).toBe(30);
    expect(reqWithUrl.url).toBe("https://youtube.com/shorts/abc123");

    port.emitMessage({
      id: reqWithUrl.id,
      type: "usage_ack",
      recorded_secs: 30,
      triggered_blocks: [],
    });

    const ackWithUrl = await promiseWithUrl;
    expect(ackWithUrl).toEqual({
      id: reqWithUrl.id,
      type: "usage_ack",
      recorded_secs: 30,
      triggered_blocks: [],
    });

    const promiseBackground = client.reportUsage(
      "youtube.com",
      20,
      "https://youtube.com/watch?v=bg",
      true,
    );
    expect(port.posted).toHaveLength(3);
    const reqBackground = port.posted[2] as {
      id: number;
      type: string;
      domain: string;
      duration_secs: number;
      url?: string;
      background?: boolean;
    };
    expect(reqBackground.background).toBe(true);
    port.emitMessage({
      id: reqBackground.id,
      type: "usage_ack",
      recorded_secs: 20,
      triggered_blocks: [],
    });
    await promiseBackground;

    const promiseNotBackground = client.reportUsage(
      "youtube.com",
      15,
      "https://youtube.com/watch?v=fg",
      false,
    );
    expect(port.posted).toHaveLength(4);
    const reqNotBackground = port.posted[3] as Record<string, unknown>;
    expect("background" in reqNotBackground).toBe(false);
    port.emitMessage({
      id: reqNotBackground["id"],
      type: "usage_ack",
      recorded_secs: 15,
      triggered_blocks: [],
    });
    await promiseNotBackground;
  });

  it("sends report_background_usage with and without foreground_target and resolves usage_ack", async () => {
    const port = new MockPort();
    const client = new NativeHostClient({ connectFn: () => port, timeoutMs: 1000 });

    const targets = [
      { domain: "reddit.com", url: "https://reddit.com/r/rust" },
      { domain: "x.com", url: "https://x.com/home" },
    ];
    const withoutFgPromise = client.reportBackgroundUsage(targets, 15);
    expect(port.posted).toHaveLength(1);
    const reqWithoutFg = port.posted[0] as Record<string, unknown>;
    expect(reqWithoutFg["type"]).toBe("report_background_usage");
    expect(reqWithoutFg["targets"]).toEqual(targets);
    expect(reqWithoutFg["duration_secs"]).toBe(15);
    expect("foreground_target" in reqWithoutFg).toBe(false);

    port.emitMessage({
      id: reqWithoutFg["id"],
      type: "usage_ack",
      recorded_secs: 15,
      triggered_blocks: ["blk-bg-1"],
    });
    const ackWithoutFg = await withoutFgPromise;
    expect(ackWithoutFg).toEqual({
      id: reqWithoutFg["id"],
      type: "usage_ack",
      recorded_secs: 15,
      triggered_blocks: ["blk-bg-1"],
    });

    const fgTarget = { domain: "youtube.com", url: "https://youtube.com/watch?v=fg" };
    const withFgPromise = client.reportBackgroundUsage(targets, 20, fgTarget);
    expect(port.posted).toHaveLength(2);
    const reqWithFg = port.posted[1] as Record<string, unknown>;
    expect(reqWithFg["type"]).toBe("report_background_usage");
    expect(reqWithFg["targets"]).toEqual(targets);
    expect(reqWithFg["foreground_target"]).toEqual(fgTarget);
    expect(reqWithFg["duration_secs"]).toBe(20);

    port.emitMessage({
      id: reqWithFg["id"],
      type: "usage_ack",
      recorded_secs: 20,
      triggered_blocks: [],
    });
    const ackWithFg = await withFgPromise;
    expect(ackWithFg).toEqual({
      id: reqWithFg["id"],
      type: "usage_ack",
      recorded_secs: 20,
      triggered_blocks: [],
    });
  });

  it("sends get_allowances requests and resolves allowances responses", async () => {
    const port = new MockPort();
    const client = new NativeHostClient({ connectFn: () => port, timeoutMs: 1000 });

    const promise = client.getAllowances();
    expect(port.posted).toHaveLength(1);
    const req = port.posted[0] as { id: number; type: string };
    expect(req.type).toBe("get_allowances");

    const allowances = [
      {
        block_id: "blk-1",
        block_name: "YouTube",
        date: "2026-12-20",
        daily_limit_secs: 1800,
        used_secs: 600,
        remaining_secs: 1200,
        exhausted: false,
        count_background: true,
      },
      {
        block_id: "blk-2",
        block_name: "Reddit",
        date: "2026-12-20",
        daily_limit_secs: 600,
        used_secs: 600,
        remaining_secs: 0,
        exhausted: true,
      },
    ];

    port.emitMessage({
      id: req.id,
      type: "allowances",
      allowances,
    });

    const response = await promise;
    expect(response).toEqual({
      id: req.id,
      type: "allowances",
      allowances,
    });
  });

  it("preserves allowance_remaining_secs on checkUrl and reportUsage responses", async () => {
    const port = new MockPort();
    const client = new NativeHostClient({ connectFn: () => port, timeoutMs: 1000 });

    const checkPromise = client.checkUrl("https://youtube.com/watch?v=1");
    const checkReq = port.posted[0] as { id: number };
    port.emitMessage({
      id: checkReq.id,
      type: "url_check",
      url: "https://youtube.com/watch?v=1",
      blocked: false,
      matched_blocks: [],
      matched_block_names: [],
      allowance_remaining_secs: 720,
    });
    const checkRes = await checkPromise;
    expect(checkRes.allowance_remaining_secs).toBe(720);

    const usagePromise = client.reportUsage("youtube.com", 30, "https://youtube.com/watch?v=1");
    const usageReq = port.posted[1] as { id: number };
    port.emitMessage({
      id: usageReq.id,
      type: "usage_ack",
      recorded_secs: 30,
      triggered_blocks: [],
      allowance_remaining_secs: 690,
    });
    const usageRes = await usagePromise;
    expect(usageRes.allowance_remaining_secs).toBe(690);
  });
});
