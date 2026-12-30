import { afterEach, describe, expect, it, vi } from "vitest";
import {
  buildLoopbackBaseUrl,
  buildLoopbackWsUrl,
  DEFAULT_BRIDGE_PORT,
  isValidBridgePort,
  LoopbackBridgeClient,
  LoopbackBridgeError,
} from "../src/loopback.js";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("LoopbackBridgeClient", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("enforces strict IPv4 loopback URLs and valid port ranges", () => {
    expect(isValidBridgePort(DEFAULT_BRIDGE_PORT)).toBe(true);
    expect(isValidBridgePort(1024)).toBe(true);
    expect(isValidBridgePort(65535)).toBe(true);
    expect(isValidBridgePort(80)).toBe(false);
    expect(isValidBridgePort(0)).toBe(false);
    expect(isValidBridgePort(70000)).toBe(false);
    expect(isValidBridgePort(47831.5)).toBe(false);

    expect(buildLoopbackBaseUrl(47831)).toBe("http://127.0.0.1:47831");
    expect(buildLoopbackWsUrl(47831)).toBe("ws://127.0.0.1:47831/v1/ws");
    expect(() => buildLoopbackBaseUrl(80)).toThrow(/Invalid loopback bridge port/);
    expect(() => buildLoopbackWsUrl(99999)).toThrow(/Invalid loopback bridge port/);
  });

  it("sends bearer token authorization on loopback check-url and blocks matching path", async () => {
    const fetchFn = vi.fn(async (input: string, init?: RequestInit) => {
      expect(input).toBe("http://127.0.0.1:47831/v1/check-url");
      expect(input).not.toContain("token=");
      const headers = init?.headers as Record<string, string>;
      expect(headers["Authorization"]).toBe("Bearer secret-token-123");
      expect(init?.credentials).toBe("omit");
      expect(init?.cache).toBe("no-store");
      const payload = JSON.parse(String(init?.body)) as { url: string };
      expect(payload.url).toBe("https://youtube.com/shorts/abc");
      return jsonResponse({
        type: "url_check",
        url: payload.url,
        blocked: true,
        matched_blocks: ["blk-yt"],
        matched_block_names: ["No Shorts"],
      });
    });

    const client = new LoopbackBridgeClient({
      getConfig: () => ({ port: 47831, token: "secret-token-123" }),
      fetchFn,
    });

    const result = await client.checkUrl("https://youtube.com/shorts/abc");
    expect(result.blocked).toBe(true);
    expect(result.matched_block_names).toEqual(["No Shorts"]);
  });

  it("surfaces 401 unauthorized cleanly without leaking the bearer token", async () => {
    const secret = "super-secret-bearer-token-xyz";
    const fetchFn = vi.fn(async () =>
      jsonResponse(
        { type: "error", code: "unauthorized", message: `Invalid token ${secret}` },
        401,
      ),
    );
    const client = new LoopbackBridgeClient({
      getConfig: () => ({ port: 47831, token: secret }),
      fetchFn,
    });

    await expect(client.getStatus()).rejects.toMatchObject({
      name: "LoopbackBridgeError",
      code: "unauthorized",
      status: 401,
      isUnauthorized: true,
    });

    try {
      await client.getStatus();
    } catch (err) {
      expect(err).toBeInstanceOf(LoopbackBridgeError);
      expect((err as Error).message).not.toContain(secret);
      expect((err as Error).message).toContain("[redacted]");
    }
  });

  it("surfaces 403 wrong-origin rejection distinctly", async () => {
    const fetchFn = vi.fn(async () =>
      jsonResponse(
        { type: "error", code: "origin_mismatch", message: "Origin does not match paired extension." },
        403,
      ),
    );
    const client = new LoopbackBridgeClient({
      getConfig: () => ({ port: 47831, token: "tok" }),
      fetchFn,
    });

    await expect(client.getStatus()).rejects.toMatchObject({
      code: "origin_mismatch",
      status: 403,
      isOriginRejected: true,
    });
  });

  it("surfaces 429 rate-limit responses distinctly", async () => {
    const fetchFn = vi.fn(async () =>
      jsonResponse({ type: "error", code: "rate_limited", message: "Too many requests" }, 429),
    );
    const client = new LoopbackBridgeClient({
      getConfig: () => ({ port: 47831, token: "tok" }),
      fetchFn,
    });

    await expect(client.sendHeartbeat({ extensionVersion: "0.1.0" })).rejects.toMatchObject({
      code: "rate_limited",
      status: 429,
      isRateLimited: true,
    });
  });

  it("rejects immediately when not paired", async () => {
    const fetchFn = vi.fn();
    const client = new LoopbackBridgeClient({
      getConfig: () => null,
      fetchFn,
    });

    await expect(client.getStatus()).rejects.toMatchObject({
      code: "not_paired",
    });
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it("builds auth-first WebSocket payload without putting tokens in the WS URL", async () => {
    const client = new LoopbackBridgeClient({
      getConfig: () => ({ port: 47831, token: "ws-secret" }),
    });

    const auth = await client.buildWebSocketAuthMessage();
    expect(auth.wsUrl).toBe("ws://127.0.0.1:47831/v1/ws");
    expect(auth.wsUrl).not.toContain("ws-secret");
    expect(JSON.parse(auth.authMessage)).toEqual({
      id: 1,
      type: "auth",
      token: "ws-secret",
    });
  });

  it("posts pair, heartbeat, allowances, and report-usage to expected loopback endpoints", async () => {
    const calls: Array<{ url: string; method: string; body: string }> = [];
    const fetchFn = vi.fn(async (input: string, init?: RequestInit) => {
      calls.push({
        url: input,
        method: init?.method ?? "GET",
        body: init?.body ? String(init.body) : "",
      });
      if (input.endsWith("/v1/pair")) {
        return jsonResponse({
          ok: true,
          paired_origin: "moz-extension://11111111-1111-1111-1111-111111111111",
          bridge_version: "1",
          active_web_blocks: true,
          active_block_count: 1,
          locked_block_count: 0,
          server_time: "2026-12-30T00:00:00Z",
          next_heartbeat_secs: 5,
        });
      }
      if (input.endsWith("/v1/allowances")) {
        return jsonResponse({ type: "allowances", allowances: [] });
      }
      return jsonResponse({
        type: "usage_ack",
        recorded_secs: 15,
        triggered_blocks: [],
      });
    });

    const client = new LoopbackBridgeClient({
      getConfig: () => ({ port: 47831, token: "pair-tok" }),
      fetchFn,
    });

    const pairRes = await client.pair(47831, "pair-tok");
    expect(pairRes.ok).toBe(true);
    const allowances = await client.getAllowances();
    expect(allowances.allowances).toEqual([]);
    const ack = await client.reportUsage("youtube.com", 15, "https://youtube.com/watch?v=1");
    expect(ack.recorded_secs).toBe(15);

    expect(calls.map((c) => `${c.method} ${c.url}`)).toEqual([
      "POST http://127.0.0.1:47831/v1/pair",
      "GET http://127.0.0.1:47831/v1/allowances",
      "POST http://127.0.0.1:47831/v1/report-usage",
    ]);
  });

  it("aborts and reports timeout when loopback bridge hangs", async () => {
    vi.useFakeTimers();
    const fetchFn = vi.fn(
      (_input: string, init?: RequestInit) =>
        new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => {
            const err = new Error("aborted");
            err.name = "AbortError";
            reject(err);
          });
        }),
    );

    const client = new LoopbackBridgeClient({
      getConfig: () => ({ port: 47831, token: "tok" }),
      fetchFn,
      timeoutMs: 200,
    });

    const pending = client.getStatus();
    const expectation = expect(pending).rejects.toMatchObject({ code: "timeout" });
    await vi.advanceTimersByTimeAsync(200);
    await expectation;
  });
});
