import type {
  AllowancesResponse,
  AndroidHeartbeatAckResponse,
  AndroidStatusResponse,
  BridgePairResponse,
  UrlCheckResponse,
  UsageAckResponse,
} from "./types.js";

export const DEFAULT_BRIDGE_PORT = 47831;
export const MIN_BRIDGE_PORT = 1024;
export const MAX_BRIDGE_PORT = 65535;
const DEFAULT_TIMEOUT_MS = 5000;

export function isValidBridgePort(port: number): boolean {
  return Number.isInteger(port) && port >= MIN_BRIDGE_PORT && port <= MAX_BRIDGE_PORT;
}

/** Builds a strict IPv4 loopback HTTP base URL. Rejects non-integer or out-of-range ports. */
export function buildLoopbackBaseUrl(port: number): string {
  if (!isValidBridgePort(port)) {
    throw new Error(`Invalid loopback bridge port: ${String(port)} (expected 1024-65535)`);
  }
  return `http://127.0.0.1:${port}`;
}

/** Builds a strict IPv4 loopback WebSocket URL without query-string credentials. */
export function buildLoopbackWsUrl(port: number): string {
  if (!isValidBridgePort(port)) {
    throw new Error(`Invalid loopback bridge port: ${String(port)} (expected 1024-65535)`);
  }
  return `ws://127.0.0.1:${port}/v1/ws`;
}

export class LoopbackBridgeError extends Error {
  readonly code: string;
  readonly status: number;

  constructor(code: string, message: string, status: number) {
    super(message);
    this.name = "LoopbackBridgeError";
    this.code = code;
    this.status = status;
  }

  get isUnauthorized(): boolean {
    return this.status === 401 || this.code === "unauthorized";
  }

  get isOriginRejected(): boolean {
    return (
      this.status === 403 ||
      this.code === "invalid_origin" ||
      this.code === "origin_mismatch" ||
      this.code === "invalid_host"
    );
  }

  get isRateLimited(): boolean {
    return this.status === 429 || this.code === "rate_limited" || this.code === "auth_rate_limited";
  }
}

export type FetchFn = (input: string, init?: RequestInit) => Promise<Response>;

export interface LoopbackConfig {
  port: number;
  token: string;
}

export interface LoopbackBridgeClientOptions {
  getConfig: () => Promise<LoopbackConfig | null> | LoopbackConfig | null;
  fetchFn?: FetchFn;
  timeoutMs?: number;
}

interface BridgeErrorBody {
  code?: string;
  message?: string;
}

function sanitizeErrorMessage(raw: string, token: string): string {
  if (!token) {
    return raw;
  }
  return raw.split(token).join("[redacted]");
}

/**
 * Authenticated loopback (`127.0.0.1`) HTTP client replacing desktop `connectNative`
 * for Firefox for Android.
 *
 * Never places bearer tokens in URLs, logs, or surfaced error messages.
 */
export class LoopbackBridgeClient {
  private readonly getConfig: LoopbackBridgeClientOptions["getConfig"];
  private readonly fetchFn: FetchFn;
  private readonly timeoutMs: number;

  constructor(options: LoopbackBridgeClientOptions) {
    this.getConfig = options.getConfig;
    this.fetchFn = options.fetchFn ?? ((url, init) => fetch(url, init));
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  }

  async pair(port: number, token: string): Promise<BridgePairResponse> {
    const trimmedToken = token.trim();
    if (!trimmedToken) {
      throw new LoopbackBridgeError("missing_token", "Enter the pairing token from Bastion Android.", 0);
    }
    const baseUrl = buildLoopbackBaseUrl(port);
    return this.requestJson<BridgePairResponse>(baseUrl, trimmedToken, "POST", "/v1/pair", {});
  }

  async sendHeartbeat(params: {
    browser?: string;
    extensionVersion: string;
    profileId?: string;
  }): Promise<AndroidHeartbeatAckResponse> {
    return this.authedRequest<AndroidHeartbeatAckResponse>("POST", "/v1/heartbeat", {
      browser: params.browser ?? "firefox-android",
      extension_version: params.extensionVersion,
      profile_id: params.profileId,
    });
  }

  async checkUrl(url: string): Promise<UrlCheckResponse> {
    return this.authedRequest<UrlCheckResponse>("POST", "/v1/check-url", { url });
  }

  async getStatus(): Promise<AndroidStatusResponse> {
    return this.authedRequest<AndroidStatusResponse>("GET", "/v1/status");
  }

  async getAllowances(): Promise<AllowancesResponse> {
    return this.authedRequest<AllowancesResponse>("GET", "/v1/allowances");
  }

  async reportUsage(
    domain: string,
    durationSecs: number,
    url?: string,
    background?: boolean,
  ): Promise<UsageAckResponse> {
    return this.authedRequest<UsageAckResponse>("POST", "/v1/report-usage", {
      domain,
      duration_secs: durationSecs,
      ...(url ? { url } : {}),
      ...(background ? { background: true } : {}),
    });
  }

  /** Opens a loopback WebSocket and authenticates with an auth-first message (no query token). */
  async buildWebSocketAuthMessage(): Promise<{ wsUrl: string; authMessage: string }> {
    const config = await this.requireConfig();
    const wsUrl = buildLoopbackWsUrl(config.port);
    return {
      wsUrl,
      authMessage: JSON.stringify({ id: 1, type: "auth", token: config.token }),
    };
  }

  private async requireConfig(): Promise<LoopbackConfig> {
    const config = await this.getConfig();
    if (!config || !config.token.trim()) {
      throw new LoopbackBridgeError(
        "not_paired",
        "Not paired with Bastion Android. Open the extension popup to enter your pairing token.",
        0,
      );
    }
    if (!isValidBridgePort(config.port)) {
      throw new LoopbackBridgeError(
        "invalid_port",
        `Invalid loopback bridge port: ${String(config.port)}`,
        0,
      );
    }
    return { port: config.port, token: config.token.trim() };
  }

  private async authedRequest<T>(method: "GET" | "POST", path: string, body?: unknown): Promise<T> {
    const config = await this.requireConfig();
    const baseUrl = buildLoopbackBaseUrl(config.port);
    return this.requestJson<T>(baseUrl, config.token, method, path, body);
  }

  private async requestJson<T>(
    baseUrl: string,
    token: string,
    method: "GET" | "POST",
    path: string,
    body?: unknown,
  ): Promise<T> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const headers: Record<string, string> = {
        Authorization: `Bearer ${token}`,
      };
      const init: RequestInit = {
        method,
        headers,
        signal: controller.signal,
        cache: "no-store",
        credentials: "omit",
      };
      if (method === "POST") {
        headers["Content-Type"] = "application/json";
        init.body = JSON.stringify(body ?? {});
      }

      const response = await this.fetchFn(`${baseUrl}${path}`, init);
      const rawText = await response.text();

      if (!response.ok) {
        let parsedError: BridgeErrorBody | null = null;
        try {
          parsedError = JSON.parse(rawText) as BridgeErrorBody;
        } catch {
          parsedError = null;
        }
        const code =
          typeof parsedError?.code === "string" ? parsedError.code : `http_${response.status}`;
        const fallbackMessage =
          response.status === 401
            ? "Pairing token rejected by Bastion Android. Generate a new token and re-pair."
            : response.status === 403
              ? "Connection rejected by Bastion Android origin or host check."
              : response.status === 429
                ? "Too many requests to Bastion Android bridge. Retrying shortly."
                : `Bastion Android bridge returned HTTP ${response.status}.`;
        const serverMessage =
          typeof parsedError?.message === "string" && parsedError.message.trim().length > 0
            ? sanitizeErrorMessage(parsedError.message, token)
            : fallbackMessage;
        throw new LoopbackBridgeError(code, serverMessage, response.status);
      }

      try {
        return JSON.parse(rawText) as T;
      } catch {
        throw new LoopbackBridgeError(
          "invalid_response",
          "Bastion Android bridge returned invalid JSON.",
          response.status,
        );
      }
    } catch (err) {
      if (err instanceof LoopbackBridgeError) {
        throw err;
      }
      if (err instanceof Error && err.name === "AbortError") {
        throw new LoopbackBridgeError(
          "timeout",
          `Bastion Android bridge timed out after ${this.timeoutMs}ms.`,
          0,
        );
      }
      const message = err instanceof Error ? sanitizeErrorMessage(err.message, token) : String(err);
      throw new LoopbackBridgeError("bridge_unreachable", message, 0);
    } finally {
      clearTimeout(timer);
    }
  }
}
