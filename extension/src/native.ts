import type {
  AllowancesResponse,
  HeartbeatAckResponse,
  NativeRequest,
  NativeResponse,
  StatusResponse,
  UrlCheckResponse,
  UsageAckResponse,
  WebUsageTarget,
} from "./types.js";

export const NATIVE_HOST_NAME = "com.bastion.nmh";
const DEFAULT_TIMEOUT_MS = 5000;

export interface NativePort {
  postMessage(message: unknown): void;
  disconnect(): void;
  onMessage: {
    addListener(callback: (message: unknown) => void): void;
  };
  onDisconnect: {
    addListener(callback: (port?: { error?: { message?: string } }) => void): void;
  };
}

export type ConnectNativeFn = () => NativePort;

export interface NativeHostClientOptions {
  connectFn?: ConnectNativeFn;
  timeoutMs?: number;
}

export class NativeHostError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "NativeHostError";
    this.code = code;
  }
}

interface PendingRequest {
  resolve: (response: NativeResponse) => void;
  reject: (error: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

function defaultConnectNative(): NativePort {
  return chrome.runtime.connectNative(NATIVE_HOST_NAME) as unknown as NativePort;
}

export class NativeHostClient {
  private readonly connectFn: ConnectNativeFn;
  private readonly timeoutMs: number;
  private port: NativePort | null = null;
  private nextId = 1;
  private readonly pending = new Map<number, PendingRequest>();

  constructor(options: NativeHostClientOptions = {}) {
    this.connectFn = options.connectFn ?? defaultConnectNative;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  }

  async sendHeartbeat(params: {
    browser?: string;
    extensionVersion: string;
    profileId?: string;
  }): Promise<HeartbeatAckResponse> {
    const response = await this.sendRequest({
      type: "heartbeat",
      browser: params.browser,
      extension_version: params.extensionVersion,
      profile_id: params.profileId,
    });
    if (response.type !== "heartbeat_ack") {
      throw new Error(`Unexpected response type for heartbeat: ${response.type}`);
    }
    return response;
  }

  async checkUrl(url: string): Promise<UrlCheckResponse> {
    const response = await this.sendRequest({
      type: "check_url",
      url,
    });
    if (response.type !== "url_check") {
      throw new Error(`Unexpected response type for check_url: ${response.type}`);
    }
    return response;
  }

  async getStatus(): Promise<StatusResponse> {
    const response = await this.sendRequest({
      type: "status",
    });
    if (response.type !== "status") {
      throw new Error(`Unexpected response type for status: ${response.type}`);
    }
    return response;
  }

  async getAllowances(): Promise<AllowancesResponse> {
    const response = await this.sendRequest({
      type: "get_allowances",
    });
    if (response.type !== "allowances") {
      throw new Error(`Unexpected response type for get_allowances: ${response.type}`);
    }
    return response;
  }

  async reportUsage(
    domain: string,
    durationSecs: number,
    url?: string,
    background?: boolean,
  ): Promise<Extract<NativeResponse, { type: "usage_ack" }>> {
    const response = await this.sendRequest({
      type: "report_usage",
      domain,
      duration_secs: durationSecs,
      ...(url ? { url } : {}),
      ...(background ? { background: true } : {}),
    });
    if (response.type !== "usage_ack") {
      throw new Error(`Unexpected response type for report_usage: ${response.type}`);
    }
    return response;
  }

  async reportBackgroundUsage(
    targets: WebUsageTarget[],
    durationSecs: number,
    foregroundTarget?: WebUsageTarget,
  ): Promise<UsageAckResponse> {
    const response = await this.sendRequest({
      type: "report_background_usage",
      targets,
      ...(foregroundTarget ? { foreground_target: foregroundTarget } : {}),
      duration_secs: durationSecs,
    });
    if (response.type !== "usage_ack") {
      throw new Error(
        `Unexpected response type for report_background_usage: ${response.type}`,
      );
    }
    return response;
  }

  disconnect(): void {
    const currentPort = this.port;
    this.port = null;
    if (currentPort) {
      try {
        currentPort.disconnect();
      } catch {
        // Ignore disconnect errors during cleanup.
      }
    }
    this.rejectAllPending(new Error("Native host disconnected"));
  }

  private ensurePort(): NativePort {
    if (this.port) {
      return this.port;
    }

    const port = this.connectFn();
    port.onMessage.addListener((rawMessage: unknown) => {
      this.handleMessage(rawMessage);
    });
    port.onDisconnect.addListener((disconnectedPort?: { error?: { message?: string } }) => {
      if (this.port === port) {
        this.port = null;
      }
      const lastError =
        disconnectedPort?.error?.message ||
        (typeof chrome !== "undefined" ? chrome.runtime?.lastError?.message : undefined);
      const reason = lastError
        ? `Native host disconnected: ${lastError}`
        : "Native host disconnected";
      this.rejectAllPending(new Error(reason));
    });
    this.port = port;
    return port;
  }

  private async sendRequest(
    payload:
      | {
          type: "heartbeat";
          browser?: string;
          extension_version: string;
          profile_id?: string;
        }
      | { type: "check_url"; url: string }
      | { type: "status" }
      | { type: "get_allowances" }
      | {
          type: "report_usage";
          domain: string;
          duration_secs: number;
          url?: string;
          background?: boolean;
        }
      | {
          type: "report_background_usage";
          targets: WebUsageTarget[];
          foreground_target?: WebUsageTarget;
          duration_secs: number;
        },
  ): Promise<NativeResponse> {
    const id = this.nextId;
    this.nextId += 1;
    const message: NativeRequest = { ...payload, id };

    return new Promise<NativeResponse>((resolve, reject) => {
      let port: NativePort;
      try {
        port = this.ensurePort();
      } catch (err) {
        reject(err instanceof Error ? err : new Error(String(err)));
        return;
      }

      const timer = setTimeout(() => {
        if (this.pending.delete(id)) {
          reject(new Error(`Native host request ${id} timed out after ${this.timeoutMs}ms`));
        }
      }, this.timeoutMs);

      this.pending.set(id, { resolve, reject, timer });

      try {
        port.postMessage(message);
      } catch (err) {
        clearTimeout(timer);
        this.pending.delete(id);
        this.port = null;
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  private handleMessage(rawMessage: unknown): void {
    if (!isNativeResponse(rawMessage) || typeof rawMessage.id !== "number") {
      return;
    }

    const entry = this.pending.get(rawMessage.id);
    if (!entry) {
      return;
    }

    clearTimeout(entry.timer);
    this.pending.delete(rawMessage.id);

    if (rawMessage.type === "error") {
      entry.reject(new NativeHostError(rawMessage.code, rawMessage.message));
      return;
    }

    entry.resolve(rawMessage);
  }

  private rejectAllPending(error: Error): void {
    for (const [id, entry] of this.pending.entries()) {
      clearTimeout(entry.timer);
      this.pending.delete(id);
      entry.reject(error);
    }
  }
}

function isNativeResponse(value: unknown): value is NativeResponse {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const candidate = value as Record<string, unknown>;
  return typeof candidate["id"] === "number" && typeof candidate["type"] === "string";
}
