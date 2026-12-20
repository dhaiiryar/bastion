export interface HeartbeatRequest {
  id: number;
  type: "heartbeat";
  browser?: string;
  extension_version: string;
  profile_id?: string;
}

export interface CheckUrlRequest {
  id: number;
  type: "check_url";
  url: string;
}

export interface StatusRequest {
  id: number;
  type: "status";
}

export interface ReportUsageRequest {
  id?: number;
  type: "report_usage";
  domain: string;
  duration_secs: number;
  url?: string;
  background?: boolean;
}

export interface WebUsageTarget {
  domain: string;
  url?: string;
}

export interface ReportBackgroundUsageRequest {
  id?: number;
  type: "report_background_usage";
  targets: WebUsageTarget[];
  foreground_target?: WebUsageTarget;
  duration_secs: number;
}

export type NativeRequest =
  | HeartbeatRequest
  | CheckUrlRequest
  | StatusRequest
  | ReportUsageRequest
  | ReportBackgroundUsageRequest;

export interface HeartbeatAckResponse {
  id: number;
  type: "heartbeat_ack";
  server_time: string;
  active_web_blocks: boolean;
  next_heartbeat_secs: number;
  background_allowance_tracking?: boolean;
}

export interface UrlCheckResponse {
  id: number;
  type: "url_check";
  url: string;
  blocked: boolean;
  matched_blocks: string[];
  matched_block_names: string[];
}

export interface StatusResponse {
  id: number;
  type: "status";
  daemon_version: string;
  active_block_count: number;
  locked_block_count: number;
}

export interface UsageAckResponse {
  id?: number;
  type: "usage_ack";
  recorded_secs: number;
  triggered_blocks: string[];
}

export interface ErrorResponse {
  id: number;
  type: "error";
  code: string;
  message: string;
}

export type NativeResponse =
  | HeartbeatAckResponse
  | UrlCheckResponse
  | StatusResponse
  | UsageAckResponse
  | ErrorResponse;

export interface ExtensionState {
  profileId: string;
  connected: boolean;
  activeWebBlocks: boolean;
  lastHeartbeatAt: string | null;
  lastError: string | null;
  nextHeartbeatSecs: number;
  daemonVersion: string | null;
  activeBlockCount: number | null;
  lockedBlockCount: number | null;
}

export type PopupMessage = { type: "get_state" } | { type: "ping_daemon" };

export type PopupResponse =
  | { ok: true; state: ExtensionState }
  | { ok: false; error: string; state: ExtensionState };

export interface GoBackMessage {
  type: "go_back";
  blockedUrl?: string;
}

export interface GoBackResponse {
  handled: boolean;
}
