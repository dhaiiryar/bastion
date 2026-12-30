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

export interface GetAllowancesRequest {
  id: number;
  type: "get_allowances";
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
  | GetAllowancesRequest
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
  allowance_remaining_secs?: number | null;
}

export interface AllowanceStatus {
  block_id: string;
  block_name: string;
  date: string;
  daily_limit_secs: number;
  used_secs: number;
  remaining_secs: number;
  exhausted: boolean;
  count_background?: boolean;
  refill_period?:
    | { kind: "daily" }
    | { kind: "weekly" }
    | { kind: "rolling_window"; window_secs: number }
    | { kind: "per_block_session" };
}

export interface AllowancesResponse {
  id: number;
  type: "allowances";
  allowances: AllowanceStatus[];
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
  allowance_remaining_secs?: number | null;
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
  | AllowancesResponse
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
  allowances: AllowanceStatus[];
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

export interface AndroidExtensionState extends ExtensionState {
  paired: boolean;
  bridgePort: number;
  privateBrowsingAllowed: boolean | null;
  vpnRunning: boolean | null;
  accessibilityActive: boolean | null;
  authFailed: boolean;
  originRejected: boolean;
}

export type AndroidPopupMessage =
  | { type: "get_state" }
  | { type: "ping_daemon" }
  | { type: "pair_bridge"; port: number; token: string }
  | { type: "unpair_bridge" };

export type AndroidPopupResponse =
  | { ok: true; state: AndroidExtensionState }
  | { ok: false; error: string; state: AndroidExtensionState };

export interface BridgePairResponse {
  ok: boolean;
  paired_origin: string;
  bridge_version: string;
  active_web_blocks: boolean;
  active_block_count: number;
  locked_block_count: number;
  server_time: string;
  next_heartbeat_secs: number;
}

export interface AndroidHeartbeatAckResponse extends HeartbeatAckResponse {
  bridge_version?: string;
  vpn_running?: boolean;
  accessibility_active?: boolean;
}

export interface AndroidStatusResponse extends StatusResponse {
  bridge_version?: string;
  active_web_blocks?: boolean;
  vpn_running?: boolean;
  accessibility_active?: boolean;
  server_time?: string;
  next_heartbeat_secs?: number;
  allowances?: AllowanceStatus[];
}
