//! Versioned request/response IPC protocol over newline-delimited JSON on Unix sockets.

pub mod client;
pub mod codec;
pub mod protocol;

pub use bastion_platform::{
    ActiveWindow, AppEnforcerKind, AppEnforcerStatus, BrowserEnforcerStatus, BrowserExtensionPrompt,
    BrowserHeartbeatInfo, BrowserKind, BrowserPolicyStatus, ClockGuardStatus, ExtensionPromptState, SessionLockerKind,
    SessionLockerStatus, TamperGuardStatus, WebEnforcerKind, WebEnforcerStatus, WindowTrackerKind, WindowTrackerStatus,
};
pub use client::{Client, server_handshake};
pub use codec::{IpcError, MAX_FRAME_BYTES, read_frame, write_frame};
pub use protocol::{
    ApiError, AppAllowanceTrackingMode, BlockInfo, ClientHello, ClientProof, DaemonStatus, FrozenStatus, LockInfo,
    LockSpec, PROTOCOL_VERSION, Request, Response, ServerHello, SyncRunResult, SyncStatus, WebUsageTarget,
};

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use tokio::io::BufReader;
    #[cfg(unix)]
    use tokio::net::UnixStream;
    use uuid::Uuid;

    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn handshake_and_round_trip() {
        let (server_stream, client_stream) = UnixStream::pair().unwrap();

        let server_task = tokio::spawn(async move {
            let mut reader = BufReader::new(server_stream);
            let (read_half, mut write_half) = reader.get_mut().split();
            let mut read_half = BufReader::new(read_half);
            let hello = server_handshake(&mut read_half, &mut write_half, "0.1.0").await.unwrap();
            assert_eq!(hello.version, PROTOCOL_VERSION);

            let req: Request = read_frame(&mut read_half).await.unwrap().unwrap();
            assert_eq!(req, Request::ListBlocks);
            write_frame(&mut write_half, &Response::Blocks { blocks: vec![] }).await.unwrap();

            let eof: Option<Request> = read_frame(&mut read_half).await.unwrap();
            assert!(eof.is_none());
        });

        let mut client = Client::from_stream(client_stream).await.unwrap();
        assert_eq!(client.server_hello().daemon_version, "0.1.0");
        let resp = client.call(&Request::ListBlocks).await.unwrap();
        assert_eq!(resp, Response::Blocks { blocks: vec![] });
        drop(client);

        server_task.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn handshake_rejects_mismatched_version() {
        let (server_stream, mut client_stream) = UnixStream::pair().unwrap();

        let server_task = tokio::spawn(async move {
            let (read_half, mut write_half) = server_stream.into_split();
            let mut read_half = BufReader::new(read_half);
            server_handshake(&mut read_half, &mut write_half, "0.1.0").await
        });

        write_frame(&mut client_stream, &ClientHello { version: 999 }).await.unwrap();
        let mut reader = BufReader::new(client_stream);
        let ack: ServerHello = read_frame(&mut reader).await.unwrap().unwrap();
        assert!(!ack.compatible);
        assert_eq!(ack.version, PROTOCOL_VERSION);

        let err = server_task.await.unwrap().unwrap_err();
        assert!(matches!(err, IpcError::VersionMismatch { client: 999, server: PROTOCOL_VERSION }));
    }

    #[tokio::test]
    async fn rejects_oversized_frame() {
        let oversized = vec![b'a'; MAX_FRAME_BYTES + 10];
        let mut cursor = std::io::Cursor::new(oversized);
        let err = read_frame::<_, serde_json::Value>(&mut cursor).await.unwrap_err();
        assert!(matches!(err, IpcError::FrameTooLarge));
    }

    #[test]
    fn request_and_error_serde_shapes() {
        let id = Uuid::from_u128(42);
        let req = Request::DeleteBlock { id, proof: ClientProof::Password { password: "pw".into() } };
        let json = serde_json::to_value(&req).unwrap();
        assert_eq!(json["op"], "delete_block");
        assert_eq!(json["proof"]["kind"], "password");
        let round: Request = serde_json::from_value(json).unwrap();
        assert_eq!(round, req);

        let err = ApiError::NotFound { id };
        let resp = Response::Error { error: err };
        let json = serde_json::to_string(&resp).unwrap();
        let parsed: Response = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, resp);
    }

    #[test]
    fn check_domain_and_status_serde_round_trip() {
        let req = Request::CheckDomain { host: "reddit.com".to_owned() };
        let req_json = serde_json::to_value(&req).unwrap();
        assert_eq!(req_json["op"], "check_domain");
        assert_eq!(req_json["host"], "reddit.com");
        let req_round: Request = serde_json::from_value(req_json).unwrap();
        assert_eq!(req_round, req);

        let block_id = Uuid::from_u128(7);
        let resp =
            Response::DomainCheck { host: "reddit.com".to_owned(), blocked: true, matched_blocks: vec![block_id] };
        let resp_json = serde_json::to_value(&resp).unwrap();
        assert_eq!(resp_json["kind"], "domain_check");
        assert_eq!(resp_json["blocked"], true);
        let resp_round: Response = serde_json::from_value(resp_json).unwrap();
        assert_eq!(resp_round, resp);
    }

    #[test]
    #[expect(clippy::too_many_lines, reason = "comprehensive daemon status serde round-trip and legacy payload test")]
    fn daemon_status_serde_round_trip_and_legacy_defaults() {
        let status = DaemonStatus {
            daemon_version: "0.1.0".to_owned(),
            protocol_version: PROTOCOL_VERSION,
            boot_id: "boot-1".to_owned(),
            now: jiff::Timestamp::UNIX_EPOCH,
            block_count: 3,
            active_block_count: 2,
            locked_block_count: 1,
            web_enforcer: WebEnforcerStatus {
                kind: WebEnforcerKind::DnsNftables,
                active: true,
                dns_listen_addr: Some("127.0.0.1:5353".to_owned()),
                detail: Some("enforcing".to_owned()),
            },
            browser_enforcer: BrowserEnforcerStatus {
                policy_active: true,
                heartbeat_enforcement_active: true,
                managed_browsers: vec![BrowserKind::Chrome, BrowserKind::Firefox],
                active_heartbeats: vec![BrowserHeartbeatInfo {
                    browser: BrowserKind::Chrome,
                    extension_version: "0.1.0".to_owned(),
                    profile_id: Some("Default".to_owned()),
                    age_secs: 2,
                    healthy: true,
                }],
                extension_prompts: vec![BrowserExtensionPrompt {
                    browser: BrowserKind::Chrome,
                    state: ExtensionPromptState::Missing,
                    ever_connected: false,
                    grace_total_secs: 300,
                    grace_remaining_secs: 298,
                    deadline_at_secs: Some(1_800_000_000),
                    locked_block_active: true,
                    heartbeat_age_secs: None,
                    profiles: Vec::new(),
                }],
                detail: Some("browser enforcement active".to_owned()),
            },
            app_enforcer: AppEnforcerStatus {
                kind: AppEnforcerKind::Fanotify,
                active: true,
                blocked_exec_count: 5,
                detail: Some("app enforcement active".to_owned()),
            },
            clock_guard: ClockGuardStatus {
                active: true,
                clock_jump_count: 1,
                clock_skew_secs: -3,
                tamper_detected: true,
                detail: Some("clock jump detected".to_owned()),
            },
            tamper_guard: TamperGuardStatus {
                active: true,
                watched_paths: 2,
                immutable_paths: 2,
                repair_count: 1,
                detail: Some("tamper guard active".to_owned()),
            },
            frozen: FrozenStatus {
                active: true,
                mode: Some(bastion_core::FrozenMode::Allowlist),
                started_at: Some(jiff::Timestamp::from_second(100).unwrap()),
                end: Some(jiff::Timestamp::from_second(200).unwrap()),
                remaining_secs: 50,
                allowed_apps: vec!["firefox".parse().unwrap()],
            },
            session_locker: SessionLockerStatus {
                kind: SessionLockerKind::Logind,
                active: true,
                mode: Some(bastion_core::FrozenMode::Lock),
                relock_count: 2,
                terminated_session_count: 0,
                detail: Some("session locker active".to_owned()),
            },
            window_tracker: WindowTrackerStatus {
                kind: WindowTrackerKind::Hyprland,
                active: true,
                detail: Some("window tracker active".to_owned()),
            },
            active_allowance_count: 2,
            active_break_count: 1,
            app_allowance_tracking_mode: AppAllowanceTrackingMode::ProcFallback,
        };
        let status_json = serde_json::to_string(&status).unwrap();
        let status_round: DaemonStatus = serde_json::from_str(&status_json).unwrap();
        assert_eq!(status_round, status);

        // Older daemons/payloads without `web_enforcer`, `browser_enforcer`, `app_enforcer`, `clock_guard`,
        // `tamper_guard`, `frozen`, or `session_locker` must deserialize using `Default`.
        let legacy_json = serde_json::json!({
            "daemon_version": "0.1.0",
            "protocol_version": PROTOCOL_VERSION,
            "boot_id": "boot-1",
            "now": "1970-01-01T00:00:00Z",
            "block_count": 1,
            "active_block_count": 1,
            "locked_block_count": 0
        });
        let legacy_status: DaemonStatus = serde_json::from_value(legacy_json).unwrap();
        assert_eq!(legacy_status.web_enforcer, WebEnforcerStatus::default());
        assert_eq!(legacy_status.browser_enforcer, BrowserEnforcerStatus::default());
        assert_eq!(legacy_status.browser_enforcer.extension_prompts, Vec::new());
        assert_eq!(legacy_status.app_enforcer, AppEnforcerStatus::default());
        assert_eq!(legacy_status.clock_guard, ClockGuardStatus::default());
        assert_eq!(legacy_status.tamper_guard, TamperGuardStatus::default());
        assert_eq!(legacy_status.frozen, FrozenStatus::default());
        assert_eq!(legacy_status.session_locker, SessionLockerStatus::default());
        assert_eq!(legacy_status.window_tracker, WindowTrackerStatus::default());
        assert_eq!(legacy_status.active_allowance_count, 0);
        assert_eq!(legacy_status.active_break_count, 0);
        assert_eq!(legacy_status.app_allowance_tracking_mode, AppAllowanceTrackingMode::ForegroundOnly);
        assert_eq!(legacy_status.block_count, 1);
    }

    #[test]
    fn url_check_and_browser_heartbeat_serde_round_trip() {
        let url_req = Request::CheckUrl { url: "https://youtube.com/shorts/abc".to_owned() };
        let url_req_json = serde_json::to_value(&url_req).unwrap();
        assert_eq!(url_req_json["op"], "check_url");
        assert_eq!(url_req_json["url"], "https://youtube.com/shorts/abc");
        let url_req_round: Request = serde_json::from_value(url_req_json).unwrap();
        assert_eq!(url_req_round, url_req);

        let block_id = Uuid::from_u128(9);
        let url_resp = Response::UrlCheck {
            url: "https://youtube.com/shorts/abc".to_owned(),
            blocked: true,
            matched_blocks: vec![block_id],
            matched_block_names: vec!["Focus".to_owned()],
            allowance_remaining_secs: None,
        };
        let url_resp_json = serde_json::to_value(&url_resp).unwrap();
        assert_eq!(url_resp_json["kind"], "url_check");
        assert_eq!(url_resp_json["blocked"], true);
        assert_eq!(url_resp_json["matched_block_names"], serde_json::json!(["Focus"]));
        assert!(url_resp_json.get("allowance_remaining_secs").is_none());
        let url_resp_round: Response = serde_json::from_value(url_resp_json).unwrap();
        assert_eq!(url_resp_round, url_resp);

        let hb_req = Request::BrowserHeartbeat {
            browser: BrowserKind::Brave,
            extension_version: "0.2.0".to_owned(),
            profile_id: Some("Profile 1".to_owned()),
        };
        let hb_req_json = serde_json::to_value(&hb_req).unwrap();
        assert_eq!(hb_req_json["op"], "browser_heartbeat");
        assert_eq!(hb_req_json["browser"], "brave");
        assert_eq!(hb_req_json["extension_version"], "0.2.0");
        assert_eq!(hb_req_json["profile_id"], "Profile 1");
        let hb_req_round: Request = serde_json::from_value(hb_req_json).unwrap();
        assert_eq!(hb_req_round, hb_req);

        // `profile_id` defaults to `None` when omitted.
        let hb_minimal_json = serde_json::json!({
            "op": "browser_heartbeat",
            "browser": "firefox",
            "extension_version": "0.2.0"
        });
        let hb_minimal: Request = serde_json::from_value(hb_minimal_json).unwrap();
        assert_eq!(
            hb_minimal,
            Request::BrowserHeartbeat {
                browser: BrowserKind::Firefox,
                extension_version: "0.2.0".to_owned(),
                profile_id: None,
            }
        );

        let ack = Response::HeartbeatAck {
            server_time: jiff::Timestamp::UNIX_EPOCH,
            active_web_blocks: true,
            next_heartbeat_secs: 15,
            background_allowance_tracking: true,
        };
        let ack_json = serde_json::to_value(&ack).unwrap();
        assert_eq!(ack_json["kind"], "heartbeat_ack");
        assert_eq!(ack_json["active_web_blocks"], true);
        assert_eq!(ack_json["next_heartbeat_secs"], 15);
        assert_eq!(ack_json["background_allowance_tracking"], true);
        let ack_round: Response = serde_json::from_value(ack_json).unwrap();
        assert_eq!(ack_round, ack);

        let legacy_ack: Response = serde_json::from_value(serde_json::json!({
            "kind": "heartbeat_ack",
            "server_time": "1970-01-01T00:00:00Z",
            "active_web_blocks": false,
            "next_heartbeat_secs": 5
        }))
        .unwrap();
        assert_eq!(
            legacy_ack,
            Response::HeartbeatAck {
                server_time: jiff::Timestamp::UNIX_EPOCH,
                active_web_blocks: false,
                next_heartbeat_secs: 5,
                background_allowance_tracking: false,
            }
        );
    }

    #[test]
    fn check_app_serde_round_trip() {
        let full_req = Request::CheckApp {
            exe: Some("/usr/bin/steam".to_owned()),
            name: Some("steam".to_owned()),
            sha256: Some("0123456789abcdef".to_owned()),
            flatpak_id: Some("com.valvesoftware.Steam".to_owned()),
            snap_name: Some("steam".to_owned()),
            appimage: Some("/home/user/Steam.AppImage".to_owned()),
            desktop_id: Some("steam.desktop".to_owned()),
        };
        let full_req_json = serde_json::to_value(&full_req).unwrap();
        assert_eq!(full_req_json["op"], "check_app");
        assert_eq!(full_req_json["exe"], "/usr/bin/steam");
        assert_eq!(full_req_json["flatpak_id"], "com.valvesoftware.Steam");
        let full_req_round: Request = serde_json::from_value(full_req_json).unwrap();
        assert_eq!(full_req_round, full_req);

        // All fields default to `None` when omitted.
        let minimal_req_json = serde_json::json!({ "op": "check_app" });
        let minimal_req: Request = serde_json::from_value(minimal_req_json).unwrap();
        assert_eq!(
            minimal_req,
            Request::CheckApp {
                exe: None,
                name: None,
                sha256: None,
                flatpak_id: None,
                snap_name: None,
                appimage: None,
                desktop_id: None,
            }
        );

        let block_id = Uuid::from_u128(11);
        let resp = Response::AppCheck {
            blocked: true,
            matched_blocks: vec![block_id],
            matched_block_names: vec!["Gaming".to_owned()],
        };
        let resp_json = serde_json::to_value(&resp).unwrap();
        assert_eq!(resp_json["kind"], "app_check");
        assert_eq!(resp_json["blocked"], true);
        assert_eq!(resp_json["matched_blocks"], serde_json::json!([block_id]));
        assert_eq!(resp_json["matched_block_names"], serde_json::json!(["Gaming"]));
        let resp_round: Response = serde_json::from_value(resp_json).unwrap();
        assert_eq!(resp_round, resp);
    }

    #[test]
    fn frozen_and_check_login_serde_round_trip() {
        let start_full = Request::StartFrozen {
            mode: bastion_core::FrozenMode::Allowlist,
            duration_secs: Some(1800),
            until: Some(jiff::Timestamp::from_second(2000).unwrap()),
            allowed_apps: vec!["firefox".parse().unwrap(), "desktop:org.mozilla.firefox".parse().unwrap()],
        };
        let start_json = serde_json::to_value(&start_full).unwrap();
        assert_eq!(start_json["op"], "start_frozen");
        assert_eq!(start_json["mode"], "allowlist");
        assert_eq!(start_json["duration_secs"], 1800);
        let start_round: Request = serde_json::from_value(start_json).unwrap();
        assert_eq!(start_round, start_full);

        let start_minimal: Request =
            serde_json::from_value(serde_json::json!({ "op": "start_frozen", "mode": "lock" })).unwrap();
        assert_eq!(
            start_minimal,
            Request::StartFrozen {
                mode: bastion_core::FrozenMode::Lock,
                duration_secs: None,
                until: None,
                allowed_apps: Vec::new(),
            }
        );

        for (req, expected_op) in [(Request::GetFrozen, "get_frozen"), (Request::CancelFrozen, "cancel_frozen")] {
            let val = serde_json::to_value(&req).unwrap();
            assert_eq!(val["op"], expected_op);
            let round: Request = serde_json::from_value(val).unwrap();
            assert_eq!(round, req);
        }

        let check_login_full =
            Request::CheckLogin { username: "alice".to_owned(), uid: Some(1000), service: Some("login".to_owned()) };
        let check_login_json = serde_json::to_value(&check_login_full).unwrap();
        assert_eq!(check_login_json["op"], "check_login");
        assert_eq!(check_login_json["username"], "alice");
        assert_eq!(check_login_json["uid"], 1000);
        assert_eq!(check_login_json["service"], "login");
        let check_login_round: Request = serde_json::from_value(check_login_json).unwrap();
        assert_eq!(check_login_round, check_login_full);

        let check_login_minimal: Request =
            serde_json::from_value(serde_json::json!({ "op": "check_login", "username": "bob" })).unwrap();
        assert_eq!(check_login_minimal, Request::CheckLogin { username: "bob".to_owned(), uid: None, service: None });

        let default_frozen = FrozenStatus::default();
        let default_frozen_json = serde_json::to_value(&default_frozen).unwrap();
        assert_eq!(default_frozen_json, serde_json::json!({ "active": false, "remaining_secs": 0 }));
        let default_frozen_round: FrozenStatus = serde_json::from_value(default_frozen_json).unwrap();
        assert_eq!(default_frozen_round, default_frozen);

        let frozen_resp = Response::Frozen(FrozenStatus {
            active: true,
            mode: Some(bastion_core::FrozenMode::Logout),
            started_at: Some(jiff::Timestamp::from_second(100).unwrap()),
            end: Some(jiff::Timestamp::from_second(700).unwrap()),
            remaining_secs: 600,
            allowed_apps: Vec::new(),
        });
        let frozen_resp_json = serde_json::to_value(&frozen_resp).unwrap();
        assert_eq!(frozen_resp_json["kind"], "frozen");
        assert_eq!(frozen_resp_json["active"], true);
        assert_eq!(frozen_resp_json["mode"], "logout");
        let frozen_resp_round: Response = serde_json::from_value(frozen_resp_json).unwrap();
        assert_eq!(frozen_resp_round, frozen_resp);

        let login_allowed = Response::LoginCheck { allowed: true, reason: None, frozen_until: None };
        let login_allowed_json = serde_json::to_value(&login_allowed).unwrap();
        assert_eq!(login_allowed_json, serde_json::json!({ "kind": "login_check", "allowed": true }));
        let login_allowed_round: Response = serde_json::from_value(login_allowed_json).unwrap();
        assert_eq!(login_allowed_round, login_allowed);

        let login_denied = Response::LoginCheck {
            allowed: false,
            reason: Some("frozen lock active".to_owned()),
            frozen_until: Some(jiff::Timestamp::from_second(700).unwrap()),
        };
        let login_denied_json = serde_json::to_value(&login_denied).unwrap();
        assert_eq!(login_denied_json["kind"], "login_check");
        assert_eq!(login_denied_json["allowed"], false);
        assert_eq!(login_denied_json["reason"], "frozen lock active");
        let login_denied_round: Response = serde_json::from_value(login_denied_json).unwrap();
        assert_eq!(login_denied_round, login_denied);

        let api_err: ApiError = bastion_core::FrozenError::CannotWeakenAllowlist.into();
        let err_resp = Response::Error { error: api_err };
        let err_json = serde_json::to_value(&err_resp).unwrap();
        assert_eq!(err_json["kind"], "error");
        assert_eq!(err_json["error"]["kind"], "frozen");
        assert_eq!(err_json["error"]["source"]["kind"], "cannot_weaken_allowlist");
        let err_round: Response = serde_json::from_value(err_json).unwrap();
        assert_eq!(err_round, err_resp);
    }

    #[test]
    #[expect(clippy::too_many_lines, reason = "comprehensive serde round-trip test")]
    fn stats_allowance_and_break_serde_round_trip() {
        use bastion_core::{
            AllowanceStatus, Block, BlockSettings, BreakPhase, BreakStatus, Context, DailyReport, RefillPeriod,
            StatsError, UsageEntry, UsageKind,
        };
        use jiff::civil::date;

        let block_id = Uuid::from_u128(99);

        let full_window_req = Request::ReportWindowUsage {
            window: ActiveWindow {
                app_id: "com.valvesoftware.Steam".to_owned(),
                process_name: Some("steamwebhelper".to_owned()),
                exe_path: Some("/app/bin/steam".into()),
                title: Some("Steam".to_owned()),
            },
            duration_secs: 15,
        };
        let minimal_window_req = Request::ReportWindowUsage {
            window: ActiveWindow { app_id: "firefox".to_owned(), process_name: None, exe_path: None, title: None },
            duration_secs: 5,
        };

        let requests = [
            Request::ReportUsage {
                kind: UsageKind::Site,
                target: "reddit.com".to_owned(),
                url: None,
                duration_secs: 30,
                background: false,
            },
            full_window_req,
            minimal_window_req,
            Request::GetDailyReport { date: Some("2026-12-18".to_owned()) },
            Request::GetDailyReport { date: None },
            Request::GetUsageRange { start_date: "2026-12-11".to_owned(), end_date: "2026-12-18".to_owned() },
            Request::GetAllowances,
            Request::GetBreaks,
            Request::SkipBreak { id: block_id },
        ];
        for req in requests {
            let val = serde_json::to_value(&req).unwrap();
            let round: Request = serde_json::from_value(val).unwrap();
            assert_eq!(round, req);
        }

        let minimal_daily: Request = serde_json::from_value(serde_json::json!({ "op": "get_daily_report" })).unwrap();
        assert_eq!(minimal_daily, Request::GetDailyReport { date: None });

        let report = DailyReport {
            date: "2026-12-18".to_owned(),
            total_site_secs: 120,
            total_app_secs: 60,
            sites: vec![UsageEntry { kind: UsageKind::Site, target: "reddit.com".to_owned(), total_secs: 120 }],
            apps: vec![UsageEntry { kind: UsageKind::App, target: "steam".to_owned(), total_secs: 60 }],
        };
        let allowance = AllowanceStatus {
            block_id,
            block_name: "Social".to_owned(),
            date: "2026-12-18".to_owned(),
            daily_limit_secs: 1800,
            used_secs: 120,
            remaining_secs: 1680,
            exhausted: false,
            count_background: true,
            refill_period: RefillPeriod::Daily,
        };
        let break_status = BreakStatus {
            block_id,
            block_name: "Focus".to_owned(),
            work_secs: 1500,
            break_secs: 300,
            phase: BreakPhase::Work,
            remaining_secs: 900,
            anchor: jiff::Timestamp::from_second(1_000).unwrap(),
        };

        let responses = [
            Response::UsageRecorded {
                recorded_secs: 30,
                triggered_blocks: vec![block_id],
                allowance_remaining_secs: None,
            },
            Response::UsageRecorded {
                recorded_secs: 30,
                triggered_blocks: vec![],
                allowance_remaining_secs: Some(720),
            },
            Response::DailyReport(report.clone()),
            Response::UsageRange { reports: vec![report] },
            Response::Allowances { allowances: vec![allowance.clone()] },
            Response::Breaks { breaks: vec![break_status.clone()] },
            Response::BreakStatus(break_status.clone()),
        ];
        for resp in responses {
            let val = serde_json::to_value(&resp).unwrap();
            let round: Response = serde_json::from_value(val).unwrap();
            assert_eq!(round, resp);
        }

        let stats_err: ApiError = StatsError::InvalidDate("bad".to_owned()).into();
        let err_resp = Response::Error { error: stats_err };
        let err_json = serde_json::to_value(&err_resp).unwrap();
        assert_eq!(err_json["error"]["kind"], "stats");
        let err_round: Response = serde_json::from_value(err_json).unwrap();
        assert_eq!(err_round, err_resp);

        let block = Block::new(block_id, BlockSettings::new("Social"));
        let ctx =
            Context { now: jiff::Timestamp::UNIX_EPOCH, local: date(2026, 12, 18).at(12, 0, 0, 0), boot_id: "boot-1" };
        let info = BlockInfo::from_block(&block, &ctx).with_runtime_status(Some(allowance), Some(break_status));
        assert!(info.allowance_status.is_some());
        assert!(info.break_status.is_some());
        let info_json = serde_json::to_value(&info).unwrap();
        let info_round: BlockInfo = serde_json::from_value(info_json).unwrap();
        assert_eq!(info_round, info);

        let legacy_info: BlockInfo = serde_json::from_value(serde_json::json!({
            "id": block_id,
            "settings": { "name": "Social", "enabled": true, "allowance": { "daily_limit_secs": 1800 } },
            "lock": { "kind": "none" },
            "active": true,
            "locked": false
        }))
        .unwrap();
        assert_eq!(legacy_info.allowance_status, None);
        assert_eq!(legacy_info.break_status, None);
        assert_eq!(
            legacy_info.settings.allowance,
            Some(bastion_core::DailyAllowance {
                daily_limit_secs: 1800,
                count_background: false,
                refill_period: RefillPeriod::Daily,
            })
        );

        let create_bg: Request = serde_json::from_value(serde_json::json!({
            "op": "create_block",
            "settings": {
                "name": "Media",
                "enabled": true,
                "allowance": { "daily_limit_secs": 900, "count_background": true }
            }
        }))
        .unwrap();
        let create_bg_val = serde_json::to_value(&create_bg).unwrap();
        assert_eq!(create_bg_val["settings"]["allowance"]["count_background"], true);
        assert_eq!(serde_json::from_value::<Request>(create_bg_val).unwrap(), create_bg);

        let legacy_create: Request = serde_json::from_value(serde_json::json!({
            "op": "create_block",
            "settings": {
                "name": "Media",
                "enabled": true,
                "allowance": { "daily_limit_secs": 900 }
            }
        }))
        .unwrap();
        match legacy_create {
            Request::CreateBlock { settings, .. } => {
                assert_eq!(
                    settings.allowance,
                    Some(bastion_core::DailyAllowance {
                        daily_limit_secs: 900,
                        count_background: false,
                        refill_period: RefillPeriod::Daily,
                    })
                );
            }
            other => panic!("unexpected request: {other:?}"),
        }

        let legacy_allowance: AllowanceStatus = serde_json::from_value(serde_json::json!({
            "block_id": block_id,
            "block_name": "Social",
            "date": "2026-12-18",
            "daily_limit_secs": 1800,
            "used_secs": 120,
            "remaining_secs": 1680,
            "exhausted": false
        }))
        .unwrap();
        assert!(!legacy_allowance.count_background);
        assert_eq!(legacy_allowance.refill_period, RefillPeriod::Daily);

        let usage_none =
            Response::UsageRecorded { recorded_secs: 15, triggered_blocks: vec![], allowance_remaining_secs: None };
        let usage_none_json = serde_json::to_value(&usage_none).unwrap();
        assert!(usage_none_json.get("allowance_remaining_secs").is_none());
        let legacy_usage: Response = serde_json::from_value(serde_json::json!({
            "kind": "usage_recorded",
            "recorded_secs": 15,
            "triggered_blocks": []
        }))
        .unwrap();
        assert_eq!(legacy_usage, usage_none);

        let usage_some = Response::UsageRecorded {
            recorded_secs: 15,
            triggered_blocks: vec![],
            allowance_remaining_secs: Some(720),
        };
        let usage_some_json = serde_json::to_value(&usage_some).unwrap();
        assert_eq!(usage_some_json["allowance_remaining_secs"], 720);
        assert_eq!(serde_json::from_value::<Response>(usage_some_json).unwrap(), usage_some);
    }

    #[test]
    fn report_usage_with_url_serde_round_trip() {
        let req = Request::ReportUsage {
            kind: bastion_core::UsageKind::Site,
            target: "youtube.com".to_owned(),
            url: Some("https://youtube.com/shorts/abc".to_owned()),
            duration_secs: 15,
            background: true,
        };
        let val = serde_json::to_value(&req).unwrap();
        assert_eq!(val["url"], "https://youtube.com/shorts/abc");
        assert_eq!(val["background"], true);
        let round: Request = serde_json::from_value(val).unwrap();
        assert_eq!(round, req);

        let without_url = Request::ReportUsage {
            kind: bastion_core::UsageKind::Site,
            target: "reddit.com".to_owned(),
            url: None,
            duration_secs: 10,
            background: false,
        };
        let val_without = serde_json::to_value(&without_url).unwrap();
        assert!(val_without.get("url").is_none());
        let round_without: Request = serde_json::from_value(val_without).unwrap();
        assert_eq!(round_without, without_url);

        let legacy_report: Request = serde_json::from_value(serde_json::json!({
            "op": "report_usage",
            "kind": "site",
            "target": "reddit.com",
            "duration_secs": 10
        }))
        .unwrap();
        assert_eq!(legacy_report, without_url);
    }

    #[test]
    fn report_background_web_usage_serde_round_trip() {
        let req = Request::ReportBackgroundWebUsage {
            targets: vec![
                WebUsageTarget {
                    domain: "youtube.com".to_owned(),
                    url: Some("https://youtube.com/watch?v=1".to_owned()),
                },
                WebUsageTarget { domain: "reddit.com".to_owned(), url: None },
            ],
            foreground_target: Some(WebUsageTarget {
                domain: "youtube.com".to_owned(),
                url: Some("https://youtube.com/shorts/abc".to_owned()),
            }),
            duration_secs: 15,
        };
        let val = serde_json::to_value(&req).unwrap();
        assert_eq!(val["op"], "report_background_web_usage");
        assert_eq!(val["duration_secs"], 15);
        assert_eq!(val["targets"].as_array().unwrap().len(), 2);
        assert_eq!(val["foreground_target"]["domain"], "youtube.com");
        assert_eq!(serde_json::from_value::<Request>(val).unwrap(), req);

        let minimal: Request = serde_json::from_value(serde_json::json!({
            "op": "report_background_web_usage",
            "targets": [{ "domain": "reddit.com" }],
            "duration_secs": 10
        }))
        .unwrap();
        assert_eq!(
            minimal,
            Request::ReportBackgroundWebUsage {
                targets: vec![WebUsageTarget { domain: "reddit.com".to_owned(), url: None }],
                foreground_target: None,
                duration_secs: 10,
            }
        );
        let minimal_val = serde_json::to_value(&minimal).unwrap();
        assert!(minimal_val.get("foreground_target").is_none());
        assert!(minimal_val["targets"][0].get("url").is_none());
    }

    #[test]
    fn url_check_allowance_remaining_serde_compat() {
        let with_remaining = Response::UrlCheck {
            url: "https://reddit.com/".to_owned(),
            blocked: false,
            matched_blocks: vec![],
            matched_block_names: vec![],
            allowance_remaining_secs: Some(720),
        };
        let with_remaining_json = serde_json::to_value(&with_remaining).unwrap();
        assert_eq!(with_remaining_json["allowance_remaining_secs"], 720);
        assert_eq!(serde_json::from_value::<Response>(with_remaining_json).unwrap(), with_remaining);

        let legacy: Response = serde_json::from_value(serde_json::json!({
            "kind": "url_check",
            "url": "https://reddit.com/",
            "blocked": false,
            "matched_blocks": [],
            "matched_block_names": []
        }))
        .unwrap();
        assert_eq!(
            legacy,
            Response::UrlCheck {
                url: "https://reddit.com/".to_owned(),
                blocked: false,
                matched_blocks: vec![],
                matched_block_names: vec![],
                allowance_remaining_secs: None,
            }
        );
    }

    #[test]
    fn refill_period_serde_round_trip_and_legacy_defaults() {
        use bastion_core::{AllowanceStatus, BlockSettings, DailyAllowance, RefillPeriod};

        let block_id = Uuid::from_u128(123);
        let periods = [
            RefillPeriod::Daily,
            RefillPeriod::Weekly,
            RefillPeriod::RollingWindow { window_secs: 7200 },
            RefillPeriod::PerBlockSession,
        ];

        for period in periods {
            let mut settings = BlockSettings::new("Flexible");
            settings.allowance =
                Some(DailyAllowance { daily_limit_secs: 1800, count_background: false, refill_period: period });
            let settings_val = serde_json::to_value(&settings).unwrap();
            let settings_round: BlockSettings = serde_json::from_value(settings_val).unwrap();
            assert_eq!(settings_round, settings);

            let status = AllowanceStatus {
                block_id,
                block_name: "Flexible".to_owned(),
                date: "2026-12-20".to_owned(),
                daily_limit_secs: 1800,
                used_secs: 300,
                remaining_secs: 1500,
                exhausted: false,
                count_background: false,
                refill_period: period,
            };
            let status_val = serde_json::to_value(&status).unwrap();
            let status_round: AllowanceStatus = serde_json::from_value(status_val).unwrap();
            assert_eq!(status_round, status);
        }

        let legacy_settings: BlockSettings = serde_json::from_value(serde_json::json!({
            "name": "Legacy",
            "enabled": true,
            "allowance": { "daily_limit_secs": 900 }
        }))
        .unwrap();
        assert_eq!(legacy_settings.allowance.unwrap().refill_period, RefillPeriod::Daily);

        let legacy_status: AllowanceStatus = serde_json::from_value(serde_json::json!({
            "block_id": block_id,
            "block_name": "Legacy",
            "date": "2026-12-20",
            "daily_limit_secs": 900,
            "used_secs": 0,
            "remaining_secs": 900,
            "exhausted": false
        }))
        .unwrap();
        assert_eq!(legacy_status.refill_period, RefillPeriod::Daily);
    }
}
