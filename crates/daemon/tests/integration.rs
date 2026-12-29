//! End-to-end integration tests driving a real `bastiond` process over Unix IPC.

#![cfg(target_os = "linux")]

use std::ffi::OsStr;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use bastion_core::schedule::MINUTES_PER_DAY;
use bastion_core::{
    Block, BlockSettings, BreakConfig, BreakPhase, DailyAllowance, FrozenError, FrozenMode, FrozenSession, Lock,
    MAX_WEEKLY_SECS, Mode, PolicyError, RefillPeriod, Schedule, StatsError, TimeSlot, UsageEntry, UsageKind, Weakening,
    Weekday, format_local_date,
};
use bastion_ipc::{
    ApiError, AppEnforcerKind, BrowserKind, Client, ClientProof, FrozenStatus, LockInfo, LockSpec, Request, Response,
    SessionLockerKind, WebEnforcerKind, WindowTrackerKind,
};
use bastion_platform::ClockGuard as _;
use bastion_platform_linux::{BEGIN_MARKER, BoottimeClockGuard};
use jiff::{SignedDuration, Timestamp, ZonedDateTime};
use rustix::process::{Pid, Signal, kill_process};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use uuid::Uuid;

#[allow(dead_code)]
#[path = "../src/heartbeat.rs"]
mod heartbeat;
#[allow(dead_code)]
#[path = "../src/store.rs"]
mod store;

use store::{PersistedClockAnchor, Store};

struct DaemonProcess {
    child: Child,
}

impl DaemonProcess {
    async fn spawn(socket: &Path, db: &Path, boot_id: Option<&str>) -> Self {
        Self::spawn_with_args(socket, db, boot_id, &[] as &[&str]).await
    }

    async fn spawn_with_args<I, S>(socket: &Path, db: &Path, boot_id: Option<&str>, extra_args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_bastiond"));
        cmd.arg("--socket").arg(socket).arg("--db").arg(db).stdout(Stdio::null()).stderr(Stdio::null());
        if let Some(id) = boot_id {
            cmd.arg("--boot-id").arg(id);
        }
        cmd.args(extra_args);
        let child = cmd.spawn().expect("failed to spawn bastiond");
        wait_for_socket(socket).await;
        Self { child }
    }

    async fn stop_gracefully(mut self) {
        let raw_pid = i32::try_from(self.child.id().expect("child has pid")).expect("pid fits i32");
        let pid = Pid::from_raw(raw_pid).expect("non-zero pid");
        kill_process(pid, Signal::TERM).expect("failed to send SIGTERM");
        let status = tokio::time::timeout(Duration::from_secs(5), self.child.wait())
            .await
            .expect("daemon did not exit within 5s")
            .expect("failed to wait for daemon");
        assert!(status.success(), "daemon exited with non-zero status: {status}");
    }
}

impl Drop for DaemonProcess {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

async fn wait_for_socket(socket: &Path) {
    for _ in 0..100 {
        if socket.exists() && Client::connect(socket).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("daemon socket `{}` did not become ready in time", socket.display());
}

fn expect_block(resp: Response) -> bastion_ipc::BlockInfo {
    match resp {
        Response::Block(info) => info,
        other => panic!("expected Block response, got {other:?}"),
    }
}

fn expect_rejected(resp: Response) -> Weakening {
    match resp {
        Response::Error { error: ApiError::Policy { source: PolicyError::Rejected { weakening, .. } } } => weakening,
        other => panic!("expected PolicyError::Rejected, got {other:?}"),
    }
}

#[tokio::test]
async fn timer_lock_policy_and_persistence_across_restart() {
    let tmp = TempDir::new().unwrap();
    let socket = tmp.path().join("bastiond.sock");
    let db = tmp.path().join("state.db");

    // 1. Start daemon and create a block.
    let daemon = DaemonProcess::spawn(&socket, &db, Some("boot-test-1")).await;
    let mode = std::fs::metadata(&socket).unwrap().permissions().mode() & 0o777;
    let expected_mode = if rustix::process::geteuid().is_root() { 0o666 } else { 0o600 };
    assert_eq!(mode, expected_mode, "unexpected socket permissions: {mode:#o}");
    let mut client = Client::connect(&socket).await.unwrap();

    let Response::Status(status) = client.call(&Request::Status).await.unwrap() else {
        panic!("expected status response");
    };
    assert_eq!(status.block_count, 0);
    assert_eq!(status.boot_id, "boot-test-1");

    let mut settings = BlockSettings::new("social");
    settings.web_rules = vec!["reddit.com".parse().unwrap()];
    let created = expect_block(client.call(&Request::CreateBlock { settings, lock: None }).await.unwrap());
    assert!(!created.locked && created.active);

    // 2. Lock the block with a 1-hour timer.
    let locked = expect_block(
        client
            .call(&Request::SetLock {
                id: created.id,
                lock: LockSpec::Timer { duration_secs: 3600 },
                proof: ClientProof::None,
            })
            .await
            .unwrap(),
    );
    assert!(locked.locked);
    let LockInfo::Until { end: first_end } = locked.lock else {
        panic!("expected until lock");
    };

    // 3. Weakening updates (removing a rule, shortening timer) must be rejected.
    let mut weaker = locked.settings.clone();
    weaker.web_rules.clear();
    let resp = client
        .call(&Request::UpdateBlock { id: created.id, settings: weaker, lock: None, proof: ClientProof::None })
        .await
        .unwrap();
    assert!(matches!(expect_rejected(resp), Weakening::WebRuleRemoved(_)));

    let resp = client
        .call(&Request::SetLock {
            id: created.id,
            lock: LockSpec::Timer { duration_secs: 60 },
            proof: ClientProof::None,
        })
        .await
        .unwrap();
    assert_eq!(expect_rejected(resp), Weakening::LockWeakened);

    // 4. Strengthening update (adding a rule + extending timer) must be accepted.
    let mut stronger = locked.settings.clone();
    stronger.web_rules.push("twitter.com".parse().unwrap());
    let updated = expect_block(
        client
            .call(&Request::UpdateBlock {
                id: created.id,
                settings: stronger,
                lock: Some(LockSpec::Timer { duration_secs: 7200 }),
                proof: ClientProof::None,
            })
            .await
            .unwrap(),
    );
    assert_eq!(updated.settings.web_rules.len(), 2);
    let LockInfo::Until { end: extended_end } = updated.lock else {
        panic!("expected until lock");
    };
    assert!(extended_end > first_end);

    // 5. Graceful restart and verify persistence.
    drop(client);
    daemon.stop_gracefully().await;
    assert!(!socket.exists(), "socket should be removed on clean shutdown");

    let daemon = DaemonProcess::spawn(&socket, &db, Some("boot-test-1")).await;
    let mut client = Client::connect(&socket).await.unwrap();

    let reloaded = expect_block(client.call(&Request::GetBlock { id: created.id }).await.unwrap());
    assert_eq!(reloaded.settings.name, "social");
    assert_eq!(reloaded.settings.web_rules.len(), 2);
    assert!(reloaded.locked);
    assert_eq!(reloaded.lock, LockInfo::Until { end: extended_end });

    // Weakening (deleting) is still rejected after restart.
    let resp = client.call(&Request::DeleteBlock { id: created.id, proof: ClientProof::None }).await.unwrap();
    assert_eq!(expect_rejected(resp), Weakening::Delete);

    drop(client);
    daemon.stop_gracefully().await;
}

#[tokio::test]
async fn random_text_challenge_and_unlock_flow() {
    let tmp = TempDir::new().unwrap();
    let socket = tmp.path().join("bastiond.sock");
    let db = tmp.path().join("state.db");

    let daemon = DaemonProcess::spawn(&socket, &db, Some("boot-test-2")).await;
    let mut client = Client::connect(&socket).await.unwrap();

    let settings = BlockSettings::new("games");
    let Response::Block(created) =
        client.call(&Request::CreateBlock { settings, lock: Some(LockSpec::RandomText { length: 16 }) }).await.unwrap()
    else {
        panic!("expected block");
    };
    assert!(created.locked);

    let Response::RandomTextChallenge { challenge_id, block_id, text } =
        client.call(&Request::RequestRandomTextChallenge { id: created.id }).await.unwrap()
    else {
        panic!("expected challenge");
    };
    assert_eq!(block_id, created.id);
    assert_eq!(text.len(), 16);

    // Wrong text is rejected.
    let resp = client
        .call(&Request::Unlock {
            id: created.id,
            proof: ClientProof::RandomText { challenge_id, typed: "wrong".into() },
        })
        .await
        .unwrap();
    assert!(matches!(resp, Response::Error { error: ApiError::Policy { source: PolicyError::InvalidProof { .. } } }));

    // Exact challenge text unlocks the block.
    let Response::Block(unlocked) = client
        .call(&Request::Unlock { id: created.id, proof: ClientProof::RandomText { challenge_id, typed: text } })
        .await
        .unwrap()
    else {
        panic!("expected unlocked block");
    };
    assert!(!unlocked.locked);
    assert_eq!(unlocked.lock, LockInfo::None);

    // Now deletion succeeds.
    let Response::Deleted { id } =
        client.call(&Request::DeleteBlock { id: created.id, proof: ClientProof::None }).await.unwrap()
    else {
        panic!("expected deleted");
    };
    assert_eq!(id, created.id);

    drop(client);
    daemon.stop_gracefully().await;
}

fn slot_for_window(start_dt: jiff::civil::DateTime, end_dt: jiff::civil::DateTime) -> TimeSlot {
    let day = Weekday::from(start_dt.weekday());
    let start = u16::try_from(start_dt.hour()).expect("hour") * 60 + u16::try_from(start_dt.minute()).expect("min");
    let raw_end = u16::try_from(end_dt.hour()).expect("hour") * 60 + u16::try_from(end_dt.minute()).expect("min");
    let end = if raw_end == 0 { MINUTES_PER_DAY } else { raw_end };
    TimeSlot::new(day, start, end).expect("valid non-empty time slot")
}

#[tokio::test]
async fn hosts_fallback_enforces_and_cleans_up() {
    let tmp = TempDir::new().unwrap();
    let socket = tmp.path().join("bastiond.sock");
    let db = tmp.path().join("state.db");
    let hosts_file = tmp.path().join("hosts");
    std::fs::write(&hosts_file, "127.0.0.1 localhost\n").unwrap();

    let daemon = DaemonProcess::spawn_with_args(
        &socket,
        &db,
        Some("boot-hosts-1"),
        ["--web-enforcer", "hosts", "--hosts-file", hosts_file.to_str().unwrap()],
    )
    .await;
    let mut client = Client::connect(&socket).await.unwrap();

    let Response::Status(status) = client.call(&Request::Status).await.unwrap() else {
        panic!("expected status response");
    };
    assert_eq!(status.web_enforcer.kind, WebEnforcerKind::HostsFallback);
    assert!(!status.web_enforcer.active);

    let mut settings = BlockSettings::new("distractions");
    settings.web_rules = vec!["reddit.com".parse().unwrap(), "youtube.com/shorts".parse().unwrap()];
    let created = expect_block(client.call(&Request::CreateBlock { settings, lock: None }).await.unwrap());

    let Response::Status(status) = client.call(&Request::Status).await.unwrap() else {
        panic!("expected status response");
    };
    assert_eq!(status.web_enforcer.kind, WebEnforcerKind::HostsFallback);
    assert!(status.web_enforcer.active);

    let Response::DomainCheck { host, blocked, matched_blocks } =
        client.call(&Request::CheckDomain { host: "www.reddit.com".into() }).await.unwrap()
    else {
        panic!("expected domain check response");
    };
    assert_eq!(host, "www.reddit.com");
    assert!(blocked);
    assert_eq!(matched_blocks, vec![created.id]);

    let Response::DomainCheck { host, blocked, matched_blocks } =
        client.call(&Request::CheckDomain { host: "youtube.com".into() }).await.unwrap()
    else {
        panic!("expected domain check response");
    };
    assert_eq!(host, "youtube.com");
    assert!(!blocked);
    assert_eq!(matched_blocks, Vec::<bastion_core::BlockId>::new());

    let hosts_contents = std::fs::read_to_string(&hosts_file).unwrap();
    assert!(hosts_contents.contains("127.0.0.1 localhost"));
    assert!(hosts_contents.contains("0.0.0.0 reddit.com"));
    assert!(hosts_contents.contains("0.0.0.0 www.reddit.com"));

    // Disable block -> unblocks and clears managed hosts section.
    let mut disabled = created.settings.clone();
    disabled.enabled = false;
    let updated = expect_block(
        client
            .call(&Request::UpdateBlock { id: created.id, settings: disabled, lock: None, proof: ClientProof::None })
            .await
            .unwrap(),
    );
    assert!(!updated.active);

    let Response::DomainCheck { blocked, matched_blocks, .. } =
        client.call(&Request::CheckDomain { host: "reddit.com".into() }).await.unwrap()
    else {
        panic!("expected domain check response");
    };
    assert!(!blocked);
    assert_eq!(matched_blocks, Vec::<bastion_core::BlockId>::new());

    let Response::Status(status) = client.call(&Request::Status).await.unwrap() else {
        panic!("expected status response");
    };
    assert!(!status.web_enforcer.active);

    let hosts_contents = std::fs::read_to_string(&hosts_file).unwrap();
    assert!(hosts_contents.contains("127.0.0.1 localhost"));
    assert!(!hosts_contents.contains("reddit.com"));
    assert!(!hosts_contents.contains(BEGIN_MARKER));

    // Re-enable block -> hosts section is written again.
    let mut reenabled = updated.settings;
    reenabled.enabled = true;
    expect_block(
        client
            .call(&Request::UpdateBlock { id: created.id, settings: reenabled, lock: None, proof: ClientProof::None })
            .await
            .unwrap(),
    );
    let hosts_contents = std::fs::read_to_string(&hosts_file).unwrap();
    assert!(hosts_contents.contains("0.0.0.0 reddit.com"));

    // Graceful shutdown cleans up managed hosts entries.
    drop(client);
    daemon.stop_gracefully().await;
    let hosts_contents = std::fs::read_to_string(&hosts_file).unwrap();
    assert!(hosts_contents.contains("127.0.0.1 localhost"));
    assert!(!hosts_contents.contains("reddit.com"));
    assert!(!hosts_contents.contains(BEGIN_MARKER));
}

#[tokio::test]
async fn scheduled_block_respects_active_window() {
    let tmp = TempDir::new().unwrap();
    let socket = tmp.path().join("bastiond.sock");
    let db = tmp.path().join("state.db");
    let hosts_file = tmp.path().join("hosts");
    std::fs::write(&hosts_file, "127.0.0.1 localhost\n").unwrap();

    let now = ZonedDateTime::now().datetime();
    let active_slot = slot_for_window(
        now.checked_add(SignedDuration::from_hours(-1)).unwrap(),
        now.checked_add(SignedDuration::from_hours(1)).unwrap(),
    );
    let inactive_slot = slot_for_window(
        now.checked_add(SignedDuration::from_hours(-3)).unwrap(),
        now.checked_add(SignedDuration::from_hours(-2)).unwrap(),
    );

    let daemon = DaemonProcess::spawn_with_args(
        &socket,
        &db,
        Some("boot-schedule-1"),
        ["--web-enforcer", "hosts", "--hosts-file", hosts_file.to_str().unwrap(), "--schedule-tick-secs", "1"],
    )
    .await;
    let mut client = Client::connect(&socket).await.unwrap();

    let mut active_settings = BlockSettings::new("active-window");
    active_settings.web_rules = vec!["reddit.com".parse().unwrap()];
    active_settings.schedule = Schedule::Weekly(vec![active_slot]);
    let active_block =
        expect_block(client.call(&Request::CreateBlock { settings: active_settings, lock: None }).await.unwrap());
    assert!(active_block.active);

    let mut inactive_settings = BlockSettings::new("past-window");
    inactive_settings.web_rules = vec!["news.com".parse().unwrap()];
    inactive_settings.schedule = Schedule::Weekly(vec![inactive_slot]);
    let inactive_block =
        expect_block(client.call(&Request::CreateBlock { settings: inactive_settings, lock: None }).await.unwrap());
    assert!(!inactive_block.active);

    let Response::DomainCheck { blocked, matched_blocks, .. } =
        client.call(&Request::CheckDomain { host: "reddit.com".into() }).await.unwrap()
    else {
        panic!("expected domain check response");
    };
    assert!(blocked);
    assert_eq!(matched_blocks, vec![active_block.id]);

    let Response::DomainCheck { blocked, matched_blocks, .. } =
        client.call(&Request::CheckDomain { host: "news.com".into() }).await.unwrap()
    else {
        panic!("expected domain check response");
    };
    assert!(!blocked);
    assert_eq!(matched_blocks, Vec::<bastion_core::BlockId>::new());

    let hosts_contents = std::fs::read_to_string(&hosts_file).unwrap();
    assert!(hosts_contents.contains("0.0.0.0 reddit.com"));
    assert!(!hosts_contents.contains("news.com"));

    drop(client);
    daemon.stop_gracefully().await;
}

fn find_nmh_binary() -> std::path::PathBuf {
    let daemon_bin = Path::new(env!("CARGO_BIN_EXE_bastiond"));
    let sibling = daemon_bin.with_file_name("bastion-nmh");
    if sibling.exists() {
        return sibling;
    }
    let cargo = option_env!("CARGO").unwrap_or("cargo");
    let status = std::process::Command::new(cargo)
        .args(["build", "-p", "bastion-nmh", "--bin", "bastion-nmh"])
        .status()
        .expect("invoke cargo build -p bastion-nmh --bin bastion-nmh");
    assert!(status.success(), "cargo build --bin bastion-nmh failed");
    assert!(sibling.exists(), "bastion-nmh binary missing at {}", sibling.display());
    sibling
}

async fn write_nmh_frame(stdin: &mut ChildStdin, value: &serde_json::Value) {
    let bytes = serde_json::to_vec(value).expect("serialize nmh request");
    let len = u32::try_from(bytes.len()).expect("fits u32");
    stdin.write_all(&len.to_ne_bytes()).await.expect("write nmh len");
    stdin.write_all(&bytes).await.expect("write nmh payload");
    stdin.flush().await.expect("flush nmh stdin");
}

async fn read_nmh_frame(stdout: &mut ChildStdout) -> serde_json::Value {
    let mut len_buf = [0u8; 4];
    stdout.read_exact(&mut len_buf).await.expect("read nmh len");
    let len = usize::try_from(u32::from_ne_bytes(len_buf)).expect("fits usize");
    let mut buf = vec![0u8; len];
    stdout.read_exact(&mut buf).await.expect("read nmh payload");
    serde_json::from_slice(&buf).expect("parse nmh response")
}

#[tokio::test]
async fn check_url_evaluates_path_keyword_and_allowlist_rules() {
    let tmp = TempDir::new().unwrap();
    let socket = tmp.path().join("bastiond.sock");
    let db = tmp.path().join("state.db");

    let daemon = DaemonProcess::spawn(&socket, &db, Some("boot-url-1")).await;
    let mut client = Client::connect(&socket).await.unwrap();

    // Empty/whitespace URL must be rejected.
    let empty_resp = client.call(&Request::CheckUrl { url: "   ".into() }).await.unwrap();
    assert!(matches!(empty_resp, Response::Error { error: ApiError::InvalidInput { .. } }));

    let mut shorts_settings = BlockSettings::new("shorts-block");
    shorts_settings.web_rules = vec!["youtube.com/shorts".parse().unwrap()];
    let shorts_block =
        expect_block(client.call(&Request::CreateBlock { settings: shorts_settings, lock: None }).await.unwrap());

    let mut casino_settings = BlockSettings::new("gambling-block");
    casino_settings.web_rules = vec!["keyword:casino".parse().unwrap()];
    let casino_block =
        expect_block(client.call(&Request::CreateBlock { settings: casino_settings, lock: None }).await.unwrap());

    // Path rule matches /shorts, does not match /watch.
    let Response::UrlCheck { url, blocked, matched_blocks, matched_block_names, .. } =
        client.call(&Request::CheckUrl { url: "https://youtube.com/shorts/abc".into() }).await.unwrap()
    else {
        panic!("expected UrlCheck");
    };
    assert_eq!(url, "https://youtube.com/shorts/abc");
    assert!(blocked);
    assert_eq!(matched_blocks, vec![shorts_block.id]);
    assert_eq!(matched_block_names, vec!["shorts-block"]);

    let Response::UrlCheck { blocked, matched_blocks, matched_block_names, .. } =
        client.call(&Request::CheckUrl { url: "https://youtube.com/watch?v=123".into() }).await.unwrap()
    else {
        panic!("expected UrlCheck");
    };
    assert!(!blocked);
    assert_eq!(matched_blocks, Vec::<bastion_core::BlockId>::new());
    assert_eq!(matched_block_names, Vec::<String>::new());

    // Keyword rule matches anywhere in URL.
    let Response::UrlCheck { blocked, matched_blocks, matched_block_names, .. } =
        client.call(&Request::CheckUrl { url: "https://example.org/play-casino-now".into() }).await.unwrap()
    else {
        panic!("expected UrlCheck");
    };
    assert!(blocked);
    assert_eq!(matched_blocks, vec![casino_block.id]);
    assert_eq!(matched_block_names, vec!["gambling-block"]);

    // Allowlist block blocks everything not matching its rules.
    let mut allow_settings = BlockSettings::new("docs-allow");
    allow_settings.mode = Mode::Allowlist;
    allow_settings.web_rules = vec!["docs.rs".parse().unwrap()];
    let allow_block =
        expect_block(client.call(&Request::CreateBlock { settings: allow_settings, lock: None }).await.unwrap());

    let Response::UrlCheck { blocked, matched_blocks, matched_block_names, .. } =
        client.call(&Request::CheckUrl { url: "https://docs.rs/tokio".into() }).await.unwrap()
    else {
        panic!("expected UrlCheck");
    };
    assert!(!blocked);
    assert_eq!(matched_blocks, Vec::<bastion_core::BlockId>::new());
    assert_eq!(matched_block_names, Vec::<String>::new());

    let Response::UrlCheck { blocked, matched_blocks, matched_block_names, .. } =
        client.call(&Request::CheckUrl { url: "https://news.ycombinator.com/".into() }).await.unwrap()
    else {
        panic!("expected UrlCheck");
    };
    assert!(blocked);
    assert_eq!(matched_blocks, vec![allow_block.id]);
    assert_eq!(matched_block_names, vec!["docs-allow"]);

    drop(client);
    daemon.stop_gracefully().await;
}

#[tokio::test]
async fn nmh_binary_bridges_heartbeats_url_checks_and_status() {
    let tmp = TempDir::new().unwrap();
    let socket = tmp.path().join("bastiond.sock");
    let db = tmp.path().join("state.db");

    let daemon = DaemonProcess::spawn(&socket, &db, Some("boot-nmh-1")).await;
    let mut client = Client::connect(&socket).await.unwrap();

    let mut settings = BlockSettings::new("focus");
    settings.web_rules = vec!["youtube.com/shorts".parse().unwrap()];
    let created = expect_block(client.call(&Request::CreateBlock { settings, lock: None }).await.unwrap());

    let nmh_bin = find_nmh_binary();
    let mut nmh = Command::new(nmh_bin)
        .arg("--socket")
        .arg(&socket)
        .arg("--browser")
        .arg("chrome")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn bastion-nmh");

    let mut stdin = nmh.stdin.take().expect("nmh stdin");
    let mut stdout = nmh.stdout.take().expect("nmh stdout");

    // 1. Heartbeat via NMH.
    write_nmh_frame(
        &mut stdin,
        &serde_json::json!({
            "id": 1,
            "type": "heartbeat",
            "extension_version": "0.1.0",
            "profile_id": "Default"
        }),
    )
    .await;
    let hb_ack = read_nmh_frame(&mut stdout).await;
    assert_eq!(hb_ack["id"], 1);
    assert_eq!(hb_ack["type"], "heartbeat_ack");
    assert_eq!(hb_ack["active_web_blocks"], true);
    assert!(hb_ack["next_heartbeat_secs"].as_u64().unwrap() > 0);
    assert!(hb_ack["server_time"].as_str().is_some());

    // 2. Blocked URL check via NMH.
    write_nmh_frame(
        &mut stdin,
        &serde_json::json!({
            "id": 2,
            "type": "check_url",
            "url": "https://youtube.com/shorts/xyz"
        }),
    )
    .await;
    let blocked_resp = read_nmh_frame(&mut stdout).await;
    assert_eq!(blocked_resp["id"], 2);
    assert_eq!(blocked_resp["type"], "url_check");
    assert_eq!(blocked_resp["blocked"], true);
    assert_eq!(blocked_resp["matched_blocks"], serde_json::json!([created.id]));
    assert_eq!(blocked_resp["matched_block_names"], serde_json::json!(["focus"]));

    // 3. Allowed URL check via NMH.
    write_nmh_frame(
        &mut stdin,
        &serde_json::json!({
            "id": 3,
            "type": "check_url",
            "url": "https://docs.rs/anyhow"
        }),
    )
    .await;
    let allowed_resp = read_nmh_frame(&mut stdout).await;
    assert_eq!(allowed_resp["id"], 3);
    assert_eq!(allowed_resp["type"], "url_check");
    assert_eq!(allowed_resp["blocked"], false);
    assert_eq!(allowed_resp["matched_blocks"], serde_json::json!([]));
    assert_eq!(allowed_resp["matched_block_names"], serde_json::json!([]));

    // 4. Status via NMH.
    write_nmh_frame(&mut stdin, &serde_json::json!({ "id": 4, "type": "status" })).await;
    let nmh_status = read_nmh_frame(&mut stdout).await;
    assert_eq!(nmh_status["id"], 4);
    assert_eq!(nmh_status["type"], "status");
    assert_eq!(nmh_status["active_block_count"], 1);
    assert_eq!(nmh_status["locked_block_count"], 0);

    // 5. Daemon Status reports the active Chrome heartbeat.
    let Response::Status(daemon_status) = client.call(&Request::Status).await.unwrap() else {
        panic!("expected daemon status");
    };
    assert_eq!(daemon_status.browser_enforcer.active_heartbeats.len(), 1);
    assert_eq!(daemon_status.browser_enforcer.active_heartbeats[0].browser, BrowserKind::Chrome);
    assert_eq!(daemon_status.browser_enforcer.active_heartbeats[0].extension_version, "0.1.0");
    assert!(daemon_status.browser_enforcer.active_heartbeats[0].healthy);

    // Closing stdin causes bastion-nmh to exit cleanly with code 0.
    drop(stdin);
    let nmh_exit = tokio::time::timeout(Duration::from_secs(5), nmh.wait())
        .await
        .expect("nmh did not exit on EOF")
        .expect("wait nmh");
    assert!(nmh_exit.success(), "bastion-nmh exited with {nmh_exit}");

    drop(client);
    daemon.stop_gracefully().await;
}

#[tokio::test]
async fn browser_enforcer_installs_nmh_manifests_without_managed_policies() {
    let tmp = TempDir::new().unwrap();
    let socket = tmp.path().join("bastiond.sock");
    let db = tmp.path().join("state.db");
    let policy_root = tmp.path().join("policy-root");

    let daemon = DaemonProcess::spawn_with_args(
        &socket,
        &db,
        Some("boot-browser-1"),
        [
            "--browser-enforcer",
            "enforce",
            "--browser-policy-root",
            policy_root.to_str().unwrap(),
            "--heartbeat-grace-secs",
            "60",
        ],
    )
    .await;
    let mut client = Client::connect(&socket).await.unwrap();

    let chrome_nmh = policy_root.join("etc/opt/chrome/native-messaging-hosts/com.bastion.nmh.json");
    let firefox_nmh = policy_root.join("usr/lib/mozilla/native-messaging-hosts/com.bastion.nmh.json");
    let chrome_policy = policy_root.join("etc/opt/chrome/policies/managed/bastion.json");
    let firefox_policy = policy_root.join("etc/firefox/policies/policies.json");
    assert!(chrome_nmh.exists());
    assert!(firefox_nmh.exists());
    assert!(!chrome_policy.exists());
    assert!(!firefox_policy.exists());

    let Response::Status(status) = client.call(&Request::Status).await.unwrap() else {
        panic!("expected daemon status");
    };
    assert!(!status.browser_enforcer.policy_active);

    // Creating an active web block installs NMH manifests without writing managed policy files.
    let mut settings = BlockSettings::new("web-block");
    settings.web_rules = vec!["youtube.com/shorts".parse().unwrap()];
    let created = expect_block(client.call(&Request::CreateBlock { settings, lock: None }).await.unwrap());

    assert!(chrome_nmh.exists());
    assert!(firefox_nmh.exists());
    assert!(!chrome_policy.exists());
    assert!(!firefox_policy.exists());

    let Response::Status(status) = client.call(&Request::Status).await.unwrap() else {
        panic!("expected daemon status");
    };
    assert!(status.browser_enforcer.policy_active);
    assert!(status.browser_enforcer.heartbeat_enforcement_active);
    assert!(status.browser_enforcer.managed_browsers.contains(&BrowserKind::Chrome));
    assert!(status.browser_enforcer.managed_browsers.contains(&BrowserKind::Firefox));

    // Deleting the block preserves NMH manifests and leaves no managed policy files.
    let Response::Deleted { id } =
        client.call(&Request::DeleteBlock { id: created.id, proof: ClientProof::None }).await.unwrap()
    else {
        panic!("expected Deleted");
    };
    assert_eq!(id, created.id);
    assert!(chrome_nmh.exists());
    assert!(firefox_nmh.exists());
    assert!(!chrome_policy.exists());
    assert!(!firefox_policy.exists());

    // Re-creating a web block keeps NMH manifests intact, and daemon shutdown preserves them.
    let mut settings2 = BlockSettings::new("web-block-2");
    settings2.web_rules = vec!["reddit.com".parse().unwrap()];
    expect_block(client.call(&Request::CreateBlock { settings: settings2, lock: None }).await.unwrap());
    assert!(chrome_nmh.exists());
    assert!(firefox_nmh.exists());
    assert!(!chrome_policy.exists());
    assert!(!firefox_policy.exists());

    drop(client);
    daemon.stop_gracefully().await;
    assert!(chrome_nmh.exists());
    assert!(firefox_nmh.exists());
    assert!(!chrome_policy.exists());
    assert!(!firefox_policy.exists());
}

#[tokio::test]
async fn browser_without_extension_gets_prompt_then_sigterm_via_synthetic_proc_root() {
    use std::os::unix::fs::MetadataExt as _;
    use std::os::unix::process::ExitStatusExt as _;

    use bastion_ipc::ExtensionPromptState;

    let tmp = TempDir::new().unwrap();
    let socket = tmp.path().join("bastiond.sock");
    let db = tmp.path().join("state.db");
    let policy_root = tmp.path().join("policy-root");
    let proc_root = tmp.path().join("proc");
    std::fs::create_dir_all(&proc_root).unwrap();

    let mut fake_browser = tokio::process::Command::new("sleep")
        .arg("60")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn fake browser process");
    let fake_pid = fake_browser.id().expect("fake pid");
    let uid = std::fs::metadata("/proc/self").unwrap().uid();
    let proc_entry = proc_root.join(fake_pid.to_string());
    std::fs::create_dir_all(&proc_entry).unwrap();
    std::fs::write(proc_entry.join("comm"), "chrome\n").unwrap();
    std::fs::write(proc_entry.join("status"), format!("PPid:\t1\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")).unwrap();

    let daemon = DaemonProcess::spawn_with_args(
        &socket,
        &db,
        Some("boot-extension-prompt"),
        [
            "--browser-enforcer",
            "enforce",
            "--browser-policy-root",
            policy_root.to_str().unwrap(),
            "--browser-proc-root",
            proc_root.to_str().unwrap(),
            "--heartbeat-timeout-secs",
            "1",
            "--extension-install-grace-secs",
            "3",
            "--heartbeat-check-secs",
            "1",
        ],
    )
    .await;
    let mut client = Client::connect(&socket).await.unwrap();

    let mut settings = BlockSettings::new("extension-window");
    settings.web_rules = vec!["reddit.com".parse().unwrap()];
    expect_block(client.call(&Request::CreateBlock { settings, lock: None }).await.unwrap());

    let mut saw_missing = None;
    for _ in 0..100 {
        if let Response::Status(status) = client.call(&Request::Status).await.unwrap()
            && let Some(prompt) =
                status.browser_enforcer.extension_prompts.iter().find(|p| p.browser == BrowserKind::Chrome)
            && prompt.state == ExtensionPromptState::Missing
        {
            saw_missing = Some(prompt.clone());
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let prompt = saw_missing.expect("missing prompt emitted for Chrome");
    assert_eq!(prompt.grace_total_secs, 3);
    assert!(prompt.grace_remaining_secs <= 3);
    assert!(fake_browser.try_wait().unwrap().is_none(), "browser must stay open during the install window");

    let exit = tokio::time::timeout(Duration::from_secs(15), fake_browser.wait())
        .await
        .expect("daemon must terminate the browser when the window expires")
        .expect("wait fake browser");
    assert_eq!(exit.signal(), Some(15), "expiry sends SIGTERM");

    let mut saw_expired = false;
    for _ in 0..50 {
        if let Response::Status(status) = client.call(&Request::Status).await.unwrap()
            && status.browser_enforcer.extension_prompts.iter().any(|p| {
                p.browser == BrowserKind::Chrome
                    && p.state == ExtensionPromptState::Expired
                    && p.grace_remaining_secs == 0
            })
        {
            saw_expired = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(saw_expired, "expired prompt remains visible after the browser closes");

    drop(client);
    daemon.stop_gracefully().await;
}

fn check_app_req(
    exe: Option<&str>,
    name: Option<&str>,
    sha256: Option<&str>,
    flatpak_id: Option<&str>,
    snap_name: Option<&str>,
    appimage: Option<&str>,
    desktop_id: Option<&str>,
) -> Request {
    Request::CheckApp {
        exe: exe.map(str::to_owned),
        name: name.map(str::to_owned),
        sha256: sha256.map(str::to_owned),
        flatpak_id: flatpak_id.map(str::to_owned),
        snap_name: snap_name.map(str::to_owned),
        appimage: appimage.map(str::to_owned),
        desktop_id: desktop_id.map(str::to_owned),
    }
}

async fn assert_app_blocked(
    client: &mut Client,
    req: Request,
    expected_id: bastion_core::BlockId,
    expected_name: &str,
) {
    let Response::AppCheck { blocked, matched_blocks, matched_block_names } = client.call(&req).await.unwrap() else {
        panic!("expected AppCheck");
    };
    assert!(blocked);
    assert_eq!(matched_blocks, vec![expected_id]);
    assert_eq!(matched_block_names, vec![expected_name]);
}

async fn assert_app_allowed(client: &mut Client, req: Request) {
    let Response::AppCheck { blocked, matched_blocks, matched_block_names } = client.call(&req).await.unwrap() else {
        panic!("expected AppCheck");
    };
    assert!(!blocked);
    assert_eq!(matched_blocks, Vec::<bastion_core::BlockId>::new());
    assert_eq!(matched_block_names, Vec::<String>::new());
}

#[tokio::test]
async fn check_app_evaluates_exe_name_hash_flatpak_snap_appimage_and_desktop_rules() {
    let tmp = TempDir::new().unwrap();
    let socket = tmp.path().join("bastiond.sock");
    let db = tmp.path().join("state.db");

    let daemon = DaemonProcess::spawn_with_args(&socket, &db, Some("boot-app-1"), ["--app-enforcer", "none"]).await;
    let mut client = Client::connect(&socket).await.unwrap();

    // 1. `--app-enforcer none` reports AppEnforcerKind::None and active == false.
    let Response::Status(status) = client.call(&Request::Status).await.unwrap() else {
        panic!("expected daemon status");
    };
    assert_eq!(status.app_enforcer.kind, AppEnforcerKind::None);
    assert!(!status.app_enforcer.active);

    // 2. Empty / whitespace CheckApp returns ApiError::InvalidInput.
    for empty_req in [
        check_app_req(None, None, None, None, None, None, None),
        check_app_req(Some("   "), None, None, None, None, None, None),
    ] {
        let resp = client.call(&empty_req).await.unwrap();
        assert!(matches!(resp, Response::Error { error: ApiError::InvalidInput { .. } }));
    }

    // 3. Create block covering all 7 AppRule forms and verify each evaluates accurately.
    let digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let mut settings = BlockSettings::new("apps-all");
    settings.app_rules = vec![
        "/usr/bin/steam".parse().unwrap(),
        "discord".parse().unwrap(),
        format!("sha256:{digest}").parse().unwrap(),
        "flatpak:org.telegram.desktop".parse().unwrap(),
        "snap:spotify".parse().unwrap(),
        "appimage:Obsidian.AppImage".parse().unwrap(),
        "desktop:lutris.desktop".parse().unwrap(),
    ];
    let created = expect_block(client.call(&Request::CreateBlock { settings, lock: None }).await.unwrap());

    let upper_digest = digest.to_ascii_uppercase();
    for req in [
        check_app_req(Some("/usr/bin/steam"), None, None, None, None, None, None),
        check_app_req(None, Some("discord"), None, None, None, None, None),
        check_app_req(Some("/opt/discord/discord"), None, None, None, None, None, None),
        check_app_req(None, None, Some(&upper_digest), None, None, None, None),
        check_app_req(None, None, None, Some("org.telegram.desktop"), None, None, None),
        check_app_req(None, None, None, None, Some("spotify"), None, None),
        check_app_req(None, None, None, None, None, Some("/tmp/Obsidian.AppImage"), None),
        check_app_req(Some("/home/user/Applications/Obsidian.AppImage"), None, None, None, None, None, None),
        check_app_req(None, None, None, None, None, None, Some("lutris.desktop")),
    ] {
        assert_app_blocked(&mut client, req, created.id, "apps-all").await;
    }
    assert_app_allowed(&mut client, check_app_req(Some("/usr/bin/vim"), None, None, None, None, None, None)).await;

    // 4. Disabling/enabling the block toggles AppCheck.blocked.
    let mut disabled = created.settings.clone();
    disabled.enabled = false;
    let updated = expect_block(
        client
            .call(&Request::UpdateBlock { id: created.id, settings: disabled, lock: None, proof: ClientProof::None })
            .await
            .unwrap(),
    );
    assert!(!updated.active);
    assert_app_allowed(&mut client, check_app_req(Some("/usr/bin/steam"), None, None, None, None, None, None)).await;

    let mut reenabled = updated.settings;
    reenabled.enabled = true;
    expect_block(
        client
            .call(&Request::UpdateBlock { id: created.id, settings: reenabled, lock: None, proof: ClientProof::None })
            .await
            .unwrap(),
    );
    assert_app_blocked(
        &mut client,
        check_app_req(Some("/usr/bin/steam"), None, None, None, None, None, None),
        created.id,
        "apps-all",
    )
    .await;

    // 5. Active vs inactive schedule windows toggle AppCheck.blocked.
    let today = Weekday::from(ZonedDateTime::now().datetime().weekday());
    let tomorrow = Weekday::ALL[(today.index() + 1) % Weekday::ALL.len()];

    let mut active_sched = BlockSettings::new("apps-active-window");
    active_sched.app_rules = vec!["vlc".parse().unwrap()];
    active_sched.schedule = Schedule::Weekly(vec![TimeSlot::new(today, 0, MINUTES_PER_DAY).unwrap()]);
    let active_block =
        expect_block(client.call(&Request::CreateBlock { settings: active_sched, lock: None }).await.unwrap());
    assert!(active_block.active);

    let mut inactive_sched = BlockSettings::new("apps-inactive-window");
    inactive_sched.app_rules = vec!["mpv".parse().unwrap()];
    inactive_sched.schedule = Schedule::Weekly(vec![TimeSlot::new(tomorrow, 0, MINUTES_PER_DAY).unwrap()]);
    let inactive_block =
        expect_block(client.call(&Request::CreateBlock { settings: inactive_sched, lock: None }).await.unwrap());
    assert!(!inactive_block.active);

    assert_app_blocked(
        &mut client,
        check_app_req(None, Some("vlc"), None, None, None, None, None),
        active_block.id,
        "apps-active-window",
    )
    .await;
    assert_app_allowed(&mut client, check_app_req(None, Some("mpv"), None, None, None, None, None)).await;

    drop(client);
    daemon.stop_gracefully().await;
}

async fn run_check_locks(socket: &Path, db: &Path, boot_id: &str) -> std::process::ExitStatus {
    Command::new(env!("CARGO_BIN_EXE_bastiond"))
        .arg("--check-locks")
        .arg("--socket")
        .arg(socket)
        .arg("--db")
        .arg(db)
        .arg("--boot-id")
        .arg(boot_id)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .expect("run bastiond --check-locks")
}

#[tokio::test]
async fn check_locks_reports_zero_when_unlocked_and_one_when_locked_online_and_offline() {
    let tmp = TempDir::new().unwrap();
    let socket = tmp.path().join("bastiond.sock");
    let db = tmp.path().join("state.db");

    // Missing DB -> exit 0.
    let status = run_check_locks(&socket, &db, "boot-check-1").await;
    assert_eq!(status.code(), Some(0));

    // Running daemon with unlocked block -> exit 0.
    let daemon = DaemonProcess::spawn(&socket, &db, Some("boot-check-1")).await;
    let mut client = Client::connect(&socket).await.unwrap();

    let mut settings = BlockSettings::new("locked-block");
    settings.web_rules = vec!["reddit.com".parse().unwrap()];
    let created = expect_block(client.call(&Request::CreateBlock { settings, lock: None }).await.unwrap());
    assert_eq!(run_check_locks(&socket, &db, "boot-check-1").await.code(), Some(0));

    // Lock the block -> online --check-locks exits 1.
    expect_block(
        client
            .call(&Request::SetLock {
                id: created.id,
                lock: LockSpec::Timer { duration_secs: 3600 },
                proof: ClientProof::None,
            })
            .await
            .unwrap(),
    );
    assert_eq!(run_check_locks(&socket, &db, "boot-check-1").await.code(), Some(1));

    // Stop daemon -> offline --check-locks reads SQLite read-only and still exits 1.
    drop(client);
    daemon.stop_gracefully().await;
    assert_eq!(run_check_locks(&socket, &db, "boot-check-1").await.code(), Some(1));
}

#[tokio::test]
async fn check_locks_uses_boottime_for_expired_lock_while_offline() {
    let tmp = TempDir::new().unwrap();
    let socket = tmp.path().join("missing.sock");
    let db = tmp.path().join("state.db");
    let boot_id = "boot-offline-exp";

    let now = Timestamp::now().as_second();
    let boottime_anchor_secs =
        i64::try_from(BoottimeClockGuard::new().boottime().expect("read CLOCK_BOOTTIME").as_secs())
            .expect("boottime fits i64");

    {
        let store = Store::open(&db).unwrap();
        store
            .save_clock_anchor(&PersistedClockAnchor {
                boot_id: boot_id.to_owned(),
                wall_anchor_secs: now - 30,
                boottime_anchor_secs,
                high_water_wall_secs: now - 30,
            })
            .unwrap();

        let mut expired_block = Block::new(Uuid::from_u128(101), BlockSettings::new("expired-timer"));
        expired_block.lock = Lock::Until { end: Timestamp::from_second(now - 5).unwrap() };
        store.upsert(&expired_block).unwrap();
    }

    assert_eq!(run_check_locks(&socket, &db, boot_id).await.code(), Some(0));

    {
        let store = Store::open(&db).unwrap();
        let mut active_block = Block::new(Uuid::from_u128(102), BlockSettings::new("active-timer"));
        active_block.lock = Lock::Until { end: Timestamp::from_second(now + 3600).unwrap() };
        store.upsert(&active_block).unwrap();
    }

    assert_eq!(run_check_locks(&socket, &db, boot_id).await.code(), Some(1));
}

#[tokio::test]
async fn tamper_repair_loop_restores_hosts_and_browser_policy_files() {
    let tmp = TempDir::new().unwrap();
    let socket = tmp.path().join("bastiond.sock");
    let db = tmp.path().join("state.db");
    let hosts_file = tmp.path().join("hosts");
    let policy_root = tmp.path().join("policy-root");
    std::fs::write(&hosts_file, "127.0.0.1 localhost\n").unwrap();

    let daemon = DaemonProcess::spawn_with_args(
        &socket,
        &db,
        Some("boot-tamper-1"),
        [
            "--web-enforcer",
            "hosts",
            "--hosts-file",
            hosts_file.to_str().unwrap(),
            "--browser-enforcer",
            "enforce",
            "--browser-policy-root",
            policy_root.to_str().unwrap(),
            "--heartbeat-grace-secs",
            "60",
            "--nft-check-secs",
            "60",
        ],
    )
    .await;
    let mut client = Client::connect(&socket).await.unwrap();

    let mut settings = BlockSettings::new("tamper-test");
    settings.web_rules = vec!["reddit.com".parse().unwrap()];
    expect_block(client.call(&Request::CreateBlock { settings, lock: None }).await.unwrap());

    let chrome_nmh = policy_root.join("etc/opt/chrome/native-messaging-hosts/com.bastion.nmh.json");
    let firefox_nmh = policy_root.join("usr/lib/mozilla/native-messaging-hosts/com.bastion.nmh.json");
    let chrome_policy = policy_root.join("etc/opt/chrome/policies/managed/bastion.json");
    let firefox_policy = policy_root.join("etc/firefox/policies/policies.json");
    assert!(std::fs::read_to_string(&hosts_file).unwrap().contains("0.0.0.0 reddit.com"));
    assert!(chrome_nmh.exists());
    assert!(firefox_nmh.exists());
    assert!(!chrome_policy.exists());
    assert!(!firefox_policy.exists());

    // Simulate external tampering with hosts, Chrome NMH, and Firefox NMH manifest files.
    std::fs::write(&hosts_file, "127.0.0.1 localhost\n").unwrap();
    std::fs::remove_file(&chrome_nmh).unwrap();
    std::fs::remove_file(&firefox_nmh).unwrap();

    let mut repaired = false;
    for _ in 0..40 {
        let hosts_ok = std::fs::read_to_string(&hosts_file).unwrap_or_default().contains("0.0.0.0 reddit.com");
        if hosts_ok && chrome_nmh.exists() && firefox_nmh.exists() {
            repaired = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(repaired, "tamper loop did not repair hosts and NMH manifest files in time");

    let Response::Status(status) = client.call(&Request::Status).await.unwrap() else {
        panic!("expected status response");
    };
    assert!(status.tamper_guard.active);
    assert!(status.tamper_guard.repair_count >= 1);
    assert!(status.tamper_guard.watched_paths >= 2);
    assert!(status.clock_guard.active);

    // Simulate atomic replacement of the hosts file via temp file + rename.
    let prev_repair_count = status.tamper_guard.repair_count;
    let hosts_replacement = tmp.path().join("hosts.replacement");
    std::fs::write(&hosts_replacement, "127.0.0.1 localhost\n").unwrap();
    std::fs::rename(&hosts_replacement, &hosts_file).unwrap();

    let mut atomic_repaired = false;
    for _ in 0..40 {
        let hosts_ok = std::fs::read_to_string(&hosts_file).unwrap_or_default().contains("0.0.0.0 reddit.com");
        if hosts_ok {
            let Response::Status(after_status) = client.call(&Request::Status).await.unwrap() else {
                panic!("expected status response");
            };
            if after_status.tamper_guard.repair_count > prev_repair_count {
                atomic_repaired = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(atomic_repaired, "tamper loop did not repair atomically replaced hosts file in time");

    drop(client);
    daemon.stop_gracefully().await;
}

async fn run_prerm(action: &str, socket: &Path, db: &Path, boot_id: &str) -> std::process::ExitStatus {
    let prerm_path = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/scripts/prerm"));
    Command::new(prerm_path)
        .arg(action)
        .env("BASTIOND_BIN", env!("CARGO_BIN_EXE_bastiond"))
        .env("BASTIOND_SOCKET", socket)
        .env("BASTIOND_DB", db)
        .env("BASTIOND_BOOT_ID", boot_id)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .expect("run packaging/scripts/prerm")
}

#[tokio::test]
async fn prerm_guard_blocks_removal_while_locked_and_allows_upgrade_or_unlocked() {
    let tmp = TempDir::new().unwrap();
    let socket = tmp.path().join("bastiond.sock");
    let db = tmp.path().join("state.db");
    let boot_id = "boot-prerm-1";

    let daemon = DaemonProcess::spawn(&socket, &db, Some(boot_id)).await;
    let mut client = Client::connect(&socket).await.unwrap();

    let mut settings = BlockSettings::new("prerm-lock");
    settings.web_rules = vec!["reddit.com".parse().unwrap()];
    let created = expect_block(
        client
            .call(&Request::CreateBlock { settings, lock: Some(LockSpec::Password { password: "secret".to_owned() }) })
            .await
            .unwrap(),
    );
    assert!(created.locked);

    // Package removal actions must be blocked while a lock is active.
    assert!(!run_prerm("remove", &socket, &db, boot_id).await.success());
    assert!(!run_prerm("0", &socket, &db, boot_id).await.success());

    // Upgrade actions are allowed even while locked.
    assert_eq!(run_prerm("upgrade", &socket, &db, boot_id).await.code(), Some(0));
    assert_eq!(run_prerm("1", &socket, &db, boot_id).await.code(), Some(0));

    // Stopping the daemon verifies read-only SQLite fallback while offline.
    drop(client);
    daemon.stop_gracefully().await;
    assert!(!run_prerm("remove", &socket, &db, boot_id).await.success());

    // Restarting, unlocking, and removing should now succeed.
    let daemon = DaemonProcess::spawn(&socket, &db, Some(boot_id)).await;
    let mut client = Client::connect(&socket).await.unwrap();
    let unlocked = expect_block(
        client
            .call(&Request::Unlock { id: created.id, proof: ClientProof::Password { password: "secret".to_owned() } })
            .await
            .unwrap(),
    );
    assert!(!unlocked.locked);
    assert_eq!(run_prerm("remove", &socket, &db, boot_id).await.code(), Some(0));

    drop(client);
    daemon.stop_gracefully().await;
}

#[test]
fn systemd_unit_has_refuse_manual_stop_restart_and_immutable_cap() {
    let unit_path = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/systemd/bastiond.service"));
    let unit = std::fs::read_to_string(unit_path).expect("read packaging/systemd/bastiond.service");
    assert!(unit.contains("RefuseManualStop=yes"), "missing RefuseManualStop=yes in bastiond.service");
    assert!(unit.contains("Restart=always"), "missing Restart=always in bastiond.service");
    assert!(unit.contains("CAP_LINUX_IMMUTABLE"), "missing CAP_LINUX_IMMUTABLE in bastiond.service");
}

#[tokio::test]
async fn locked_shutdown_preserves_managed_files_on_disk() {
    let tmp = TempDir::new().unwrap();
    let socket = tmp.path().join("bastiond.sock");
    let db = tmp.path().join("state.db");
    let hosts_file = tmp.path().join("hosts");
    let policy_root = tmp.path().join("policy-root");
    std::fs::write(&hosts_file, "127.0.0.1 localhost\n").unwrap();

    let daemon = DaemonProcess::spawn_with_args(
        &socket,
        &db,
        Some("boot-locked-shutdown"),
        [
            "--web-enforcer",
            "hosts",
            "--hosts-file",
            hosts_file.to_str().unwrap(),
            "--browser-enforcer",
            "enforce",
            "--browser-policy-root",
            policy_root.to_str().unwrap(),
            "--heartbeat-grace-secs",
            "60",
        ],
    )
    .await;
    let mut client = Client::connect(&socket).await.unwrap();

    let mut settings = BlockSettings::new("locked-shutdown");
    settings.web_rules = vec!["reddit.com".parse().unwrap()];
    expect_block(
        client
            .call(&Request::CreateBlock { settings, lock: Some(LockSpec::Timer { duration_secs: 3600 }) })
            .await
            .unwrap(),
    );

    let chrome_nmh = policy_root.join("etc/opt/chrome/native-messaging-hosts/com.bastion.nmh.json");
    let chrome_policy = policy_root.join("etc/opt/chrome/policies/managed/bastion.json");
    assert!(std::fs::read_to_string(&hosts_file).unwrap().contains("0.0.0.0 reddit.com"));
    assert!(chrome_nmh.exists());
    assert!(!chrome_policy.exists());

    drop(client);
    daemon.stop_gracefully().await;

    // Locked blocks must preserve hosts and NMH manifest files on daemon shutdown.
    let hosts_after = std::fs::read_to_string(&hosts_file).unwrap();
    assert!(hosts_after.contains("0.0.0.0 reddit.com"));
    assert!(hosts_after.contains(BEGIN_MARKER));
    assert!(chrome_nmh.exists());
    assert!(!chrome_policy.exists());
}

#[tokio::test]
async fn frozen_lock_extends_and_rejects_weakening() {
    let tmp = TempDir::new().unwrap();
    let socket = tmp.path().join("bastiond.sock");
    let db = tmp.path().join("state.db");

    let daemon = DaemonProcess::spawn_with_args(
        &socket,
        &db,
        Some("boot-frozen-1"),
        ["--session-locker", "none", "--app-enforcer", "none"],
    )
    .await;
    let mut client = Client::connect(&socket).await.unwrap();

    // Initially inactive.
    let Response::Frozen(initial) = client.call(&Request::GetFrozen).await.unwrap() else {
        panic!("expected Frozen response");
    };
    assert_eq!(initial, FrozenStatus::default());

    let Response::Status(status) = client.call(&Request::Status).await.unwrap() else {
        panic!("expected Status response");
    };
    assert!(!status.frozen.active);
    assert_eq!(status.session_locker.kind, SessionLockerKind::None);

    // Start Lock mode for 1h.
    let Response::Frozen(started) = client
        .call(&Request::StartFrozen {
            mode: FrozenMode::Lock,
            duration_secs: Some(3600),
            until: None,
            allowed_apps: Vec::new(),
        })
        .await
        .unwrap()
    else {
        panic!("expected Frozen response");
    };
    assert!(started.active);
    assert_eq!(started.mode, Some(FrozenMode::Lock));
    let first_end = started.end.expect("end timestamp");
    assert!(started.remaining_secs > 0);

    // Cancel while active is rejected.
    let cancel_resp = client.call(&Request::CancelFrozen).await.unwrap();
    assert!(matches!(
        cancel_resp,
        Response::Error { error: ApiError::Frozen { source: FrozenError::ActiveUntil { .. } } }
    ));

    // Mode change while active is rejected.
    let mode_resp = client
        .call(&Request::StartFrozen {
            mode: FrozenMode::Logout,
            duration_secs: Some(7200),
            until: None,
            allowed_apps: Vec::new(),
        })
        .await
        .unwrap();
    assert!(matches!(
        mode_resp,
        Response::Error {
            error: ApiError::Frozen {
                source: FrozenError::CannotChangeModeWhileActive {
                    current: FrozenMode::Lock,
                    proposed: FrozenMode::Logout,
                }
            }
        }
    ));

    // Shortening duration while active is rejected.
    let shorten_resp = client
        .call(&Request::StartFrozen {
            mode: FrozenMode::Lock,
            duration_secs: Some(60),
            until: None,
            allowed_apps: Vec::new(),
        })
        .await
        .unwrap();
    assert!(matches!(
        shorten_resp,
        Response::Error { error: ApiError::Frozen { source: FrozenError::CannotShorten { .. } } }
    ));

    // Extending duration succeeds.
    let Response::Frozen(extended) = client
        .call(&Request::StartFrozen {
            mode: FrozenMode::Lock,
            duration_secs: Some(7200),
            until: None,
            allowed_apps: Vec::new(),
        })
        .await
        .unwrap()
    else {
        panic!("expected Frozen response");
    };
    assert!(extended.end.expect("extended end") > first_end);

    // Lock mode allows CheckLogin for normal users (only Logout mode denies logins).
    let login_resp = client
        .call(&Request::CheckLogin { username: "alice".to_owned(), uid: Some(1000), service: Some("login".to_owned()) })
        .await
        .unwrap();
    assert_eq!(login_resp, Response::LoginCheck { allowed: true, reason: None, frozen_until: None });

    drop(client);
    daemon.stop_gracefully().await;
}

#[tokio::test]
async fn frozen_session_persists_across_restart_and_blocks_check_locks() {
    let tmp = TempDir::new().unwrap();
    let socket = tmp.path().join("bastiond.sock");
    let db = tmp.path().join("state.db");

    let daemon = DaemonProcess::spawn_with_args(
        &socket,
        &db,
        Some("boot-frozen-persist"),
        ["--session-locker", "none", "--app-enforcer", "none"],
    )
    .await;
    let mut client = Client::connect(&socket).await.unwrap();

    let Response::Frozen(started) = client
        .call(&Request::StartFrozen {
            mode: FrozenMode::Lock,
            duration_secs: Some(3600),
            until: None,
            allowed_apps: Vec::new(),
        })
        .await
        .unwrap()
    else {
        panic!("expected Frozen response");
    };
    let end = started.end.expect("end timestamp");

    // Online --check-locks returns exit code 1 during active Frozen session.
    assert_eq!(run_check_locks(&socket, &db, "boot-frozen-persist").await.code(), Some(1));

    // Stop daemon -> offline --check-locks returns exit code 1.
    drop(client);
    daemon.stop_gracefully().await;
    assert_eq!(run_check_locks(&socket, &db, "boot-frozen-persist").await.code(), Some(1));

    // Restart daemon and verify Frozen session persists and still rejects CancelFrozen.
    let daemon = DaemonProcess::spawn_with_args(
        &socket,
        &db,
        Some("boot-frozen-persist"),
        ["--session-locker", "none", "--app-enforcer", "none"],
    )
    .await;
    let mut client = Client::connect(&socket).await.unwrap();

    let Response::Frozen(reloaded) = client.call(&Request::GetFrozen).await.unwrap() else {
        panic!("expected Frozen response");
    };
    assert!(reloaded.active);
    assert_eq!(reloaded.mode, Some(FrozenMode::Lock));
    assert_eq!(reloaded.end, Some(end));

    let cancel_after_restart = client.call(&Request::CancelFrozen).await.unwrap();
    assert!(matches!(
        cancel_after_restart,
        Response::Error { error: ApiError::Frozen { source: FrozenError::ActiveUntil { .. } } }
    ));

    drop(client);
    daemon.stop_gracefully().await;
}

#[tokio::test]
async fn frozen_logout_denies_normal_login_allows_root_and_clears_after_expiry() {
    let tmp = TempDir::new().unwrap();
    let socket = tmp.path().join("bastiond.sock");
    let db = tmp.path().join("state.db");

    let daemon = DaemonProcess::spawn_with_args(
        &socket,
        &db,
        Some("boot-frozen-logout"),
        ["--session-locker", "none", "--app-enforcer", "none", "--schedule-tick-secs", "1"],
    )
    .await;
    let mut client = Client::connect(&socket).await.unwrap();

    let Response::Frozen(started) = client
        .call(&Request::StartFrozen {
            mode: FrozenMode::Logout,
            duration_secs: Some(300),
            until: None,
            allowed_apps: Vec::new(),
        })
        .await
        .unwrap()
    else {
        panic!("expected Frozen response");
    };
    let end = started.end.expect("end timestamp");

    let denied = client
        .call(&Request::CheckLogin { username: "alice".to_owned(), uid: Some(1000), service: Some("sshd".to_owned()) })
        .await
        .unwrap();
    assert!(matches!(
        denied,
        Response::LoginCheck { allowed: false, reason: Some(_), frozen_until: Some(ts) } if ts == end
    ));

    for root_req in [
        Request::CheckLogin { username: "root".to_owned(), uid: None, service: Some("sshd".to_owned()) },
        Request::CheckLogin { username: "rescue".to_owned(), uid: Some(0), service: Some("tty1".to_owned()) },
    ] {
        let allowed = client.call(&root_req).await.unwrap();
        assert_eq!(allowed, Response::LoginCheck { allowed: true, reason: None, frozen_until: None });
    }

    drop(client);
    daemon.stop_gracefully().await;

    // Test natural expiry of a short-lived Frozen session in a separate DB.
    let tmp2 = TempDir::new().unwrap();
    let socket2 = tmp2.path().join("bastiond-exp.sock");
    let db2 = tmp2.path().join("state-exp.db");
    let daemon2 = DaemonProcess::spawn_with_args(
        &socket2,
        &db2,
        Some("boot-frozen-exp"),
        ["--session-locker", "none", "--app-enforcer", "none", "--schedule-tick-secs", "1"],
    )
    .await;
    let mut client2 = Client::connect(&socket2).await.unwrap();

    let Response::Frozen(short) = client2
        .call(&Request::StartFrozen {
            mode: FrozenMode::Logout,
            duration_secs: Some(1),
            until: None,
            allowed_apps: Vec::new(),
        })
        .await
        .unwrap()
    else {
        panic!("expected Frozen response");
    };
    assert!(short.active);

    // Wait for expiry (effective_now advances in whole seconds, so 2.5s guarantees expiration).
    let mut expired = false;
    for _ in 0..30 {
        let Response::Frozen(status) = client2.call(&Request::GetFrozen).await.unwrap() else {
            panic!("expected Frozen response");
        };
        if !status.active {
            expired = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    assert!(expired, "short frozen session did not expire in time");

    let after_expiry = client2
        .call(&Request::CheckLogin { username: "alice".to_owned(), uid: Some(1000), service: None })
        .await
        .unwrap();
    assert_eq!(after_expiry, Response::LoginCheck { allowed: true, reason: None, frozen_until: None });
    assert_eq!(run_check_locks(&socket2, &db2, "boot-frozen-exp").await.code(), Some(0));

    let Response::Frozen(cleared) = client2.call(&Request::CancelFrozen).await.unwrap() else {
        panic!("expected Frozen response");
    };
    assert_eq!(cleared, FrozenStatus::default());

    drop(client2);
    daemon2.stop_gracefully().await;
}

#[tokio::test]
async fn frozen_allowlist_filters_check_app_and_rejects_weakening() {
    let tmp = TempDir::new().unwrap();
    let socket = tmp.path().join("bastiond.sock");
    let db = tmp.path().join("state.db");

    let daemon = DaemonProcess::spawn_with_args(
        &socket,
        &db,
        Some("boot-frozen-allow"),
        ["--session-locker", "none", "--app-enforcer", "none"],
    )
    .await;
    let mut client = Client::connect(&socket).await.unwrap();

    let Response::Frozen(started) = client
        .call(&Request::StartFrozen {
            mode: FrozenMode::Allowlist,
            duration_secs: Some(3600),
            until: None,
            allowed_apps: vec!["firefox".parse().unwrap(), "alacritty".parse().unwrap()],
        })
        .await
        .unwrap()
    else {
        panic!("expected Frozen response");
    };
    assert!(started.active);
    assert_eq!(started.mode, Some(FrozenMode::Allowlist));

    // Allowlist mode still permits normal user logins.
    let login_resp = client
        .call(&Request::CheckLogin { username: "alice".to_owned(), uid: Some(1000), service: None })
        .await
        .unwrap();
    assert_eq!(login_resp, Response::LoginCheck { allowed: true, reason: None, frozen_until: None });

    assert_app_allowed(&mut client, check_app_req(Some("/usr/bin/firefox"), None, None, None, None, None, None)).await;
    assert_app_allowed(&mut client, check_app_req(None, Some("alacritty"), None, None, None, None, None)).await;

    let Response::AppCheck { blocked, matched_blocks, matched_block_names } =
        client.call(&check_app_req(Some("/usr/games/steam"), None, None, None, None, None, None)).await.unwrap()
    else {
        panic!("expected AppCheck");
    };
    assert!(blocked);
    assert_eq!(matched_blocks, Vec::<bastion_core::BlockId>::new());
    assert_eq!(matched_block_names, vec!["Lockdown (allowlist)"]);

    // Adding an allowed app weakens the allowlist and must be rejected.
    let weaken_resp = client
        .call(&Request::StartFrozen {
            mode: FrozenMode::Allowlist,
            duration_secs: Some(7200),
            until: None,
            allowed_apps: vec!["firefox".parse().unwrap(), "alacritty".parse().unwrap(), "steam".parse().unwrap()],
        })
        .await
        .unwrap();
    assert!(matches!(
        weaken_resp,
        Response::Error { error: ApiError::Frozen { source: FrozenError::CannotWeakenAllowlist } }
    ));

    // Tightening the allowlist and extending duration succeeds.
    let Response::Frozen(tightened) = client
        .call(&Request::StartFrozen {
            mode: FrozenMode::Allowlist,
            duration_secs: Some(7200),
            until: None,
            allowed_apps: vec!["firefox".parse().unwrap()],
        })
        .await
        .unwrap()
    else {
        panic!("expected Frozen response");
    };
    assert_eq!(tightened.allowed_apps, vec!["firefox".parse().unwrap()]);

    let Response::AppCheck { blocked, matched_block_names, .. } =
        client.call(&check_app_req(None, Some("alacritty"), None, None, None, None, None)).await.unwrap()
    else {
        panic!("expected AppCheck");
    };
    assert!(blocked);
    assert_eq!(matched_block_names, vec!["Lockdown (allowlist)"]);

    drop(client);
    daemon.stop_gracefully().await;
}

#[tokio::test]
async fn check_locks_handles_offline_frozen_session_expiry() {
    let tmp = TempDir::new().unwrap();
    let socket = tmp.path().join("missing.sock");
    let db = tmp.path().join("state.db");
    let boot_id = "boot-frozen-offline";

    let now = Timestamp::now().as_second();
    let boottime_anchor_secs =
        i64::try_from(BoottimeClockGuard::new().boottime().expect("read CLOCK_BOOTTIME").as_secs())
            .expect("boottime fits i64");

    {
        let store = Store::open(&db).unwrap();
        store
            .save_clock_anchor(&PersistedClockAnchor {
                boot_id: boot_id.to_owned(),
                wall_anchor_secs: now - 30,
                boottime_anchor_secs,
                high_water_wall_secs: now - 30,
            })
            .unwrap();
        store
            .save_frozen_session(&FrozenSession {
                mode: FrozenMode::Lock,
                started_at: Timestamp::from_second(now - 60).unwrap(),
                end: Timestamp::from_second(now - 5).unwrap(),
                allowed_apps: Vec::new(),
            })
            .unwrap();
    }

    assert_eq!(run_check_locks(&socket, &db, boot_id).await.code(), Some(0));

    {
        let store = Store::open(&db).unwrap();
        store
            .save_frozen_session(&FrozenSession {
                mode: FrozenMode::Logout,
                started_at: Timestamp::from_second(now - 10).unwrap(),
                end: Timestamp::from_second(now + 3600).unwrap(),
                allowed_apps: Vec::new(),
            })
            .unwrap();
    }

    assert_eq!(run_check_locks(&socket, &db, boot_id).await.code(), Some(1));
}

#[tokio::test]
async fn usage_reporting_daily_report_and_usage_range() {
    let tmp = TempDir::new().unwrap();
    let socket = tmp.path().join("bastiond.sock");
    let db = tmp.path().join("state.db");

    let daemon = DaemonProcess::spawn_with_args(&socket, &db, Some("boot-stats-1"), ["--window-tracker", "none"]).await;
    let mut client = Client::connect(&socket).await.unwrap();

    // Validation errors on invalid duration / target / date / range.
    let zero_dur = client
        .call(&Request::ReportUsage {
            kind: UsageKind::Site,
            target: "reddit.com".to_owned(),
            url: None,
            duration_secs: 0,
            background: false,
        })
        .await
        .unwrap();
    assert!(matches!(zero_dur, Response::Error { error: ApiError::Stats { source: StatsError::InvalidDuration(0) } }));

    let empty_target = client
        .call(&Request::ReportUsage {
            kind: UsageKind::App,
            target: "   ".to_owned(),
            url: None,
            duration_secs: 10,
            background: false,
        })
        .await
        .unwrap();
    assert!(matches!(empty_target, Response::Error { error: ApiError::Stats { source: StatsError::EmptyTarget } }));

    let bad_date = client.call(&Request::GetDailyReport { date: Some("2026/12/18".to_owned()) }).await.unwrap();
    assert!(matches!(bad_date, Response::Error { error: ApiError::Stats { source: StatsError::InvalidDate(_) } }));

    let bad_range = client
        .call(&Request::GetUsageRange { start_date: "2026-12-20".to_owned(), end_date: "2026-12-18".to_owned() })
        .await
        .unwrap();
    assert!(matches!(bad_range, Response::Error { error: ApiError::InvalidInput { .. } }));

    // Record site & app usage with normalization and aggregation.
    for (kind, target, duration_secs) in [
        (UsageKind::Site, "https://REDDIT.com/r/rust", 20),
        (UsageKind::Site, "  reddit.com. ", 25),
        (UsageKind::Site, "youtube.com", 90),
        (UsageKind::Site, "alpha.org", 45),
        (UsageKind::App, "steam", 40),
        (UsageKind::App, "  steam ", 20),
        (UsageKind::App, "firefox", 30),
    ] {
        let resp = client
            .call(&Request::ReportUsage {
                kind,
                target: target.to_owned(),
                url: None,
                duration_secs,
                background: false,
            })
            .await
            .unwrap();
        assert_eq!(
            resp,
            Response::UsageRecorded {
                recorded_secs: duration_secs,
                triggered_blocks: vec![],
                allowance_remaining_secs: None,
            }
        );
    }

    let Response::DailyReport(report) = client.call(&Request::GetDailyReport { date: None }).await.unwrap() else {
        panic!("expected DailyReport");
    };
    assert_eq!(report.total_site_secs, 180);
    assert_eq!(report.total_app_secs, 90);
    assert_eq!(
        report.sites,
        vec![
            UsageEntry { kind: UsageKind::Site, target: "youtube.com".to_owned(), total_secs: 90 },
            UsageEntry { kind: UsageKind::Site, target: "alpha.org".to_owned(), total_secs: 45 },
            UsageEntry { kind: UsageKind::Site, target: "reddit.com".to_owned(), total_secs: 45 },
        ]
    );
    assert_eq!(
        report.apps,
        vec![
            UsageEntry { kind: UsageKind::App, target: "steam".to_owned(), total_secs: 60 },
            UsageEntry { kind: UsageKind::App, target: "firefox".to_owned(), total_secs: 30 },
        ]
    );

    let today = report.date.clone();
    let Response::UsageRange { reports } =
        client.call(&Request::GetUsageRange { start_date: today.clone(), end_date: today.clone() }).await.unwrap()
    else {
        panic!("expected UsageRange");
    };
    assert_eq!(reports, vec![report.clone()]);

    // Restart daemon and verify daily report persists.
    drop(client);
    daemon.stop_gracefully().await;

    let daemon = DaemonProcess::spawn_with_args(&socket, &db, Some("boot-stats-1"), ["--window-tracker", "none"]).await;
    let mut client = Client::connect(&socket).await.unwrap();
    let Response::DailyReport(reloaded) = client.call(&Request::GetDailyReport { date: Some(today) }).await.unwrap()
    else {
        panic!("expected DailyReport");
    };
    assert_eq!(reloaded, report);

    drop(client);
    daemon.stop_gracefully().await;
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "end-to-end daily allowance lifecycle integration test")]
async fn daily_allowance_lifecycle_blocks_upon_exhaustion_and_persists_across_restart() {
    let tmp = TempDir::new().unwrap();
    let socket = tmp.path().join("bastiond.sock");
    let db = tmp.path().join("state.db");
    let hosts_file = tmp.path().join("hosts");
    std::fs::write(&hosts_file, "127.0.0.1 localhost\n").unwrap();

    let daemon = DaemonProcess::spawn_with_args(
        &socket,
        &db,
        Some("boot-allowance-1"),
        ["--web-enforcer", "hosts", "--hosts-file", hosts_file.to_str().unwrap(), "--window-tracker", "none"],
    )
    .await;
    let mut client = Client::connect(&socket).await.unwrap();

    let mut settings = BlockSettings::new("social-allowance");
    settings.web_rules = vec!["reddit.com".parse().unwrap()];
    settings.allowance =
        Some(DailyAllowance { daily_limit_secs: 60, count_background: false, refill_period: RefillPeriod::Daily });
    let created = expect_block(client.call(&Request::CreateBlock { settings, lock: None }).await.unwrap());
    let initial_allowance = created.allowance_status.expect("allowance status on BlockInfo");
    assert_eq!(initial_allowance.daily_limit_secs, 60);
    assert_eq!(initial_allowance.used_secs, 0);
    assert_eq!(initial_allowance.remaining_secs, 60);
    assert!(!initial_allowance.exhausted);

    let Response::Status(status) = client.call(&Request::Status).await.unwrap() else {
        panic!("expected Status");
    };
    assert_eq!(status.window_tracker.kind, WindowTrackerKind::None);
    assert!(!status.window_tracker.active);
    assert_eq!(status.active_allowance_count, 1);
    assert_eq!(status.active_break_count, 0);

    // Initially allowance has remaining budget -> reddit.com is not blocked.
    let Response::DomainCheck { blocked, matched_blocks, .. } =
        client.call(&Request::CheckDomain { host: "reddit.com".to_owned() }).await.unwrap()
    else {
        panic!("expected DomainCheck");
    };
    assert!(!blocked);
    assert_eq!(matched_blocks, [] as [Uuid; 0]);
    assert!(!std::fs::read_to_string(&hosts_file).unwrap().contains("reddit.com"));

    // Record 30s -> still below 60s limit, not blocked.
    let resp = client
        .call(&Request::ReportUsage {
            kind: UsageKind::Site,
            target: "www.reddit.com".to_owned(),
            url: None,
            duration_secs: 30,
            background: false,
        })
        .await
        .unwrap();
    assert_eq!(
        resp,
        Response::UsageRecorded { recorded_secs: 30, triggered_blocks: vec![], allowance_remaining_secs: Some(30) }
    );

    let Response::DomainCheck { blocked, .. } =
        client.call(&Request::CheckDomain { host: "reddit.com".to_owned() }).await.unwrap()
    else {
        panic!("expected DomainCheck");
    };
    assert!(!blocked);

    let Response::Allowances { allowances } = client.call(&Request::GetAllowances).await.unwrap() else {
        panic!("expected Allowances");
    };
    assert_eq!(allowances.len(), 1);
    assert_eq!(allowances[0].used_secs, 30);
    assert_eq!(allowances[0].remaining_secs, 30);
    assert!(!allowances[0].exhausted);

    // Record another 30s -> allowance exhausted, block triggers immediately.
    let resp = client
        .call(&Request::ReportUsage {
            kind: UsageKind::Site,
            target: "reddit.com".to_owned(),
            url: None,
            duration_secs: 30,
            background: false,
        })
        .await
        .unwrap();
    assert_eq!(
        resp,
        Response::UsageRecorded {
            recorded_secs: 30,
            triggered_blocks: vec![created.id],
            allowance_remaining_secs: Some(0),
        }
    );

    let Response::DomainCheck { blocked, matched_blocks, .. } =
        client.call(&Request::CheckDomain { host: "reddit.com".to_owned() }).await.unwrap()
    else {
        panic!("expected DomainCheck");
    };
    assert!(blocked);
    assert_eq!(matched_blocks, vec![created.id]);
    assert!(std::fs::read_to_string(&hosts_file).unwrap().contains("0.0.0.0 reddit.com"));

    let Response::Allowances { allowances } = client.call(&Request::GetAllowances).await.unwrap() else {
        panic!("expected Allowances");
    };
    assert_eq!(allowances[0].used_secs, 60);
    assert_eq!(allowances[0].remaining_secs, 0);
    assert!(allowances[0].exhausted);

    // Restart daemon and verify exhausted allowance remains enforced from SQLite.
    drop(client);
    daemon.stop_gracefully().await;

    let daemon = DaemonProcess::spawn_with_args(
        &socket,
        &db,
        Some("boot-allowance-1"),
        ["--web-enforcer", "hosts", "--hosts-file", hosts_file.to_str().unwrap(), "--window-tracker", "none"],
    )
    .await;
    let mut client = Client::connect(&socket).await.unwrap();

    let Response::DomainCheck { blocked, matched_blocks, .. } =
        client.call(&Request::CheckDomain { host: "reddit.com".to_owned() }).await.unwrap()
    else {
        panic!("expected DomainCheck");
    };
    assert!(blocked);
    assert_eq!(matched_blocks, vec![created.id]);

    let reloaded = expect_block(client.call(&Request::GetBlock { id: created.id }).await.unwrap());
    let reloaded_allowance = reloaded.allowance_status.expect("allowance status after restart");
    assert_eq!(reloaded_allowance.used_secs, 60);
    assert_eq!(reloaded_allowance.remaining_secs, 0);
    assert!(reloaded_allowance.exhausted);

    let today = format_local_date(ZonedDateTime::now().datetime());
    assert_eq!(reloaded_allowance.date, today);

    drop(client);
    daemon.stop_gracefully().await;
}

#[tokio::test]
async fn pomodoro_breaks_and_skip_break_when_locked() {
    let tmp = TempDir::new().unwrap();
    let socket = tmp.path().join("bastiond.sock");
    let db = tmp.path().join("state.db");

    let daemon = DaemonProcess::spawn_with_args(
        &socket,
        &db,
        Some("boot-breaks-1"),
        ["--window-tracker", "none", "--schedule-tick-secs", "1"],
    )
    .await;
    let mut client = Client::connect(&socket).await.unwrap();

    let mut no_break_settings = BlockSettings::new("no-breaks");
    no_break_settings.web_rules = vec!["example.com".parse().unwrap()];
    let no_break_block =
        expect_block(client.call(&Request::CreateBlock { settings: no_break_settings, lock: None }).await.unwrap());
    assert_eq!(no_break_block.break_status, None);

    let mut break_settings = BlockSettings::new("pomodoro");
    break_settings.web_rules = vec!["news.com".parse().unwrap()];
    break_settings.breaks = Some(BreakConfig { work_secs: 1, break_secs: 60 });
    let created = expect_block(
        client
            .call(&Request::CreateBlock {
                settings: break_settings,
                lock: Some(LockSpec::Timer { duration_secs: 3600 }),
            })
            .await
            .unwrap(),
    );
    assert!(created.locked);
    let initial_break = created.break_status.expect("break status on BlockInfo");
    assert_eq!(initial_break.work_secs, 1);
    assert_eq!(initial_break.break_secs, 60);
    assert_eq!(initial_break.phase, BreakPhase::Work);

    let Response::Status(status) = client.call(&Request::Status).await.unwrap() else {
        panic!("expected Status");
    };
    assert_eq!(status.active_break_count, 1);

    // Wait for the 1s work phase to transition into Break phase.
    let mut entered_break = false;
    for _ in 0..30 {
        let Response::Breaks { breaks } = client.call(&Request::GetBreaks).await.unwrap() else {
            panic!("expected Breaks");
        };
        assert_eq!(breaks.len(), 1);
        if breaks[0].phase == BreakPhase::Break {
            entered_break = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    assert!(entered_break, "pomodoro block did not enter break phase in time");

    let Response::DomainCheck { blocked, .. } =
        client.call(&Request::CheckDomain { host: "news.com".to_owned() }).await.unwrap()
    else {
        panic!("expected DomainCheck");
    };
    assert!(!blocked);

    // SkipBreak succeeds even while locked and resets anchor back to Work phase.
    let Response::BreakStatus(skipped) = client.call(&Request::SkipBreak { id: created.id }).await.unwrap() else {
        panic!("expected BreakStatus");
    };
    assert_eq!(skipped.block_id, created.id);
    assert_eq!(skipped.phase, BreakPhase::Work);
    assert!(skipped.anchor > initial_break.anchor);

    let Response::DomainCheck { blocked, matched_blocks, .. } =
        client.call(&Request::CheckDomain { host: "news.com".to_owned() }).await.unwrap()
    else {
        panic!("expected DomainCheck");
    };
    assert!(blocked);
    assert_eq!(matched_blocks, vec![created.id]);

    let fetched = expect_block(client.call(&Request::GetBlock { id: created.id }).await.unwrap());
    let fetched_break = fetched.break_status.expect("break status");
    assert_eq!(fetched_break.phase, BreakPhase::Work);
    assert_eq!(fetched_break.anchor, skipped.anchor);

    // SkipBreak errors for blocks without breaks or unknown IDs.
    let no_breaks_err = client.call(&Request::SkipBreak { id: no_break_block.id }).await.unwrap();
    assert!(matches!(no_breaks_err, Response::Error { error: ApiError::InvalidInput { .. } }));

    let missing_err = client.call(&Request::SkipBreak { id: Uuid::from_u128(999_999) }).await.unwrap();
    assert!(matches!(missing_err, Response::Error { error: ApiError::NotFound { .. } }));

    drop(client);
    daemon.stop_gracefully().await;
}

#[tokio::test]
async fn locked_block_rejects_allowance_and_break_weakening_and_allows_tightening() {
    let tmp = TempDir::new().unwrap();
    let socket = tmp.path().join("bastiond.sock");
    let db = tmp.path().join("state.db");

    let daemon =
        DaemonProcess::spawn_with_args(&socket, &db, Some("boot-weaken-stats"), ["--window-tracker", "none"]).await;
    let mut client = Client::connect(&socket).await.unwrap();

    // 1. Block with allowance + breaks, locked with a timer.
    let mut settings = BlockSettings::new("guarded");
    settings.web_rules = vec!["reddit.com".parse().unwrap()];
    settings.allowance =
        Some(DailyAllowance { daily_limit_secs: 120, count_background: false, refill_period: RefillPeriod::Daily });
    settings.breaks = Some(BreakConfig { work_secs: 1500, break_secs: 300 });
    let created = expect_block(
        client
            .call(&Request::CreateBlock { settings, lock: Some(LockSpec::Timer { duration_secs: 3600 }) })
            .await
            .unwrap(),
    );

    // Increasing daily_limit_secs weakens enforcement -> rejected.
    let mut higher_allowance = created.settings.clone();
    higher_allowance.allowance =
        Some(DailyAllowance { daily_limit_secs: 180, count_background: false, refill_period: RefillPeriod::Daily });
    let resp = client
        .call(&Request::UpdateBlock {
            id: created.id,
            settings: higher_allowance,
            lock: None,
            proof: ClientProof::None,
        })
        .await
        .unwrap();
    assert_eq!(expect_rejected(resp), Weakening::AllowanceWeakened);

    // Decreasing work_secs or increasing break_secs weakens enforcement -> rejected.
    let mut shorter_work = created.settings.clone();
    shorter_work.breaks = Some(BreakConfig { work_secs: 1200, break_secs: 300 });
    let resp = client
        .call(&Request::UpdateBlock { id: created.id, settings: shorter_work, lock: None, proof: ClientProof::None })
        .await
        .unwrap();
    assert_eq!(expect_rejected(resp), Weakening::BreaksWeakened);

    let mut longer_break = created.settings.clone();
    longer_break.breaks = Some(BreakConfig { work_secs: 1500, break_secs: 600 });
    let resp = client
        .call(&Request::UpdateBlock { id: created.id, settings: longer_break, lock: None, proof: ClientProof::None })
        .await
        .unwrap();
    assert_eq!(expect_rejected(resp), Weakening::BreaksWeakened);

    // Tightening allowance (lower limit) and breaks (longer work, shorter break) -> accepted.
    let mut tightened = created.settings.clone();
    tightened.allowance =
        Some(DailyAllowance { daily_limit_secs: 60, count_background: false, refill_period: RefillPeriod::Daily });
    tightened.breaks = Some(BreakConfig { work_secs: 1800, break_secs: 180 });
    let updated = expect_block(
        client
            .call(&Request::UpdateBlock { id: created.id, settings: tightened, lock: None, proof: ClientProof::None })
            .await
            .unwrap(),
    );
    assert_eq!(updated.allowance_status.as_ref().map(|a| a.daily_limit_secs), Some(60));
    assert_eq!(updated.break_status.as_ref().map(|b| (b.work_secs, b.break_secs)), Some((1800, 180)));

    let Response::Allowances { allowances } = client.call(&Request::GetAllowances).await.unwrap() else {
        panic!("expected Allowances");
    };
    assert_eq!(allowances[0].daily_limit_secs, 60);

    let Response::Breaks { breaks } = client.call(&Request::GetBreaks).await.unwrap() else {
        panic!("expected Breaks");
    };
    assert_eq!((breaks[0].work_secs, breaks[0].break_secs), (1800, 180));

    // Removing allowance and breaks while locked is tightening -> accepted.
    let mut strict = updated.settings.clone();
    strict.allowance = None;
    strict.breaks = None;
    let strict_block = expect_block(
        client
            .call(&Request::UpdateBlock { id: created.id, settings: strict, lock: None, proof: ClientProof::None })
            .await
            .unwrap(),
    );
    assert_eq!(strict_block.allowance_status, None);
    assert_eq!(strict_block.break_status, None);

    // Re-adding allowance or breaks on a locked strict block is weakening -> rejected.
    let mut add_allowance = strict_block.settings.clone();
    add_allowance.allowance =
        Some(DailyAllowance { daily_limit_secs: 30, count_background: false, refill_period: RefillPeriod::Daily });
    let resp = client
        .call(&Request::UpdateBlock { id: created.id, settings: add_allowance, lock: None, proof: ClientProof::None })
        .await
        .unwrap();
    assert_eq!(expect_rejected(resp), Weakening::AllowanceWeakened);

    let mut add_breaks = strict_block.settings.clone();
    add_breaks.breaks = Some(BreakConfig { work_secs: 1800, break_secs: 60 });
    let resp = client
        .call(&Request::UpdateBlock { id: created.id, settings: add_breaks, lock: None, proof: ClientProof::None })
        .await
        .unwrap();
    assert_eq!(expect_rejected(resp), Weakening::BreaksWeakened);

    let Response::Allowances { allowances } = client.call(&Request::GetAllowances).await.unwrap() else {
        panic!("expected Allowances");
    };
    assert_eq!(allowances, []);

    let Response::Breaks { breaks } = client.call(&Request::GetBreaks).await.unwrap() else {
        panic!("expected Breaks");
    };
    assert_eq!(breaks, []);

    drop(client);
    daemon.stop_gracefully().await;
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end test covering rolling window, locked carryover, and session persistence"
)]
async fn flexible_allowance_refill_windows_end_to_end() {
    let tmp = TempDir::new().unwrap();
    let socket = tmp.path().join("bastiond.sock");
    let db = tmp.path().join("state.db");
    let hosts_file = tmp.path().join("hosts");
    std::fs::write(&hosts_file, "127.0.0.1 localhost\n").unwrap();

    let daemon = DaemonProcess::spawn_with_args(
        &socket,
        &db,
        Some("boot-refill-e2e"),
        ["--web-enforcer", "hosts", "--hosts-file", hosts_file.to_str().unwrap(), "--window-tracker", "none"],
    )
    .await;
    let mut client = Client::connect(&socket).await.unwrap();

    // RollingWindow block that exhausts in 2s and refills after 2s.
    let mut rolling_settings = BlockSettings::new("rolling-e2e");
    rolling_settings.web_rules = vec!["news.example".parse().unwrap()];
    rolling_settings.allowance = Some(DailyAllowance {
        daily_limit_secs: 2,
        count_background: false,
        refill_period: RefillPeriod::RollingWindow { window_secs: 2 },
    });
    let rolling =
        expect_block(client.call(&Request::CreateBlock { settings: rolling_settings, lock: None }).await.unwrap());
    assert_eq!(
        rolling.allowance_status.as_ref().map(|a| a.refill_period),
        Some(RefillPeriod::RollingWindow { window_secs: 2 })
    );

    // Exhaust rolling window.
    let resp = client
        .call(&Request::ReportUsage {
            kind: UsageKind::Site,
            target: "news.example".to_owned(),
            url: None,
            duration_secs: 2,
            background: false,
        })
        .await
        .unwrap();
    assert!(matches!(resp, Response::UsageRecorded { triggered_blocks, .. } if triggered_blocks == vec![rolling.id]));

    let Response::DomainCheck { blocked, .. } =
        client.call(&Request::CheckDomain { host: "news.example".to_owned() }).await.unwrap()
    else {
        panic!("expected DomainCheck");
    };
    assert!(blocked);

    // Wait for rolling window expiry and schedule ticker wake-up.
    tokio::time::sleep(std::time::Duration::from_millis(3200)).await;
    let Response::DomainCheck { blocked, .. } =
        client.call(&Request::CheckDomain { host: "news.example".to_owned() }).await.unwrap()
    else {
        panic!("expected DomainCheck");
    };
    assert!(!blocked);

    // Locked Daily block: reject weakening transition, allow tightening transition with usage carryover.
    let mut locked_settings = BlockSettings::new("locked-refill");
    locked_settings.web_rules = vec!["social.example".parse().unwrap()];
    locked_settings.allowance =
        Some(DailyAllowance { daily_limit_secs: 120, count_background: false, refill_period: RefillPeriod::Daily });
    let locked = expect_block(
        client
            .call(&Request::CreateBlock {
                settings: locked_settings,
                lock: Some(LockSpec::Timer { duration_secs: 3600 }),
            })
            .await
            .unwrap(),
    );

    let _ = client
        .call(&Request::ReportUsage {
            kind: UsageKind::Site,
            target: "social.example".to_owned(),
            url: None,
            duration_secs: 45,
            background: false,
        })
        .await
        .unwrap();

    let mut weaken = locked.settings.clone();
    weaken.allowance = Some(DailyAllowance {
        daily_limit_secs: 120,
        count_background: false,
        refill_period: RefillPeriod::RollingWindow { window_secs: 3600 },
    });
    let resp = client
        .call(&Request::UpdateBlock { id: locked.id, settings: weaken, lock: None, proof: ClientProof::None })
        .await
        .unwrap();
    assert_eq!(expect_rejected(resp), Weakening::AllowanceWeakened);

    let mut tighten = locked.settings.clone();
    tighten.allowance =
        Some(DailyAllowance { daily_limit_secs: 120, count_background: false, refill_period: RefillPeriod::Weekly });
    let weekly = expect_block(
        client
            .call(&Request::UpdateBlock { id: locked.id, settings: tighten, lock: None, proof: ClientProof::None })
            .await
            .unwrap(),
    );
    let weekly_status = weekly.allowance_status.expect("weekly allowance status");
    assert_eq!(weekly_status.refill_period, RefillPeriod::Weekly);
    assert!(weekly_status.date.starts_with("week:"));
    assert_eq!(weekly_status.used_secs, 45);
    assert_eq!(weekly_status.remaining_secs, 75);

    // Tighten Weekly -> RollingWindow(7d) preserves used_secs.
    let mut tighten_rolling = weekly.settings.clone();
    tighten_rolling.allowance = Some(DailyAllowance {
        daily_limit_secs: 120,
        count_background: false,
        refill_period: RefillPeriod::RollingWindow { window_secs: MAX_WEEKLY_SECS },
    });
    let rolling_7d = expect_block(
        client
            .call(&Request::UpdateBlock {
                id: locked.id,
                settings: tighten_rolling,
                lock: None,
                proof: ClientProof::None,
            })
            .await
            .unwrap(),
    );
    let rolling_status = rolling_7d.allowance_status.expect("rolling 7d allowance status");
    assert_eq!(rolling_status.refill_period, RefillPeriod::RollingWindow { window_secs: MAX_WEEKLY_SECS });
    assert_eq!(rolling_status.used_secs, 45);

    // PerBlockSession block persists its session anchor across daemon restart.
    let mut session_settings = BlockSettings::new("session-e2e");
    session_settings.web_rules = vec!["video.example".parse().unwrap()];
    session_settings.allowance = Some(DailyAllowance {
        daily_limit_secs: 60,
        count_background: false,
        refill_period: RefillPeriod::PerBlockSession,
    });
    let session_block =
        expect_block(client.call(&Request::CreateBlock { settings: session_settings, lock: None }).await.unwrap());
    let first_session_key = session_block.allowance_status.expect("session status").date;
    assert!(first_session_key.starts_with("session:"));

    let _ = client
        .call(&Request::ReportUsage {
            kind: UsageKind::Site,
            target: "video.example".to_owned(),
            url: None,
            duration_secs: 60,
            background: false,
        })
        .await
        .unwrap();

    drop(client);
    daemon.stop_gracefully().await;

    let daemon2 = DaemonProcess::spawn_with_args(
        &socket,
        &db,
        Some("boot-refill-e2e-2"),
        ["--web-enforcer", "hosts", "--hosts-file", hosts_file.to_str().unwrap(), "--window-tracker", "none"],
    )
    .await;
    let mut client2 = Client::connect(&socket).await.unwrap();
    let Response::Allowances { allowances } = client2.call(&Request::GetAllowances).await.unwrap() else {
        panic!("expected Allowances");
    };
    let persisted = allowances.into_iter().find(|a| a.block_id == session_block.id).expect("session block present");
    assert_eq!(persisted.date, first_session_key);
    assert_eq!(persisted.used_secs, 60);
    assert!(persisted.exhausted);

    drop(client2);
    daemon2.stop_gracefully().await;
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "end-to-end export/preview/import/lock-rejection flow")]
async fn export_and_import_strip_secrets_preview_and_enforce_locks() {
    use bastion_core::{DuplicateStrategy, ExportSource, ImportMode};

    let tmp = TempDir::new().unwrap();
    let socket = tmp.path().join("bastiond.sock");
    let db = tmp.path().join("state.db");
    let hosts_file = tmp.path().join("hosts");
    std::fs::write(&hosts_file, "").unwrap();

    let daemon = DaemonProcess::spawn_with_args(
        &socket,
        &db,
        Some("boot-export-e2e-1"),
        ["--web-enforcer", "hosts", "--hosts-file", hosts_file.to_str().unwrap(), "--window-tracker", "none"],
    )
    .await;
    let mut client = Client::connect(&socket).await.unwrap();

    // Create a password-locked block and a restart-locked block.
    let mut pw_settings = BlockSettings::new("FocusPW");
    pw_settings.web_rules = vec!["reddit.com".parse().unwrap()];
    pw_settings.app_rules = vec!["android:com.twitter.android".parse().unwrap()];
    pw_settings.breaks = Some(BreakConfig { work_secs: 1500, break_secs: 300 });
    let pw_block = expect_block(
        client
            .call(&Request::CreateBlock {
                settings: pw_settings,
                lock: Some(LockSpec::Password { password: "secret-password".to_owned() }),
            })
            .await
            .unwrap(),
    );

    let mut restart_settings = BlockSettings::new("RestartOnly");
    restart_settings.web_rules = vec!["news.ycombinator.com".parse().unwrap()];
    let _restart_block = expect_block(
        client.call(&Request::CreateBlock { settings: restart_settings, lock: Some(LockSpec::Restart) }).await.unwrap(),
    );

    // Export strips raw password hash and boot ID.
    let Response::ExportedBlocks { envelope } =
        client.call(&Request::ExportBlocks { source: Some(ExportSource::Desktop) }).await.unwrap()
    else {
        panic!("expected ExportedBlocks");
    };
    let exported_json = serde_json::to_string_pretty(&envelope).unwrap();
    assert!(!exported_json.contains("secret-password"));
    assert!(!exported_json.contains("$argon2"));
    assert!(!exported_json.contains("boot-export-e2e-1"));
    assert!(!exported_json.contains("\"boot_id\""));

    // Dry-run replace with empty export rejects both locked blocks without modifying state.
    let empty_json = r#"{"format":"bastion.blocks","version":1,"blocks":[]}"#.to_owned();
    let Response::ImportPreview(preview) = client
        .call(&Request::PreviewImportBlocks {
            json: empty_json.clone(),
            mode: ImportMode::Replace,
            duplicate_strategy: DuplicateStrategy::Skip,
        })
        .await
        .unwrap()
    else {
        panic!("expected ImportPreview");
    };
    assert!(!preview.can_apply);
    assert_eq!(preview.rejected_count, 2);

    let resp = client
        .call(&Request::ImportBlocks {
            json: empty_json,
            mode: ImportMode::Replace,
            duplicate_strategy: DuplicateStrategy::Skip,
        })
        .await
        .unwrap();
    assert!(matches!(resp, Response::Error { error: ApiError::InvalidInput { .. } }));

    // Strengthening FocusPW via Merge/Update succeeds and preserves the password lock.
    let mut updated_env = envelope.clone();
    let entry = updated_env.blocks.iter_mut().find(|b| b.id == pw_block.id).unwrap();
    entry.settings.web_rules.push("tiktok.com".parse().unwrap());
    let updated_json = serde_json::to_string(&updated_env).unwrap();

    let Response::ImportApplied { preview: applied } = client
        .call(&Request::ImportBlocks {
            json: updated_json,
            mode: ImportMode::Merge,
            duplicate_strategy: DuplicateStrategy::Update,
        })
        .await
        .unwrap()
    else {
        panic!("expected ImportApplied");
    };
    assert!(applied.can_apply);
    assert_eq!(applied.update_count, 2);

    let Response::Block(after_pw) = client.call(&Request::GetBlock { id: pw_block.id }).await.unwrap() else {
        panic!("expected Block");
    };
    assert_eq!(after_pw.lock, LockInfo::Password);
    assert!(after_pw.settings.web_rules.contains(&"tiktok.com".parse().unwrap()));

    // Weakening FocusPW by removing a rule is rejected.
    let mut weaker_env = envelope;
    let entry = weaker_env.blocks.iter_mut().find(|b| b.id == pw_block.id).unwrap();
    entry.settings.web_rules.clear();
    let weaker_json = serde_json::to_string(&weaker_env).unwrap();
    let resp = client
        .call(&Request::ImportBlocks {
            json: weaker_json,
            mode: ImportMode::Merge,
            duplicate_strategy: DuplicateStrategy::Update,
        })
        .await
        .unwrap();
    assert!(matches!(resp, Response::Error { error: ApiError::InvalidInput { .. } }));

    drop(client);
    daemon.stop_gracefully().await;
}

#[tokio::test]
async fn import_carries_over_allowance_usage_on_stricter_refill_period() {
    use bastion_core::{DuplicateStrategy, ExportSource, ImportMode};

    let tmp = TempDir::new().unwrap();
    let socket = tmp.path().join("bastiond.sock");
    let db = tmp.path().join("state.db");
    let hosts_file = tmp.path().join("hosts");
    std::fs::write(&hosts_file, "").unwrap();

    let daemon = DaemonProcess::spawn_with_args(
        &socket,
        &db,
        Some("boot-export-carryover"),
        ["--web-enforcer", "hosts", "--hosts-file", hosts_file.to_str().unwrap(), "--window-tracker", "none"],
    )
    .await;
    let mut client = Client::connect(&socket).await.unwrap();

    let mut settings = BlockSettings::new("DailyLimit");
    settings.web_rules = vec!["youtube.com".parse().unwrap()];
    settings.allowance =
        Some(DailyAllowance { daily_limit_secs: 600, count_background: false, refill_period: RefillPeriod::Daily });
    let created = expect_block(client.call(&Request::CreateBlock { settings, lock: None }).await.unwrap());

    let Response::UsageRecorded { .. } = client
        .call(&Request::ReportUsage {
            kind: UsageKind::Site,
            target: "youtube.com".to_owned(),
            url: None,
            duration_secs: 180,
            background: false,
        })
        .await
        .unwrap()
    else {
        panic!("expected UsageRecorded");
    };

    let Response::ExportedBlocks { mut envelope } =
        client.call(&Request::ExportBlocks { source: Some(ExportSource::Desktop) }).await.unwrap()
    else {
        panic!("expected ExportedBlocks");
    };
    let entry = envelope.blocks.iter_mut().find(|b| b.id == created.id).unwrap();
    entry.settings.allowance =
        Some(DailyAllowance { daily_limit_secs: 600, count_background: false, refill_period: RefillPeriod::Weekly });
    let import_json = serde_json::to_string(&envelope).unwrap();

    let Response::ImportApplied { preview } = client
        .call(&Request::ImportBlocks {
            json: import_json,
            mode: ImportMode::Merge,
            duplicate_strategy: DuplicateStrategy::Update,
        })
        .await
        .unwrap()
    else {
        panic!("expected ImportApplied");
    };
    assert_eq!(preview.update_count, 1);

    let Response::Block(after) = client.call(&Request::GetBlock { id: created.id }).await.unwrap() else {
        panic!("expected Block");
    };
    let status = after.allowance_status.expect("expected allowance status");
    assert_eq!(status.refill_period, RefillPeriod::Weekly);
    assert_eq!(status.used_secs, 180, "accumulated usage must carry over across refill period change");

    drop(client);
    daemon.stop_gracefully().await;
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end two-daemon LAN sync, lock-conflict merge, and offline reconnect test"
)]
async fn encrypted_lan_sync_two_daemons_lock_merge_and_offline_reconnect() {
    let tmp = TempDir::new().unwrap();
    let sock_a = tmp.path().join("a.sock");
    let db_a = tmp.path().join("a.db");
    let sock_b = tmp.path().join("b.sock");
    let db_b = tmp.path().join("b.db");

    // Pick a free ephemeral loopback port for daemon A's opt-in LAN listener.
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let listen_a = probe.local_addr().unwrap().to_string();
    drop(probe);

    let daemon_a = DaemonProcess::spawn(&sock_a, &db_a, Some("boot-a")).await;
    let daemon_b = DaemonProcess::spawn(&sock_b, &db_b, Some("boot-b")).await;
    let mut client_a = Client::connect(&sock_a).await.unwrap();
    let mut client_b = Client::connect(&sock_b).await.unwrap();

    // Sync must be off by default on both daemons.
    let Response::SyncStatus(default_a) = client_a.call(&Request::GetSyncStatus).await.unwrap() else {
        panic!("expected SyncStatus");
    };
    assert!(!default_a.enabled);
    assert!(!default_a.listening);
    // Creating a pairing offer while sync is disabled must fail.
    let disabled_pair =
        client_a.call(&Request::CreateSyncPairing { endpoint: None, ttl_secs: Some(300) }).await.unwrap();
    assert!(matches!(disabled_pair, Response::Error { .. }));

    // Enable opt-in listener on daemon A.
    let Response::SyncStatus(cfg_a) = client_a
        .call(&Request::ConfigureSync {
            enabled: true,
            listen_addr: Some(listen_a.clone()),
            device_name: Some("Desktop A".to_owned()),
        })
        .await
        .unwrap()
    else {
        panic!("expected SyncStatus");
    };
    assert!(cfg_a.enabled);
    let mut listening = false;
    for _ in 0..40 {
        if let Response::SyncStatus(st) = client_a.call(&Request::GetSyncStatus).await.unwrap()
            && st.listening
        {
            listening = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(listening, "daemon A LAN sync listener did not start");

    // Create conflicting blocks: same name "Focus" with different rules and timer durations,
    // plus a password-locked block on daemon A.
    let mut s_a = BlockSettings::new("Focus");
    s_a.web_rules = vec!["x.com".parse().unwrap()];
    let block_a = expect_block(
        client_a
            .call(&Request::CreateBlock { settings: s_a, lock: Some(LockSpec::Timer { duration_secs: 10_800 }) })
            .await
            .unwrap(),
    );
    let mut s_pw = BlockSettings::new("Secret Lock");
    s_pw.web_rules = vec!["news.ycombinator.com".parse().unwrap()];
    let pw_a = expect_block(
        client_a
            .call(&Request::CreateBlock {
                settings: s_pw,
                lock: Some(LockSpec::Password { password: "top-secret-password".to_owned() }),
            })
            .await
            .unwrap(),
    );
    assert_eq!(pw_a.lock, LockInfo::Password);

    let mut s_b = BlockSettings::new("Focus");
    s_b.web_rules = vec!["reddit.com".parse().unwrap()];
    s_b.app_rules = vec!["android:com.reddit.frontpage".parse().unwrap()];
    let block_b = expect_block(
        client_b
            .call(&Request::CreateBlock { settings: s_b, lock: Some(LockSpec::Timer { duration_secs: 600 }) })
            .await
            .unwrap(),
    );
    let LockInfo::Until { end: a_end } = block_a.lock else { panic!("expected timer lock on A") };
    let LockInfo::Until { end: b_end } = block_b.lock else { panic!("expected timer lock on B") };
    assert!(a_end > b_end);

    // Generate ephemeral pairing offer on A and pair from B using manual host:port override.
    let Response::SyncPairing { offer_uri, .. } =
        client_a.call(&Request::CreateSyncPairing { endpoint: None, ttl_secs: Some(300) }).await.unwrap()
    else {
        panic!("expected SyncPairing");
    };
    let Response::SyncCompleted(run_b) = client_b
        .call(&Request::PairSyncPeer { pairing_uri: offer_uri, endpoint_override: Some(listen_a.clone()) })
        .await
        .unwrap()
    else {
        panic!("expected SyncCompleted");
    };
    assert_eq!(run_b.sas.len(), 6);
    assert!(run_b.created_count >= 1);

    // Both daemons must record the same 6-digit SAS and strictest merged rules/locks.
    let Response::SyncStatus(after_a) = client_a.call(&Request::GetSyncStatus).await.unwrap() else {
        panic!("expected SyncStatus");
    };
    assert_eq!(after_a.peers.len(), 1);
    assert_eq!(after_a.peers[0].last_sas, run_b.sas);
    assert!(after_a.active_pairing_uri.is_none(), "single-use pairing offer must clear after pairing");

    let focus_a = expect_block(client_a.call(&Request::GetBlock { id: block_a.id }).await.unwrap());
    let focus_b = expect_block(client_b.call(&Request::GetBlock { id: block_b.id }).await.unwrap());
    assert_eq!(focus_a.settings.web_rules.len(), 2);
    assert_eq!(focus_b.settings.web_rules.len(), 2);
    assert_eq!(focus_a.settings.app_rules.len(), 1);
    assert_eq!(focus_b.settings.app_rules.len(), 1);
    assert_eq!(focus_a.lock, LockInfo::Until { end: a_end });
    assert_eq!(focus_b.lock, LockInfo::Until { end: a_end });

    // Password lock remains intact on daemon A, and never leaks onto daemon B.
    let pw_a_after = expect_block(client_a.call(&Request::GetBlock { id: pw_a.id }).await.unwrap());
    assert_eq!(pw_a_after.lock, LockInfo::Password);
    let pw_peer_after = expect_block(client_b.call(&Request::GetBlock { id: pw_a.id }).await.unwrap());
    assert_eq!(pw_peer_after.lock, LockInfo::None);

    // Take daemon A offline and verify sync fails cleanly without corrupting B or advancing remote rev.
    drop(client_a);
    daemon_a.stop_gracefully().await;
    let offline_resp =
        client_b.call(&Request::SyncWithPeer { peer_id: Some(run_b.peer_id), endpoint: None }).await.unwrap();
    assert!(matches!(offline_resp, Response::Error { .. }));
    let Response::SyncStatus(b_offline_st) = client_b.call(&Request::GetSyncStatus).await.unwrap() else {
        panic!("expected SyncStatus");
    };
    assert_eq!(b_offline_st.peers[0].last_known_remote_revision, run_b.remote_revision);

    // Create a block on B while A is offline, restart A, reconnect, and verify convergence.
    let mut s_offline = BlockSettings::new("Offline Note");
    s_offline.web_rules = vec!["tiktok.com".parse().unwrap()];
    let offline_block =
        expect_block(client_b.call(&Request::CreateBlock { settings: s_offline, lock: None }).await.unwrap());

    let daemon_a2 = DaemonProcess::spawn(&sock_a, &db_a, Some("boot-a")).await;
    let mut client_a2 = Client::connect(&sock_a).await.unwrap();
    let mut listening2 = false;
    for _ in 0..40 {
        if let Response::SyncStatus(st) = client_a2.call(&Request::GetSyncStatus).await.unwrap()
            && st.listening
        {
            listening2 = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(listening2, "daemon A LAN sync listener did not resume after restart");

    let Response::SyncCompleted(run_b2) =
        client_b.call(&Request::SyncWithPeer { peer_id: Some(run_b.peer_id), endpoint: None }).await.unwrap()
    else {
        panic!("expected SyncCompleted after reconnect");
    };
    assert!(run_b2.remote_revision >= run_b.remote_revision);
    let synced_offline = expect_block(client_a2.call(&Request::GetBlock { id: offline_block.id }).await.unwrap());
    assert_eq!(synced_offline.settings.name, "Offline Note");

    // Live TCP tampered/unauthenticated packet probe must not alter blocks, revision, or last_sync_error.
    let Response::SyncStatus(before_probe) = client_a2.call(&Request::GetSyncStatus).await.unwrap() else {
        panic!("expected SyncStatus");
    };
    let mut raw_stream = std::net::TcpStream::connect(&listen_a).unwrap();
    let garbage = b"\x00\x00\x00\x05hello";
    std::io::Write::write_all(&mut raw_stream, garbage).unwrap();
    drop(raw_stream);
    tokio::time::sleep(Duration::from_millis(75)).await;
    let Response::SyncStatus(after_probe) = client_a2.call(&Request::GetSyncStatus).await.unwrap() else {
        panic!("expected SyncStatus");
    };
    assert_eq!(after_probe.local_revision, before_probe.local_revision);
    assert_eq!(after_probe.last_sync_error, before_probe.last_sync_error);

    // Syncing a stricter refill_period (Daily -> Weekly) must carry over consumed allowance usage.
    let mut allow_a = BlockSettings::new("Metered");
    allow_a.web_rules = vec!["news.example".parse().unwrap()];
    allow_a.allowance =
        Some(DailyAllowance { daily_limit_secs: 1800, count_background: false, refill_period: RefillPeriod::Daily });
    let metered_a =
        expect_block(client_a2.call(&Request::CreateBlock { settings: allow_a, lock: None }).await.unwrap());
    let Response::UsageRecorded { .. } = client_a2
        .call(&Request::ReportUsage {
            kind: UsageKind::Site,
            target: "news.example".to_owned(),
            url: None,
            duration_secs: 180,
            background: false,
        })
        .await
        .unwrap()
    else {
        panic!("expected UsageRecorded");
    };
    let mut allow_b = BlockSettings::new("Metered");
    allow_b.web_rules = vec!["news.example".parse().unwrap()];
    allow_b.allowance =
        Some(DailyAllowance { daily_limit_secs: 900, count_background: false, refill_period: RefillPeriod::Weekly });
    let _ = expect_block(client_b.call(&Request::CreateBlock { settings: allow_b, lock: None }).await.unwrap());
    let Response::SyncCompleted(_) =
        client_b.call(&Request::SyncWithPeer { peer_id: Some(run_b.peer_id), endpoint: None }).await.unwrap()
    else {
        panic!("expected SyncCompleted for allowance carryover");
    };
    let metered_after = expect_block(client_a2.call(&Request::GetBlock { id: metered_a.id }).await.unwrap());
    let allowance_after = metered_after.allowance_status.expect("expected allowance status");
    assert_eq!(allowance_after.refill_period, RefillPeriod::Weekly);
    assert_eq!(allowance_after.used_secs, 180, "syncing stricter refill_period must preserve consumed usage");

    drop(client_a2);
    drop(client_b);
    daemon_a2.stop_gracefully().await;
    daemon_b.stop_gracefully().await;
}
