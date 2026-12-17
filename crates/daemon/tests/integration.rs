//! End-to-end integration tests driving a real `blockerd` process over Unix IPC.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use blocker_core::{BlockSettings, PolicyError, Weakening};
use blocker_ipc::{ApiError, Client, ClientProof, LockInfo, LockSpec, Request, Response};
use rustix::process::{Pid, Signal, kill_process};
use tempfile::TempDir;
use tokio::process::{Child, Command};

struct DaemonProcess {
    child: Child,
}

impl DaemonProcess {
    async fn spawn(socket: &Path, db: &Path, boot_id: Option<&str>) -> Self {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_blockerd"));
        cmd.arg("--socket").arg(socket).arg("--db").arg(db).stdout(Stdio::null()).stderr(Stdio::null());
        if let Some(id) = boot_id {
            cmd.arg("--boot-id").arg(id);
        }
        let child = cmd.spawn().expect("failed to spawn blockerd");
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

fn expect_block(resp: Response) -> blocker_ipc::BlockInfo {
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
    let socket = tmp.path().join("blockerd.sock");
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
    let socket = tmp.path().join("blockerd.sock");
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
