//! In-memory daemon state and IPC request handler.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use anyhow::Result;
use bastion_core::{
    AppIdentity, Block, BlockId, Context, FrozenError, FrozenMode, FrozenSession, Lock, LockError, PolicySnapshot,
    Proof, check_change, rules::normalize_host,
};
use bastion_ipc::{
    ApiError, BlockInfo, ClientProof, DaemonStatus, FrozenStatus, LockSpec, PROTOCOL_VERSION, Request, Response,
};
use bastion_platform::{
    AppEnforcerStatus, BrowserKind, BrowserPolicyStatus, NoopClockGuard, SessionLockerStatus, TamperGuardStatus,
    WebEnforcerStatus,
};
use jiff::{SignedDuration, Timestamp};
use tracing::info;
use uuid::Uuid;

use crate::clock::ClockTracker;
use crate::heartbeat::{HeartbeatConfig, HeartbeatTracker};
use crate::store::Store;

/// Unambiguous ASCII alphabet (excludes `0`, `O`, `1`, `l`, `I`).
const CHALLENGE_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";

#[derive(Debug, Clone)]
struct PendingChallenge {
    block_id: BlockId,
    text: String,
}

#[derive(Debug)]
pub struct DaemonState {
    blocks: HashMap<BlockId, Block>,
    frozen: Option<FrozenSession>,
    challenges: HashMap<Uuid, PendingChallenge>,
    store: Store,
    boot_id: String,
    clock: Arc<ClockTracker>,
    heartbeat: Arc<Mutex<HeartbeatTracker>>,
    heartbeat_enforcement_enabled: bool,
}

impl DaemonState {
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "convenience constructor with default ClockGuard and HeartbeatConfig")
    )]
    pub fn load(store: Store, boot_id: String) -> Result<Self> {
        let clock =
            Arc::new(ClockTracker::new(Arc::new(NoopClockGuard::new()), boot_id.clone(), store.load_clock_anchor()?));
        Self::load_with_config(store, boot_id, clock, HeartbeatConfig::default(), false)
    }

    pub fn load_with_config(
        store: Store,
        boot_id: String,
        clock: Arc<ClockTracker>,
        heartbeat_config: HeartbeatConfig,
        heartbeat_enforcement_enabled: bool,
    ) -> Result<Self> {
        let mut blocks = HashMap::new();
        for block in store.load_all()? {
            blocks.insert(block.id, block);
        }
        let frozen = store.load_frozen_session()?;
        if store.load_clock_anchor()?.is_none() {
            store.save_clock_anchor(&clock.persisted_anchor())?;
        }
        Ok(Self {
            blocks,
            frozen,
            challenges: HashMap::new(),
            store,
            boot_id,
            clock,
            heartbeat: Arc::new(Mutex::new(HeartbeatTracker::new(heartbeat_config))),
            heartbeat_enforcement_enabled,
        })
    }

    pub fn block_count(&self) -> usize {
        self.blocks.len()
    }

    pub fn locked_block_count(&self) -> usize {
        let ctx = self.now_context();
        count_locked_blocks(self.blocks.values(), &ctx)
    }

    pub fn has_locked_blocks(&self) -> bool {
        self.locked_block_count() > 0
    }

    pub fn effective_now(&self) -> Timestamp {
        self.clock.effective_now()
    }

    pub fn active_frozen(&self) -> Option<&FrozenSession> {
        self.frozen.as_ref().filter(|s| s.is_active(self.clock.effective_now()))
    }

    pub fn has_active_frozen(&self) -> bool {
        self.active_frozen().is_some()
    }

    pub fn frozen_status(&self) -> FrozenStatus {
        let now = self.clock.effective_now();
        match self.frozen.as_ref().filter(|s| s.is_active(now)) {
            Some(s) => FrozenStatus {
                active: true,
                mode: Some(s.mode),
                started_at: Some(s.started_at),
                end: Some(s.end),
                remaining_secs: s.remaining_secs(now),
                allowed_apps: s.allowed_apps.clone(),
            },
            None => FrozenStatus::default(),
        }
    }

    pub fn has_active_protections(&self) -> bool {
        self.has_locked_blocks() || self.has_active_frozen()
    }

    pub fn persist_clock_anchor(&self) -> Result<()> {
        self.store.save_clock_anchor(&self.clock.persisted_anchor())
    }

    pub fn heartbeat_tracker(&self) -> Arc<Mutex<HeartbeatTracker>> {
        Arc::clone(&self.heartbeat)
    }

    pub fn has_active_web_blocks(&self) -> bool {
        self.policy_snapshot().has_active_web_blocks()
    }

    pub fn policy_snapshot(&self) -> PolicySnapshot {
        let ctx = self.now_context();
        let blocks: Vec<Block> = self.blocks.values().cloned().collect();
        PolicySnapshot::from_blocks_and_frozen(&blocks, ctx.local, self.active_frozen(), ctx.now)
    }

    #[expect(clippy::too_many_arguments, reason = "collects per-enforcer status snapshots alongside the request")]
    pub fn handle(
        &mut self,
        request: Request,
        peer_uid: u32,
        web_enforcer: WebEnforcerStatus,
        browser_policy: BrowserPolicyStatus,
        app_enforcer: AppEnforcerStatus,
        tamper_guard: TamperGuardStatus,
        session_locker: SessionLockerStatus,
    ) -> (Response, bool) {
        match self.try_handle(
            request,
            peer_uid,
            web_enforcer,
            browser_policy,
            app_enforcer,
            tamper_guard,
            session_locker,
        ) {
            Ok(result) => result,
            Err(error) => (Response::Error { error }, false),
        }
    }

    fn now_context(&self) -> Context<'_> {
        Context { now: self.clock.effective_now(), local: self.clock.effective_local(), boot_id: &self.boot_id }
    }

    #[expect(clippy::too_many_arguments, reason = "collects per-enforcer status snapshots alongside the request")]
    fn try_handle(
        &mut self,
        request: Request,
        peer_uid: u32,
        web_enforcer: WebEnforcerStatus,
        browser_policy: BrowserPolicyStatus,
        app_enforcer: AppEnforcerStatus,
        tamper_guard: TamperGuardStatus,
        session_locker: SessionLockerStatus,
    ) -> Result<(Response, bool), ApiError> {
        match request {
            Request::Status => Ok((
                self.handle_status(web_enforcer, browser_policy, app_enforcer, tamper_guard, session_locker),
                false,
            )),
            Request::ListBlocks => Ok((self.handle_list_blocks(), false)),
            Request::GetBlock { id } => self.handle_get_block(id).map(|r| (r, false)),
            Request::CreateBlock { settings, lock } => self.handle_create_block(settings, lock).map(|r| (r, true)),
            Request::UpdateBlock { id, settings, lock, proof } => {
                self.handle_update_block(id, settings, lock, proof).map(|r| (r, true))
            }
            Request::SetLock { id, lock, proof } => self.handle_set_lock(id, lock, proof).map(|r| (r, true)),
            Request::DeleteBlock { id, proof } => self.handle_delete_block(id, proof).map(|r| (r, true)),
            Request::Unlock { id, proof } => self.handle_set_lock(id, LockSpec::None, proof).map(|r| (r, true)),
            Request::RequestRandomTextChallenge { id } => self.handle_random_text_challenge(id).map(|r| (r, false)),
            Request::CheckDomain { host } => self.handle_check_domain(&host).map(|r| (r, false)),
            Request::CheckUrl { url } => self.handle_check_url(&url).map(|r| (r, false)),
            Request::BrowserHeartbeat { browser, extension_version, profile_id } => {
                Ok((self.handle_browser_heartbeat(peer_uid, browser, extension_version, profile_id), false))
            }
            Request::CheckApp { exe, name, sha256, flatpak_id, snap_name, appimage, desktop_id } => self
                .handle_check_app(
                    exe.as_deref(),
                    name.as_deref(),
                    sha256.as_deref(),
                    flatpak_id.as_deref(),
                    snap_name.as_deref(),
                    appimage.as_deref(),
                    desktop_id.as_deref(),
                )
                .map(|r| (r, false)),
            Request::StartFrozen { mode, duration_secs, until, allowed_apps } => {
                self.handle_start_frozen(mode, duration_secs, until, allowed_apps)
            }
            Request::GetFrozen => Ok((Response::Frozen(self.frozen_status()), false)),
            Request::CancelFrozen => self.handle_cancel_frozen(),
            Request::CheckLogin { username, uid, service } => {
                Ok((self.handle_check_login(&username, uid, service.as_deref()), false))
            }
        }
    }

    fn handle_status(
        &self,
        web_enforcer: WebEnforcerStatus,
        browser_policy: BrowserPolicyStatus,
        app_enforcer: AppEnforcerStatus,
        tamper_guard: TamperGuardStatus,
        session_locker: SessionLockerStatus,
    ) -> Response {
        let ctx = self.now_context();
        let mut active_block_count = 0usize;
        let mut locked_block_count = 0usize;
        for block in self.blocks.values() {
            let active = block.is_active(ctx.local);
            if active {
                active_block_count += 1;
            }
            if is_block_locked(block, &ctx) {
                locked_block_count += 1;
            }
        }
        let heartbeat_enforcement_active = self.heartbeat_enforcement_enabled && self.has_active_web_blocks();
        let browser_enforcer = self.heartbeat.lock().expect("heartbeat tracker mutex poisoned").status_snapshot(
            Instant::now(),
            browser_policy,
            heartbeat_enforcement_active,
        );
        Response::Status(DaemonStatus {
            daemon_version: env!("CARGO_PKG_VERSION").to_owned(),
            protocol_version: PROTOCOL_VERSION,
            boot_id: self.boot_id.clone(),
            now: ctx.now,
            block_count: self.blocks.len(),
            active_block_count,
            locked_block_count,
            web_enforcer,
            browser_enforcer,
            app_enforcer,
            clock_guard: self.clock.status(),
            tamper_guard,
            frozen: self.frozen_status(),
            session_locker,
        })
    }

    fn handle_check_domain(&self, host: &str) -> Result<Response, ApiError> {
        let normalized = normalize_host(host);
        if normalized.is_empty() {
            return Err(ApiError::InvalidInput { message: "host must not be empty".to_owned() });
        }
        let snapshot = self.policy_snapshot();
        let matched_blocks = snapshot.blocking_block_ids_for_domain(&normalized);
        let blocked = !matched_blocks.is_empty();
        Ok(Response::DomainCheck { host: normalized, blocked, matched_blocks })
    }

    fn handle_check_url(&self, url: &str) -> Result<Response, ApiError> {
        let trimmed = url.trim();
        if trimmed.is_empty() {
            return Err(ApiError::InvalidInput { message: "url must not be empty".to_owned() });
        }
        let snapshot = self.policy_snapshot();
        let blocks = snapshot.blocking_blocks_for_url(trimmed);
        let blocked = !blocks.is_empty();
        let matched_blocks = blocks.iter().map(|b| b.id).collect();
        let matched_block_names = blocks.iter().map(|b| b.settings.name.clone()).collect();
        Ok(Response::UrlCheck { url: trimmed.to_owned(), blocked, matched_blocks, matched_block_names })
    }

    #[expect(clippy::too_many_arguments, reason = "mirrors Request::CheckApp identifier fields directly")]
    fn handle_check_app(
        &self,
        exe: Option<&str>,
        name: Option<&str>,
        sha256: Option<&str>,
        flatpak_id: Option<&str>,
        snap_name: Option<&str>,
        appimage: Option<&str>,
        desktop_id: Option<&str>,
    ) -> Result<Response, ApiError> {
        let exe = non_empty_trimmed(exe);
        let name = non_empty_trimmed(name);
        let sha256 = non_empty_trimmed(sha256);
        let flatpak_id = non_empty_trimmed(flatpak_id);
        let snap_name = non_empty_trimmed(snap_name);
        let appimage = non_empty_trimmed(appimage);
        let desktop_id = non_empty_trimmed(desktop_id);

        if [exe, name, sha256, flatpak_id, snap_name, appimage, desktop_id].into_iter().all(|v| v.is_none()) {
            return Err(ApiError::InvalidInput {
                message: "at least one application identifier must be provided".to_owned(),
            });
        }

        let exe_path = exe.map(Path::new);
        let comm = name.unwrap_or_else(|| exe_path.and_then(Path::file_name).and_then(|s| s.to_str()).unwrap_or(""));
        let appimage_path = appimage.map(Path::new).or_else(|| {
            exe_path.filter(|p| {
                p.extension().and_then(|ext| ext.to_str()).is_some_and(|ext| ext.eq_ignore_ascii_case("appimage"))
            })
        });

        let identity = AppIdentity { exe: exe_path, comm, sha256, flatpak_id, snap_name, appimage_path, desktop_id };
        let snapshot = self.policy_snapshot();
        let blocks = snapshot.blocking_blocks_for_app(&identity);
        let blocked_by_frozen = snapshot.is_blocked_by_frozen_allowlist(&identity);
        let blocked = !blocks.is_empty() || blocked_by_frozen;
        let matched_blocks = blocks.iter().map(|b| b.id).collect();
        let mut matched_block_names: Vec<String> = blocks.iter().map(|b| b.settings.name.clone()).collect();
        if blocked_by_frozen {
            matched_block_names.push("Frozen Turkey (allowlist)".to_owned());
        }
        Ok(Response::AppCheck { blocked, matched_blocks, matched_block_names })
    }

    fn handle_start_frozen(
        &mut self,
        mode: FrozenMode,
        duration_secs: Option<i64>,
        until: Option<Timestamp>,
        allowed_apps: Vec<bastion_core::AppRule>,
    ) -> Result<(Response, bool), ApiError> {
        let now = self.clock.effective_now();
        let end = match (duration_secs, until) {
            (Some(d), None) => {
                if d <= 0 {
                    return Err(FrozenError::InvalidDuration.into());
                }
                now.checked_add(SignedDuration::from_secs(d))
                    .map_err(|e| ApiError::InvalidInput { message: format!("frozen duration overflow: {e}") })?
            }
            (None, Some(end)) => {
                if end <= now {
                    return Err(FrozenError::EndInPast.into());
                }
                end
            }
            (Some(_), Some(_)) | (None, None) => {
                return Err(ApiError::InvalidInput {
                    message: "exactly one of duration_secs or until must be provided".to_owned(),
                });
            }
        };

        let mut proposed = FrozenSession { mode, started_at: now, end, allowed_apps };
        proposed.normalize();
        proposed.validate()?;
        if let Some(existing) = &self.frozen {
            existing.check_replace(&proposed, now)?;
        }

        self.store.save_frozen_session(&proposed).map_err(|e| ApiError::Internal { message: e.to_string() })?;
        self.frozen = Some(proposed);
        Ok((Response::Frozen(self.frozen_status()), true))
    }

    fn handle_cancel_frozen(&mut self) -> Result<(Response, bool), ApiError> {
        let now = self.clock.effective_now();
        if let Some(existing) = &self.frozen {
            existing.check_cancel(now)?;
        }
        self.store.clear_frozen_session().map_err(|e| ApiError::Internal { message: e.to_string() })?;
        self.frozen = None;
        Ok((Response::Frozen(FrozenStatus::default()), true))
    }

    fn handle_check_login(&self, username: &str, uid: Option<u32>, service: Option<&str>) -> Response {
        if username == "root" || uid == Some(0) {
            return Response::LoginCheck { allowed: true, reason: None, frozen_until: None };
        }
        let now = self.clock.effective_now();
        if let Some(active) = self.frozen.as_ref().filter(|s| s.is_active(now))
            && active.mode == FrozenMode::Logout
        {
            let remaining = active.remaining_secs(now);
            info!(
                username = %username,
                uid = ?uid,
                service = ?service,
                frozen_until = %active.end,
                remaining_secs = remaining,
                "denying login during active frozen logout session"
            );
            return Response::LoginCheck {
                allowed: false,
                reason: Some(format!(
                    "Frozen Turkey (logout mode) active until {} ({remaining}s remaining)",
                    active.end
                )),
                frozen_until: Some(active.end),
            };
        }
        Response::LoginCheck { allowed: true, reason: None, frozen_until: None }
    }

    fn handle_browser_heartbeat(
        &self,
        peer_uid: u32,
        browser: BrowserKind,
        extension_version: String,
        profile_id: Option<String>,
    ) -> Response {
        let ctx = self.now_context();
        let next_heartbeat_secs = {
            let mut tracker = self.heartbeat.lock().expect("heartbeat tracker mutex poisoned");
            tracker.record_heartbeat(Instant::now(), peer_uid, browser, extension_version, profile_id);
            tracker.recommended_interval_secs()
        };
        let active_web_blocks = self.has_active_web_blocks();
        Response::HeartbeatAck { server_time: ctx.now, active_web_blocks, next_heartbeat_secs }
    }

    fn handle_list_blocks(&self) -> Response {
        let ctx = self.now_context();
        let mut infos: Vec<BlockInfo> = self.blocks.values().map(|b| BlockInfo::from_block(b, &ctx)).collect();
        infos.sort_by(|a, b| a.settings.name.cmp(&b.settings.name).then_with(|| a.id.cmp(&b.id)));
        Response::Blocks { blocks: infos }
    }

    fn handle_get_block(&self, id: BlockId) -> Result<Response, ApiError> {
        let ctx = self.now_context();
        let block = self.blocks.get(&id).ok_or(ApiError::NotFound { id })?;
        Ok(Response::Block(BlockInfo::from_block(block, &ctx)))
    }

    fn handle_create_block(
        &mut self,
        mut settings: bastion_core::BlockSettings,
        lock_spec: Option<LockSpec>,
    ) -> Result<Response, ApiError> {
        let ctx = self.now_context();
        settings.normalize();
        settings.validate()?;
        let lock = match lock_spec {
            Some(spec) => resolve_lock(spec, &ctx)?,
            None => Lock::None,
        };
        let block = Block { id: Uuid::new_v4(), settings, lock };
        block.validate()?;
        self.store.upsert(&block).map_err(|e| ApiError::Internal { message: e.to_string() })?;
        let info = BlockInfo::from_block(&block, &ctx);
        self.blocks.insert(block.id, block);
        Ok(Response::Block(info))
    }

    fn handle_update_block(
        &mut self,
        id: BlockId,
        mut settings: bastion_core::BlockSettings,
        lock_spec: Option<LockSpec>,
        proof: ClientProof,
    ) -> Result<Response, ApiError> {
        let current = self.blocks.get(&id).ok_or(ApiError::NotFound { id })?.clone();
        let ctx = self.now_context();
        settings.normalize();
        let new_lock = match lock_spec {
            Some(spec) => resolve_lock(spec, &ctx)?,
            None => current.lock.clone(),
        };
        let proposed = Block { id, settings, lock: new_lock };
        let (core_proof, used_challenge) = self.resolve_proof(id, proof)?;
        check_change(&current, Some(&proposed), &ctx, &core_proof)?;

        self.store.upsert(&proposed).map_err(|e| ApiError::Internal { message: e.to_string() })?;
        let info = BlockInfo::from_block(&proposed, &ctx);
        if let Some(challenge_id) = used_challenge {
            self.challenges.remove(&challenge_id);
        }
        self.blocks.insert(id, proposed);
        Ok(Response::Block(info))
    }

    fn handle_set_lock(&mut self, id: BlockId, lock_spec: LockSpec, proof: ClientProof) -> Result<Response, ApiError> {
        let current = self.blocks.get(&id).ok_or(ApiError::NotFound { id })?.clone();
        let ctx = self.now_context();
        let new_lock = resolve_lock(lock_spec, &ctx)?;
        let proposed = Block { id, settings: current.settings.clone(), lock: new_lock };
        let (core_proof, used_challenge) = self.resolve_proof(id, proof)?;
        check_change(&current, Some(&proposed), &ctx, &core_proof)?;

        self.store.upsert(&proposed).map_err(|e| ApiError::Internal { message: e.to_string() })?;
        let info = BlockInfo::from_block(&proposed, &ctx);
        if let Some(challenge_id) = used_challenge {
            self.challenges.remove(&challenge_id);
        }
        self.blocks.insert(id, proposed);
        Ok(Response::Block(info))
    }

    fn handle_delete_block(&mut self, id: BlockId, proof: ClientProof) -> Result<Response, ApiError> {
        let current = self.blocks.get(&id).ok_or(ApiError::NotFound { id })?.clone();
        let ctx = self.now_context();
        let (core_proof, used_challenge) = self.resolve_proof(id, proof)?;
        check_change(&current, None, &ctx, &core_proof)?;

        self.store.delete(id).map_err(|e| ApiError::Internal { message: e.to_string() })?;
        if let Some(challenge_id) = used_challenge {
            self.challenges.remove(&challenge_id);
        }
        self.challenges.retain(|_, c| c.block_id != id);
        self.blocks.remove(&id);
        Ok(Response::Deleted { id })
    }

    fn handle_random_text_challenge(&mut self, id: BlockId) -> Result<Response, ApiError> {
        let block = self.blocks.get(&id).ok_or(ApiError::NotFound { id })?;
        let Lock::RandomText { length } = block.lock else {
            return Err(ApiError::InvalidInput { message: "block does not have a random-text lock".to_owned() });
        };
        let text = generate_random_text(length)?;
        // Keep at most one active challenge per block so memory stays bounded.
        self.challenges.retain(|_, c| c.block_id != id);
        let challenge_id = Uuid::new_v4();
        self.challenges.insert(challenge_id, PendingChallenge { block_id: id, text: text.clone() });
        Ok(Response::RandomTextChallenge { challenge_id, block_id: id, text })
    }

    fn resolve_proof(&self, block_id: BlockId, proof: ClientProof) -> Result<(Proof, Option<Uuid>), ApiError> {
        match proof {
            ClientProof::None => Ok((Proof::None, None)),
            ClientProof::Password { password } => Ok((Proof::Password(password), None)),
            ClientProof::RandomText { challenge_id, typed } => {
                let pending = self
                    .challenges
                    .get(&challenge_id)
                    .filter(|c| c.block_id == block_id)
                    .ok_or(ApiError::ChallengeNotFound)?;
                Ok((Proof::RandomText { expected: pending.text.clone(), typed }, Some(challenge_id)))
            }
        }
    }
}

fn non_empty_trimmed(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|s| !s.is_empty())
}

fn resolve_lock(spec: LockSpec, ctx: &Context<'_>) -> Result<Lock, ApiError> {
    match spec {
        LockSpec::None => Ok(Lock::None),
        LockSpec::Timer { duration_secs } => Ok(Lock::timer(ctx.now, SignedDuration::from_secs(duration_secs))?),
        LockSpec::Until { end } => {
            if end <= ctx.now {
                return Err(LockError::NonPositiveDuration.into());
            }
            Ok(Lock::Until { end })
        }
        LockSpec::RandomText { length } => Ok(Lock::random_text(length)?),
        LockSpec::Restart => Ok(Lock::restart(ctx)),
        LockSpec::Password { password } => {
            let mut salt = [0u8; 16];
            getrandom::fill(&mut salt)
                .map_err(|e| ApiError::Internal { message: format!("failed to generate random salt: {e}") })?;
            Ok(Lock::password(&password, &salt)?)
        }
    }
}

fn generate_random_text(length: u16) -> Result<String, ApiError> {
    let target = usize::from(length);
    let alphabet_len = CHALLENGE_ALPHABET.len();
    // Largest multiple of alphabet_len that fits in a u8, for unbiased rejection sampling.
    let limit = u8::try_from((256 / alphabet_len) * alphabet_len).expect("fits in u8");
    let mut out = String::with_capacity(target);
    let mut buf = [0u8; 64];
    while out.len() < target {
        getrandom::fill(&mut buf)
            .map_err(|e| ApiError::Internal { message: format!("failed to generate random challenge: {e}") })?;
        for &byte in &buf {
            if byte < limit {
                out.push(char::from(CHALLENGE_ALPHABET[usize::from(byte) % alphabet_len]));
                if out.len() == target {
                    break;
                }
            }
        }
    }
    Ok(out)
}

/// Returns whether a block is currently locked (either by an explicit lock or an active schedule lock).
pub(crate) fn is_block_locked(block: &Block, ctx: &Context<'_>) -> bool {
    block.lock.is_engaged(ctx) || (block.settings.schedule_lock && block.is_active(ctx.local))
}

/// Counts how many blocks in `blocks` are currently locked.
pub(crate) fn count_locked_blocks<'a>(blocks: impl IntoIterator<Item = &'a Block>, ctx: &Context<'_>) -> usize {
    blocks.into_iter().filter(|block| is_block_locked(block, ctx)).count()
}

/// Reads the kernel's per-boot UUID from `/proc/sys/kernel/random/boot_id`.
pub fn read_boot_id() -> Result<String> {
    let raw = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let trimmed = raw.trim().to_owned();
    anyhow::ensure!(!trimmed.is_empty(), "/proc/sys/kernel/random/boot_id was empty");
    Ok(trimmed)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use bastion_core::BlockSettings;
    use bastion_ipc::{AppEnforcerKind, BrowserKind, Request, Response};
    use bastion_platform::{
        AppEnforcerStatus, BrowserPolicyStatus, ClockGuard, SessionLockerKind, SessionLockerStatus, WebEnforcerStatus,
    };

    use super::*;
    use crate::clock::test_support::MockClockGuard;

    fn test_state() -> (tempfile::TempDir, DaemonState) {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let store = Store::open(&dir.path().join("state.db")).expect("open store");
        let state = DaemonState::load(store, "boot-unit".to_owned()).expect("load state");
        (dir, state)
    }

    fn handle_req(state: &mut DaemonState, request: Request) -> (Response, bool) {
        state.handle(
            request,
            1000,
            WebEnforcerStatus::default(),
            BrowserPolicyStatus::default(),
            AppEnforcerStatus::default(),
            TamperGuardStatus::default(),
            SessionLockerStatus::default(),
        )
    }

    #[test]
    fn load_and_handle_url_check_and_heartbeat() {
        let (_dir, mut state) = test_state();

        let mut settings = BlockSettings::new("focus");
        settings.web_rules = vec!["youtube.com/shorts".parse().expect("rule")];
        let (resp, mutated) = handle_req(&mut state, Request::CreateBlock { settings, lock: None });
        assert!(mutated);
        let Response::Block(created) = resp else {
            panic!("expected created block");
        };

        let (resp, mutated) =
            handle_req(&mut state, Request::CheckUrl { url: "https://youtube.com/shorts/abc".to_owned() });
        assert!(!mutated);
        assert_eq!(
            resp,
            Response::UrlCheck {
                url: "https://youtube.com/shorts/abc".to_owned(),
                blocked: true,
                matched_blocks: vec![created.id],
                matched_block_names: vec!["focus".to_owned()],
            }
        );

        let (resp, mutated) = handle_req(
            &mut state,
            Request::BrowserHeartbeat {
                browser: BrowserKind::Chrome,
                extension_version: "0.1.0".to_owned(),
                profile_id: None,
            },
        );
        assert!(!mutated);
        assert!(matches!(resp, Response::HeartbeatAck { active_web_blocks: true, .. }));
    }

    #[test]
    fn check_app_and_status_report_app_enforcer() {
        let (_dir, mut state) = test_state();

        let (empty_resp, mutated) = handle_req(
            &mut state,
            Request::CheckApp {
                exe: Some("   ".to_owned()),
                name: None,
                sha256: Some(String::new()),
                flatpak_id: None,
                snap_name: None,
                appimage: None,
                desktop_id: None,
            },
        );
        assert!(!mutated);
        assert!(matches!(empty_resp, Response::Error { error: ApiError::InvalidInput { .. } }));

        let mut settings = BlockSettings::new("apps");
        settings.app_rules =
            vec!["steam".parse().expect("name rule"), "appimage:Obsidian.AppImage".parse().expect("appimage rule")];
        let (resp, _) = handle_req(&mut state, Request::CreateBlock { settings, lock: None });
        let Response::Block(created) = resp else {
            panic!("expected created block");
        };

        // `exe` derives both `comm` and `appimage_path`.
        let (resp, mutated) = handle_req(
            &mut state,
            Request::CheckApp {
                exe: Some(" /opt/Obsidian.AppImage ".to_owned()),
                name: None,
                sha256: None,
                flatpak_id: None,
                snap_name: None,
                appimage: None,
                desktop_id: None,
            },
        );
        assert!(!mutated);
        assert_eq!(
            resp,
            Response::AppCheck {
                blocked: true,
                matched_blocks: vec![created.id],
                matched_block_names: vec!["apps".to_owned()],
            }
        );

        let (resp, _) = handle_req(
            &mut state,
            Request::CheckApp {
                exe: Some("/usr/games/steam".to_owned()),
                name: None,
                sha256: None,
                flatpak_id: None,
                snap_name: None,
                appimage: None,
                desktop_id: None,
            },
        );
        assert_eq!(
            resp,
            Response::AppCheck {
                blocked: true,
                matched_blocks: vec![created.id],
                matched_block_names: vec!["apps".to_owned()],
            }
        );

        let expected_app_status = AppEnforcerStatus {
            kind: AppEnforcerKind::Fanotify,
            active: true,
            blocked_exec_count: 3,
            detail: Some("fanotify active".to_owned()),
        };
        let expected_tamper_status = TamperGuardStatus {
            active: true,
            watched_paths: 2,
            immutable_paths: 1,
            repair_count: 4,
            detail: Some("inotify active".to_owned()),
        };
        let expected_session_locker = SessionLockerStatus {
            kind: SessionLockerKind::Logind,
            active: false,
            mode: None,
            relock_count: 0,
            terminated_session_count: 0,
            detail: Some("systemd-logind idle".to_owned()),
        };
        let (status_resp, mutated) = state.handle(
            Request::Status,
            1000,
            WebEnforcerStatus::default(),
            BrowserPolicyStatus::default(),
            expected_app_status.clone(),
            expected_tamper_status.clone(),
            expected_session_locker.clone(),
        );
        assert!(!mutated);
        let Response::Status(status) = status_resp else {
            panic!("expected status response");
        };
        assert_eq!(status.app_enforcer, expected_app_status);
        assert_eq!(status.tamper_guard, expected_tamper_status);
        assert_eq!(status.session_locker, expected_session_locker);
    }

    #[test]
    fn timer_lock_resists_wall_clock_jump_until_boottime_expires() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let store = Store::open(&dir.path().join("state.db")).expect("open store");
        let base_wall = 1_800_000_000i64;
        let guard = Arc::new(MockClockGuard::new(base_wall, 100));
        let clock =
            Arc::new(ClockTracker::new(Arc::clone(&guard) as Arc<dyn ClockGuard>, "boot-tamper".to_owned(), None));
        let mut state =
            DaemonState::load_with_config(store, "boot-tamper".to_owned(), clock, HeartbeatConfig::default(), false)
                .expect("load state");

        let mut settings = BlockSettings::new("focus");
        settings.web_rules = vec!["reddit.com".parse().expect("rule")];
        let (resp, _) = handle_req(
            &mut state,
            Request::CreateBlock { settings, lock: Some(LockSpec::Timer { duration_secs: 3600 }) },
        );
        let Response::Block(created) = resp else {
            panic!("expected block");
        };
        assert!(created.locked);
        assert!(state.has_locked_blocks());
        assert_eq!(state.locked_block_count(), 1);

        // User jumps wall clock +2h forward while boottime only advances 1s.
        guard.wall_secs.store(base_wall + 7_200, Ordering::Release);
        guard.boottime_secs.store(101, Ordering::Release);

        assert!(state.has_locked_blocks());
        let (unlock_resp, mutated) =
            handle_req(&mut state, Request::Unlock { id: created.id, proof: ClientProof::None });
        assert!(!mutated);
        assert!(matches!(unlock_resp, Response::Error { error: ApiError::Policy { .. } }));

        let (status_resp, _) = handle_req(&mut state, Request::Status);
        let Response::Status(status) = status_resp else {
            panic!("expected status");
        };
        assert!(status.clock_guard.tamper_detected);
        assert_eq!(status.locked_block_count, 1);

        // Advance boottime past 3600s -> timer lock finally expires.
        guard.boottime_secs.store(100 + 3_600, Ordering::Release);
        assert!(!state.has_locked_blocks());
        assert_eq!(state.locked_block_count(), 0);

        let (unlock_resp, mutated) =
            handle_req(&mut state, Request::Unlock { id: created.id, proof: ClientProof::None });
        assert!(mutated);
        assert!(matches!(unlock_resp, Response::Block(b) if !b.locked));
    }

    #[test]
    fn frozen_validation_logout_and_expiry() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let db_path = dir.path().join("state.db");
        let store = Store::open(&db_path).expect("open store");
        let base_wall = 1_800_000_000i64;
        let guard = Arc::new(MockClockGuard::new(base_wall, 100));
        let clock =
            Arc::new(ClockTracker::new(Arc::clone(&guard) as Arc<dyn ClockGuard>, "boot-frozen".to_owned(), None));
        let mut state =
            DaemonState::load_with_config(store, "boot-frozen".to_owned(), clock, HeartbeatConfig::default(), false)
                .expect("load state");

        // Invalid StartFrozen inputs.
        for bad_req in [
            Request::StartFrozen { mode: FrozenMode::Lock, duration_secs: None, until: None, allowed_apps: vec![] },
            Request::StartFrozen {
                mode: FrozenMode::Lock,
                duration_secs: Some(60),
                until: Some(Timestamp::from_second(base_wall + 60).unwrap()),
                allowed_apps: vec![],
            },
        ] {
            let (resp, mutated) = handle_req(&mut state, bad_req);
            assert!(!mutated);
            assert!(matches!(resp, Response::Error { error: ApiError::InvalidInput { .. } }));
        }

        let (resp, _) = handle_req(
            &mut state,
            Request::StartFrozen { mode: FrozenMode::Lock, duration_secs: Some(0), until: None, allowed_apps: vec![] },
        );
        assert!(matches!(resp, Response::Error { error: ApiError::Frozen { source: FrozenError::InvalidDuration } }));

        let (resp, _) = handle_req(
            &mut state,
            Request::StartFrozen {
                mode: FrozenMode::Lock,
                duration_secs: None,
                until: Some(Timestamp::from_second(base_wall).unwrap()),
                allowed_apps: vec![],
            },
        );
        assert!(matches!(resp, Response::Error { error: ApiError::Frozen { source: FrozenError::EndInPast } }));

        // Start Logout mode and verify CheckLogin.
        let (resp, mutated) = handle_req(
            &mut state,
            Request::StartFrozen {
                mode: FrozenMode::Logout,
                duration_secs: Some(120),
                until: None,
                allowed_apps: vec![],
            },
        );
        assert!(mutated);
        let Response::Frozen(status) = resp else {
            panic!("expected frozen status");
        };
        assert!(status.active);
        assert_eq!(status.mode, Some(FrozenMode::Logout));
        assert_eq!(status.remaining_secs, 120);
        assert!(state.has_active_protections());

        let (resp, _) = handle_req(
            &mut state,
            Request::CheckLogin { username: "alice".to_owned(), uid: Some(1000), service: Some("sshd".to_owned()) },
        );
        assert!(matches!(
            resp,
            Response::LoginCheck { allowed: false, reason: Some(_), frozen_until: Some(end) }
                if end == Timestamp::from_second(base_wall + 120).unwrap()
        ));

        for root_req in [
            Request::CheckLogin { username: "root".to_owned(), uid: None, service: None },
            Request::CheckLogin { username: "admin".to_owned(), uid: Some(0), service: None },
        ] {
            let (resp, _) = handle_req(&mut state, root_req);
            assert_eq!(resp, Response::LoginCheck { allowed: true, reason: None, frozen_until: None });
        }

        // Cancel while active is rejected.
        let (resp, mutated) = handle_req(&mut state, Request::CancelFrozen);
        assert!(!mutated);
        assert!(matches!(
            resp,
            Response::Error { error: ApiError::Frozen { source: FrozenError::ActiveUntil { .. } } }
        ));

        // Advance time past expiry -> login allowed and cancel succeeds.
        guard.wall_secs.store(base_wall + 120, Ordering::Release);
        guard.boottime_secs.store(220, Ordering::Release);
        assert!(!state.has_active_frozen());
        assert!(!state.has_active_protections());

        let (resp, _) = handle_req(
            &mut state,
            Request::CheckLogin { username: "alice".to_owned(), uid: Some(1000), service: None },
        );
        assert_eq!(resp, Response::LoginCheck { allowed: true, reason: None, frozen_until: None });

        let (resp, mutated) = handle_req(&mut state, Request::CancelFrozen);
        assert!(mutated);
        assert_eq!(resp, Response::Frozen(FrozenStatus::default()));
    }

    #[test]
    fn frozen_allowlist_check_app_and_replacement() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let db_path = dir.path().join("state-allow.db");
        let store = Store::open(&db_path).expect("open store");
        let guard = Arc::new(MockClockGuard::new(1_800_000_000, 100));
        let clock =
            Arc::new(ClockTracker::new(Arc::clone(&guard) as Arc<dyn ClockGuard>, "boot-frozen".to_owned(), None));
        let mut state =
            DaemonState::load_with_config(store, "boot-frozen".to_owned(), clock, HeartbeatConfig::default(), false)
                .expect("load state");

        let (resp, mutated) = handle_req(
            &mut state,
            Request::StartFrozen {
                mode: FrozenMode::Allowlist,
                duration_secs: Some(300),
                until: None,
                allowed_apps: vec!["firefox".parse().unwrap(), "alacritty".parse().unwrap()],
            },
        );
        assert!(mutated);
        assert!(matches!(resp, Response::Frozen(FrozenStatus { active: true, mode: Some(FrozenMode::Allowlist), .. })));

        let (resp, _) = handle_req(
            &mut state,
            Request::CheckApp {
                exe: Some("/usr/bin/firefox".to_owned()),
                name: None,
                sha256: None,
                flatpak_id: None,
                snap_name: None,
                appimage: None,
                desktop_id: None,
            },
        );
        assert_eq!(resp, Response::AppCheck { blocked: false, matched_blocks: vec![], matched_block_names: vec![] });

        let (resp, _) = handle_req(
            &mut state,
            Request::CheckApp {
                exe: Some("/usr/games/steam".to_owned()),
                name: None,
                sha256: None,
                flatpak_id: None,
                snap_name: None,
                appimage: None,
                desktop_id: None,
            },
        );
        assert_eq!(
            resp,
            Response::AppCheck {
                blocked: true,
                matched_blocks: vec![],
                matched_block_names: vec!["Frozen Turkey (allowlist)".to_owned()],
            }
        );

        let (resp, _) = handle_req(
            &mut state,
            Request::StartFrozen {
                mode: FrozenMode::Allowlist,
                duration_secs: Some(600),
                until: None,
                allowed_apps: vec!["firefox".parse().unwrap(), "steam".parse().unwrap()],
            },
        );
        assert!(matches!(
            resp,
            Response::Error { error: ApiError::Frozen { source: FrozenError::CannotWeakenAllowlist } }
        ));

        let (resp, mutated) = handle_req(
            &mut state,
            Request::StartFrozen {
                mode: FrozenMode::Allowlist,
                duration_secs: Some(600),
                until: None,
                allowed_apps: vec!["firefox".parse().unwrap()],
            },
        );
        assert!(mutated);
        let Response::Frozen(extended) = resp else {
            panic!("expected frozen status");
        };
        assert_eq!(extended.remaining_secs, 600);
        assert_eq!(extended.allowed_apps, vec!["firefox".parse().unwrap()]);
    }
}
