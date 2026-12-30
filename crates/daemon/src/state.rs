//! In-memory daemon state and IPC request handler.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Result;
use bastion_core::{
    AllowanceStatus, AppIdentity, Block, BlockId, BreakPhase, BreakStatus, Context, DuplicateStrategy, ExportSource,
    FrozenError, FrozenMode, FrozenSession, ImportItemAction, ImportMode, Lock, LockError, Mode, PolicySnapshot, Proof,
    RefillPeriod, RuntimeBlockState, UsageKind, check_change, evaluate_break, export_blocks, format_local_date,
    format_local_week_key, format_session_key, merge_blocks_strictest_lock_wins, normalize_app_target,
    normalize_site_target, parse_and_migrate_export, plan_import, rules::normalize_host, validate_date,
    validate_usage_duration,
};
use bastion_ipc::{
    ApiError, AppAllowanceTrackingMode, BlockInfo, ClientProof, DaemonStatus, FrozenStatus, LockSpec, PROTOCOL_VERSION,
    Request, Response, SyncRunResult, SyncStatus, WebUsageTarget,
};
use bastion_platform::{
    ActiveWindow, AppEnforcerStatus, BrowserKind, BrowserPolicyStatus, BrowserProcessController, NoopClockGuard,
    PlatformError, SessionLockerStatus, TamperGuardStatus, WebEnforcerStatus, WindowTrackerStatus,
};
use bastion_sync::{
    DEFAULT_PAIRING_TTL_SECS, PSK_LEN, PairedPeer, PairingOffer, SyncPayload, base64url_encode, build_sync_envelope,
    validate_endpoint,
};
use jiff::{SignedDuration, Timestamp};
use tracing::{info, warn};
use uuid::Uuid;

use crate::clock::ClockTracker;
use crate::heartbeat::{BrowserExtensionState, HeartbeatConfig, HeartbeatTracker};
use crate::store::{PersistedSyncConfig, Store};

/// Unambiguous ASCII alphabet (excludes `0`, `O`, `1`, `l`, `I`).
const CHALLENGE_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";

fn default_device_name() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Bastion Desktop".to_owned())
}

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
    allowance_date: String,
    allowance_usage: HashMap<BlockId, u32>,
    allowance_sessions: HashMap<BlockId, Timestamp>,
    break_anchors: HashMap<BlockId, Timestamp>,
    store: Store,
    boot_id: String,
    clock: Arc<ClockTracker>,
    heartbeat: Arc<Mutex<HeartbeatTracker>>,
    heartbeat_enforcement_enabled: bool,
    last_external_window_report: Option<Instant>,
    last_proc_fallback_at: Option<Instant>,
    last_foreground_block_credit: HashMap<BlockId, Instant>,
    sync_config: PersistedSyncConfig,
    sync_peers: HashMap<Uuid, PairedPeer>,
    sync_listening: bool,
    active_pairing: Option<PairingOffer>,
    last_sync_error: Option<String>,
}

struct UsageRecordOutcome {
    triggered_blocks: Vec<BlockId>,
    matched_ids: HashSet<BlockId>,
    min_remaining_secs: Option<u32>,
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
        let persisted_extension_states: Vec<BrowserExtensionState> = store.load_browser_extension_states()?;
        let frozen = store.load_frozen_session()?;
        if store.load_clock_anchor()?.is_none() {
            store.save_clock_anchor(&clock.persisted_anchor())?;
        }
        let now = clock.effective_now();
        let local = clock.effective_local();
        let today = format_local_date(local);
        let allowance_usage = store.load_allowance_usage(&today)?;
        let mut allowance_sessions = store.load_allowance_sessions()?;
        let mut stale_sessions = Vec::new();
        for &id in allowance_sessions.keys() {
            let still_active_session = blocks.get(&id).is_some_and(|block| {
                block.settings.allowance.is_some_and(|a| a.refill_period == RefillPeriod::PerBlockSession)
                    && block.is_active(local)
            });
            if !still_active_session {
                stale_sessions.push(id);
            }
        }
        for id in stale_sessions {
            allowance_sessions.remove(&id);
            store.delete_allowance_session(id)?;
        }
        for (&id, block) in &blocks {
            if block.settings.allowance.is_some_and(|a| a.refill_period == RefillPeriod::PerBlockSession)
                && block.is_active(local)
                && !allowance_sessions.contains_key(&id)
            {
                store.save_allowance_session(id, now)?;
                allowance_sessions.insert(id, now);
            }
        }
        let mut break_anchors = store.load_break_anchors()?;
        for (&id, block) in &blocks {
            if block.settings.breaks.is_some() && !break_anchors.contains_key(&id) {
                store.save_break_anchor(id, now)?;
                break_anchors.insert(id, now);
            }
        }
        let sync_config = if let Some(cfg) = store.load_sync_config()? {
            cfg
        } else {
            let default_name = default_device_name();
            let cfg = PersistedSyncConfig {
                device_id: Uuid::new_v4(),
                device_name: default_name,
                enabled: false,
                listen_addr: crate::sync_service::DEFAULT_SYNC_LISTEN_ADDR.to_owned(),
                local_revision: 0,
            };
            store.save_sync_config(&cfg)?;
            cfg
        };
        let sync_peers: HashMap<Uuid, PairedPeer> =
            store.load_sync_peers()?.into_iter().map(|p| (p.peer_id, p)).collect();
        Ok(Self {
            blocks,
            frozen,
            challenges: HashMap::new(),
            allowance_date: today,
            allowance_usage,
            allowance_sessions,
            break_anchors,
            store,
            boot_id,
            clock,
            heartbeat: Arc::new(Mutex::new(HeartbeatTracker::with_persisted(
                heartbeat_config,
                persisted_extension_states,
            ))),
            heartbeat_enforcement_enabled,
            last_external_window_report: None,
            last_proc_fallback_at: None,
            last_foreground_block_credit: HashMap::new(),
            sync_config,
            sync_peers,
            sync_listening: false,
            active_pairing: None,
            last_sync_error: None,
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

    pub fn effective_now_secs(&self) -> i64 {
        self.clock.effective_now().as_second()
    }

    pub fn effective_local(&self) -> jiff::civil::DateTime {
        self.clock.effective_local()
    }

    pub fn all_blocks_vec(&self) -> Vec<Block> {
        self.blocks.values().cloned().collect()
    }

    pub fn sync_config(&self) -> &PersistedSyncConfig {
        &self.sync_config
    }

    pub fn sync_peer(&self, peer_id: Uuid) -> Option<&PairedPeer> {
        self.sync_peers.get(&peer_id)
    }

    pub fn first_sync_peer(&self) -> Option<&PairedPeer> {
        let mut peers: Vec<&PairedPeer> = self.sync_peers.values().collect();
        peers.sort_by(|a, b| a.peer_name.cmp(&b.peer_name).then_with(|| a.peer_id.cmp(&b.peer_id)));
        peers.into_iter().next()
    }

    pub fn set_sync_listening(&mut self, listening: bool) {
        self.sync_listening = listening;
    }

    pub fn set_last_sync_error(&mut self, error: Option<String>) {
        self.last_sync_error = error;
    }

    fn bump_sync_revision(&mut self) {
        self.sync_config.local_revision = self.sync_config.local_revision.saturating_add(1);
        if let Err(err) = self.store.save_sync_config(&self.sync_config) {
            warn!(error = %err, "failed to persist bumped sync revision");
        }
    }

    pub fn lookup_sync_psk(&self, peer_id: Uuid) -> Option<([u8; PSK_LEN], u64, bool)> {
        if let Some(peer) = self.sync_peers.get(&peer_id)
            && let Ok(psk) = peer.psk_bytes()
        {
            return Some((psk, peer.last_known_remote_revision, false));
        }
        let now_secs = self.effective_now_secs();
        if let Some(offer) = &self.active_pairing
            && !offer.is_expired(now_secs)
            && let Ok(psk) = offer.psk_bytes()
        {
            return Some((psk, 0, true));
        }
        None
    }

    fn apply_synced_block_upserts(
        &mut self,
        upserts: Vec<Block>,
        now: Timestamp,
        local: jiff::civil::DateTime,
    ) -> Result<bool, ApiError> {
        if upserts.is_empty() {
            return Ok(false);
        }
        let mut batch = crate::store::BlockMutationBatch::default();
        let mut effective_blocks: HashMap<BlockId, Block> = self.blocks.clone();
        let mut planned_break_anchors = self.break_anchors.clone();
        let mut planned_sessions = self.allowance_sessions.clone();
        let mut daily_usage_deltas: Vec<(BlockId, u32)> = Vec::new();
        let today = format_local_date(local);
        let week_key = format_local_week_key(local);

        for block in upserts {
            let id = block.id;
            let prev_block = effective_blocks.get(&id).cloned();

            // Carry over accumulated usage when switching refill periods so syncing cannot reset usage.
            if let Some(current) = &prev_block
                && let (Some(old_allowance), Some(new_allowance)) =
                    (current.settings.allowance, block.settings.allowance)
                && old_allowance.refill_period != new_allowance.refill_period
                && (new_allowance.refill_period != RefillPeriod::PerBlockSession || block.is_active(local))
            {
                let old_used = self.allowance_used_for(current, now, local);
                if new_allowance.refill_period == RefillPeriod::PerBlockSession
                    && block.is_active(local)
                    && !planned_sessions.contains_key(&id)
                {
                    batch.allowance_session_upserts.push((id, now));
                    planned_sessions.insert(id, now);
                }
                if old_used > 0 {
                    let new_used = self.allowance_used_for(&block, now, local);
                    if new_used < old_used {
                        let delta = old_used - new_used;
                        match new_allowance.refill_period {
                            RefillPeriod::Daily => {
                                batch.allowance_usage_adds.push((id, today.clone(), delta));
                                daily_usage_deltas.push((id, delta));
                            }
                            RefillPeriod::Weekly => {
                                batch.allowance_usage_adds.push((id, week_key.clone(), delta));
                            }
                            RefillPeriod::RollingWindow { .. } => {
                                batch.rolling_allowance_events.push((id, now, delta));
                            }
                            RefillPeriod::PerBlockSession => {
                                let started_at = planned_sessions.get(&id).copied().unwrap_or(now);
                                batch.allowance_usage_adds.push((id, format_session_key(started_at), delta));
                            }
                        }
                    }
                }
            }

            let prev_breaks = prev_block.as_ref().and_then(|b| b.settings.breaks);
            if block.settings.breaks.is_some() {
                if prev_breaks != block.settings.breaks || !planned_break_anchors.contains_key(&id) {
                    batch.break_anchor_upserts.push((id, now));
                    planned_break_anchors.insert(id, now);
                }
            } else if planned_break_anchors.remove(&id).is_some() {
                batch.break_anchor_deletes.push(id);
            }

            let needs_session =
                block.settings.allowance.is_some_and(|a| a.refill_period == RefillPeriod::PerBlockSession)
                    && block.is_active(local);
            if needs_session {
                if let std::collections::hash_map::Entry::Vacant(e) = planned_sessions.entry(id) {
                    batch.allowance_session_upserts.push((id, now));
                    e.insert(now);
                }
            } else if planned_sessions.remove(&id).is_some() {
                batch.allowance_session_deletes.push(id);
            }

            effective_blocks.insert(id, block.clone());
            batch.upserts.push(block);
        }

        self.store
            .apply_block_mutations(&batch)
            .map_err(|e| ApiError::Internal { message: format!("failed to persist synced blocks: {e}") })?;
        self.blocks = effective_blocks;
        self.break_anchors = planned_break_anchors;
        self.allowance_sessions = planned_sessions;
        if self.allowance_date == today {
            for (id, delta) in daily_usage_deltas {
                let entry = self.allowance_usage.entry(id).or_insert(0);
                *entry = entry.saturating_add(delta);
            }
        }
        self.bump_sync_revision();
        Ok(true)
    }

    #[expect(clippy::too_many_arguments, reason = "explicitly carries authenticated session metadata and pairing flag")]
    pub fn apply_incoming_sync_payload(
        &mut self,
        peer_id: Uuid,
        peer_name: &str,
        sas: &str,
        peer_addr: &str,
        matched_psk: Option<[u8; PSK_LEN]>,
        used_pairing_psk: bool,
        remote: &SyncPayload,
    ) -> Result<(SyncPayload, bool), ApiError> {
        let now = self.clock.effective_now();
        let local = self.clock.effective_local();
        let existing_peer = self.sync_peers.get(&peer_id).cloned();

        // Consume a single-use pairing offer atomically here so racing handshakes cannot both pair.
        let psk_b64 = if let Some(ref peer) = existing_peer {
            peer.psk_b64.clone()
        } else if used_pairing_psk {
            let Some(psk) = matched_psk else {
                return Err(ApiError::InvalidInput { message: "missing pairing key for incoming peer".to_owned() });
            };
            let matches_active = self.active_pairing.as_ref().is_some_and(|offer| {
                !offer.is_expired(now.as_second()) && offer.psk_bytes().is_ok_and(|active_psk| active_psk == psk)
            });
            if !matches_active {
                return Err(ApiError::InvalidInput { message: "pairing offer was already used or expired".to_owned() });
            }
            self.active_pairing = None;
            base64url_encode(&psk)
        } else {
            return Err(ApiError::InvalidInput { message: "unknown peer and no active pairing offer".to_owned() });
        };

        let existing: Vec<Block> = self.blocks.values().cloned().collect();
        let merge = {
            let ctx = Context { now, local, boot_id: &self.boot_id };
            merge_blocks_strictest_lock_wins(&existing, &remote.envelope, &ctx)
        };
        let mutated = self.apply_synced_block_upserts(merge.upserts, now, local)?;

        let auth_name = {
            let candidate = remote.device_name.trim();
            if candidate.is_empty() { peer_name.to_owned() } else { candidate.to_owned() }
        };
        let updated_peer = PairedPeer {
            peer_id,
            peer_name: auth_name,
            endpoint: existing_peer.as_ref().map_or_else(|| peer_addr.to_owned(), |p| p.endpoint.clone()),
            psk_b64,
            last_sas: sas.to_owned(),
            last_known_remote_revision: existing_peer
                .as_ref()
                .map_or(remote.revision, |p| p.last_known_remote_revision.max(remote.revision)),
            last_local_revision_sent: self.sync_config.local_revision,
            last_synced_at: Some(now),
            created_at: existing_peer.as_ref().map_or(now, |p| p.created_at),
        };
        self.store
            .upsert_sync_peer(&updated_peer)
            .map_err(|e| ApiError::Internal { message: format!("failed to save sync peer: {e}") })?;
        self.sync_peers.insert(peer_id, updated_peer);

        let reply = SyncPayload {
            device_id: self.sync_config.device_id,
            device_name: self.sync_config.device_name.clone(),
            revision: self.sync_config.local_revision,
            acked_peer_revision: remote.revision,
            envelope: build_sync_envelope(&merge.merged_blocks, now, ExportSource::Desktop),
        };
        Ok((reply, mutated))
    }

    pub fn apply_outbound_sync_result(
        &mut self,
        peer_id: Uuid,
        peer_name: &str,
        endpoint: &str,
        psk: [u8; PSK_LEN],
        sas: &str,
        remote: &SyncPayload,
    ) -> Result<(SyncRunResult, bool), ApiError> {
        let now = self.clock.effective_now();
        let local = self.clock.effective_local();
        let existing: Vec<Block> = self.blocks.values().cloned().collect();
        let merge = {
            let ctx = Context { now, local, boot_id: &self.boot_id };
            merge_blocks_strictest_lock_wins(&existing, &remote.envelope, &ctx)
        };
        let mutated = self.apply_synced_block_upserts(merge.upserts, now, local)?;

        let auth_name = {
            let candidate = remote.device_name.trim();
            if candidate.is_empty() { peer_name.to_owned() } else { candidate.to_owned() }
        };
        let existing_peer = self.sync_peers.get(&peer_id).cloned();
        let updated_peer = PairedPeer {
            peer_id,
            peer_name: auth_name.clone(),
            endpoint: endpoint.to_owned(),
            psk_b64: base64url_encode(&psk),
            last_sas: sas.to_owned(),
            last_known_remote_revision: existing_peer
                .as_ref()
                .map_or(remote.revision, |p| p.last_known_remote_revision.max(remote.revision)),
            last_local_revision_sent: self.sync_config.local_revision,
            last_synced_at: Some(now),
            created_at: existing_peer.as_ref().map_or(now, |p| p.created_at),
        };
        self.store
            .upsert_sync_peer(&updated_peer)
            .map_err(|e| ApiError::Internal { message: format!("failed to save sync peer: {e}") })?;
        self.sync_peers.insert(peer_id, updated_peer);
        self.last_sync_error = None;

        Ok((
            SyncRunResult {
                peer_id,
                peer_name: auth_name,
                endpoint: endpoint.to_owned(),
                sas: sas.to_owned(),
                remote_revision: remote.revision,
                local_revision: self.sync_config.local_revision,
                created_count: merge.created_count,
                updated_count: merge.updated_count,
                unchanged_count: merge.unchanged_count,
                preserved_lock_count: merge.preserved_lock_count,
                warnings: merge.warnings,
            },
            mutated,
        ))
    }

    pub fn ensure_allowance_date(&mut self, date: &str) {
        if self.allowance_date != date {
            date.clone_into(&mut self.allowance_date);
            match self.store.load_allowance_usage(date) {
                Ok(usage) => self.allowance_usage = usage,
                Err(err) => {
                    warn!(error = %err, date = %date, "failed to load allowance usage on date rollover");
                    self.allowance_usage.clear();
                }
            }
        }
    }

    pub fn ensure_current_allowance_date(&mut self) -> String {
        let today = format_local_date(self.clock.effective_local());
        self.ensure_allowance_date(&today);
        self.sync_allowance_sessions();
        today
    }

    pub fn sync_allowance_sessions(&mut self) {
        let now = self.clock.effective_now();
        let local = self.clock.effective_local();
        let mut to_remove = Vec::new();
        for &id in self.allowance_sessions.keys() {
            let active_session = self.blocks.get(&id).is_some_and(|block| {
                block.settings.allowance.is_some_and(|a| a.refill_period == RefillPeriod::PerBlockSession)
                    && block.is_active(local)
            });
            if !active_session {
                to_remove.push(id);
            }
        }
        for id in to_remove {
            self.allowance_sessions.remove(&id);
            if let Err(err) = self.store.delete_allowance_session(id) {
                warn!(error = %err, block_id = %id, "failed to delete inactive allowance session");
            }
        }
        for (&id, block) in &self.blocks {
            if block.settings.allowance.is_some_and(|a| a.refill_period == RefillPeriod::PerBlockSession)
                && block.is_active(local)
                && !self.allowance_sessions.contains_key(&id)
            {
                match self.store.save_allowance_session(id, now) {
                    Ok(()) => {
                        self.allowance_sessions.insert(id, now);
                    }
                    Err(err) => {
                        warn!(error = %err, block_id = %id, "failed to save new allowance session");
                    }
                }
            }
        }
    }

    fn allowance_used_for(&self, block: &Block, now: Timestamp, local: jiff::civil::DateTime) -> u32 {
        let Some(allowance) = block.settings.allowance else {
            return 0;
        };
        match allowance.refill_period {
            RefillPeriod::Daily => {
                let today = format_local_date(local);
                if self.allowance_date == today {
                    self.allowance_usage.get(&block.id).copied().unwrap_or(0)
                } else {
                    self.store.load_allowance_usage_for_block(block.id, &today).unwrap_or(0)
                }
            }
            RefillPeriod::Weekly => {
                let key = format_local_week_key(local);
                self.store.load_allowance_usage_for_block(block.id, &key).unwrap_or(0)
            }
            RefillPeriod::RollingWindow { window_secs } => {
                self.store.load_rolling_allowance_usage(block.id, now, window_secs).unwrap_or(0)
            }
            RefillPeriod::PerBlockSession => self.allowance_sessions.get(&block.id).map_or(0, |&started_at| {
                let key = format_session_key(started_at);
                self.store.load_allowance_usage_for_block(block.id, &key).unwrap_or(0)
            }),
        }
    }

    fn add_block_allowance_usage(
        &mut self,
        block_id: BlockId,
        period: RefillPeriod,
        now: Timestamp,
        local: jiff::civil::DateTime,
        duration_secs: u32,
    ) -> Result<(u32, u32), ApiError> {
        match period {
            RefillPeriod::Daily => {
                let today = format_local_date(local);
                let prev_used = if self.allowance_date == today {
                    self.allowance_usage.get(&block_id).copied().unwrap_or(0)
                } else {
                    self.store
                        .load_allowance_usage_for_block(block_id, &today)
                        .map_err(|e| ApiError::Internal { message: e.to_string() })?
                };
                let new_used = self
                    .store
                    .add_allowance_usage(block_id, &today, duration_secs)
                    .map_err(|e| ApiError::Internal { message: e.to_string() })?;
                if self.allowance_date == today {
                    self.allowance_usage.insert(block_id, new_used);
                }
                Ok((prev_used, new_used))
            }
            RefillPeriod::Weekly => {
                let key = format_local_week_key(local);
                let prev_used = self
                    .store
                    .load_allowance_usage_for_block(block_id, &key)
                    .map_err(|e| ApiError::Internal { message: e.to_string() })?;
                let new_used = self
                    .store
                    .add_allowance_usage(block_id, &key, duration_secs)
                    .map_err(|e| ApiError::Internal { message: e.to_string() })?;
                Ok((prev_used, new_used))
            }
            RefillPeriod::RollingWindow { window_secs } => {
                let prev_used = self
                    .store
                    .load_rolling_allowance_usage(block_id, now, window_secs)
                    .map_err(|e| ApiError::Internal { message: e.to_string() })?;
                let new_used = self
                    .store
                    .record_rolling_allowance_usage(block_id, now, duration_secs, window_secs)
                    .map_err(|e| ApiError::Internal { message: e.to_string() })?;
                Ok((prev_used, new_used))
            }
            RefillPeriod::PerBlockSession => {
                let started_at = if let Some(ts) = self.allowance_sessions.get(&block_id).copied() {
                    ts
                } else {
                    self.store
                        .save_allowance_session(block_id, now)
                        .map_err(|e| ApiError::Internal { message: e.to_string() })?;
                    self.allowance_sessions.insert(block_id, now);
                    now
                };
                let key = format_session_key(started_at);
                let prev_used = self
                    .store
                    .load_allowance_usage_for_block(block_id, &key)
                    .map_err(|e| ApiError::Internal { message: e.to_string() })?;
                let new_used = self
                    .store
                    .add_allowance_usage(block_id, &key, duration_secs)
                    .map_err(|e| ApiError::Internal { message: e.to_string() })?;
                Ok((prev_used, new_used))
            }
        }
    }

    fn allowance_remaining_secs_for_url(&self, url: &str, now: Timestamp, local: jiff::civil::DateTime) -> Option<u32> {
        self.blocks
            .values()
            .filter(|block| block.is_active(local))
            .filter_map(|block| {
                let allowance = block.settings.allowance?;
                if !block.settings.blocks_url(url) {
                    return None;
                }
                let used = self.allowance_used_for(block, now, local);
                (used < allowance.daily_limit_secs).then(|| allowance.daily_limit_secs.saturating_sub(used))
            })
            .min()
    }

    pub fn runtime_block_state(&self, ctx: &Context<'_>) -> RuntimeBlockState {
        let mut runtime = RuntimeBlockState::default();
        for block in self.blocks.values() {
            if !block.is_active(ctx.local) {
                continue;
            }
            if let Some(allowance) = block.settings.allowance {
                let used = self.allowance_used_for(block, ctx.now, ctx.local);
                if used < allowance.daily_limit_secs {
                    runtime.allowance_remaining.insert(block.id);
                }
            }
            if let Some(breaks) = block.settings.breaks {
                let anchor = self.break_anchors.get(&block.id).copied().unwrap_or(ctx.now);
                let (phase, _) = evaluate_break(&breaks, anchor, ctx.now);
                if phase == BreakPhase::Break {
                    runtime.on_break.insert(block.id);
                }
            }
        }
        runtime
    }

    pub fn next_allowance_refill_delay(&self, now: Timestamp, local: jiff::civil::DateTime) -> Option<Duration> {
        self.blocks
            .values()
            .filter(|block| block.is_active(local))
            .filter_map(|block| {
                let allowance = block.settings.allowance?;
                let RefillPeriod::RollingWindow { window_secs } = allowance.refill_period else {
                    return None;
                };
                let used = self.allowance_used_for(block, now, local);
                if used < allowance.daily_limit_secs {
                    return None;
                }
                let expiry = self.store.next_rolling_allowance_expiry(block.id, now, window_secs).ok()??;
                let secs = (expiry - now).as_secs().max(0);
                Some(Duration::from_secs(u64::try_from(secs).unwrap_or(0).saturating_add(1).max(1)))
            })
            .min()
    }

    pub fn next_break_transition_delay(&self, now: Timestamp, local: jiff::civil::DateTime) -> Option<Duration> {
        self.blocks
            .values()
            .filter(|block| block.is_active(local))
            .filter_map(|block| {
                let breaks = block.settings.breaks?;
                let anchor = self.break_anchors.get(&block.id).copied().unwrap_or(now);
                let (_phase, remaining) = evaluate_break(&breaks, anchor, now);
                Some(Duration::from_secs(u64::from(remaining).saturating_add(1)))
            })
            .min()
    }

    pub fn seconds_until_next_midnight(&self) -> Duration {
        let now = self.clock.effective_now();
        let zoned = now.to_zoned_datetime(jiff::tz::TimeZone::system());
        if let Ok(tomorrow) = zoned.tomorrow()
            && let Ok(midnight_zoned) = tomorrow.start_of_day()
        {
            let secs = (midnight_zoned.timestamp() - now).as_secs().max(0);
            return Duration::from_secs(u64::try_from(secs).unwrap_or(0).saturating_add(1));
        }
        let local = zoned.datetime();
        let secs_today = u64::try_from(local.hour()).unwrap_or(0) * 3_600
            + u64::try_from(local.minute()).unwrap_or(0) * 60
            + u64::try_from(local.second()).unwrap_or(0);
        Duration::from_secs(86_400u64.saturating_sub(secs_today).saturating_add(1))
    }

    pub fn allowance_status_for(
        &self,
        block: &Block,
        now: Timestamp,
        local: jiff::civil::DateTime,
    ) -> Option<AllowanceStatus> {
        let allowance = block.settings.allowance?;
        let used_secs = self.allowance_used_for(block, now, local);
        let remaining_secs = allowance.daily_limit_secs.saturating_sub(used_secs);
        let date = match allowance.refill_period {
            RefillPeriod::Daily | RefillPeriod::RollingWindow { .. } => format_local_date(local),
            RefillPeriod::Weekly => format_local_week_key(local),
            RefillPeriod::PerBlockSession => self
                .allowance_sessions
                .get(&block.id)
                .map_or_else(|| "session:inactive".to_owned(), |&ts| format_session_key(ts)),
        };
        Some(AllowanceStatus {
            block_id: block.id,
            block_name: block.settings.name.clone(),
            date,
            daily_limit_secs: allowance.daily_limit_secs,
            used_secs,
            remaining_secs,
            exhausted: used_secs >= allowance.daily_limit_secs,
            count_background: allowance.count_background,
            refill_period: allowance.refill_period,
        })
    }

    pub fn break_status_for(&self, block: &Block, now: Timestamp) -> Option<BreakStatus> {
        let breaks = block.settings.breaks?;
        let anchor = self.break_anchors.get(&block.id).copied().unwrap_or(now);
        let (phase, remaining_secs) = evaluate_break(&breaks, anchor, now);
        Some(BreakStatus {
            block_id: block.id,
            block_name: block.settings.name.clone(),
            work_secs: breaks.work_secs,
            break_secs: breaks.break_secs,
            phase,
            remaining_secs,
            anchor,
        })
    }

    fn make_block_info(&self, block: &Block, ctx: &Context<'_>) -> BlockInfo {
        let allowance_status = self.allowance_status_for(block, ctx.now, ctx.local);
        let break_status = self.break_status_for(block, ctx.now);
        BlockInfo::from_block(block, ctx).with_runtime_status(allowance_status, break_status)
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

    /// Evaluates browser extension heartbeats and persisted install/re-enable windows, persists
    /// any updated episode state, and returns `(uid, browser)` keys signaled on this poll.
    pub fn evaluate_browser_extensions(
        &mut self,
        controller: &dyn BrowserProcessController,
    ) -> Result<Vec<(u32, BrowserKind)>, PlatformError> {
        let now_secs = self.effective_now().as_second();
        let active_web_blocks = self.has_active_web_blocks();
        let (result, states) = {
            let mut tracker = self.heartbeat.lock().expect("heartbeat tracker mutex poisoned");
            let result = tracker.evaluate_and_enforce(now_secs, active_web_blocks, controller);
            let states = tracker.persisted_states();
            (result, states)
        };
        if let Err(err) = self.store.save_browser_extension_states(&states) {
            warn!(error = %err, "failed to persist browser extension state");
        }
        result
    }

    pub fn has_active_web_blocks(&self) -> bool {
        self.policy_snapshot().has_active_web_blocks()
    }

    /// Returns `true` when browser policy / NMH manifests must be installed.
    ///
    /// Includes active web blocks that are currently unblocked due to remaining
    /// daily allowance or a Pomodoro break so the extension stays connected to
    /// report usage and enforce immediately when the allowance is exhausted.
    pub fn needs_browser_policy(&self) -> bool {
        if self.has_active_web_blocks() {
            return true;
        }
        let local = self.clock.effective_local();
        self.blocks.values().any(|block| block.is_active(local) && !block.settings.web_rules.is_empty())
    }

    pub fn has_background_web_allowance(&self) -> bool {
        let local = self.clock.effective_local();
        self.blocks.values().any(|block| {
            block.is_active(local)
                && block.settings.allowance.is_some_and(|a| a.count_background)
                && !block.settings.web_rules.is_empty()
        })
    }

    pub fn active_allowance_app_blocks(&self) -> Vec<(BlockId, Vec<bastion_core::AppRule>)> {
        let local = self.clock.effective_local();
        self.blocks
            .values()
            .filter(|block| {
                block.is_active(local) && block.settings.allowance.is_some() && !block.settings.app_rules.is_empty()
            })
            .map(|block| (block.id, block.settings.app_rules.clone()))
            .collect()
    }

    pub fn active_background_allowance_app_blocks(
        &self,
        foreground_freshness: Duration,
    ) -> Vec<(BlockId, Vec<bastion_core::AppRule>)> {
        let local = self.clock.effective_local();
        self.blocks
            .values()
            .filter(|block| {
                block.is_active(local)
                    && block.settings.allowance.is_some_and(|a| a.count_background)
                    && !block.settings.app_rules.is_empty()
                    && self
                        .last_foreground_block_credit
                        .get(&block.id)
                        .is_none_or(|ts| ts.elapsed() > foreground_freshness)
            })
            .map(|block| (block.id, block.settings.app_rules.clone()))
            .collect()
    }

    pub fn active_background_allowance_app_blocks_excluding(
        &self,
        excluded: &HashSet<BlockId>,
    ) -> Vec<(BlockId, Vec<bastion_core::AppRule>)> {
        let local = self.clock.effective_local();
        self.blocks
            .values()
            .filter(|block| {
                block.is_active(local)
                    && block.settings.allowance.is_some_and(|a| a.count_background)
                    && !block.settings.app_rules.is_empty()
                    && !excluded.contains(&block.id)
            })
            .map(|block| (block.id, block.settings.app_rules.clone()))
            .collect()
    }

    pub fn should_run_proc_allowance_fallback(&self, max_external_age: Duration) -> bool {
        let external_stale = self.last_external_window_report.is_none_or(|ts| ts.elapsed() > max_external_age);
        external_stale && !self.active_allowance_app_blocks().is_empty()
    }

    pub(crate) fn note_external_window_report(&mut self) {
        self.last_external_window_report = Some(Instant::now());
    }

    pub(crate) fn note_proc_fallback_run(&mut self) {
        self.last_proc_fallback_at = Some(Instant::now());
    }

    pub fn app_allowance_tracking_mode(
        &self,
        window_tracker_active: bool,
        freshness: Duration,
    ) -> AppAllowanceTrackingMode {
        if self.last_proc_fallback_at.is_some_and(|ts| ts.elapsed() <= freshness) {
            AppAllowanceTrackingMode::ProcFallback
        } else if window_tracker_active || self.last_external_window_report.is_some_and(|ts| ts.elapsed() <= freshness)
        {
            AppAllowanceTrackingMode::ForegroundOnly
        } else {
            AppAllowanceTrackingMode::ProcFallback
        }
    }

    pub fn policy_snapshot(&self) -> PolicySnapshot {
        let ctx = self.now_context();
        let blocks: Vec<Block> = self.blocks.values().cloned().collect();
        let runtime = self.runtime_block_state(&ctx);
        PolicySnapshot::from_blocks_with_runtime(&blocks, ctx.local, self.active_frozen(), ctx.now, &runtime)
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
        window_tracker: WindowTrackerStatus,
    ) -> (Response, bool) {
        match self.try_handle(
            request,
            peer_uid,
            web_enforcer,
            browser_policy,
            app_enforcer,
            tamper_guard,
            session_locker,
            window_tracker,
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
        window_tracker: WindowTrackerStatus,
    ) -> Result<(Response, bool), ApiError> {
        let _today = self.ensure_current_allowance_date();
        let result = match request {
            Request::Status => Ok((
                self.handle_status(
                    web_enforcer,
                    browser_policy,
                    app_enforcer,
                    tamper_guard,
                    session_locker,
                    window_tracker,
                ),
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
            Request::ReportUsage { kind, target, url, duration_secs, background } => {
                self.handle_report_usage(kind, &target, url.as_deref(), duration_secs, background)
            }
            Request::ReportBackgroundWebUsage { targets, foreground_target, duration_secs } => {
                self.handle_report_background_web_usage(&targets, foreground_target.as_ref(), duration_secs)
            }
            Request::ReportWindowUsage { window, duration_secs } => {
                self.handle_report_window_usage(&window, duration_secs)
            }
            Request::GetDailyReport { date } => self.handle_get_daily_report(date).map(|r| (r, false)),
            Request::GetUsageRange { start_date, end_date } => {
                self.handle_get_usage_range(&start_date, &end_date).map(|r| (r, false))
            }
            Request::GetAllowances => Ok((self.handle_get_allowances(), false)),
            Request::GetBreaks => Ok((self.handle_get_breaks(), false)),
            Request::SkipBreak { id } => self.handle_skip_break(id).map(|r| (r, true)),
            Request::ExportBlocks { source } => Ok((self.handle_export_blocks(source), false)),
            Request::PreviewImportBlocks { json, mode, duplicate_strategy } => {
                self.handle_preview_import_blocks(&json, mode, duplicate_strategy).map(|r| (r, false))
            }
            Request::ImportBlocks { json, mode, duplicate_strategy } => {
                self.handle_import_blocks(&json, mode, duplicate_strategy)
            }
            Request::GetSyncStatus => Ok((self.handle_get_sync_status(), false)),
            Request::ConfigureSync { enabled, listen_addr, device_name } => {
                self.handle_configure_sync(enabled, listen_addr, device_name).map(|r| (r, false))
            }
            Request::CreateSyncPairing { endpoint, ttl_secs } => {
                self.handle_create_sync_pairing(endpoint, ttl_secs).map(|r| (r, false))
            }
            Request::RemoveSyncPeer { peer_id } => self.handle_remove_sync_peer(peer_id).map(|r| (r, false)),
            Request::PairSyncPeer { .. } | Request::SyncWithPeer { .. } => {
                Err(ApiError::Internal { message: "outbound sync requests must run via async server loop".to_owned() })
            }
        };
        if let Ok((_, true)) = result {
            self.bump_sync_revision();
        }
        result
    }

    fn handle_get_sync_status(&mut self) -> Response {
        let now_secs = self.effective_now_secs();
        if self.active_pairing.as_ref().is_some_and(|o| o.is_expired(now_secs)) {
            self.active_pairing = None;
        }
        let mut peers: Vec<_> = self.sync_peers.values().map(PairedPeer::summary).collect();
        peers.sort_by(|a, b| a.peer_name.cmp(&b.peer_name).then_with(|| a.peer_id.cmp(&b.peer_id)));
        Response::SyncStatus(SyncStatus {
            enabled: self.sync_config.enabled,
            listening: self.sync_listening,
            listen_addr: self.sync_config.listen_addr.clone(),
            device_id: self.sync_config.device_id,
            device_name: self.sync_config.device_name.clone(),
            local_revision: self.sync_config.local_revision,
            active_pairing_uri: self.active_pairing.as_ref().map(PairingOffer::to_uri),
            active_pairing_expires_at: self.active_pairing.as_ref().and_then(|o| o.expires_at),
            last_sync_error: self.last_sync_error.clone(),
            peers,
        })
    }

    fn handle_configure_sync(
        &mut self,
        enabled: bool,
        listen_addr: Option<String>,
        device_name: Option<String>,
    ) -> Result<Response, ApiError> {
        let next_addr = match listen_addr {
            Some(addr) => {
                let trimmed = addr.trim().to_owned();
                trimmed.parse::<std::net::SocketAddr>().map_err(|e| ApiError::InvalidInput {
                    message: format!("invalid listen address `{trimmed}`: {e}"),
                })?;
                trimmed
            }
            None => self.sync_config.listen_addr.clone(),
        };
        let next_name = match device_name {
            Some(name) => {
                let trimmed = name.trim().to_owned();
                if trimmed.is_empty() {
                    return Err(ApiError::InvalidInput { message: "device name must not be empty".to_owned() });
                }
                trimmed
            }
            None => self.sync_config.device_name.clone(),
        };
        self.sync_config.enabled = enabled;
        self.sync_config.listen_addr = next_addr;
        self.sync_config.device_name = next_name;
        if !enabled {
            self.active_pairing = None;
            self.sync_listening = false;
        }
        self.last_sync_error = None;
        self.store
            .save_sync_config(&self.sync_config)
            .map_err(|e| ApiError::Internal { message: format!("failed to save sync config: {e}") })?;
        Ok(self.handle_get_sync_status())
    }

    fn handle_create_sync_pairing(
        &mut self,
        endpoint: Option<String>,
        ttl_secs: Option<i64>,
    ) -> Result<Response, ApiError> {
        if !self.sync_config.enabled {
            return Err(ApiError::InvalidInput {
                message: "enable encrypted LAN sync before creating a pairing code".to_owned(),
            });
        }
        let endpoints = if let Some(ep) = endpoint.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) {
            validate_endpoint(&ep).map_err(|e| ApiError::InvalidInput { message: e.to_string() })?;
            vec![ep]
        } else {
            let addr = self.sync_config.listen_addr.trim().to_owned();
            // Do not advertise wildcard bind addresses (0.0.0.0 or [::]) inside pairing URIs.
            let is_unspecified = addr.parse::<std::net::SocketAddr>().is_ok_and(|sa| sa.ip().is_unspecified());
            if !is_unspecified && validate_endpoint(&addr).is_ok() { vec![addr] } else { Vec::new() }
        };
        let ttl = ttl_secs.unwrap_or(DEFAULT_PAIRING_TTL_SECS).clamp(30, 3600);
        let offer = PairingOffer::generate(
            self.sync_config.device_id,
            self.sync_config.device_name.clone(),
            endpoints.clone(),
            self.effective_now_secs(),
            ttl,
        )
        .map_err(|e| ApiError::Internal { message: e.to_string() })?;
        let uri = offer.to_uri();
        let expires_at = offer.expires_at;
        self.active_pairing = Some(offer);
        Ok(Response::SyncPairing {
            offer_uri: uri,
            expires_at,
            device_name: self.sync_config.device_name.clone(),
            endpoints,
        })
    }

    fn handle_remove_sync_peer(&mut self, peer_id: Uuid) -> Result<Response, ApiError> {
        self.store
            .delete_sync_peer(peer_id)
            .map_err(|e| ApiError::Internal { message: format!("failed to remove sync peer: {e}") })?;
        self.sync_peers.remove(&peer_id);
        Ok(self.handle_get_sync_status())
    }

    fn handle_status(
        &self,
        web_enforcer: WebEnforcerStatus,
        browser_policy: BrowserPolicyStatus,
        app_enforcer: AppEnforcerStatus,
        tamper_guard: TamperGuardStatus,
        session_locker: SessionLockerStatus,
        window_tracker: WindowTrackerStatus,
    ) -> Response {
        let ctx = self.now_context();
        let mut active_block_count = 0usize;
        let mut locked_block_count = 0usize;
        let mut active_allowance_count = 0usize;
        let mut active_break_count = 0usize;
        for block in self.blocks.values() {
            let active = block.is_active(ctx.local);
            if active {
                active_block_count += 1;
                if block.settings.allowance.is_some() {
                    active_allowance_count += 1;
                }
                if block.settings.breaks.is_some() {
                    active_break_count += 1;
                }
            }
            if is_block_locked(block, &ctx) {
                locked_block_count += 1;
            }
        }
        let heartbeat_enforcement_active = self.heartbeat_enforcement_enabled && self.has_active_web_blocks();
        let locked_web_block_active = heartbeat_enforcement_active
            && self.blocks.values().any(|block| {
                block.is_active(ctx.local)
                    && (block.settings.mode == Mode::Allowlist || !block.settings.web_rules.is_empty())
                    && is_block_locked(block, &ctx)
            });
        let browser_enforcer = self.heartbeat.lock().expect("heartbeat tracker mutex poisoned").status_snapshot(
            ctx.now.as_second(),
            browser_policy,
            heartbeat_enforcement_active,
            locked_web_block_active,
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
            app_allowance_tracking_mode: self
                .app_allowance_tracking_mode(window_tracker.active, Duration::from_secs(15)),
            window_tracker,
            active_allowance_count,
            active_break_count,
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
        let ctx = self.now_context();
        let snapshot = self.policy_snapshot();
        let blocks = snapshot.blocking_blocks_for_url(trimmed);
        let blocked = !blocks.is_empty();
        let matched_blocks = blocks.iter().map(|b| b.id).collect();
        let matched_block_names = blocks.iter().map(|b| b.settings.name.clone()).collect();
        let allowance_remaining_secs =
            if blocked { None } else { self.allowance_remaining_secs_for_url(trimmed, ctx.now, ctx.local) };
        Ok(Response::UrlCheck {
            url: trimmed.to_owned(),
            blocked,
            matched_blocks,
            matched_block_names,
            allowance_remaining_secs,
        })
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

        let identity = AppIdentity {
            exe: exe_path,
            comm,
            sha256,
            flatpak_id,
            snap_name,
            appimage_path,
            desktop_id,
            android_package: None,
        };
        let snapshot = self.policy_snapshot();
        let blocks = snapshot.blocking_blocks_for_app(&identity);
        let blocked_by_frozen = snapshot.is_blocked_by_frozen_allowlist(&identity);
        let blocked = !blocks.is_empty() || blocked_by_frozen;
        let matched_blocks = blocks.iter().map(|b| b.id).collect();
        let mut matched_block_names: Vec<String> = blocks.iter().map(|b| b.settings.name.clone()).collect();
        if blocked_by_frozen {
            matched_block_names.push("Lockdown (allowlist)".to_owned());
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
                reason: Some(format!("Lockdown (logout mode) active until {} ({remaining}s remaining)", active.end)),
                frozen_until: Some(active.end),
            };
        }
        Response::LoginCheck { allowed: true, reason: None, frozen_until: None }
    }

    fn handle_browser_heartbeat(
        &mut self,
        peer_uid: u32,
        browser: BrowserKind,
        extension_version: String,
        profile_id: Option<String>,
    ) -> Response {
        let ctx = self.now_context();
        let (next_heartbeat_secs, states) = {
            let mut tracker = self.heartbeat.lock().expect("heartbeat tracker mutex poisoned");
            tracker.record_heartbeat(ctx.now.as_second(), peer_uid, browser, extension_version, profile_id);
            (tracker.recommended_interval_secs(), tracker.persisted_states())
        };
        if let Err(err) = self.store.save_browser_extension_states(&states) {
            warn!(error = %err, "failed to persist browser extension heartbeat state");
        }
        let active_web_blocks = self.has_active_web_blocks();
        let background_allowance_tracking = self.has_background_web_allowance();
        Response::HeartbeatAck {
            server_time: ctx.now,
            active_web_blocks,
            next_heartbeat_secs,
            background_allowance_tracking,
        }
    }

    #[cfg(test)]
    pub fn record_active_window_usage(
        &mut self,
        window: &ActiveWindow,
        duration_secs: u32,
    ) -> Result<Vec<BlockId>, ApiError> {
        self.record_active_window_usage_with_matches(window, duration_secs).map(|(triggered, _)| triggered)
    }

    pub fn record_active_window_usage_with_matches(
        &mut self,
        window: &ActiveWindow,
        duration_secs: u32,
    ) -> Result<(Vec<BlockId>, HashSet<BlockId>), ApiError> {
        self.record_active_window_usage_with_details(window, duration_secs)
            .map(|outcome| (outcome.triggered_blocks, outcome.matched_ids))
    }

    fn record_active_window_usage_with_details(
        &mut self,
        window: &ActiveWindow,
        duration_secs: u32,
    ) -> Result<UsageRecordOutcome, ApiError> {
        validate_usage_duration(duration_secs)?;
        let raw_target = non_empty_trimmed(window.process_name.as_deref()).unwrap_or(&window.app_id);
        let normalized_target = normalize_app_target(raw_target)?;
        let today = self.ensure_current_allowance_date();
        let local = self.clock.effective_local();

        let exe_path = window.exe_path.as_deref();
        let comm = non_empty_trimmed(window.process_name.as_deref())
            .or_else(|| exe_path.and_then(Path::file_name).and_then(|s| s.to_str()))
            .unwrap_or(&normalized_target);
        let appimage_path = exe_path.filter(|p| {
            p.extension().and_then(|ext| ext.to_str()).is_some_and(|ext| ext.eq_ignore_ascii_case("appimage"))
        });
        let app_id = non_empty_trimmed(Some(&window.app_id));
        let identity = AppIdentity {
            exe: exe_path,
            comm,
            sha256: None,
            flatpak_id: app_id,
            snap_name: app_id,
            appimage_path,
            desktop_id: app_id,
            android_package: None,
        };
        self.record_usage_internal_with_matches(
            UsageKind::App,
            &normalized_target,
            None,
            Some(&identity),
            duration_secs,
            false,
            &today,
            local,
        )
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "convenience wrapper over record_scanned_allowance_usage_filtered")
    )]
    pub fn record_scanned_allowance_usage(
        &mut self,
        identities: &[AppIdentity<'_>],
        resolved_rules: &HashMap<BlockId, Vec<bastion_core::AppRule>>,
        duration_secs: u32,
    ) -> Result<Vec<BlockId>, ApiError> {
        self.record_scanned_allowance_usage_filtered(identities, resolved_rules, duration_secs, None)
    }

    pub fn record_scanned_allowance_usage_filtered(
        &mut self,
        identities: &[AppIdentity<'_>],
        resolved_rules: &HashMap<BlockId, Vec<bastion_core::AppRule>>,
        duration_secs: u32,
        only_blocks: Option<&HashSet<BlockId>>,
    ) -> Result<Vec<BlockId>, ApiError> {
        validate_usage_duration(duration_secs)?;
        let today = self.ensure_current_allowance_date();
        let now = self.clock.effective_now();
        let local = self.clock.effective_local();

        let mut matching_blocks: Vec<(BlockId, u32, RefillPeriod)> = Vec::new();
        let mut matched_targets = std::collections::BTreeSet::new();

        for block in self.blocks.values() {
            if let Some(allowed) = only_blocks
                && !allowed.contains(&block.id)
            {
                continue;
            }
            if !block.is_active(local) || block.settings.app_rules.is_empty() {
                continue;
            }
            let Some(allowance) = block.settings.allowance else {
                continue;
            };
            let extra_rules = resolved_rules.get(&block.id).map_or(&[][..], Vec::as_slice);
            let mut block_matched = false;
            for id in identities {
                if block.settings.blocks_app_identity(id) || extra_rules.iter().any(|rule| rule.matches_identity(id)) {
                    block_matched = true;
                    if let Ok(target) = normalize_app_target(id.comm) {
                        matched_targets.insert(target);
                    }
                }
            }
            if block_matched {
                matching_blocks.push((block.id, allowance.daily_limit_secs, allowance.refill_period));
            }
        }
        matching_blocks.sort_by_key(|(id, _, _)| *id);

        for target in matched_targets {
            self.store
                .add_usage(&today, UsageKind::App, &target, duration_secs)
                .map_err(|e| ApiError::Internal { message: e.to_string() })?;
        }

        let mut triggered_blocks = Vec::new();
        for (block_id, daily_limit_secs, refill_period) in matching_blocks {
            let (prev_used, new_used) =
                self.add_block_allowance_usage(block_id, refill_period, now, local, duration_secs)?;
            if prev_used < daily_limit_secs && new_used >= daily_limit_secs {
                triggered_blocks.push(block_id);
            }
        }
        Ok(triggered_blocks)
    }

    fn handle_report_window_usage(
        &mut self,
        window: &ActiveWindow,
        duration_secs: u32,
    ) -> Result<(Response, bool), ApiError> {
        self.last_external_window_report = Some(Instant::now());
        if duration_secs == 0 {
            return Ok((
                Response::UsageRecorded {
                    recorded_secs: 0,
                    triggered_blocks: Vec::new(),
                    allowance_remaining_secs: None,
                },
                false,
            ));
        }
        let outcome = self.record_active_window_usage_with_details(window, duration_secs)?;
        let mutated = !outcome.triggered_blocks.is_empty();
        Ok((
            Response::UsageRecorded {
                recorded_secs: duration_secs,
                triggered_blocks: outcome.triggered_blocks,
                allowance_remaining_secs: outcome.min_remaining_secs,
            },
            mutated,
        ))
    }

    fn handle_report_usage(
        &mut self,
        kind: UsageKind,
        target: &str,
        url: Option<&str>,
        duration_secs: u32,
        background: bool,
    ) -> Result<(Response, bool), ApiError> {
        validate_usage_duration(duration_secs)?;
        let normalized_target = match kind {
            UsageKind::Site => normalize_site_target(target)?,
            UsageKind::App => normalize_app_target(target)?,
        };
        let normalized_url = non_empty_trimmed(url);
        let today = self.ensure_current_allowance_date();
        let local = self.clock.effective_local();

        let (triggered_blocks, allowance_remaining_secs) = if kind == UsageKind::App {
            let exe_path = normalized_target.contains('/').then(|| Path::new(normalized_target.as_str()));
            let comm =
                exe_path.and_then(Path::file_name).and_then(|s| s.to_str()).unwrap_or(normalized_target.as_str());
            let appimage_path = exe_path.filter(|p| {
                p.extension().and_then(|ext| ext.to_str()).is_some_and(|ext| ext.eq_ignore_ascii_case("appimage"))
            });
            let identity = AppIdentity {
                exe: exe_path,
                comm,
                sha256: None,
                flatpak_id: Some(normalized_target.as_str()),
                snap_name: Some(normalized_target.as_str()),
                appimage_path,
                desktop_id: Some(normalized_target.as_str()),
                android_package: None,
            };
            self.record_usage_internal(
                kind,
                &normalized_target,
                None,
                Some(&identity),
                duration_secs,
                background,
                &today,
                local,
            )?
        } else {
            self.record_usage_internal(
                kind,
                &normalized_target,
                normalized_url,
                None,
                duration_secs,
                background,
                &today,
                local,
            )?
        };
        let mutated = !triggered_blocks.is_empty();
        Ok((
            Response::UsageRecorded { recorded_secs: duration_secs, triggered_blocks, allowance_remaining_secs },
            mutated,
        ))
    }

    fn handle_report_background_web_usage(
        &mut self,
        targets: &[WebUsageTarget],
        foreground_target: Option<&WebUsageTarget>,
        duration_secs: u32,
    ) -> Result<(Response, bool), ApiError> {
        validate_usage_duration(duration_secs)?;
        if targets.is_empty() {
            return Ok((
                Response::UsageRecorded {
                    recorded_secs: 0,
                    triggered_blocks: Vec::new(),
                    allowance_remaining_secs: None,
                },
                false,
            ));
        }

        let today = self.ensure_current_allowance_date();
        let now = self.clock.effective_now();
        let local = self.clock.effective_local();

        let mut excluded_blocks: HashSet<BlockId> = HashSet::new();
        if let Some(fg) = foreground_target
            && let Ok(fg_domain) = normalize_site_target(&fg.domain)
        {
            let fg_url = non_empty_trimmed(fg.url.as_deref());
            for block in self.blocks.values() {
                if !block.is_active(local) || !block.settings.allowance.is_some_and(|a| a.count_background) {
                    continue;
                }
                let matches = match fg_url {
                    Some(u) => block.settings.blocks_url(u),
                    None => block.settings.blocks_domain(&fg_domain),
                };
                if matches {
                    excluded_blocks.insert(block.id);
                }
            }
        }

        let mut matched_domains: BTreeSet<String> = BTreeSet::new();
        let mut matching_blocks: BTreeMap<BlockId, (u32, RefillPeriod)> = BTreeMap::new();
        for target in targets {
            let normalized_domain = normalize_site_target(&target.domain)?;
            let normalized_url = non_empty_trimmed(target.url.as_deref());
            let mut matched_any = false;
            for block in self.blocks.values() {
                if !block.is_active(local) {
                    continue;
                }
                let Some(allowance) = block.settings.allowance.filter(|a| a.count_background) else {
                    continue;
                };
                let matches = match normalized_url {
                    Some(u) => block.settings.blocks_url(u),
                    None => block.settings.blocks_domain(&normalized_domain),
                };
                if matches {
                    matched_any = true;
                    if !excluded_blocks.contains(&block.id) {
                        matching_blocks.insert(block.id, (allowance.daily_limit_secs, allowance.refill_period));
                    }
                }
            }
            if matched_any {
                matched_domains.insert(normalized_domain);
            }
        }

        for domain in matched_domains {
            self.store
                .add_usage(&today, UsageKind::Site, &domain, duration_secs)
                .map_err(|e| ApiError::Internal { message: e.to_string() })?;
        }

        let mut triggered_blocks = Vec::new();
        for (block_id, (daily_limit_secs, refill_period)) in matching_blocks {
            let (prev_used, new_used) =
                self.add_block_allowance_usage(block_id, refill_period, now, local, duration_secs)?;
            if prev_used < daily_limit_secs && new_used >= daily_limit_secs {
                triggered_blocks.push(block_id);
            }
        }
        let mutated = !triggered_blocks.is_empty();
        Ok((
            Response::UsageRecorded { recorded_secs: duration_secs, triggered_blocks, allowance_remaining_secs: None },
            mutated,
        ))
    }

    #[expect(clippy::too_many_arguments, reason = "internal helper shared by site, app, and window usage reporting")]
    fn record_usage_internal(
        &mut self,
        kind: UsageKind,
        normalized_target: &str,
        url: Option<&str>,
        app_identity: Option<&AppIdentity<'_>>,
        duration_secs: u32,
        background: bool,
        today: &str,
        local: jiff::civil::DateTime,
    ) -> Result<(Vec<BlockId>, Option<u32>), ApiError> {
        self.record_usage_internal_with_matches(
            kind,
            normalized_target,
            url,
            app_identity,
            duration_secs,
            background,
            today,
            local,
        )
        .map(|outcome| (outcome.triggered_blocks, outcome.min_remaining_secs))
    }

    #[expect(clippy::too_many_arguments, reason = "internal helper shared by site, app, and window usage reporting")]
    fn record_usage_internal_with_matches(
        &mut self,
        kind: UsageKind,
        normalized_target: &str,
        url: Option<&str>,
        app_identity: Option<&AppIdentity<'_>>,
        duration_secs: u32,
        background: bool,
        today: &str,
        local: jiff::civil::DateTime,
    ) -> Result<UsageRecordOutcome, ApiError> {
        let now = self.clock.effective_now();
        let mut matching_blocks: Vec<(BlockId, u32, RefillPeriod)> = Vec::new();
        for block in self.blocks.values() {
            if !block.is_active(local) {
                continue;
            }
            let Some(allowance) = block.settings.allowance else {
                continue;
            };
            if background && !allowance.count_background {
                continue;
            }
            let matches = match kind {
                UsageKind::Site => match url {
                    Some(u) => block.settings.blocks_url(u),
                    None => block.settings.blocks_domain(normalized_target),
                },
                UsageKind::App => app_identity.is_some_and(|id| block.settings.blocks_app_identity(id)),
            };
            if matches {
                matching_blocks.push((block.id, allowance.daily_limit_secs, allowance.refill_period));
            }
        }
        matching_blocks.sort_by_key(|(id, _, _)| *id);

        if !background || !matching_blocks.is_empty() {
            self.store
                .add_usage(today, kind, normalized_target, duration_secs)
                .map_err(|e| ApiError::Internal { message: e.to_string() })?;
        }

        if !background && kind == UsageKind::App {
            let instant = Instant::now();
            for &(block_id, _, _) in &matching_blocks {
                self.last_foreground_block_credit.insert(block_id, instant);
            }
        }

        let matched_ids: HashSet<BlockId> = matching_blocks.iter().map(|&(id, _, _)| id).collect();
        let mut triggered_blocks = Vec::new();
        let mut min_remaining: Option<u32> = None;
        for (block_id, daily_limit_secs, refill_period) in matching_blocks {
            let (prev_used, new_used) =
                self.add_block_allowance_usage(block_id, refill_period, now, local, duration_secs)?;
            let remaining = daily_limit_secs.saturating_sub(new_used);
            min_remaining = Some(min_remaining.map_or(remaining, |m| m.min(remaining)));
            if prev_used < daily_limit_secs && new_used >= daily_limit_secs {
                triggered_blocks.push(block_id);
            }
        }
        Ok(UsageRecordOutcome { triggered_blocks, matched_ids, min_remaining_secs: min_remaining })
    }

    fn handle_get_daily_report(&self, date: Option<String>) -> Result<Response, ApiError> {
        let target_date = match date {
            Some(d) => {
                validate_date(&d)?;
                d
            }
            None => format_local_date(self.clock.effective_local()),
        };
        let report =
            self.store.load_daily_report(&target_date).map_err(|e| ApiError::Internal { message: e.to_string() })?;
        Ok(Response::DailyReport(report))
    }

    fn handle_get_usage_range(&self, start_date: &str, end_date: &str) -> Result<Response, ApiError> {
        let start = validate_date(start_date)?;
        let end = validate_date(end_date)?;
        if start > end {
            return Err(ApiError::InvalidInput { message: "start_date must be <= end_date".to_owned() });
        }
        let reports = self
            .store
            .load_usage_range(start_date, end_date)
            .map_err(|e| ApiError::Internal { message: e.to_string() })?;
        Ok(Response::UsageRange { reports })
    }

    fn handle_get_allowances(&self) -> Response {
        let now = self.clock.effective_now();
        let local = self.clock.effective_local();
        let mut allowances: Vec<AllowanceStatus> =
            self.blocks.values().filter_map(|b| self.allowance_status_for(b, now, local)).collect();
        allowances.sort_by(|a, b| a.block_name.cmp(&b.block_name).then_with(|| a.block_id.cmp(&b.block_id)));
        Response::Allowances { allowances }
    }

    fn handle_get_breaks(&self) -> Response {
        let now = self.clock.effective_now();
        let mut breaks: Vec<BreakStatus> = self.blocks.values().filter_map(|b| self.break_status_for(b, now)).collect();
        breaks.sort_by(|a, b| a.block_name.cmp(&b.block_name).then_with(|| a.block_id.cmp(&b.block_id)));
        Response::Breaks { breaks }
    }

    fn handle_skip_break(&mut self, id: BlockId) -> Result<Response, ApiError> {
        let block = self.blocks.get(&id).ok_or(ApiError::NotFound { id })?.clone();
        if block.settings.breaks.is_none() {
            return Err(ApiError::InvalidInput { message: "block does not have scheduled breaks".to_owned() });
        }
        let now = self.clock.effective_now();
        self.store.save_break_anchor(id, now).map_err(|e| ApiError::Internal { message: e.to_string() })?;
        self.break_anchors.insert(id, now);
        let status = self.break_status_for(&block, now).expect("checked breaks is Some");
        Ok(Response::BreakStatus(status))
    }

    fn handle_export_blocks(&self, source: Option<ExportSource>) -> Response {
        let blocks: Vec<Block> = self.blocks.values().cloned().collect();
        let envelope = export_blocks(&blocks, Some(self.clock.effective_now()), source.or(Some(ExportSource::Desktop)));
        Response::ExportedBlocks { envelope }
    }

    fn handle_preview_import_blocks(
        &self,
        raw_json: &str,
        mode: ImportMode,
        duplicate_strategy: DuplicateStrategy,
    ) -> Result<Response, ApiError> {
        let envelope =
            parse_and_migrate_export(raw_json).map_err(|e| ApiError::InvalidInput { message: e.to_string() })?;
        let existing: Vec<Block> = self.blocks.values().cloned().collect();
        let ctx = self.now_context();
        let plan = plan_import(&existing, &envelope, mode, duplicate_strategy, &ctx, Uuid::new_v4);
        Ok(Response::ImportPreview(plan.preview))
    }

    #[expect(clippy::too_many_lines, reason = "builds and commits atomic import batch with allowance carryover")]
    fn handle_import_blocks(
        &mut self,
        raw_json: &str,
        mode: ImportMode,
        duplicate_strategy: DuplicateStrategy,
    ) -> Result<(Response, bool), ApiError> {
        let envelope =
            parse_and_migrate_export(raw_json).map_err(|e| ApiError::InvalidInput { message: e.to_string() })?;
        let existing: Vec<Block> = self.blocks.values().cloned().collect();
        let now = self.clock.effective_now();
        let local = self.clock.effective_local();
        let plan = {
            let ctx = Context { now, local, boot_id: &self.boot_id };
            plan_import(&existing, &envelope, mode, duplicate_strategy, &ctx, Uuid::new_v4)
        };
        if !plan.preview.can_apply {
            let reasons: Vec<String> = plan
                .actions
                .iter()
                .filter_map(|action| match action {
                    ImportItemAction::Reject { name, reason, .. } => Some(format!("{name}: {reason}")),
                    _ => None,
                })
                .collect();
            return Err(ApiError::InvalidInput {
                message: format!("import rejected ({} blocked): {}", plan.preview.rejected_count, reasons.join("; ")),
            });
        }

        let mut batch = crate::store::BlockMutationBatch::default();
        let mut effective_blocks: HashMap<BlockId, Block> = self.blocks.clone();
        let mut planned_break_anchors = self.break_anchors.clone();
        let mut planned_sessions = self.allowance_sessions.clone();
        let mut daily_usage_deltas: Vec<(BlockId, u32)> = Vec::new();
        let today = format_local_date(local);
        let week_key = format_local_week_key(local);

        for action in &plan.actions {
            match action {
                ImportItemAction::Create { block }
                | ImportItemAction::Update { block }
                | ImportItemAction::Rename { block } => {
                    let id = block.id;
                    let prev_block = effective_blocks.get(&id).cloned();

                    // Carry over accumulated usage when switching refill periods so imports cannot reset usage.
                    if let Some(current) = &prev_block
                        && let (Some(old_allowance), Some(new_allowance)) =
                            (current.settings.allowance, block.settings.allowance)
                        && old_allowance.refill_period != new_allowance.refill_period
                        && (new_allowance.refill_period != RefillPeriod::PerBlockSession || block.is_active(local))
                    {
                        let old_used = self.allowance_used_for(current, now, local);
                        if new_allowance.refill_period == RefillPeriod::PerBlockSession
                            && block.is_active(local)
                            && !planned_sessions.contains_key(&id)
                        {
                            batch.allowance_session_upserts.push((id, now));
                            planned_sessions.insert(id, now);
                        }
                        if old_used > 0 {
                            let new_used = self.allowance_used_for(block, now, local);
                            if new_used < old_used {
                                let delta = old_used - new_used;
                                match new_allowance.refill_period {
                                    RefillPeriod::Daily => {
                                        batch.allowance_usage_adds.push((id, today.clone(), delta));
                                        daily_usage_deltas.push((id, delta));
                                    }
                                    RefillPeriod::Weekly => {
                                        batch.allowance_usage_adds.push((id, week_key.clone(), delta));
                                    }
                                    RefillPeriod::RollingWindow { .. } => {
                                        batch.rolling_allowance_events.push((id, now, delta));
                                    }
                                    RefillPeriod::PerBlockSession => {
                                        let started_at = planned_sessions.get(&id).copied().unwrap_or(now);
                                        batch.allowance_usage_adds.push((id, format_session_key(started_at), delta));
                                    }
                                }
                            }
                        }
                    }

                    let prev_breaks = prev_block.as_ref().and_then(|b| b.settings.breaks);
                    if block.settings.breaks.is_some() {
                        if prev_breaks != block.settings.breaks || !planned_break_anchors.contains_key(&id) {
                            batch.break_anchor_upserts.push((id, now));
                            planned_break_anchors.insert(id, now);
                        }
                    } else if planned_break_anchors.remove(&id).is_some() {
                        batch.break_anchor_deletes.push(id);
                    }

                    let needs_session =
                        block.settings.allowance.is_some_and(|a| a.refill_period == RefillPeriod::PerBlockSession)
                            && block.is_active(local);
                    if needs_session {
                        if let std::collections::hash_map::Entry::Vacant(e) = planned_sessions.entry(id) {
                            batch.allowance_session_upserts.push((id, now));
                            e.insert(now);
                        }
                    } else if planned_sessions.remove(&id).is_some() {
                        batch.allowance_session_deletes.push(id);
                    }

                    effective_blocks.insert(id, block.clone());
                    batch.upserts.push(block.clone());
                }
                ImportItemAction::Delete { block_id } => {
                    batch.deletes.push(*block_id);
                    effective_blocks.remove(block_id);
                    planned_break_anchors.remove(block_id);
                    planned_sessions.remove(block_id);
                }
                ImportItemAction::Skip { .. } | ImportItemAction::Reject { .. } => {}
            }
        }

        let mutated = !batch.upserts.is_empty() || !batch.deletes.is_empty();
        if mutated {
            self.store.apply_block_mutations(&batch).map_err(|e| ApiError::Internal { message: e.to_string() })?;
            self.blocks = effective_blocks;
            self.break_anchors = planned_break_anchors;
            self.allowance_sessions = planned_sessions;
            if self.allowance_date == today {
                for (id, delta) in daily_usage_deltas {
                    let entry = self.allowance_usage.entry(id).or_insert(0);
                    *entry = entry.saturating_add(delta);
                }
            }
            for id in &batch.deletes {
                self.challenges.retain(|_, c| c.block_id != *id);
            }
        }

        Ok((Response::ImportApplied { preview: plan.preview }, mutated))
    }

    fn handle_list_blocks(&self) -> Response {
        let ctx = self.now_context();
        let mut infos: Vec<BlockInfo> = self.blocks.values().map(|b| self.make_block_info(b, &ctx)).collect();
        infos.sort_by(|a, b| a.settings.name.cmp(&b.settings.name).then_with(|| a.id.cmp(&b.id)));
        Response::Blocks { blocks: infos }
    }

    fn handle_get_block(&self, id: BlockId) -> Result<Response, ApiError> {
        let ctx = self.now_context();
        let block = self.blocks.get(&id).ok_or(ApiError::NotFound { id })?;
        Ok(Response::Block(self.make_block_info(block, &ctx)))
    }

    fn handle_create_block(
        &mut self,
        mut settings: bastion_core::BlockSettings,
        lock_spec: Option<LockSpec>,
    ) -> Result<Response, ApiError> {
        let now = self.clock.effective_now();
        let local = self.clock.effective_local();
        settings.normalize();
        settings.validate()?;
        let lock = {
            let ctx = Context { now, local, boot_id: &self.boot_id };
            match lock_spec {
                Some(spec) => resolve_lock(spec, &ctx)?,
                None => Lock::None,
            }
        };
        let block = Block { id: Uuid::new_v4(), settings, lock };
        block.validate()?;
        self.store.upsert(&block).map_err(|e| ApiError::Internal { message: e.to_string() })?;
        if block.settings.allowance.is_some_and(|a| a.refill_period == RefillPeriod::PerBlockSession)
            && block.is_active(local)
        {
            self.store
                .save_allowance_session(block.id, now)
                .map_err(|e| ApiError::Internal { message: e.to_string() })?;
            self.allowance_sessions.insert(block.id, now);
        }
        if block.settings.breaks.is_some() {
            self.store.save_break_anchor(block.id, now).map_err(|e| ApiError::Internal { message: e.to_string() })?;
            self.break_anchors.insert(block.id, now);
        }
        let ctx = Context { now, local, boot_id: &self.boot_id };
        let info = self.make_block_info(&block, &ctx);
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
        let now = self.clock.effective_now();
        let local = self.clock.effective_local();
        settings.normalize();
        let proposed = {
            let ctx = Context { now, local, boot_id: &self.boot_id };
            let new_lock = match lock_spec {
                Some(spec) => resolve_lock(spec, &ctx)?,
                None => current.lock.clone(),
            };
            let proposed = Block { id, settings, lock: new_lock };
            let (core_proof, used_challenge) = self.resolve_proof(id, proof)?;
            check_change(&current, Some(&proposed), &ctx, &core_proof)?;
            (proposed, used_challenge)
        };
        let (proposed, used_challenge) = proposed;

        self.store.upsert(&proposed).map_err(|e| ApiError::Internal { message: e.to_string() })?;

        // Carry over accumulated usage when switching refill periods so changing windows cannot reset usage.
        if let (Some(old_allowance), Some(new_allowance)) = (current.settings.allowance, proposed.settings.allowance)
            && old_allowance.refill_period != new_allowance.refill_period
            && (new_allowance.refill_period != RefillPeriod::PerBlockSession || proposed.is_active(local))
        {
            let old_used = self.allowance_used_for(&current, now, local);
            if new_allowance.refill_period == RefillPeriod::PerBlockSession
                && proposed.is_active(local)
                && !self.allowance_sessions.contains_key(&id)
            {
                self.store
                    .save_allowance_session(id, now)
                    .map_err(|e| ApiError::Internal { message: e.to_string() })?;
                self.allowance_sessions.insert(id, now);
            }
            if old_used > 0 {
                let new_used = self.allowance_used_for(&proposed, now, local);
                if new_used < old_used {
                    self.add_block_allowance_usage(id, new_allowance.refill_period, now, local, old_used - new_used)?;
                }
            }
        }

        let needs_session =
            proposed.settings.allowance.is_some_and(|a| a.refill_period == RefillPeriod::PerBlockSession)
                && proposed.is_active(local);
        if needs_session {
            if !self.allowance_sessions.contains_key(&id) {
                self.store
                    .save_allowance_session(id, now)
                    .map_err(|e| ApiError::Internal { message: e.to_string() })?;
                self.allowance_sessions.insert(id, now);
            }
        } else if self.allowance_sessions.remove(&id).is_some() {
            self.store.delete_allowance_session(id).map_err(|e| ApiError::Internal { message: e.to_string() })?;
        }

        match (current.settings.breaks, proposed.settings.breaks) {
            (_, Some(_)) => {
                if current.settings.breaks != proposed.settings.breaks || !self.break_anchors.contains_key(&id) {
                    self.store.save_break_anchor(id, now).map_err(|e| ApiError::Internal { message: e.to_string() })?;
                    self.break_anchors.insert(id, now);
                }
            }
            (Some(_), None) => {
                self.store.delete_break_anchor(id).map_err(|e| ApiError::Internal { message: e.to_string() })?;
                self.break_anchors.remove(&id);
            }
            (None, None) => {
                if self.break_anchors.remove(&id).is_some() {
                    self.store.delete_break_anchor(id).map_err(|e| ApiError::Internal { message: e.to_string() })?;
                }
            }
        }
        let ctx = Context { now, local, boot_id: &self.boot_id };
        let info = self.make_block_info(&proposed, &ctx);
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
        let info = self.make_block_info(&proposed, &ctx);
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
        if self.break_anchors.remove(&id).is_some() {
            self.store.delete_break_anchor(id).map_err(|e| ApiError::Internal { message: e.to_string() })?;
        }
        if self.allowance_sessions.remove(&id).is_some() {
            self.store.delete_allowance_session(id).map_err(|e| ApiError::Internal { message: e.to_string() })?;
        }
        self.store.delete_rolling_allowance_events(id).map_err(|e| ApiError::Internal { message: e.to_string() })?;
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

/// Reads the platform's per-boot identifier.
pub fn read_boot_id() -> Result<String> {
    crate::platform::read_boot_id()
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use bastion_core::{BlockSettings, BreakConfig, DailyAllowance};
    use bastion_ipc::{AppEnforcerKind, BrowserKind, ExtensionPromptState, Request, Response};
    use bastion_platform::{
        AppEnforcerStatus, BrowserPolicyStatus, BrowserProcessController, ClockGuard, RunningBrowser,
        SessionLockerKind, SessionLockerStatus, WebEnforcerStatus, WindowTrackerKind,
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
            WindowTrackerStatus::default(),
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
                allowance_remaining_secs: None,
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
    }

    #[test]
    fn status_reports_enforcer_snapshots() {
        let (_dir, mut state) = test_state();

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
        let expected_window_tracker = WindowTrackerStatus {
            kind: WindowTrackerKind::Hyprland,
            active: true,
            detail: Some("hyprland active".to_owned()),
        };
        let (status_resp, mutated) = state.handle(
            Request::Status,
            1000,
            WebEnforcerStatus::default(),
            BrowserPolicyStatus::default(),
            expected_app_status.clone(),
            expected_tamper_status.clone(),
            expected_session_locker.clone(),
            expected_window_tracker.clone(),
        );
        assert!(!mutated);
        let Response::Status(status) = status_resp else {
            panic!("expected status response");
        };
        assert_eq!(status.app_enforcer, expected_app_status);
        assert_eq!(status.tamper_guard, expected_tamper_status);
        assert_eq!(status.session_locker, expected_session_locker);
        assert_eq!(status.window_tracker, expected_window_tracker);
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
                matched_block_names: vec!["Lockdown (allowlist)".to_owned()],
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

    #[test]
    fn allowance_rollover_breaks_and_active_window_usage() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let db_path = dir.path().join("state-stats.db");
        let store = Store::open(&db_path).expect("open store");
        let base_wall = 1_800_000_000i64;
        let guard = Arc::new(MockClockGuard::new(base_wall, 100));
        let clock =
            Arc::new(ClockTracker::new(Arc::clone(&guard) as Arc<dyn ClockGuard>, "boot-stats".to_owned(), None));
        let mut state =
            DaemonState::load_with_config(store, "boot-stats".to_owned(), clock, HeartbeatConfig::default(), false)
                .expect("load state");

        let mut allowance_settings = BlockSettings::new("social-allowance");
        allowance_settings.web_rules = vec!["reddit.com".parse().unwrap()];
        allowance_settings.app_rules = vec!["steam".parse().unwrap()];
        allowance_settings.allowance =
            Some(DailyAllowance { daily_limit_secs: 60, count_background: false, refill_period: RefillPeriod::Daily });
        let (resp, _) = handle_req(&mut state, Request::CreateBlock { settings: allowance_settings, lock: None });
        let Response::Block(allowance_block) = resp else {
            panic!("expected block");
        };

        let mut break_settings = BlockSettings::new("pomodoro");
        break_settings.web_rules = vec!["news.com".parse().unwrap()];
        break_settings.breaks = Some(BreakConfig { work_secs: 100, break_secs: 20 });
        let (resp, _) = handle_req(&mut state, Request::CreateBlock { settings: break_settings, lock: None });
        let Response::Block(break_block) = resp else {
            panic!("expected block");
        };

        // Initially allowance has remaining budget -> reddit.com not blocked.
        let (resp, _) = handle_req(&mut state, Request::CheckDomain { host: "reddit.com".to_owned() });
        assert_eq!(
            resp,
            Response::DomainCheck { host: "reddit.com".to_owned(), blocked: false, matched_blocks: vec![] }
        );

        // Active window usage counts toward app allowance and exhausts it at 60s.
        let triggered = state
            .record_active_window_usage(
                &ActiveWindow {
                    app_id: "steam".to_owned(),
                    process_name: Some("steam".to_owned()),
                    exe_path: Some("/usr/games/steam".into()),
                    title: None,
                },
                60,
            )
            .expect("record active window usage");
        assert_eq!(triggered, vec![allowance_block.id]);

        let (resp, _) = handle_req(&mut state, Request::CheckDomain { host: "reddit.com".to_owned() });
        assert_eq!(
            resp,
            Response::DomainCheck {
                host: "reddit.com".to_owned(),
                blocked: true,
                matched_blocks: vec![allowance_block.id],
            }
        );

        // Advance clock by 25 hours -> date rolls over and allowance resets.
        guard.wall_secs.store(base_wall + 90_000, Ordering::Release);
        guard.boottime_secs.store(100 + 90_000, Ordering::Release);
        let (resp, _) = handle_req(&mut state, Request::CheckDomain { host: "reddit.com".to_owned() });
        assert_eq!(
            resp,
            Response::DomainCheck { host: "reddit.com".to_owned(), blocked: false, matched_blocks: vec![] }
        );

        // `break_block` was anchored at `base_wall` (period 120s) and `90_000 % 120 == 0`,
        // so advancing +100s from `base_wall + 90_000` enters the Break phase.
        guard.wall_secs.store(base_wall + 90_100, Ordering::Release);
        guard.boottime_secs.store(100 + 90_100, Ordering::Release);
        let (resp, _) = handle_req(&mut state, Request::CheckDomain { host: "news.com".to_owned() });
        assert_eq!(resp, Response::DomainCheck { host: "news.com".to_owned(), blocked: false, matched_blocks: vec![] });

        // SkipBreak resets anchor -> immediately back to Work (blocking news.com).
        let (resp, mutated) = handle_req(&mut state, Request::SkipBreak { id: break_block.id });
        assert!(mutated);
        assert!(matches!(resp, Response::BreakStatus(s) if s.phase == BreakPhase::Work && s.remaining_secs == 100));
        let (resp, _) = handle_req(&mut state, Request::CheckDomain { host: "news.com".to_owned() });
        assert_eq!(
            resp,
            Response::DomainCheck { host: "news.com".to_owned(), blocked: true, matched_blocks: vec![break_block.id] }
        );

        // Status counts active allowance & break blocks.
        let (resp, _) = handle_req(&mut state, Request::Status);
        let Response::Status(status) = resp else {
            panic!("expected status");
        };
        assert_eq!(status.active_allowance_count, 1);
        assert_eq!(status.active_break_count, 1);
    }

    #[test]
    fn report_window_usage_matches_exe_path_and_flatpak_despite_different_process_name() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let db_path = dir.path().join("state-window-usage.db");
        let store = Store::open(&db_path).expect("open store");
        let guard = Arc::new(MockClockGuard::new(1_800_000_000, 100));
        let clock = Arc::new(ClockTracker::new(Arc::clone(&guard) as Arc<dyn ClockGuard>, "boot-win".to_owned(), None));
        let mut state =
            DaemonState::load_with_config(store, "boot-win".to_owned(), clock, HeartbeatConfig::default(), false)
                .expect("load state");

        let mut exe_settings = BlockSettings::new("custom-exe");
        exe_settings.app_rules = vec!["/opt/custom/launcher".parse().unwrap()];
        exe_settings.allowance =
            Some(DailyAllowance { daily_limit_secs: 30, count_background: false, refill_period: RefillPeriod::Daily });
        let (resp, _) = handle_req(&mut state, Request::CreateBlock { settings: exe_settings, lock: None });
        let Response::Block(exe_block) = resp else {
            panic!("expected exe block");
        };

        let mut flatpak_settings = BlockSettings::new("flatpak-app");
        flatpak_settings.app_rules = vec!["flatpak:com.valvesoftware.Steam".parse().unwrap()];
        flatpak_settings.allowance =
            Some(DailyAllowance { daily_limit_secs: 30, count_background: false, refill_period: RefillPeriod::Daily });
        let (resp, _) = handle_req(&mut state, Request::CreateBlock { settings: flatpak_settings, lock: None });
        let Response::Block(flatpak_block) = resp else {
            panic!("expected flatpak block");
        };

        let window = ActiveWindow {
            app_id: "com.valvesoftware.Steam".to_owned(),
            process_name: Some("steamwebhelper".to_owned()),
            exe_path: Some("/opt/custom/launcher".into()),
            title: Some("Steam".to_owned()),
        };

        let (resp, mutated) = handle_req(&mut state, Request::ReportWindowUsage { window, duration_secs: 30 });
        assert!(mutated);
        assert_eq!(
            resp,
            Response::UsageRecorded {
                recorded_secs: 30,
                triggered_blocks: {
                    let mut ids = vec![exe_block.id, flatpak_block.id];
                    ids.sort();
                    ids
                },
                allowance_remaining_secs: Some(0),
            }
        );

        let empty_window = ActiveWindow { app_id: "  ".to_owned(), process_name: None, exe_path: None, title: None };
        let (err_resp, mutated) =
            handle_req(&mut state, Request::ReportWindowUsage { window: empty_window, duration_secs: 10 });
        assert!(!mutated);
        assert!(matches!(err_resp, Response::Error { error: ApiError::Stats { .. } }));
    }

    #[test]
    fn needs_browser_policy_true_for_active_web_allowance_with_remaining_budget() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let db_path = dir.path().join("state-browser-policy.db");
        let store = Store::open(&db_path).expect("open store");
        let guard = Arc::new(MockClockGuard::new(1_800_000_000, 100));
        let clock = Arc::new(ClockTracker::new(Arc::clone(&guard) as Arc<dyn ClockGuard>, "boot-bp".to_owned(), None));
        let mut state =
            DaemonState::load_with_config(store, "boot-bp".to_owned(), clock, HeartbeatConfig::default(), false)
                .expect("load state");

        assert!(!state.needs_browser_policy());

        let mut settings = BlockSettings::new("youtube-allowance");
        settings.web_rules = vec!["youtube.com".parse().unwrap()];
        settings.allowance =
            Some(DailyAllowance { daily_limit_secs: 600, count_background: false, refill_period: RefillPeriod::Daily });
        let (resp, _) = handle_req(&mut state, Request::CreateBlock { settings, lock: None });
        assert!(matches!(resp, Response::Block(_)));

        // Remaining allowance keeps policy_snapshot().has_active_web_blocks() false,
        // yet browser policy must still be active so the extension can track usage.
        assert!(!state.policy_snapshot().has_active_web_blocks());
        assert!(state.needs_browser_policy());
    }

    #[test]
    fn report_usage_matches_full_url_for_path_rule_allowance() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let db_path = dir.path().join("state-url-allowance.db");
        let store = Store::open(&db_path).expect("open store");
        let guard = Arc::new(MockClockGuard::new(1_800_000_000, 100));
        let clock = Arc::new(ClockTracker::new(Arc::clone(&guard) as Arc<dyn ClockGuard>, "boot-url".to_owned(), None));
        let mut state =
            DaemonState::load_with_config(store, "boot-url".to_owned(), clock, HeartbeatConfig::default(), false)
                .expect("load state");

        let mut settings = BlockSettings::new("shorts-limit");
        settings.web_rules = vec!["youtube.com/shorts".parse().unwrap()];
        settings.allowance =
            Some(DailyAllowance { daily_limit_secs: 30, count_background: false, refill_period: RefillPeriod::Daily });
        let (resp, _) = handle_req(&mut state, Request::CreateBlock { settings, lock: None });
        let Response::Block(shorts_block) = resp else {
            panic!("expected shorts block");
        };

        // Regular watch URL must NOT consume the youtube.com/shorts path-rule allowance.
        let (resp, mutated) = handle_req(
            &mut state,
            Request::ReportUsage {
                kind: UsageKind::Site,
                target: "youtube.com".to_owned(),
                url: Some("https://youtube.com/watch?v=1".to_owned()),
                duration_secs: 30,
                background: false,
            },
        );
        assert!(!mutated);
        assert_eq!(
            resp,
            Response::UsageRecorded { recorded_secs: 30, triggered_blocks: vec![], allowance_remaining_secs: None }
        );
        assert!(
            !state
                .policy_snapshot()
                .blocking_blocks_for_url("https://youtube.com/shorts/abc")
                .iter()
                .any(|b| b.id == shorts_block.id)
        );

        // Matching /shorts URL consumes allowance and triggers enforcement when exhausted.
        let (resp, mutated) = handle_req(
            &mut state,
            Request::ReportUsage {
                kind: UsageKind::Site,
                target: "youtube.com".to_owned(),
                url: Some("https://youtube.com/shorts/abc".to_owned()),
                duration_secs: 30,
                background: false,
            },
        );
        assert!(mutated);
        assert_eq!(
            resp,
            Response::UsageRecorded {
                recorded_secs: 30,
                triggered_blocks: vec![shorts_block.id],
                allowance_remaining_secs: Some(0),
            }
        );
        assert!(
            state
                .policy_snapshot()
                .blocking_blocks_for_url("https://youtube.com/shorts/abc")
                .iter()
                .any(|b| b.id == shorts_block.id)
        );
    }

    #[test]
    fn record_active_window_usage_matches_capitalized_app_id_case_insensitively() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let db_path = dir.path().join("state-case-win.db");
        let store = Store::open(&db_path).expect("open store");
        let guard = Arc::new(MockClockGuard::new(1_800_000_000, 100));
        let clock =
            Arc::new(ClockTracker::new(Arc::clone(&guard) as Arc<dyn ClockGuard>, "boot-case".to_owned(), None));
        let mut state =
            DaemonState::load_with_config(store, "boot-case".to_owned(), clock, HeartbeatConfig::default(), false)
                .expect("load state");

        let mut settings = BlockSettings::new("firefox-limit");
        settings.app_rules = vec!["firefox".parse().unwrap()];
        settings.allowance =
            Some(DailyAllowance { daily_limit_secs: 20, count_background: false, refill_period: RefillPeriod::Daily });
        let (resp, _) = handle_req(&mut state, Request::CreateBlock { settings, lock: None });
        let Response::Block(block) = resp else {
            panic!("expected block");
        };

        let window = ActiveWindow {
            app_id: "Firefox".to_owned(),
            process_name: None,
            exe_path: None,
            title: Some("Home".to_owned()),
        };
        let triggered = state.record_active_window_usage(&window, 20).expect("record window usage");
        assert_eq!(triggered, vec![block.id]);
    }

    #[test]
    fn report_window_usage_zero_duration_refreshes_heartbeat_without_recording_usage() {
        let (_dir, mut state) = test_state();
        let mut settings = BlockSettings::new("idle-heartbeat-limit");
        settings.app_rules = vec!["firefox".parse().unwrap()];
        settings.allowance =
            Some(DailyAllowance { daily_limit_secs: 60, count_background: false, refill_period: RefillPeriod::Daily });
        let (resp, _) = handle_req(&mut state, Request::CreateBlock { settings, lock: None });
        let Response::Block(block) = resp else {
            panic!("expected block");
        };

        assert!(state.should_run_proc_allowance_fallback(Duration::from_secs(10)));

        let idle_window = ActiveWindow { app_id: String::new(), process_name: None, exe_path: None, title: None };
        let (resp, mutated) =
            handle_req(&mut state, Request::ReportWindowUsage { window: idle_window, duration_secs: 0 });
        assert_eq!(
            resp,
            Response::UsageRecorded { recorded_secs: 0, triggered_blocks: Vec::new(), allowance_remaining_secs: None }
        );
        assert!(!mutated);
        assert!(!state.should_run_proc_allowance_fallback(Duration::from_secs(10)));

        let (list_resp, _) = handle_req(&mut state, Request::ListBlocks);
        let Response::Blocks { blocks } = list_resp else {
            panic!("expected blocks");
        };
        let used =
            blocks.into_iter().find(|b| b.id == block.id).and_then(|b| b.allowance_status).map_or(0, |a| a.used_secs);
        assert_eq!(used, 0);
    }

    #[test]
    fn record_scanned_allowance_usage_deduplicates_per_block_and_triggers_on_exhaustion() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let db_path = dir.path().join("state-scan-dedup.db");
        let store = Store::open(&db_path).expect("open store");
        let guard = Arc::new(MockClockGuard::new(1_800_000_000, 100));
        let clock =
            Arc::new(ClockTracker::new(Arc::clone(&guard) as Arc<dyn ClockGuard>, "boot-scan".to_owned(), None));
        let mut state =
            DaemonState::load_with_config(store, "boot-scan".to_owned(), clock, HeartbeatConfig::default(), false)
                .expect("load state");

        let mut settings = BlockSettings::new("steam-limit");
        settings.app_rules = vec!["steam".parse().unwrap()];
        settings.allowance =
            Some(DailyAllowance { daily_limit_secs: 10, count_background: false, refill_period: RefillPeriod::Daily });
        let (resp, _) = handle_req(&mut state, Request::CreateBlock { settings, lock: None });
        let Response::Block(block) = resp else {
            panic!("expected block");
        };

        let identities = [
            AppIdentity { comm: "Steam", ..AppIdentity::default() },
            AppIdentity { comm: "steam", ..AppIdentity::default() },
            AppIdentity { comm: "STEAM", ..AppIdentity::default() },
        ];
        let resolved = HashMap::new();

        // Three worker processes must only credit 5s once per tick, not 15s.
        let triggered = state.record_scanned_allowance_usage(&identities, &resolved, 5).expect("first scan");
        assert_eq!(triggered, [] as [BlockId; 0]);
        assert_eq!(state.allowance_usage.get(&block.id).copied(), Some(5));

        // Second tick crosses 10s limit and triggers enforcement.
        let triggered = state.record_scanned_allowance_usage(&identities, &resolved, 5).expect("second scan");
        assert_eq!(triggered, vec![block.id]);
        assert_eq!(state.allowance_usage.get(&block.id).copied(), Some(10));

        // Before any external window report arrives, the /proc fallback is active.
        assert!(state.should_run_proc_allowance_fallback(Duration::from_secs(10)));
        let window = ActiveWindow { app_id: "other".to_owned(), process_name: None, exe_path: None, title: None };
        let _ = handle_req(&mut state, Request::ReportWindowUsage { window, duration_secs: 5 });
        assert!(!state.should_run_proc_allowance_fallback(Duration::from_secs(10)));
    }

    #[test]
    fn background_site_report_only_drains_count_background_blocks_and_avoids_stats_pollution() {
        let (_dir, mut state) = test_state();

        let mut fg_settings = BlockSettings::new("fg-only");
        fg_settings.web_rules = vec!["reddit.com".parse().unwrap()];
        fg_settings.allowance =
            Some(DailyAllowance { daily_limit_secs: 60, count_background: false, refill_period: RefillPeriod::Daily });
        let (resp, _) = handle_req(&mut state, Request::CreateBlock { settings: fg_settings, lock: None });
        let Response::Block(fg_block) = resp else {
            panic!("expected fg block");
        };

        let mut bg_settings = BlockSettings::new("bg-enabled");
        bg_settings.web_rules = vec!["youtube.com".parse().unwrap()];
        bg_settings.allowance =
            Some(DailyAllowance { daily_limit_secs: 60, count_background: true, refill_period: RefillPeriod::Daily });
        let (resp, _) = handle_req(&mut state, Request::CreateBlock { settings: bg_settings, lock: None });
        let Response::Block(bg_block) = resp else {
            panic!("expected bg block");
        };

        // Background report for foreground-only block must NOT drain it or pollute usage_daily.
        let (resp, mutated) = handle_req(
            &mut state,
            Request::ReportUsage {
                kind: UsageKind::Site,
                target: "reddit.com".to_owned(),
                url: None,
                duration_secs: 20,
                background: true,
            },
        );
        assert!(!mutated);
        assert_eq!(
            resp,
            Response::UsageRecorded { recorded_secs: 20, triggered_blocks: vec![], allowance_remaining_secs: None }
        );
        assert_eq!(state.allowance_usage.get(&fg_block.id).copied().unwrap_or(0), 0);

        // Background report for unmatched domain must NOT pollute usage_daily.
        let _ = handle_req(
            &mut state,
            Request::ReportUsage {
                kind: UsageKind::Site,
                target: "example.com".to_owned(),
                url: None,
                duration_secs: 15,
                background: true,
            },
        );

        // Background report for count_background block drains it and records usage_daily.
        let (resp, mutated) = handle_req(
            &mut state,
            Request::ReportUsage {
                kind: UsageKind::Site,
                target: "youtube.com".to_owned(),
                url: None,
                duration_secs: 25,
                background: true,
            },
        );
        assert!(!mutated);
        assert_eq!(
            resp,
            Response::UsageRecorded { recorded_secs: 25, triggered_blocks: vec![], allowance_remaining_secs: Some(35) }
        );
        assert_eq!(state.allowance_usage.get(&bg_block.id).copied(), Some(25));

        let (resp, _) = handle_req(&mut state, Request::GetDailyReport { date: None });
        let Response::DailyReport(report) = resp else {
            panic!("expected daily report");
        };
        assert_eq!(report.total_site_secs, 25);
        assert_eq!(report.sites.len(), 1);
        assert_eq!(report.sites[0].target, "youtube.com");
    }

    #[derive(Debug, Default)]
    struct StateBrowserController {
        running: Vec<(u32, u32, BrowserKind)>,
        terminated: Mutex<Vec<(u32, bool)>>,
    }

    impl BrowserProcessController for StateBrowserController {
        fn list_running_browsers(&self) -> Result<Vec<RunningBrowser>, PlatformError> {
            Ok(self
                .running
                .iter()
                .map(|&(pid, uid, browser)| RunningBrowser { pid, uid, browser, comm: browser.to_string() })
                .collect())
        }

        fn terminate_process(&self, pid: u32, force: bool) -> Result<(), PlatformError> {
            self.terminated.lock().expect("terminated lock").push((pid, force));
            Ok(())
        }
    }

    #[test]
    fn status_exposes_locked_extension_prompt_and_persists_deadline_across_reload() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let db_path = dir.path().join("state.db");
        let base_wall = 1_800_000_000i64;
        let guard = Arc::new(MockClockGuard::new(base_wall, 100));
        let clock =
            Arc::new(ClockTracker::new(Arc::clone(&guard) as Arc<dyn ClockGuard>, "boot-extension".to_owned(), None));
        let store = Store::open(&db_path).expect("open store");
        let mut state = DaemonState::load_with_config(
            store,
            "boot-extension".to_owned(),
            Arc::clone(&clock),
            HeartbeatConfig::default(),
            true,
        )
        .expect("load state");
        let controller = StateBrowserController {
            running: vec![(201, 1000, BrowserKind::Chrome)],
            terminated: Mutex::new(Vec::new()),
        };

        let mut settings = BlockSettings::new("focus");
        settings.web_rules = vec!["reddit.com".parse().expect("rule")];
        let (resp, _) = handle_req(
            &mut state,
            Request::CreateBlock { settings: settings.clone(), lock: Some(LockSpec::Timer { duration_secs: 3600 }) },
        );
        let Response::Block(locked_block) = resp else {
            panic!("expected block");
        };

        // First active poll starts the 15-second startup wait without emitting a prompt.
        assert_eq!(state.evaluate_browser_extensions(&controller).expect("evaluate t0"), Vec::new());
        let (resp, _) = handle_req(&mut state, Request::Status);
        let Response::Status(status) = resp else {
            panic!("expected status");
        };
        assert!(status.browser_enforcer.heartbeat_enforcement_active);
        assert_eq!(status.browser_enforcer.extension_prompts, Vec::new());

        guard.wall_secs.store(base_wall + 15, Ordering::Release);
        guard.boottime_secs.store(115, Ordering::Release);
        assert_eq!(state.evaluate_browser_extensions(&controller).expect("evaluate t+15"), Vec::new());
        let (resp, _) = handle_req(&mut state, Request::Status);
        let Response::Status(status) = resp else {
            panic!("expected status");
        };
        assert_eq!(status.browser_enforcer.extension_prompts.len(), 1);
        let prompt = &status.browser_enforcer.extension_prompts[0];
        assert_eq!(prompt.browser, BrowserKind::Chrome);
        assert_eq!(prompt.state, ExtensionPromptState::Missing);
        assert!(prompt.locked_block_active);
        assert_eq!(prompt.grace_total_secs, 300);
        assert_eq!(prompt.grace_remaining_secs, 300);
        assert!(controller.terminated.lock().expect("terminated lock").is_empty());

        // Locked blocks cannot be disabled while the countdown runs.
        let mut weakened = settings.clone();
        weakened.enabled = false;
        let (resp, mutated) = handle_req(
            &mut state,
            Request::UpdateBlock { id: locked_block.id, settings: weakened, lock: None, proof: ClientProof::None },
        );
        assert!(!mutated);
        assert!(matches!(resp, Response::Error { .. }));

        // Reloading the daemon resumes the persisted deadline without extending it.
        guard.wall_secs.store(base_wall + 45, Ordering::Release);
        guard.boottime_secs.store(145, Ordering::Release);
        let reloaded_store = Store::open(&db_path).expect("reopen store");
        let mut reloaded = DaemonState::load_with_config(
            reloaded_store,
            "boot-extension".to_owned(),
            Arc::clone(&clock),
            HeartbeatConfig::default(),
            true,
        )
        .expect("reload state");
        assert_eq!(reloaded.evaluate_browser_extensions(&controller).expect("reloaded evaluate"), Vec::new());
        let (resp, _) = handle_req(&mut reloaded, Request::Status);
        let Response::Status(status) = resp else {
            panic!("expected status");
        };
        let prompt = &status.browser_enforcer.extension_prompts[0];
        assert_eq!(prompt.grace_remaining_secs, 270);
        assert_eq!(prompt.deadline_at_secs, Some(base_wall + 315));
        assert!(controller.terminated.lock().expect("terminated lock").is_empty());
    }

    #[test]
    fn disabling_unlocked_web_block_hides_extension_prompt_and_stops_enforcement() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let base_wall = 1_800_000_000i64;
        let guard = Arc::new(MockClockGuard::new(base_wall, 100));
        let clock =
            Arc::new(ClockTracker::new(Arc::clone(&guard) as Arc<dyn ClockGuard>, "boot-unlocked".to_owned(), None));
        let store = Store::open(&dir.path().join("state.db")).expect("open store");
        let mut state =
            DaemonState::load_with_config(store, "boot-unlocked".to_owned(), clock, HeartbeatConfig::default(), true)
                .expect("load state");
        let controller = StateBrowserController {
            running: vec![(301, 1000, BrowserKind::Firefox)],
            terminated: Mutex::new(Vec::new()),
        };
        let mut settings = BlockSettings::new("focus");
        settings.web_rules = vec!["reddit.com".parse().expect("rule")];
        let (resp, _) = handle_req(&mut state, Request::CreateBlock { settings: settings.clone(), lock: None });
        let Response::Block(block) = resp else {
            panic!("expected block");
        };

        assert_eq!(state.evaluate_browser_extensions(&controller).expect("t0"), Vec::new());
        guard.wall_secs.store(base_wall + 15, Ordering::Release);
        guard.boottime_secs.store(115, Ordering::Release);
        assert_eq!(state.evaluate_browser_extensions(&controller).expect("t+15"), Vec::new());
        let (resp, _) = handle_req(&mut state, Request::Status);
        let Response::Status(status) = resp else {
            panic!("expected status");
        };
        assert_eq!(status.browser_enforcer.extension_prompts.len(), 1);
        assert!(!status.browser_enforcer.extension_prompts[0].locked_block_active);

        let mut disabled = settings;
        disabled.enabled = false;
        let (resp, mutated) = handle_req(
            &mut state,
            Request::UpdateBlock { id: block.id, settings: disabled, lock: None, proof: ClientProof::None },
        );
        assert!(mutated);
        assert!(matches!(resp, Response::Block(_)));
        let (resp, _) = handle_req(&mut state, Request::Status);
        let Response::Status(status) = resp else {
            panic!("expected status");
        };
        assert!(!status.browser_enforcer.heartbeat_enforcement_active);
        assert_eq!(status.browser_enforcer.extension_prompts, Vec::new());

        guard.wall_secs.store(base_wall + 400, Ordering::Release);
        guard.boottime_secs.store(500, Ordering::Release);
        assert_eq!(state.evaluate_browser_extensions(&controller).expect("after disable"), Vec::new());
        assert!(controller.terminated.lock().expect("terminated lock").is_empty());
    }

    #[test]
    fn heartbeat_ack_sets_background_allowance_tracking_iff_active_bg_web_block_exists() {
        let (_dir, mut state) = test_state();

        let (resp, _) = handle_req(
            &mut state,
            Request::BrowserHeartbeat {
                browser: BrowserKind::Chrome,
                extension_version: "0.1.0".to_owned(),
                profile_id: None,
            },
        );
        assert!(matches!(resp, Response::HeartbeatAck { background_allowance_tracking: false, .. }));

        // Foreground-only web allowance does not enable background tracking.
        let mut fg_settings = BlockSettings::new("fg-web");
        fg_settings.web_rules = vec!["reddit.com".parse().unwrap()];
        fg_settings.allowance =
            Some(DailyAllowance { daily_limit_secs: 600, count_background: false, refill_period: RefillPeriod::Daily });
        let _ = handle_req(&mut state, Request::CreateBlock { settings: fg_settings, lock: None });

        let (resp, _) = handle_req(
            &mut state,
            Request::BrowserHeartbeat {
                browser: BrowserKind::Chrome,
                extension_version: "0.1.0".to_owned(),
                profile_id: None,
            },
        );
        assert!(matches!(resp, Response::HeartbeatAck { background_allowance_tracking: false, .. }));

        // Desktop-only count_background block does not enable browser background tracking.
        let mut app_bg = BlockSettings::new("bg-app");
        app_bg.app_rules = vec!["spotify".parse().unwrap()];
        app_bg.allowance =
            Some(DailyAllowance { daily_limit_secs: 600, count_background: true, refill_period: RefillPeriod::Daily });
        let _ = handle_req(&mut state, Request::CreateBlock { settings: app_bg, lock: None });

        let (resp, _) = handle_req(
            &mut state,
            Request::BrowserHeartbeat {
                browser: BrowserKind::Chrome,
                extension_version: "0.1.0".to_owned(),
                profile_id: None,
            },
        );
        assert!(matches!(resp, Response::HeartbeatAck { background_allowance_tracking: false, .. }));

        // Active web block with count_background: true enables it.
        let mut web_bg = BlockSettings::new("bg-web");
        web_bg.web_rules = vec!["youtube.com".parse().unwrap()];
        web_bg.allowance =
            Some(DailyAllowance { daily_limit_secs: 600, count_background: true, refill_period: RefillPeriod::Daily });
        let _ = handle_req(&mut state, Request::CreateBlock { settings: web_bg, lock: None });

        let (resp, _) = handle_req(
            &mut state,
            Request::BrowserHeartbeat {
                browser: BrowserKind::Chrome,
                extension_version: "0.1.0".to_owned(),
                profile_id: None,
            },
        );
        assert!(matches!(resp, Response::HeartbeatAck { background_allowance_tracking: true, .. }));
    }

    #[test]
    fn status_reports_app_allowance_tracking_mode() {
        let (_dir, mut state) = test_state();

        // No active window tracker and no external window report -> ProcFallback.
        let (resp, _) = handle_req(&mut state, Request::Status);
        let Response::Status(status) = resp else {
            panic!("expected status");
        };
        assert_eq!(status.app_allowance_tracking_mode, AppAllowanceTrackingMode::ProcFallback);

        // Active window tracker -> ForegroundOnly.
        let (resp, _) = state.handle(
            Request::Status,
            1000,
            WebEnforcerStatus::default(),
            BrowserPolicyStatus::default(),
            AppEnforcerStatus::default(),
            TamperGuardStatus::default(),
            SessionLockerStatus::default(),
            WindowTrackerStatus { kind: WindowTrackerKind::Hyprland, active: true, detail: None },
        );
        let Response::Status(status) = resp else {
            panic!("expected status");
        };
        assert_eq!(status.app_allowance_tracking_mode, AppAllowanceTrackingMode::ForegroundOnly);

        // Recent external window report without active tracker -> ForegroundOnly.
        state.note_external_window_report();
        let (resp, _) = handle_req(&mut state, Request::Status);
        let Response::Status(status) = resp else {
            panic!("expected status");
        };
        assert_eq!(status.app_allowance_tracking_mode, AppAllowanceTrackingMode::ForegroundOnly);

        // Once /proc fallback actually ran recently, report ProcFallback even if tracker flags active.
        state.note_proc_fallback_run();
        let (resp, _) = state.handle(
            Request::Status,
            1000,
            WebEnforcerStatus::default(),
            BrowserPolicyStatus::default(),
            AppEnforcerStatus::default(),
            TamperGuardStatus::default(),
            SessionLockerStatus::default(),
            WindowTrackerStatus { kind: WindowTrackerKind::Hyprland, active: true, detail: None },
        );
        let Response::Status(status) = resp else {
            panic!("expected status");
        };
        assert_eq!(status.app_allowance_tracking_mode, AppAllowanceTrackingMode::ProcFallback);
    }

    #[test]
    fn batch_background_web_usage_deduplicates_per_block_and_excludes_foreground() {
        let (_dir, mut state) = test_state();

        let mut social = BlockSettings::new("Social");
        social.web_rules = vec!["youtube.com".parse().unwrap(), "reddit.com".parse().unwrap()];
        social.allowance =
            Some(DailyAllowance { daily_limit_secs: 60, count_background: true, refill_period: RefillPeriod::Daily });
        let Response::Block(social_block) =
            handle_req(&mut state, Request::CreateBlock { settings: social, lock: None }).0
        else {
            panic!("expected social block");
        };

        let mut fg_only = BlockSettings::new("FgOnly");
        fg_only.web_rules = vec!["news.com".parse().unwrap()];
        fg_only.allowance =
            Some(DailyAllowance { daily_limit_secs: 60, count_background: false, refill_period: RefillPeriod::Daily });
        let Response::Block(fg_block) =
            handle_req(&mut state, Request::CreateBlock { settings: fg_only, lock: None }).0
        else {
            panic!("expected fg block");
        };

        // 3 background tabs in Social + 1 fg-only + 1 unmatched -> Social drains 1x (15s), not 3x (45s).
        let (resp, mutated) = handle_req(
            &mut state,
            Request::ReportBackgroundWebUsage {
                targets: vec![
                    WebUsageTarget {
                        domain: "youtube.com".to_owned(),
                        url: Some("https://youtube.com/watch?v=1".to_owned()),
                    },
                    WebUsageTarget {
                        domain: "youtube.com".to_owned(),
                        url: Some("https://youtube.com/watch?v=2".to_owned()),
                    },
                    WebUsageTarget { domain: "reddit.com".to_owned(), url: None },
                    WebUsageTarget { domain: "news.com".to_owned(), url: None },
                    WebUsageTarget { domain: "example.com".to_owned(), url: None },
                ],
                foreground_target: None,
                duration_secs: 15,
            },
        );
        assert!(!mutated);
        assert_eq!(
            resp,
            Response::UsageRecorded { recorded_secs: 15, triggered_blocks: vec![], allowance_remaining_secs: None }
        );
        assert_eq!(state.allowance_usage.get(&social_block.id).copied(), Some(15));
        assert_eq!(state.allowance_usage.get(&fg_block.id).copied().unwrap_or(0), 0);

        // Foreground youtube.com + background reddit.com in Social -> 0 extra deducted from Social.
        let (resp, _) = handle_req(
            &mut state,
            Request::ReportBackgroundWebUsage {
                targets: vec![WebUsageTarget { domain: "reddit.com".to_owned(), url: None }],
                foreground_target: Some(WebUsageTarget { domain: "youtube.com".to_owned(), url: None }),
                duration_secs: 10,
            },
        );
        assert_eq!(
            resp,
            Response::UsageRecorded { recorded_secs: 10, triggered_blocks: vec![], allowance_remaining_secs: None }
        );
        assert_eq!(state.allowance_usage.get(&social_block.id).copied(), Some(15));

        let Response::DailyReport(report) = handle_req(&mut state, Request::GetDailyReport { date: None }).0 else {
            panic!("expected daily report");
        };
        assert_eq!(
            report.sites.iter().map(|s| s.target.as_str()).collect::<Vec<_>>(),
            vec!["reddit.com", "youtube.com"]
        );
        assert!(report.sites.iter().all(|s| s.target != "example.com" && s.target != "news.com"));
        assert_eq!(report.total_site_secs, 40);
    }

    #[test]
    #[expect(clippy::too_many_lines, reason = "end-to-end allowance remaining check across URL and usage paths")]
    fn check_url_and_report_usage_return_allowance_remaining_secs() {
        let (_dir, mut state) = test_state();

        let mut wide = BlockSettings::new("social-wide");
        wide.web_rules = vec!["youtube.com".parse().unwrap()];
        wide.allowance =
            Some(DailyAllowance { daily_limit_secs: 120, count_background: false, refill_period: RefillPeriod::Daily });
        let Response::Block(_wide_block) =
            handle_req(&mut state, Request::CreateBlock { settings: wide, lock: None }).0
        else {
            panic!("expected wide block");
        };

        let mut tight = BlockSettings::new("shorts-tight");
        tight.web_rules = vec!["youtube.com/shorts".parse().unwrap()];
        tight.allowance =
            Some(DailyAllowance { daily_limit_secs: 45, count_background: false, refill_period: RefillPeriod::Daily });
        let Response::Block(tight_block) =
            handle_req(&mut state, Request::CreateBlock { settings: tight, lock: None }).0
        else {
            panic!("expected tight block");
        };

        // Non-limited URL returns None.
        let (resp, _) = handle_req(&mut state, Request::CheckUrl { url: "https://example.com/".to_owned() });
        assert_eq!(
            resp,
            Response::UrlCheck {
                url: "https://example.com/".to_owned(),
                blocked: false,
                matched_blocks: vec![],
                matched_block_names: vec![],
                allowance_remaining_secs: None,
            }
        );

        // URL matching only the wide block returns its remaining budget.
        let (resp, _) = handle_req(&mut state, Request::CheckUrl { url: "https://youtube.com/watch?v=1".to_owned() });
        assert_eq!(
            resp,
            Response::UrlCheck {
                url: "https://youtube.com/watch?v=1".to_owned(),
                blocked: false,
                matched_blocks: vec![],
                matched_block_names: vec![],
                allowance_remaining_secs: Some(120),
            }
        );

        // URL matching both blocks returns the minimum remaining seconds.
        let (resp, _) = handle_req(&mut state, Request::CheckUrl { url: "https://youtube.com/shorts/abc".to_owned() });
        assert_eq!(
            resp,
            Response::UrlCheck {
                url: "https://youtube.com/shorts/abc".to_owned(),
                blocked: false,
                matched_blocks: vec![],
                matched_block_names: vec![],
                allowance_remaining_secs: Some(45),
            }
        );

        // ReportUsage on non-allowance domain returns None.
        let (resp, _) = handle_req(
            &mut state,
            Request::ReportUsage {
                kind: UsageKind::Site,
                target: "example.com".to_owned(),
                url: None,
                duration_secs: 10,
                background: false,
            },
        );
        assert_eq!(
            resp,
            Response::UsageRecorded { recorded_secs: 10, triggered_blocks: vec![], allowance_remaining_secs: None }
        );

        // ReportUsage matching both blocks returns updated minimum remaining (45 - 20 = 25).
        let (resp, mutated) = handle_req(
            &mut state,
            Request::ReportUsage {
                kind: UsageKind::Site,
                target: "youtube.com".to_owned(),
                url: Some("https://youtube.com/shorts/abc".to_owned()),
                duration_secs: 20,
                background: false,
            },
        );
        assert!(!mutated);
        assert_eq!(
            resp,
            Response::UsageRecorded { recorded_secs: 20, triggered_blocks: vec![], allowance_remaining_secs: Some(25) }
        );

        // Exhaust tight block (25 - 30 -> clamped to 0) and trigger it.
        let (resp, mutated) = handle_req(
            &mut state,
            Request::ReportUsage {
                kind: UsageKind::Site,
                target: "youtube.com".to_owned(),
                url: Some("https://youtube.com/shorts/abc".to_owned()),
                duration_secs: 30,
                background: false,
            },
        );
        assert!(mutated);
        assert_eq!(
            resp,
            Response::UsageRecorded {
                recorded_secs: 30,
                triggered_blocks: vec![tight_block.id],
                allowance_remaining_secs: Some(0),
            }
        );

        // Once blocked/exhausted, CheckUrl returns None for allowance_remaining_secs.
        let (resp, _) = handle_req(&mut state, Request::CheckUrl { url: "https://youtube.com/shorts/abc".to_owned() });
        assert_eq!(
            resp,
            Response::UrlCheck {
                url: "https://youtube.com/shorts/abc".to_owned(),
                blocked: true,
                matched_blocks: vec![tight_block.id],
                matched_block_names: vec!["shorts-tight".to_owned()],
                allowance_remaining_secs: None,
            }
        );

        // /watch is still allowed with 120 - 50 = 70s remaining.
        let (resp, _) = handle_req(&mut state, Request::CheckUrl { url: "https://youtube.com/watch?v=1".to_owned() });
        assert_eq!(
            resp,
            Response::UrlCheck {
                url: "https://youtube.com/watch?v=1".to_owned(),
                blocked: false,
                matched_blocks: vec![],
                matched_block_names: vec![],
                allowance_remaining_secs: Some(70),
            }
        );
    }

    fn make_mock_state(db_path: &Path, boot_id: &str, base_wall: i64) -> (Arc<MockClockGuard>, DaemonState) {
        let store = Store::open(db_path).expect("open store");
        let guard = Arc::new(MockClockGuard::new(base_wall, 100));
        let clock = Arc::new(ClockTracker::new(Arc::clone(&guard) as Arc<dyn ClockGuard>, boot_id.to_owned(), None));
        let state = DaemonState::load_with_config(store, boot_id.to_owned(), clock, HeartbeatConfig::default(), false)
            .expect("load state");
        (guard, state)
    }

    fn local_to_timestamp(date: jiff::civil::Date, hour: i8, minute: i8, second: i8) -> Timestamp {
        jiff::tz::TimeZone::system()
            .to_ambiguous_zoned_datetime(date.at(hour, minute, second, 0))
            .compatible()
            .expect("zoned")
            .timestamp()
    }

    #[test]
    fn weekly_allowance_persists_across_days_and_resets_monday() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let db_path = dir.path().join("weekly.db");
        // Wednesday 2026-12-16 12:00 local -> same week through Sunday 2026-12-20; Monday 2026-12-21 resets.
        let wed = local_to_timestamp(jiff::civil::date(2026, 12, 16), 12, 0, 0);
        let fri = local_to_timestamp(jiff::civil::date(2026, 12, 18), 12, 0, 0);
        let sun = local_to_timestamp(jiff::civil::date(2026, 12, 20), 23, 59, 0);
        let mon = local_to_timestamp(jiff::civil::date(2026, 12, 21), 0, 0, 1);

        let (guard, mut state) = make_mock_state(&db_path, "boot-weekly", wed.as_second());
        let mut settings = BlockSettings::new("weekly-social");
        settings.web_rules = vec!["reddit.com".parse().unwrap()];
        settings.allowance =
            Some(DailyAllowance { daily_limit_secs: 60, count_background: false, refill_period: RefillPeriod::Weekly });
        let Response::Block(created) = handle_req(&mut state, Request::CreateBlock { settings, lock: None }).0 else {
            panic!("expected block");
        };
        let status = created.allowance_status.expect("allowance status");
        assert_eq!(status.refill_period, RefillPeriod::Weekly);
        assert_eq!(status.date, "week:2026-12-14");

        // Record 40s on Wednesday.
        let _ = handle_req(
            &mut state,
            Request::ReportUsage {
                kind: UsageKind::Site,
                target: "reddit.com".to_owned(),
                url: None,
                duration_secs: 40,
                background: false,
            },
        );

        // Friday: still 40s used (20s left), not blocked.
        guard.wall_secs.store(fri.as_second(), Ordering::Release);
        guard.boottime_secs.store(100 + (fri.as_second() - wed.as_second()), Ordering::Release);
        let (resp, _) = handle_req(&mut state, Request::CheckUrl { url: "https://reddit.com/".to_owned() });
        assert!(matches!(resp, Response::UrlCheck { blocked: false, allowance_remaining_secs: Some(20), .. }));

        // Exhaust on Friday (+20s -> 60s used).
        let (resp, mutated) = handle_req(
            &mut state,
            Request::ReportUsage {
                kind: UsageKind::Site,
                target: "reddit.com".to_owned(),
                url: None,
                duration_secs: 20,
                background: false,
            },
        );
        assert!(mutated);
        assert!(
            matches!(resp, Response::UsageRecorded { triggered_blocks, .. } if triggered_blocks == vec![created.id])
        );

        // Sunday night: still exhausted and blocked.
        guard.wall_secs.store(sun.as_second(), Ordering::Release);
        guard.boottime_secs.store(100 + (sun.as_second() - wed.as_second()), Ordering::Release);
        let (resp, _) = handle_req(&mut state, Request::CheckDomain { host: "reddit.com".to_owned() });
        assert!(matches!(resp, Response::DomainCheck { blocked: true, .. }));

        // Monday 00:00:01: week key flips to week:2026-12-21 and resets to 0 used.
        guard.wall_secs.store(mon.as_second(), Ordering::Release);
        guard.boottime_secs.store(100 + (mon.as_second() - wed.as_second()), Ordering::Release);
        let (resp, _) = handle_req(&mut state, Request::CheckUrl { url: "https://reddit.com/".to_owned() });
        assert!(matches!(resp, Response::UrlCheck { blocked: false, allowance_remaining_secs: Some(60), .. }));
        let Response::Allowances { allowances } = handle_req(&mut state, Request::GetAllowances).0 else {
            panic!("expected allowances");
        };
        assert_eq!(allowances[0].date, "week:2026-12-21");
        assert_eq!(allowances[0].used_secs, 0);
    }

    #[test]
    fn rolling_window_allowance_exhausts_reports_refill_delay_and_refills() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let db_path = dir.path().join("rolling.db");
        let base_wall = 1_800_000_000i64;
        let (guard, mut state) = make_mock_state(&db_path, "boot-rolling", base_wall);

        let mut settings = BlockSettings::new("rolling-news");
        settings.web_rules = vec!["news.com".parse().unwrap()];
        settings.allowance = Some(DailyAllowance {
            daily_limit_secs: 60,
            count_background: false,
            refill_period: RefillPeriod::RollingWindow { window_secs: 300 },
        });
        let Response::Block(created) = handle_req(&mut state, Request::CreateBlock { settings, lock: None }).0 else {
            panic!("expected block");
        };
        assert_eq!(
            created.allowance_status.as_ref().map(|a| a.refill_period),
            Some(RefillPeriod::RollingWindow { window_secs: 300 })
        );

        // Record 40s at t=0, not exhausted -> no refill wakeup delay.
        let _ = handle_req(
            &mut state,
            Request::ReportUsage {
                kind: UsageKind::Site,
                target: "news.com".to_owned(),
                url: None,
                duration_secs: 40,
                background: false,
            },
        );
        assert_eq!(state.next_allowance_refill_delay(state.effective_now(), state.effective_local()), None);

        // Record 20s at t=100 -> total 60s, exhausted! Oldest event at t=0 expires at t=300 (delay = 200 + 1 = 201s).
        guard.wall_secs.store(base_wall + 100, Ordering::Release);
        guard.boottime_secs.store(200, Ordering::Release);
        let (resp, mutated) = handle_req(
            &mut state,
            Request::ReportUsage {
                kind: UsageKind::Site,
                target: "news.com".to_owned(),
                url: None,
                duration_secs: 20,
                background: false,
            },
        );
        assert!(mutated);
        assert!(
            matches!(resp, Response::UsageRecorded { triggered_blocks, .. } if triggered_blocks == vec![created.id])
        );
        assert_eq!(
            state.next_allowance_refill_delay(state.effective_now(), state.effective_local()),
            Some(Duration::from_secs(201))
        );
        let (resp, _) = handle_req(&mut state, Request::CheckDomain { host: "news.com".to_owned() });
        assert!(matches!(resp, Response::DomainCheck { blocked: true, .. }));

        // At t=301, the 40s event from t=0 has aged out; only 20s remain -> unblocked with 40s left.
        guard.wall_secs.store(base_wall + 301, Ordering::Release);
        guard.boottime_secs.store(401, Ordering::Release);
        let (resp, _) = handle_req(&mut state, Request::CheckUrl { url: "https://news.com/".to_owned() });
        assert!(matches!(resp, Response::UrlCheck { blocked: false, allowance_remaining_secs: Some(40), .. }));
    }

    #[test]
    fn per_block_session_persists_across_reload_and_resets_after_inactive_gap() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let db_path = dir.path().join("session.db");
        let day = jiff::civil::date(2026, 12, 16); // Wednesday
        let t_active = local_to_timestamp(day, 10, 0, 0);
        let t_still_active = local_to_timestamp(day, 10, 30, 0);
        let t_inactive = local_to_timestamp(day, 12, 0, 0);
        let t_reenter = local_to_timestamp(day, 14, 0, 0);

        let (guard, mut state) = make_mock_state(&db_path, "boot-session", t_active.as_second());
        let mut settings = BlockSettings::new("session-focus");
        settings.web_rules = vec!["youtube.com".parse().unwrap()];
        settings.schedule = bastion_core::Schedule::Weekly(vec![
            bastion_core::TimeSlot::new(bastion_core::Weekday::Wed, 9 * 60, 11 * 60).expect("slot 1"),
            bastion_core::TimeSlot::new(bastion_core::Weekday::Wed, 13 * 60, 15 * 60).expect("slot 2"),
        ]);
        settings.allowance = Some(DailyAllowance {
            daily_limit_secs: 60,
            count_background: false,
            refill_period: RefillPeriod::PerBlockSession,
        });
        let Response::Block(created) = handle_req(&mut state, Request::CreateBlock { settings, lock: None }).0 else {
            panic!("expected block");
        };
        assert_eq!(
            created.allowance_status.as_ref().map(|a| a.date.as_str()),
            Some(format!("session:{}", t_active.as_second()).as_str())
        );

        // Exhaust during first active slot.
        let (resp, mutated) = handle_req(
            &mut state,
            Request::ReportUsage {
                kind: UsageKind::Site,
                target: "youtube.com".to_owned(),
                url: None,
                duration_secs: 60,
                background: false,
            },
        );
        assert!(mutated);
        assert!(
            matches!(resp, Response::UsageRecorded { triggered_blocks, .. } if triggered_blocks == vec![created.id])
        );
        drop(state);
        drop(guard);

        // Reload while still in the first active slot -> session and exhausted usage persist.
        let (_guard2, mut state2) = make_mock_state(&db_path, "boot-session-2", t_still_active.as_second());
        let (resp, _) = handle_req(&mut state2, Request::CheckDomain { host: "youtube.com".to_owned() });
        assert!(matches!(resp, Response::DomainCheck { blocked: true, .. }));
        let Response::Allowances { allowances } = handle_req(&mut state2, Request::GetAllowances).0 else {
            panic!("expected allowances");
        };
        assert_eq!(allowances[0].date, format!("session:{}", t_active.as_second()));
        assert_eq!(allowances[0].used_secs, 60);
        drop(state2);

        // Enter inactive gap at 12:00 -> session cleared.
        let (guard3, mut state3) = make_mock_state(&db_path, "boot-session-3", t_inactive.as_second());
        state3.sync_allowance_sessions();
        let Response::Allowances { allowances } = handle_req(&mut state3, Request::GetAllowances).0 else {
            panic!("expected allowances");
        };
        assert_eq!(allowances[0].date, "session:inactive");
        assert_eq!(allowances[0].used_secs, 0);

        // Re-enter second active slot at 14:00 -> fresh session starts with 60s remaining.
        guard3.wall_secs.store(t_reenter.as_second(), Ordering::Release);
        guard3.boottime_secs.store(100 + (t_reenter.as_second() - t_inactive.as_second()), Ordering::Release);
        state3.sync_allowance_sessions();
        let (resp, _) = handle_req(&mut state3, Request::CheckUrl { url: "https://youtube.com/".to_owned() });
        assert!(matches!(resp, Response::UrlCheck { blocked: false, allowance_remaining_secs: Some(60), .. }));
        let Response::Allowances { allowances } = handle_req(&mut state3, Request::GetAllowances).0 else {
            panic!("expected allowances");
        };
        assert_eq!(allowances[0].date, format!("session:{}", t_reenter.as_second()));
        assert_eq!(allowances[0].used_secs, 0);
    }

    #[test]
    fn updating_locked_block_refill_period_carries_over_usage_and_rejects_weakening() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let db_path = dir.path().join("carryover.db");
        let base_wall = 1_800_000_000i64;
        let (_guard, mut state) = make_mock_state(&db_path, "boot-carry", base_wall);

        let mut settings = BlockSettings::new("locked-carry");
        settings.web_rules = vec!["reddit.com".parse().unwrap()];
        settings.allowance =
            Some(DailyAllowance { daily_limit_secs: 120, count_background: false, refill_period: RefillPeriod::Daily });
        let Response::Block(created) = handle_req(
            &mut state,
            Request::CreateBlock { settings, lock: Some(LockSpec::Timer { duration_secs: 3600 }) },
        )
        .0
        else {
            panic!("expected block");
        };

        // Accumulate 75s under Daily.
        let _ = handle_req(
            &mut state,
            Request::ReportUsage {
                kind: UsageKind::Site,
                target: "reddit.com".to_owned(),
                url: None,
                duration_secs: 75,
                background: false,
            },
        );

        // Weakening Daily -> RollingWindow(1h) is rejected.
        let mut weakened = created.settings.clone();
        weakened.allowance = Some(DailyAllowance {
            daily_limit_secs: 120,
            count_background: false,
            refill_period: RefillPeriod::RollingWindow { window_secs: 3600 },
        });
        let (resp, mutated) = handle_req(
            &mut state,
            Request::UpdateBlock { id: created.id, settings: weakened, lock: None, proof: ClientProof::None },
        );
        assert!(!mutated);
        assert!(matches!(resp, Response::Error { error: ApiError::Policy { .. } }));

        // Tightening Daily -> Weekly is accepted and carries over the 75s used.
        let mut to_weekly = created.settings.clone();
        to_weekly.allowance = Some(DailyAllowance {
            daily_limit_secs: 120,
            count_background: false,
            refill_period: RefillPeriod::Weekly,
        });
        let (resp, mutated) = handle_req(
            &mut state,
            Request::UpdateBlock { id: created.id, settings: to_weekly, lock: None, proof: ClientProof::None },
        );
        assert!(mutated);
        let Response::Block(updated_weekly) = resp else {
            panic!("expected updated block");
        };
        let weekly_status = updated_weekly.allowance_status.expect("weekly allowance status");
        assert_eq!(weekly_status.refill_period, RefillPeriod::Weekly);
        assert_eq!(weekly_status.used_secs, 75);
        assert_eq!(weekly_status.remaining_secs, 45);

        // Tightening Weekly -> RollingWindow(7d) is accepted and carries over the 75s used.
        let mut to_rolling = updated_weekly.settings.clone();
        to_rolling.allowance = Some(DailyAllowance {
            daily_limit_secs: 120,
            count_background: false,
            refill_period: RefillPeriod::RollingWindow { window_secs: bastion_core::MAX_WEEKLY_SECS },
        });
        let (resp, mutated) = handle_req(
            &mut state,
            Request::UpdateBlock { id: created.id, settings: to_rolling, lock: None, proof: ClientProof::None },
        );
        assert!(mutated);
        let Response::Block(updated_rolling) = resp else {
            panic!("expected updated block");
        };
        let rolling_status = updated_rolling.allowance_status.expect("rolling allowance status");
        assert_eq!(
            rolling_status.refill_period,
            RefillPeriod::RollingWindow { window_secs: bastion_core::MAX_WEEKLY_SECS }
        );
        assert_eq!(rolling_status.used_secs, 75);
        assert_eq!(rolling_status.remaining_secs, 45);
    }

    #[test]
    fn updating_inactive_block_daily_to_per_block_session_does_not_orphan_usage_row() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let db_path = dir.path().join("inactive-session.db");
        let day = jiff::civil::date(2026, 12, 16); // Wednesday
        let t_active = local_to_timestamp(day, 10, 0, 0);
        let t_inactive = local_to_timestamp(day, 12, 0, 0);

        let (guard, mut state) = make_mock_state(&db_path, "boot-inactive-session", t_active.as_second());
        let mut settings = BlockSettings::new("daily-to-session");
        settings.web_rules = vec!["example.com".parse().unwrap()];
        settings.schedule = bastion_core::Schedule::Weekly(vec![
            bastion_core::TimeSlot::new(bastion_core::Weekday::Wed, 9 * 60, 11 * 60).expect("slot"),
        ]);
        settings.allowance =
            Some(DailyAllowance { daily_limit_secs: 120, count_background: false, refill_period: RefillPeriod::Daily });
        let Response::Block(created) = handle_req(&mut state, Request::CreateBlock { settings, lock: None }).0 else {
            panic!("expected block");
        };

        // Accumulate 45s under Daily while the block is active.
        let (usage_resp, _) = handle_req(
            &mut state,
            Request::ReportUsage {
                kind: UsageKind::Site,
                target: "example.com".to_owned(),
                url: None,
                duration_secs: 45,
                background: false,
            },
        );
        assert!(matches!(usage_resp, Response::UsageRecorded { .. }));

        // Advance into the inactive window and switch refill_period to PerBlockSession.
        guard.wall_secs.store(t_inactive.as_second(), Ordering::Release);
        guard.boottime_secs.store(100 + (t_inactive.as_second() - t_active.as_second()), Ordering::Release);
        let mut to_session = created.settings.clone();
        to_session.allowance = Some(DailyAllowance {
            daily_limit_secs: 120,
            count_background: false,
            refill_period: RefillPeriod::PerBlockSession,
        });
        let (resp, mutated) = handle_req(
            &mut state,
            Request::UpdateBlock { id: created.id, settings: to_session, lock: None, proof: ClientProof::None },
        );
        assert!(mutated);
        let Response::Block(updated) = resp else {
            panic!("expected updated block");
        };
        let status = updated.allowance_status.expect("allowance status");
        assert_eq!(status.date, "session:inactive");
        assert_eq!(status.used_secs, 0);
        assert!(!state.allowance_sessions.contains_key(&created.id));
        assert!(state.store.load_allowance_sessions().expect("load sessions").is_empty());

        let conn = rusqlite::Connection::open(&db_path).expect("open db");
        let orphaned_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM allowance_usage WHERE block_id = ?1 AND date LIKE 'session:%'",
                [created.id.to_string()],
                |row| row.get(0),
            )
            .expect("count orphaned rows");
        assert_eq!(orphaned_count, 0);
    }
}
