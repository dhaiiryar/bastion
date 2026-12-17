//! In-memory daemon state and IPC request handler.

use std::collections::HashMap;

use anyhow::Result;
use blocker_core::{Block, BlockId, Context, Lock, LockError, Proof, check_change};
use blocker_ipc::{ApiError, BlockInfo, ClientProof, DaemonStatus, LockSpec, PROTOCOL_VERSION, Request, Response};
use jiff::{SignedDuration, ZonedDateTime};
use uuid::Uuid;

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
    challenges: HashMap<Uuid, PendingChallenge>,
    store: Store,
    boot_id: String,
}

impl DaemonState {
    pub fn load(store: Store, boot_id: String) -> Result<Self> {
        let mut blocks = HashMap::new();
        for block in store.load_all()? {
            blocks.insert(block.id, block);
        }
        Ok(Self { blocks, challenges: HashMap::new(), store, boot_id })
    }

    pub fn block_count(&self) -> usize {
        self.blocks.len()
    }

    pub fn handle(&mut self, request: Request) -> Response {
        match self.try_handle(request) {
            Ok(response) => response,
            Err(error) => Response::Error { error },
        }
    }

    fn now_context(&self) -> Context<'_> {
        let zoned = ZonedDateTime::now();
        Context { now: zoned.timestamp(), local: zoned.datetime(), boot_id: &self.boot_id }
    }

    fn try_handle(&mut self, request: Request) -> Result<Response, ApiError> {
        match request {
            Request::Status => Ok(self.handle_status()),
            Request::ListBlocks => Ok(self.handle_list_blocks()),
            Request::GetBlock { id } => self.handle_get_block(id),
            Request::CreateBlock { settings, lock } => self.handle_create_block(settings, lock),
            Request::UpdateBlock { id, settings, lock, proof } => self.handle_update_block(id, settings, lock, proof),
            Request::SetLock { id, lock, proof } => self.handle_set_lock(id, lock, proof),
            Request::DeleteBlock { id, proof } => self.handle_delete_block(id, proof),
            Request::Unlock { id, proof } => self.handle_set_lock(id, LockSpec::None, proof),
            Request::RequestRandomTextChallenge { id } => self.handle_random_text_challenge(id),
        }
    }

    fn handle_status(&self) -> Response {
        let ctx = self.now_context();
        let mut active_block_count = 0usize;
        let mut locked_block_count = 0usize;
        for block in self.blocks.values() {
            let active = block.is_active(ctx.local);
            if active {
                active_block_count += 1;
            }
            if block.lock.is_engaged(&ctx) || (block.settings.schedule_lock && active) {
                locked_block_count += 1;
            }
        }
        Response::Status(DaemonStatus {
            daemon_version: env!("CARGO_PKG_VERSION").to_owned(),
            protocol_version: PROTOCOL_VERSION,
            boot_id: self.boot_id.clone(),
            now: ctx.now,
            block_count: self.blocks.len(),
            active_block_count,
            locked_block_count,
        })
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
        mut settings: blocker_core::BlockSettings,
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
        mut settings: blocker_core::BlockSettings,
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

/// Reads the kernel's per-boot UUID from `/proc/sys/kernel/random/boot_id`.
pub fn read_boot_id() -> Result<String> {
    let raw = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let trimmed = raw.trim().to_owned();
    anyhow::ensure!(!trimmed.is_empty(), "/proc/sys/kernel/random/boot_id was empty");
    Ok(trimmed)
}
