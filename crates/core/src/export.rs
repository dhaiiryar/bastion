//! Versioned JSON export and import envelope shared between desktop and Android.
//!
//! Exports strip raw password hashes and device-specific boot IDs by default.
//! Import planning always runs every update and deletion through [`check_change`]
//! so importing a file can never weaken or delete an existing locked block.

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::block::{Block, BlockId, BlockSettings, MAX_NAME_LEN, ValidationError};
use crate::lock::{Context, Lock, LockError, Proof};
use crate::policy::check_change;

/// Identifier written into every Bastion block export envelope.
pub const EXPORT_FORMAT_ID: &str = "bastion.blocks";

/// Current schema version for [`ExportEnvelope`].
pub const EXPORT_FORMAT_VERSION: u32 = 1;

/// Origin app that produced an export envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportSource {
    Desktop,
    Android,
}

/// Portable representation of a [`Lock`] with raw secrets and boot IDs removed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExportedLock {
    #[default]
    None,
    Until {
        end: Timestamp,
    },
    RandomText {
        length: u16,
    },
    /// Device-specific boot ID is intentionally omitted on export.
    Restart,
    /// Argon2 password hash is intentionally omitted on export.
    Password,
}

impl ExportedLock {
    /// Checks invariants on an exported lock after deserialization.
    pub fn validate(&self) -> Result<(), LockError> {
        match self {
            Self::RandomText { length } => Lock::random_text(*length).map(drop),
            Self::None | Self::Until { .. } | Self::Restart | Self::Password => Ok(()),
        }
    }

    /// Short human-readable label for preview tables.
    pub fn label(&self) -> String {
        match self {
            Self::None => "Unlocked".to_owned(),
            Self::Until { end } => format!("Timer until {end}"),
            Self::RandomText { length } => format!("Random text ({length})"),
            Self::Restart => "Until restart".to_owned(),
            Self::Password => "Password (secret stripped)".to_owned(),
        }
    }
}

impl From<&Lock> for ExportedLock {
    fn from(lock: &Lock) -> Self {
        match lock {
            Lock::None => Self::None,
            Lock::Until { end } => Self::Until { end: *end },
            Lock::RandomText { length } => Self::RandomText { length: *length },
            Lock::Restart { .. } => Self::Restart,
            Lock::Password { .. } => Self::Password,
        }
    }
}

/// Single block carried inside an [`ExportEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedBlock {
    pub id: BlockId,
    pub settings: BlockSettings,
    #[serde(default)]
    pub lock: ExportedLock,
}

impl ExportedBlock {
    /// Validates normalized settings and lock invariants.
    pub fn validate(&self) -> Result<(), ValidationError> {
        self.settings.validate()?;
        self.lock.validate()?;
        Ok(())
    }
}

impl From<&Block> for ExportedBlock {
    fn from(block: &Block) -> Self {
        let mut settings = block.settings.clone();
        settings.normalize();
        Self { id: block.id, settings, lock: ExportedLock::from(&block.lock) }
    }
}

/// Versioned top-level JSON document for cross-device block export and import.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportEnvelope {
    pub format: String,
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exported_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<ExportSource>,
    pub blocks: Vec<ExportedBlock>,
}

/// How an import combines the envelope with existing blocks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportMode {
    #[default]
    Merge,
    Replace,
}

/// How an import handles a block that matches an existing block by ID or unique name.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DuplicateStrategy {
    #[default]
    Skip,
    Update,
    Rename,
}

/// Errors returned when parsing, migrating, or validating an export JSON document.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExportError {
    #[error("invalid export JSON: {message}")]
    InvalidJson { message: String },
    #[error("unexpected export format `{found}` (expected `{EXPORT_FORMAT_ID}`)")]
    InvalidFormat { found: String },
    #[error("export file is missing a valid format version")]
    MissingVersion,
    #[error("unsupported export format version {found} (supported: {supported})")]
    UnsupportedVersion { found: u32, supported: u32 },
    #[error("export file contains duplicate block id `{id}`")]
    DuplicateBlockId { id: BlockId },
    #[error("block #{index} (`{name}`) is invalid: {message}")]
    InvalidBlock { index: usize, name: String, message: String },
}

/// Action kind shown in an [`ImportPreview`] row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportActionKind {
    Create,
    Update,
    Rename,
    Skip,
    Delete,
    Reject,
}

/// Human-readable preview entry for one planned import action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportItemSummary {
    pub action: ImportActionKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_id: Option<BlockId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub existing_id: Option<BlockId>,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_name: Option<String>,
    pub web_rule_count: usize,
    pub app_rule_count: usize,
    pub lock_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

/// Aggregate preview returned before applying an import.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportPreview {
    pub mode: ImportMode,
    pub duplicate_strategy: DuplicateStrategy,
    pub total_in_file: usize,
    pub create_count: usize,
    pub update_count: usize,
    pub rename_count: usize,
    pub skip_count: usize,
    pub delete_count: usize,
    pub rejected_count: usize,
    pub can_apply: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    pub items: Vec<ImportItemSummary>,
}

/// Concrete mutation planned for one block during import.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ImportItemAction {
    Create { block: Block },
    Update { block: Block },
    Rename { block: Block },
    Skip { existing_id: BlockId },
    Delete { block_id: BlockId },
    Reject { block_id: Option<BlockId>, name: String, reason: String },
}

/// Combined preview and concrete atomic mutation list produced by [`plan_import`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportPlan {
    pub preview: ImportPreview,
    pub actions: Vec<ImportItemAction>,
}

/// Builds a versioned export envelope, stripping password hashes and boot IDs.
pub fn export_blocks(blocks: &[Block], exported_at: Option<Timestamp>, source: Option<ExportSource>) -> ExportEnvelope {
    let mut sorted: Vec<&Block> = blocks.iter().collect();
    sorted.sort_by(|a, b| a.settings.name.cmp(&b.settings.name).then_with(|| a.id.cmp(&b.id)));
    ExportEnvelope {
        format: EXPORT_FORMAT_ID.to_owned(),
        version: EXPORT_FORMAT_VERSION,
        exported_at,
        source,
        blocks: sorted.into_iter().map(ExportedBlock::from).collect(),
    }
}

/// Parses, migrates (when older versions are added), and validates an export JSON document.
pub fn parse_and_migrate_export(raw: &str) -> Result<ExportEnvelope, ExportError> {
    let value: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| ExportError::InvalidJson { message: e.to_string() })?;
    let Some(obj) = value.as_object() else {
        return Err(ExportError::InvalidFormat { found: json_type_name(&value).to_owned() });
    };

    let format = match obj.get("format") {
        Some(serde_json::Value::String(s)) => s.as_str(),
        Some(other) => return Err(ExportError::InvalidFormat { found: json_type_name(other).to_owned() }),
        None => return Err(ExportError::InvalidFormat { found: "missing".to_owned() }),
    };
    if format != EXPORT_FORMAT_ID {
        return Err(ExportError::InvalidFormat { found: format.to_owned() });
    }

    let version = match obj.get("version").and_then(serde_json::Value::as_u64) {
        Some(v) => u32::try_from(v).map_err(|_| ExportError::MissingVersion)?,
        None => return Err(ExportError::MissingVersion),
    };
    if version != EXPORT_FORMAT_VERSION {
        return Err(ExportError::UnsupportedVersion { found: version, supported: EXPORT_FORMAT_VERSION });
    }

    let mut envelope: ExportEnvelope =
        serde_json::from_value(value).map_err(|e| ExportError::InvalidJson { message: e.to_string() })?;

    let mut seen_ids = BTreeSet::new();
    for (idx, block) in envelope.blocks.iter_mut().enumerate() {
        if !seen_ids.insert(block.id) {
            return Err(ExportError::DuplicateBlockId { id: block.id });
        }
        block.settings.normalize();
        block.validate().map_err(|err| ExportError::InvalidBlock {
            index: idx + 1,
            name: if block.settings.name.is_empty() { "<unnamed>".to_owned() } else { block.settings.name.clone() },
            message: err.to_string(),
        })?;
    }

    Ok(envelope)
}

/// Computes a lock-safe import preview and mutation plan without performing any I/O.
#[expect(clippy::too_many_lines, reason = "handles create, skip, update, rename, and replace-delete cleanly in order")]
pub fn plan_import(
    existing: &[Block],
    envelope: &ExportEnvelope,
    mode: ImportMode,
    duplicate_strategy: DuplicateStrategy,
    ctx: &Context<'_>,
    mut next_id: impl FnMut() -> BlockId,
) -> ImportPlan {
    let mut effective_existing: BTreeMap<BlockId, Block> = existing.iter().map(|b| (b.id, b.clone())).collect();
    let mut by_name: BTreeMap<String, Vec<BlockId>> = BTreeMap::new();
    let mut reserved_ids: BTreeSet<BlockId> = existing.iter().map(|b| b.id).collect();
    let mut used_names: BTreeSet<String> = BTreeSet::new();

    for block in existing {
        let key = normalized_name_key(&block.settings.name);
        by_name.entry(key.clone()).or_default().push(block.id);
        used_names.insert(key);
    }

    let mut retained_existing_ids: BTreeSet<BlockId> = BTreeSet::new();
    let mut items = Vec::new();
    let mut actions = Vec::new();
    let mut warnings = Vec::new();

    let mut create_count = 0usize;
    let mut update_count = 0usize;
    let mut rename_count = 0usize;
    let mut skip_count = 0usize;
    let mut delete_count = 0usize;
    let mut rejected_count = 0usize;

    for imported in &envelope.blocks {
        let mut settings = imported.settings.clone();
        settings.normalize();
        let name_key = normalized_name_key(&settings.name);

        let matched = if effective_existing.contains_key(&imported.id) {
            Some(effective_existing[&imported.id].clone())
        } else {
            match by_name.get(&name_key).map(Vec::as_slice) {
                Some([only_id]) => effective_existing.get(only_id).cloned(),
                _ => None,
            }
        };

        if let Some(current) = matched {
            let current = &current;
            match duplicate_strategy {
                DuplicateStrategy::Skip => {
                    retained_existing_ids.insert(current.id);
                    skip_count += 1;
                    items.push(ImportItemSummary {
                        action: ImportActionKind::Skip,
                        block_id: Some(imported.id),
                        existing_id: Some(current.id),
                        name: settings.name.clone(),
                        target_name: Some(current.settings.name.clone()),
                        web_rule_count: settings.web_rules.len(),
                        app_rule_count: settings.app_rules.len(),
                        lock_label: imported.lock.label(),
                        reason: Some("Matches existing block; skipped.".to_owned()),
                        warning: None,
                    });
                    actions.push(ImportItemAction::Skip { existing_id: current.id });
                }
                DuplicateStrategy::Update => {
                    retained_existing_ids.insert(current.id);
                    let (resolved_lock, warning) = resolve_lock_for_update(&current.lock, &imported.lock, ctx);
                    let proposed = Block { id: current.id, settings: settings.clone(), lock: resolved_lock };
                    match check_change(current, Some(&proposed), ctx, &Proof::None) {
                        Ok(()) => {
                            if let Some(ref w) = warning {
                                warnings.push(format!("{}: {w}", settings.name));
                            }
                            update_count += 1;
                            used_names.insert(normalized_name_key(&proposed.settings.name));
                            effective_existing.insert(current.id, proposed.clone());
                            items.push(ImportItemSummary {
                                action: ImportActionKind::Update,
                                block_id: Some(imported.id),
                                existing_id: Some(current.id),
                                name: settings.name.clone(),
                                target_name: Some(proposed.settings.name.clone()),
                                web_rule_count: proposed.settings.web_rules.len(),
                                app_rule_count: proposed.settings.app_rules.len(),
                                lock_label: ExportedLock::from(&proposed.lock).label(),
                                reason: Some("Updates existing block.".to_owned()),
                                warning,
                            });
                            actions.push(ImportItemAction::Update { block: proposed });
                        }
                        Err(err) => {
                            let reason = err.to_string();
                            rejected_count += 1;
                            items.push(ImportItemSummary {
                                action: ImportActionKind::Reject,
                                block_id: Some(imported.id),
                                existing_id: Some(current.id),
                                name: settings.name.clone(),
                                target_name: Some(current.settings.name.clone()),
                                web_rule_count: settings.web_rules.len(),
                                app_rule_count: settings.app_rules.len(),
                                lock_label: imported.lock.label(),
                                reason: Some(reason.clone()),
                                warning,
                            });
                            actions.push(ImportItemAction::Reject {
                                block_id: Some(current.id),
                                name: current.settings.name.clone(),
                                reason,
                            });
                        }
                    }
                }
                DuplicateStrategy::Rename => {
                    // Keep the existing block intact even in Replace mode when the user chooses Rename.
                    retained_existing_ids.insert(current.id);
                    let unique_name = make_unique_name(&settings.name, &used_names);
                    used_names.insert(normalized_name_key(&unique_name));
                    let new_id = allocate_fresh_id(imported.id, &mut reserved_ids, &mut next_id);
                    let (resolved_lock, warning) = resolve_lock_for_new(&imported.lock, ctx);
                    if let Some(ref w) = warning {
                        warnings.push(format!("{unique_name}: {w}"));
                    }
                    let original_name = settings.name.clone();
                    settings.name.clone_from(&unique_name);
                    let block = Block { id: new_id, settings, lock: resolved_lock };
                    rename_count += 1;
                    items.push(ImportItemSummary {
                        action: ImportActionKind::Rename,
                        block_id: Some(new_id),
                        existing_id: Some(current.id),
                        name: original_name,
                        target_name: Some(unique_name),
                        web_rule_count: block.settings.web_rules.len(),
                        app_rule_count: block.settings.app_rules.len(),
                        lock_label: ExportedLock::from(&block.lock).label(),
                        reason: Some("Imported as a new block to keep both.".to_owned()),
                        warning,
                    });
                    actions.push(ImportItemAction::Rename { block });
                }
            }
        } else {
            let new_id = allocate_fresh_id(imported.id, &mut reserved_ids, &mut next_id);
            let (resolved_lock, warning) = resolve_lock_for_new(&imported.lock, ctx);
            if let Some(ref w) = warning {
                warnings.push(format!("{}: {w}", settings.name));
            }
            used_names.insert(normalized_name_key(&settings.name));
            let block = Block { id: new_id, settings, lock: resolved_lock };
            create_count += 1;
            items.push(ImportItemSummary {
                action: ImportActionKind::Create,
                block_id: Some(new_id),
                existing_id: None,
                name: block.settings.name.clone(),
                target_name: None,
                web_rule_count: block.settings.web_rules.len(),
                app_rule_count: block.settings.app_rules.len(),
                lock_label: ExportedLock::from(&block.lock).label(),
                reason: None,
                warning,
            });
            actions.push(ImportItemAction::Create { block });
        }
    }

    if mode == ImportMode::Replace {
        let mut unmatched: Vec<&Block> = existing.iter().filter(|b| !retained_existing_ids.contains(&b.id)).collect();
        unmatched.sort_by(|a, b| a.settings.name.cmp(&b.settings.name).then_with(|| a.id.cmp(&b.id)));
        for current in unmatched {
            match check_change(current, None, ctx, &Proof::None) {
                Ok(()) => {
                    delete_count += 1;
                    items.push(ImportItemSummary {
                        action: ImportActionKind::Delete,
                        block_id: None,
                        existing_id: Some(current.id),
                        name: current.settings.name.clone(),
                        target_name: None,
                        web_rule_count: current.settings.web_rules.len(),
                        app_rule_count: current.settings.app_rules.len(),
                        lock_label: ExportedLock::from(&current.lock).label(),
                        reason: Some("Not present in import file; would be removed.".to_owned()),
                        warning: None,
                    });
                    actions.push(ImportItemAction::Delete { block_id: current.id });
                }
                Err(err) => {
                    let reason = err.to_string();
                    rejected_count += 1;
                    items.push(ImportItemSummary {
                        action: ImportActionKind::Reject,
                        block_id: None,
                        existing_id: Some(current.id),
                        name: current.settings.name.clone(),
                        target_name: None,
                        web_rule_count: current.settings.web_rules.len(),
                        app_rule_count: current.settings.app_rules.len(),
                        lock_label: ExportedLock::from(&current.lock).label(),
                        reason: Some(reason.clone()),
                        warning: None,
                    });
                    actions.push(ImportItemAction::Reject {
                        block_id: Some(current.id),
                        name: current.settings.name.clone(),
                        reason,
                    });
                }
            }
        }
    }

    let preview = ImportPreview {
        mode,
        duplicate_strategy,
        total_in_file: envelope.blocks.len(),
        create_count,
        update_count,
        rename_count,
        skip_count,
        delete_count,
        rejected_count,
        can_apply: rejected_count == 0,
        warnings,
        items,
    };

    ImportPlan { preview, actions }
}

fn resolve_lock_for_new(exported: &ExportedLock, ctx: &Context<'_>) -> (Lock, Option<String>) {
    match exported {
        ExportedLock::None => (Lock::None, None),
        ExportedLock::Until { end } if *end > ctx.now => (Lock::Until { end: *end }, None),
        ExportedLock::Until { .. } => (Lock::None, Some("Timer lock already expired; imported unlocked.".to_owned())),
        ExportedLock::RandomText { length } => (Lock::RandomText { length: *length }, None),
        ExportedLock::Restart => {
            (Lock::restart(ctx), Some("Restart lock bound to this device's current boot.".to_owned()))
        }
        ExportedLock::Password => (
            Lock::None,
            Some("Password lock secret was stripped during export; set a new password on this device.".to_owned()),
        ),
    }
}

fn resolve_lock_for_update(current: &Lock, exported: &ExportedLock, ctx: &Context<'_>) -> (Lock, Option<String>) {
    match exported {
        ExportedLock::None => (Lock::None, None),
        ExportedLock::Until { end } if !current.is_engaged(ctx) && *end <= ctx.now => {
            (Lock::None, Some("Timer lock already expired; imported unlocked.".to_owned()))
        }
        ExportedLock::Until { end } => (Lock::Until { end: *end }, None),
        ExportedLock::RandomText { length } => (Lock::RandomText { length: *length }, None),
        ExportedLock::Restart => match current {
            // Preserve existing restart binding only while engaged so expired restart locks rebind cleanly.
            Lock::Restart { .. } if current.is_engaged(ctx) => (current.clone(), None),
            _ => (Lock::restart(ctx), Some("Restart lock bound to this device's current boot.".to_owned())),
        },
        ExportedLock::Password => match current {
            // Password exports omit the hash; preserve any existing lock instead of treating redaction as unlock.
            Lock::Password { .. } => {
                (current.clone(), Some("Kept existing password lock (secret omitted from export).".to_owned()))
            }
            Lock::None => (
                Lock::None,
                Some("Password lock secret was stripped during export; set a new password on this device.".to_owned()),
            ),
            _ => (
                current.clone(),
                Some("Password lock secret was stripped during export; kept existing lock.".to_owned()),
            ),
        },
    }
}

fn allocate_fresh_id(
    preferred: BlockId,
    reserved_ids: &mut BTreeSet<BlockId>,
    next_id: &mut impl FnMut() -> BlockId,
) -> BlockId {
    if reserved_ids.insert(preferred) {
        return preferred;
    }
    loop {
        let candidate = next_id();
        if reserved_ids.insert(candidate) {
            return candidate;
        }
    }
}

fn normalized_name_key(name: &str) -> String {
    name.trim().to_ascii_lowercase()
}

fn make_unique_name(base: &str, used_lower: &BTreeSet<String>) -> String {
    let trimmed = base.trim();
    for attempt in 1usize.. {
        let suffix = if attempt == 1 { " (imported)".to_owned() } else { format!(" (imported {attempt})") };
        let max_base_chars = MAX_NAME_LEN.saturating_sub(suffix.chars().count());
        let clipped: String = trimmed.chars().take(max_base_chars).collect();
        let candidate = format!("{}{suffix}", clipped.trim_end());
        if !used_lower.contains(&normalized_name_key(&candidate)) {
            return candidate;
        }
    }
    unreachable!("infinite unique name loop")
}

fn json_type_name(value: &serde_json::Value) -> &'static str {
    match value {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "boolean",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

#[cfg(test)]
mod tests {
    use jiff::SignedDuration;
    use jiff::civil::date;
    use uuid::Uuid;

    use super::*;
    use crate::block::Mode;
    use crate::schedule::{Schedule, parse_slots};
    use crate::stats::{BreakConfig, DailyAllowance, RefillPeriod};

    const SALT: &[u8] = b"0123456789abcdef";

    fn now() -> Timestamp {
        Timestamp::from_second(1_800_000_000).unwrap()
    }

    fn ctx(boot_id: &'static str) -> Context<'static> {
        // Monday 12:00 local time.
        Context { now: now(), local: date(2026, 12, 14).at(12, 0, 0, 0), boot_id }
    }

    fn rich_blocks() -> Vec<Block> {
        let mut s1 = BlockSettings::new("Deep Work");
        s1.mode = Mode::Blocklist;
        s1.web_rules = vec![
            "reddit.com".parse().unwrap(),
            "*.x.com".parse().unwrap(),
            "youtube.com/shorts".parse().unwrap(),
            "keyword:casino".parse().unwrap(),
        ];
        s1.app_rules = vec!["steam".parse().unwrap(), "android:com.twitter.android".parse().unwrap()];
        s1.schedule = Schedule::Weekly(parse_slots("mon-fri 09:00-17:00").unwrap());
        s1.schedule_lock = true;
        s1.allowance = Some(DailyAllowance {
            daily_limit_secs: 1800,
            count_background: true,
            refill_period: RefillPeriod::RollingWindow { window_secs: 86_400 },
        });
        s1.breaks = Some(BreakConfig { work_secs: 1500, break_secs: 300 });
        let mut b1 = Block::new(Uuid::from_u128(1), s1);
        b1.lock = Lock::timer(now(), SignedDuration::from_hours(2)).unwrap();

        let mut s2 = BlockSettings::new("Focus Password");
        s2.web_rules = vec!["news.ycombinator.com".parse().unwrap()];
        let mut b2 = Block::new(Uuid::from_u128(2), s2);
        b2.lock = Lock::password("super-secret-pw", SALT).unwrap();

        let mut s3 = BlockSettings::new("Focus Restart");
        s3.web_rules = vec!["twitch.tv".parse().unwrap()];
        let mut b3 = Block::new(Uuid::from_u128(3), s3);
        b3.lock = Lock::Restart { boot_id: "desktop-boot-uuid-12345".to_owned() };

        let mut s4 = BlockSettings::new("Docs Only");
        s4.mode = Mode::Allowlist;
        s4.web_rules = vec!["docs.rs".parse().unwrap()];
        let mut b4 = Block::new(Uuid::from_u128(4), s4);
        b4.lock = Lock::random_text(16).unwrap();

        vec![b1, b2, b3, b4]
    }

    fn seq_ids() -> impl FnMut() -> BlockId {
        let mut next = 100u128;
        move || {
            next += 1;
            Uuid::from_u128(next)
        }
    }

    #[test]
    fn desktop_to_android_to_desktop_roundtrip_strips_secrets_and_boot_ids() {
        let original = rich_blocks();
        let desktop_env = export_blocks(&original, Some(now()), Some(ExportSource::Desktop));
        let desktop_json = serde_json::to_string_pretty(&desktop_env).unwrap();

        assert!(!desktop_json.contains("$argon2"), "password hash leaked into export");
        assert!(!desktop_json.contains("\"hash\""), "hash field leaked into export");
        assert!(!desktop_json.contains("super-secret-pw"), "plaintext password leaked into export");
        assert!(!desktop_json.contains("desktop-boot-uuid-12345"), "boot_id leaked into export");
        assert!(!desktop_json.contains("\"boot_id\""), "boot_id field leaked into export");

        // Import onto Android (fresh store, Android boot id).
        let parsed_on_android = parse_and_migrate_export(&desktop_json).unwrap();
        let android_plan = plan_import(
            &[],
            &parsed_on_android,
            ImportMode::Merge,
            DuplicateStrategy::Skip,
            &ctx("android-boot-7"),
            seq_ids(),
        );
        assert!(android_plan.preview.can_apply);
        assert_eq!(android_plan.preview.create_count, 4);
        assert!(android_plan.preview.warnings.iter().any(|w| w.contains("Password lock secret was stripped")));
        assert!(android_plan.preview.warnings.iter().any(|w| w.contains("Restart lock bound to this device")));

        let android_blocks: Vec<Block> = android_plan
            .actions
            .into_iter()
            .filter_map(|a| match a {
                ImportItemAction::Create { block } => Some(block),
                _ => None,
            })
            .collect();
        let restart = android_blocks.iter().find(|b| b.id == Uuid::from_u128(3)).unwrap();
        assert_eq!(restart.lock, Lock::Restart { boot_id: "android-boot-7".to_owned() });
        let pw = android_blocks.iter().find(|b| b.id == Uuid::from_u128(2)).unwrap();
        assert_eq!(pw.lock, Lock::None);

        // Export back from Android and re-import onto a clean desktop.
        let android_json =
            serde_json::to_string(&export_blocks(&android_blocks, Some(now()), Some(ExportSource::Android))).unwrap();
        assert!(!android_json.contains("android-boot-7"));
        let reparsed = parse_and_migrate_export(&android_json).unwrap();
        let desktop_back = plan_import(
            &[],
            &reparsed,
            ImportMode::Merge,
            DuplicateStrategy::Skip,
            &ctx("desktop-boot-new"),
            seq_ids(),
        );
        assert!(desktop_back.preview.can_apply);
        let final_blocks: Vec<Block> = desktop_back
            .actions
            .into_iter()
            .filter_map(|a| match a {
                ImportItemAction::Create { block } => Some(block),
                _ => None,
            })
            .collect();

        let deep_orig = original.iter().find(|b| b.id == Uuid::from_u128(1)).unwrap();
        let deep_final = final_blocks.iter().find(|b| b.id == Uuid::from_u128(1)).unwrap();
        assert_eq!(deep_final, deep_orig);

        let docs_orig = original.iter().find(|b| b.id == Uuid::from_u128(4)).unwrap();
        let docs_final = final_blocks.iter().find(|b| b.id == Uuid::from_u128(4)).unwrap();
        assert_eq!(docs_final, docs_orig);
    }

    #[test]
    fn incoming_raw_hash_and_boot_id_are_stripped_on_parse() {
        let raw = r#"{
            "format": "bastion.blocks",
            "version": 1,
            "blocks": [
                {
                    "id": "00000000-0000-0000-0000-000000000010",
                    "settings": { "name": "LegacyPW", "enabled": true, "web_rules": ["example.com"] },
                    "lock": { "kind": "password", "hash": "$argon2id$v=19$m=19456,t=2,p=1$abc$def" }
                },
                {
                    "id": "00000000-0000-0000-0000-000000000011",
                    "settings": { "name": "LegacyBoot", "enabled": true, "web_rules": ["example.org"] },
                    "lock": { "kind": "restart", "boot_id": "foreign-boot-id" }
                }
            ]
        }"#;
        let env = parse_and_migrate_export(raw).unwrap();
        let reencoded = serde_json::to_string(&env).unwrap();
        assert!(!reencoded.contains("$argon2id"));
        assert!(!reencoded.contains("foreign-boot-id"));
        assert_eq!(env.blocks[0].lock, ExportedLock::Password);
        assert_eq!(env.blocks[1].lock, ExportedLock::Restart);
    }

    #[test]
    fn invalid_json_and_envelope_errors_are_rejected() {
        assert!(matches!(parse_and_migrate_export("{not json"), Err(ExportError::InvalidJson { .. })));
        assert!(matches!(parse_and_migrate_export("[]"), Err(ExportError::InvalidFormat { .. })));
        assert!(matches!(
            parse_and_migrate_export(r#"{"format":"other.app","version":1,"blocks":[]}"#),
            Err(ExportError::InvalidFormat { found }) if found == "other.app"
        ));
        assert!(matches!(
            parse_and_migrate_export(r#"{"format":"bastion.blocks","blocks":[]}"#),
            Err(ExportError::MissingVersion)
        ));
        assert!(matches!(
            parse_and_migrate_export(r#"{"format":"bastion.blocks","version":2,"blocks":[]}"#),
            Err(ExportError::UnsupportedVersion { found: 2, supported: 1 })
        ));
        assert!(matches!(
            parse_and_migrate_export(r#"{"format":"bastion.blocks","version":0,"blocks":[]}"#),
            Err(ExportError::UnsupportedVersion { found: 0, supported: 1 })
        ));

        let dup_id = r#"{
            "format":"bastion.blocks","version":1,"blocks":[
                {"id":"00000000-0000-0000-0000-000000000001","settings":{"name":"A","enabled":true}},
                {"id":"00000000-0000-0000-0000-000000000001","settings":{"name":"B","enabled":true}}
            ]
        }"#;
        assert!(matches!(parse_and_migrate_export(dup_id), Err(ExportError::DuplicateBlockId { .. })));

        let bad_rule = r#"{
            "format":"bastion.blocks","version":1,"blocks":[
                {"id":"00000000-0000-0000-0000-000000000001","settings":{"name":"A","enabled":true,"web_rules":["not a host!"]}}
            ]
        }"#;
        assert!(matches!(parse_and_migrate_export(bad_rule), Err(ExportError::InvalidJson { .. })));

        let bad_rt = r#"{
            "format":"bastion.blocks","version":1,"blocks":[
                {"id":"00000000-0000-0000-0000-000000000001","settings":{"name":"A","enabled":true},"lock":{"kind":"random_text","length":2}}
            ]
        }"#;
        assert!(matches!(parse_and_migrate_export(bad_rt), Err(ExportError::InvalidBlock { index: 1, .. })));

        let bad_allowance = r#"{
            "format":"bastion.blocks","version":1,"blocks":[
                {"id":"00000000-0000-0000-0000-000000000001","settings":{"name":"A","mode":"allowlist","enabled":true,"allowance":{"daily_limit_secs":60}}}
            ]
        }"#;
        assert!(matches!(parse_and_migrate_export(bad_allowance), Err(ExportError::InvalidBlock { index: 1, .. })));
    }

    #[test]
    fn lock_protection_blocks_weakening_and_deletion_and_allows_strengthening() {
        let mut locked = Block::new(Uuid::from_u128(1), BlockSettings::new("Social"));
        locked.settings.web_rules = vec!["reddit.com".parse().unwrap(), "x.com".parse().unwrap()];
        locked.lock = Lock::timer(now(), SignedDuration::from_hours(2)).unwrap();

        // Removing a rule via Merge/Update is rejected.
        let mut weaker_rules = locked.clone();
        weaker_rules.settings.web_rules.pop();
        let env = export_blocks(&[weaker_rules], Some(now()), None);
        let plan =
            plan_import(&[locked.clone()], &env, ImportMode::Merge, DuplicateStrategy::Update, &ctx("b"), seq_ids());
        assert!(!plan.preview.can_apply);
        assert_eq!(plan.preview.rejected_count, 1);

        // Stripping lock to None is rejected.
        let mut unlocked = locked.clone();
        unlocked.lock = Lock::None;
        let env = export_blocks(&[unlocked], Some(now()), None);
        let plan =
            plan_import(&[locked.clone()], &env, ImportMode::Merge, DuplicateStrategy::Update, &ctx("b"), seq_ids());
        assert!(!plan.preview.can_apply);
        assert_eq!(plan.preview.rejected_count, 1);

        // Shortening timer lock is rejected.
        let mut shorter = locked.clone();
        shorter.lock = Lock::timer(now(), SignedDuration::from_mins(30)).unwrap();
        let env = export_blocks(&[shorter], Some(now()), None);
        let plan =
            plan_import(&[locked.clone()], &env, ImportMode::Merge, DuplicateStrategy::Update, &ctx("b"), seq_ids());
        assert!(!plan.preview.can_apply);

        // Disabling is rejected.
        let mut disabled = locked.clone();
        disabled.settings.enabled = false;
        let env = export_blocks(&[disabled], Some(now()), None);
        let plan =
            plan_import(&[locked.clone()], &env, ImportMode::Merge, DuplicateStrategy::Update, &ctx("b"), seq_ids());
        assert!(!plan.preview.can_apply);

        // Replace mode attempting to delete an unmatched locked block is rejected.
        let other = Block::new(Uuid::from_u128(99), BlockSettings::new("Other"));
        let env = export_blocks(&[other], Some(now()), None);
        let plan =
            plan_import(&[locked.clone()], &env, ImportMode::Replace, DuplicateStrategy::Skip, &ctx("b"), seq_ids());
        assert!(!plan.preview.can_apply);
        assert_eq!(plan.preview.rejected_count, 1);
        assert_eq!(plan.preview.create_count, 1);

        // Strengthening (adding a rule and extending the timer) is allowed.
        let mut stronger = locked.clone();
        stronger.settings.web_rules.push("tiktok.com".parse().unwrap());
        stronger.lock = Lock::timer(now(), SignedDuration::from_hours(4)).unwrap();
        let env = export_blocks(&[stronger.clone()], Some(now()), None);
        let plan = plan_import(&[locked], &env, ImportMode::Merge, DuplicateStrategy::Update, &ctx("b"), seq_ids());
        assert!(plan.preview.can_apply);
        assert_eq!(plan.preview.update_count, 1);
        assert_eq!(plan.actions, vec![ImportItemAction::Update { block: stronger }]);

        // Updating a password-locked block with its redacted export preserves the hash.
        let mut pw_block = Block::new(Uuid::from_u128(2), BlockSettings::new("Work"));
        pw_block.settings.web_rules = vec!["youtube.com".parse().unwrap()];
        pw_block.lock = Lock::password("secret", SALT).unwrap();
        let mut pw_strengthened = pw_block.clone();
        pw_strengthened.settings.web_rules.push("reddit.com".parse().unwrap());
        let env = export_blocks(&[pw_strengthened], Some(now()), None);
        let plan =
            plan_import(&[pw_block.clone()], &env, ImportMode::Merge, DuplicateStrategy::Update, &ctx("b"), seq_ids());
        assert!(plan.preview.can_apply);
        let ImportItemAction::Update { block: updated } = &plan.actions[0] else {
            panic!("expected update");
        };
        assert_eq!(updated.lock, pw_block.lock);
    }

    #[test]
    fn duplicate_handling_skip_update_and_rename_work_including_replace() {
        let existing = Block::new(Uuid::from_u128(1), BlockSettings::new("Social"));
        let mut incoming = Block::new(Uuid::from_u128(2), BlockSettings::new("social"));
        incoming.settings.web_rules = vec!["reddit.com".parse().unwrap()];
        let env = export_blocks(&[incoming], Some(now()), None);

        let skip = plan_import(
            std::slice::from_ref(&existing),
            &env,
            ImportMode::Merge,
            DuplicateStrategy::Skip,
            &ctx("b"),
            seq_ids(),
        );
        assert_eq!(skip.preview.skip_count, 1);
        assert!(skip.preview.can_apply);

        let update = plan_import(
            std::slice::from_ref(&existing),
            &env,
            ImportMode::Merge,
            DuplicateStrategy::Update,
            &ctx("b"),
            seq_ids(),
        );
        assert_eq!(update.preview.update_count, 1);
        let ImportItemAction::Update { block: u } = &update.actions[0] else {
            panic!("expected update");
        };
        assert_eq!(u.id, existing.id, "name-matched update preserves existing id");

        let rename =
            plan_import(&[existing], &env, ImportMode::Replace, DuplicateStrategy::Rename, &ctx("b"), seq_ids());
        assert!(rename.preview.can_apply);
        assert_eq!(rename.preview.rename_count, 1);
        assert_eq!(rename.preview.delete_count, 0, "rename retains existing block even in replace mode");
        let ImportItemAction::Rename { block: r } = &rename.actions[0] else {
            panic!("expected rename");
        };
        assert_eq!(r.settings.name, "social (imported)");
    }

    #[test]
    fn duplicate_names_inside_same_import_file_match_existing_consistently() {
        let existing = Block::new(Uuid::from_u128(1), BlockSettings::new("Social"));
        let mut inc1 = Block::new(Uuid::from_u128(2), BlockSettings::new("social"));
        inc1.settings.web_rules = vec!["reddit.com".parse().unwrap()];
        let mut inc2 = Block::new(Uuid::from_u128(3), BlockSettings::new("SOCIAL"));
        inc2.settings.web_rules = vec!["x.com".parse().unwrap()];
        let env = export_blocks(&[inc1, inc2], Some(now()), None);

        let skip = plan_import(
            std::slice::from_ref(&existing),
            &env,
            ImportMode::Merge,
            DuplicateStrategy::Skip,
            &ctx("b"),
            seq_ids(),
        );
        assert_eq!(skip.preview.skip_count, 2);
        assert_eq!(skip.preview.create_count, 0);

        let rename = plan_import(
            std::slice::from_ref(&existing),
            &env,
            ImportMode::Merge,
            DuplicateStrategy::Rename,
            &ctx("b"),
            seq_ids(),
        );
        assert_eq!(rename.preview.rename_count, 2);
        assert_eq!(rename.preview.create_count, 0);
        let names: Vec<&str> = rename
            .actions
            .iter()
            .filter_map(|a| match a {
                ImportItemAction::Rename { block } => Some(block.settings.name.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(names, vec!["SOCIAL (imported)", "social (imported 2)"]);

        let update = plan_import(
            std::slice::from_ref(&existing),
            &env,
            ImportMode::Merge,
            DuplicateStrategy::Update,
            &ctx("b"),
            seq_ids(),
        );
        assert_eq!(update.preview.update_count, 2);
        assert_eq!(update.preview.create_count, 0);
    }

    #[test]
    fn expired_restart_lock_rebinds_to_current_boot_on_update() {
        let mut existing = Block::new(Uuid::from_u128(1), BlockSettings::new("Work"));
        existing.lock = Lock::Restart { boot_id: "old-boot".to_owned() };
        let mut incoming = existing.clone();
        incoming.settings.web_rules = vec!["example.com".parse().unwrap()];
        let env = export_blocks(&[incoming], Some(now()), None);

        let plan = plan_import(
            std::slice::from_ref(&existing),
            &env,
            ImportMode::Merge,
            DuplicateStrategy::Update,
            &ctx("new-boot"),
            seq_ids(),
        );
        assert!(plan.preview.can_apply);
        assert!(plan.preview.warnings.iter().any(|w| w.contains("Restart lock bound to this device")));
        let ImportItemAction::Update { block: updated } = &plan.actions[0] else {
            panic!("expected update");
        };
        assert_eq!(updated.lock, Lock::Restart { boot_id: "new-boot".to_owned() });
    }

    #[test]
    fn expired_timer_and_active_schedule_lock_are_handled_correctly() {
        let mut sched_locked = Block::new(Uuid::from_u128(5), BlockSettings::new("Work Hours"));
        sched_locked.settings.schedule = Schedule::Weekly(parse_slots("mon 09:00-17:00").unwrap());
        sched_locked.settings.schedule_lock = true;

        let env = export_blocks(&[], Some(now()), None);
        let plan =
            plan_import(&[sched_locked], &env, ImportMode::Replace, DuplicateStrategy::Skip, &ctx("b"), seq_ids());
        assert!(!plan.preview.can_apply, "active schedule_lock prevents replace deletion");

        let mut expired = Block::new(Uuid::from_u128(6), BlockSettings::new("Expired"));
        expired.lock = Lock::Until { end: Timestamp::from_second(now().as_second() - 10).unwrap() };
        let env = export_blocks(&[expired], Some(now()), None);
        let plan = plan_import(&[], &env, ImportMode::Merge, DuplicateStrategy::Skip, &ctx("b"), seq_ids());
        assert!(plan.preview.can_apply);
        assert!(plan.preview.warnings.iter().any(|w| w.contains("already expired")));
        let ImportItemAction::Create { block } = &plan.actions[0] else {
            panic!("expected create");
        };
        assert_eq!(block.lock, Lock::None);
    }
}
