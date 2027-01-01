//! SQLite persistence for `bastiond`.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use anyhow::{Context as _, Result, bail};
use bastion_core::{Block, BlockId, DailyReport, FrozenSession, MAX_WEEKLY_SECS, UsageEntry, UsageKind};
use bastion_sync::PairedPeer;
use jiff::Timestamp;
use rusqlite::{Connection, OpenFlags, OptionalExtension as _, params};
use uuid::Uuid;

use crate::heartbeat::BrowserExtensionState;

const SCHEMA_VERSION: i32 = 7;
const SCHEMA_TABLES_SQL: &str = "
    CREATE TABLE IF NOT EXISTS blocks (
        id TEXT PRIMARY KEY,
        data TEXT NOT NULL,
        updated_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS clock_anchor (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        boot_id TEXT NOT NULL,
        wall_anchor_secs INTEGER NOT NULL,
        boottime_anchor_secs INTEGER NOT NULL,
        high_water_wall_secs INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS frozen_session (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        data TEXT NOT NULL,
        updated_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS usage_daily (
        date TEXT NOT NULL,
        kind TEXT NOT NULL,
        target TEXT NOT NULL,
        total_secs INTEGER NOT NULL,
        PRIMARY KEY (date, kind, target)
    );
    CREATE TABLE IF NOT EXISTS allowance_usage (
        block_id TEXT NOT NULL,
        date TEXT NOT NULL,
        used_secs INTEGER NOT NULL,
        PRIMARY KEY (block_id, date)
    );
    CREATE TABLE IF NOT EXISTS break_anchors (
        block_id TEXT PRIMARY KEY,
        anchor_secs INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS allowance_usage_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        block_id TEXT NOT NULL,
        recorded_at_secs INTEGER NOT NULL,
        duration_secs INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_allowance_usage_events_block_time
        ON allowance_usage_events (block_id, recorded_at_secs);
    CREATE TABLE IF NOT EXISTS allowance_sessions (
        block_id TEXT PRIMARY KEY,
        session_start_secs INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS browser_extension_state (
        uid INTEGER NOT NULL,
        browser TEXT NOT NULL,
        ever_connected INTEGER NOT NULL,
        install_deadline_at INTEGER,
        re_enable_deadline_at INTEGER,
        re_enable_exhausted INTEGER NOT NULL,
        last_active_web_block_at INTEGER,
        inactive_observed INTEGER NOT NULL,
        last_heartbeat_at INTEGER,
        profiles TEXT NOT NULL,
        PRIMARY KEY (uid, browser)
    );
    CREATE TABLE IF NOT EXISTS sync_config (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        device_id TEXT NOT NULL,
        device_name TEXT NOT NULL,
        enabled INTEGER NOT NULL,
        listen_addr TEXT NOT NULL,
        local_revision INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS sync_peers (
        peer_id TEXT PRIMARY KEY,
        peer_name TEXT NOT NULL,
        endpoint TEXT NOT NULL,
        psk_b64 TEXT NOT NULL,
        last_sas TEXT NOT NULL,
        last_known_remote_revision INTEGER NOT NULL,
        last_local_revision_sent INTEGER NOT NULL,
        last_synced_at INTEGER,
        created_at INTEGER NOT NULL
    );
";

/// Persisted opt-in LAN sync configuration and monotonic local revision counter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedSyncConfig {
    pub device_id: Uuid,
    pub device_name: String,
    pub enabled: bool,
    pub listen_addr: String,
    pub local_revision: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedClockAnchor {
    pub boot_id: String,
    pub wall_anchor_secs: i64,
    pub boottime_anchor_secs: i64,
    pub high_water_wall_secs: i64,
}

#[derive(Debug)]
pub struct Store {
    conn: Connection,
}

/// Atomic SQLite write batch for block imports.
#[derive(Debug, Default)]
pub struct BlockMutationBatch {
    pub upserts: Vec<Block>,
    pub deletes: Vec<BlockId>,
    pub break_anchor_upserts: Vec<(BlockId, Timestamp)>,
    pub break_anchor_deletes: Vec<BlockId>,
    pub allowance_session_upserts: Vec<(BlockId, Timestamp)>,
    pub allowance_session_deletes: Vec<BlockId>,
    pub allowance_usage_adds: Vec<(BlockId, String, u32)>,
    pub rolling_allowance_events: Vec<(BlockId, Timestamp, u32)>,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create database directory `{}`", parent.display()))?;
        }
        let conn =
            Connection::open(path).with_context(|| format!("failed to open SQLite database `{}`", path.display()))?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            ",
        )
        .context("failed to configure SQLite pragmas")?;

        let version = read_schema_version(&conn)?;
        match version {
            0..=6 => {
                conn.execute_batch(&format!(
                    "{SCHEMA_TABLES_SQL}
                    PRAGMA user_version = {SCHEMA_VERSION};"
                ))
                .with_context(|| format!("failed to initialise/migrate SQLite schema from v{version}"))?;
            }
            SCHEMA_VERSION => {
                conn.execute_batch(SCHEMA_TABLES_SQL).context("failed to verify SQLite schema")?;
            }
            other => {
                bail!("unsupported SQLite schema version {other} (supported version: {SCHEMA_VERSION})");
            }
        }
        Ok(Self { conn })
    }

    pub fn open_read_only(path: &Path) -> Result<Option<Self>> {
        if !path.exists() {
            return Ok(None);
        }
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .with_context(|| format!("failed to open SQLite database `{}` read-only", path.display()))?;
        let version = read_schema_version(&conn)?;
        match version {
            1..=6 | SCHEMA_VERSION => Ok(Some(Self { conn })),
            other => {
                bail!(
                    "unsupported SQLite schema version {other} (supported versions: 1, 2, 3, 4, 5, 6, {SCHEMA_VERSION})"
                )
            }
        }
    }

    fn schema_version(&self) -> Result<i32> {
        read_schema_version(&self.conn)
    }

    /// Loads persisted opt-in LAN sync configuration if initialized.
    pub fn load_sync_config(&self) -> Result<Option<PersistedSyncConfig>> {
        self.conn
            .query_row(
                "SELECT device_id, device_name, enabled, listen_addr, local_revision FROM sync_config WHERE id = 1",
                [],
                |row| {
                    let id_str: String = row.get(0)?;
                    let device_name: String = row.get(1)?;
                    let enabled: i64 = row.get(2)?;
                    let listen_addr: String = row.get(3)?;
                    let local_revision: i64 = row.get(4)?;
                    Ok((id_str, device_name, enabled, listen_addr, local_revision))
                },
            )
            .optional()
            .context("failed to read sync_config")?
            .map(|(id_str, device_name, enabled, listen_addr, local_revision)| {
                let device_id =
                    Uuid::parse_str(&id_str).with_context(|| format!("invalid device_id `{id_str}` in sync_config"))?;
                Ok(PersistedSyncConfig {
                    device_id,
                    device_name,
                    enabled: enabled != 0,
                    listen_addr,
                    local_revision: u64::try_from(local_revision.max(0)).unwrap_or(0),
                })
            })
            .transpose()
    }

    /// Saves the opt-in LAN sync configuration and monotonic local revision counter.
    pub fn save_sync_config(&self, config: &PersistedSyncConfig) -> Result<()> {
        let rev = i64::try_from(config.local_revision).unwrap_or(i64::MAX);
        self.conn
            .execute(
                "INSERT INTO sync_config (id, device_id, device_name, enabled, listen_addr, local_revision)
                 VALUES (1, ?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(id) DO UPDATE SET
                   device_id = excluded.device_id,
                   device_name = excluded.device_name,
                   enabled = excluded.enabled,
                   listen_addr = excluded.listen_addr,
                   local_revision = excluded.local_revision",
                params![
                    config.device_id.to_string(),
                    config.device_name,
                    i64::from(config.enabled),
                    config.listen_addr,
                    rev
                ],
            )
            .context("failed to save sync_config")?;
        Ok(())
    }

    /// Loads all paired LAN sync peers ordered by display name then ID.
    pub fn load_sync_peers(&self) -> Result<Vec<PairedPeer>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT peer_id, peer_name, endpoint, psk_b64, last_sas,
                        last_known_remote_revision, last_local_revision_sent, last_synced_at, created_at
                 FROM sync_peers
                 ORDER BY peer_name ASC, peer_id ASC",
            )
            .context("failed to prepare sync_peers query")?;
        let rows = stmt
            .query_map([], |row| {
                let id_str: String = row.get(0)?;
                let peer_name: String = row.get(1)?;
                let endpoint: String = row.get(2)?;
                let psk_b64: String = row.get(3)?;
                let last_sas: String = row.get(4)?;
                let last_remote: i64 = row.get(5)?;
                let last_local: i64 = row.get(6)?;
                let last_synced_at: Option<i64> = row.get(7)?;
                let created_at: i64 = row.get(8)?;
                Ok((
                    id_str,
                    peer_name,
                    endpoint,
                    psk_b64,
                    last_sas,
                    last_remote,
                    last_local,
                    last_synced_at,
                    created_at,
                ))
            })
            .context("failed to query sync_peers")?;
        let mut out = Vec::new();
        for row in rows {
            let (id_str, peer_name, endpoint, psk_b64, last_sas, last_remote, last_local, last_synced_at, created_at) =
                row.context("failed to decode sync_peers row")?;
            let peer_id =
                Uuid::parse_str(&id_str).with_context(|| format!("invalid peer_id `{id_str}` in sync_peers"))?;
            let last_synced_at = last_synced_at.and_then(|s| Timestamp::from_second(s).ok());
            let created_at = Timestamp::from_second(created_at).unwrap_or(Timestamp::UNIX_EPOCH);
            out.push(PairedPeer {
                peer_id,
                peer_name,
                endpoint,
                psk_b64,
                last_sas,
                last_known_remote_revision: u64::try_from(last_remote.max(0)).unwrap_or(0),
                last_local_revision_sent: u64::try_from(last_local.max(0)).unwrap_or(0),
                last_synced_at,
                created_at,
            });
        }
        Ok(out)
    }

    /// Inserts or updates a paired LAN sync peer.
    pub fn upsert_sync_peer(&self, peer: &PairedPeer) -> Result<()> {
        let last_remote = i64::try_from(peer.last_known_remote_revision).unwrap_or(i64::MAX);
        let last_local = i64::try_from(peer.last_local_revision_sent).unwrap_or(i64::MAX);
        let last_synced = peer.last_synced_at.map(Timestamp::as_second);
        self.conn
            .execute(
                "INSERT INTO sync_peers (
                    peer_id, peer_name, endpoint, psk_b64, last_sas,
                    last_known_remote_revision, last_local_revision_sent, last_synced_at, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(peer_id) DO UPDATE SET
                    peer_name = excluded.peer_name,
                    endpoint = excluded.endpoint,
                    psk_b64 = excluded.psk_b64,
                    last_sas = excluded.last_sas,
                    last_known_remote_revision = excluded.last_known_remote_revision,
                    last_local_revision_sent = excluded.last_local_revision_sent,
                    last_synced_at = excluded.last_synced_at",
                params![
                    peer.peer_id.to_string(),
                    peer.peer_name,
                    peer.endpoint,
                    peer.psk_b64,
                    peer.last_sas,
                    last_remote,
                    last_local,
                    last_synced,
                    peer.created_at.as_second()
                ],
            )
            .context("failed to upsert sync_peer")?;
        Ok(())
    }

    /// Deletes a paired LAN sync peer by ID.
    pub fn delete_sync_peer(&self, peer_id: Uuid) -> Result<bool> {
        let changed = self
            .conn
            .execute("DELETE FROM sync_peers WHERE peer_id = ?1", params![peer_id.to_string()])
            .context("failed to delete sync_peer")?;
        Ok(changed > 0)
    }

    /// Loads all persisted browser extension episodes ordered by `(uid, browser)`.
    pub fn load_browser_extension_states(&self) -> Result<Vec<BrowserExtensionState>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT uid, browser, ever_connected, install_deadline_at, re_enable_deadline_at,
                        re_enable_exhausted, last_active_web_block_at, inactive_observed, last_heartbeat_at, profiles
                 FROM browser_extension_state ORDER BY uid, browser",
            )
            .context("failed to prepare browser extension state query")?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, Option<i64>>(3)?,
                    row.get::<_, Option<i64>>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, Option<i64>>(6)?,
                    row.get::<_, i64>(7)?,
                    row.get::<_, Option<i64>>(8)?,
                    row.get::<_, String>(9)?,
                ))
            })
            .context("failed to query browser extension state")?;
        let mut states = Vec::new();
        for row in rows {
            let (
                uid,
                browser,
                ever_connected,
                install_deadline_at,
                re_enable_deadline_at,
                re_enable_exhausted,
                last_active_web_block_at,
                inactive_observed,
                last_heartbeat_at,
                profiles_json,
            ) = row.context("failed to read browser extension state row")?;
            let browser = browser
                .parse::<bastion_platform::BrowserKind>()
                .with_context(|| format!("invalid persisted browser kind `{browser}`"))?;
            let profiles = serde_json::from_str(&profiles_json)
                .with_context(|| format!("invalid persisted browser profiles JSON for uid {uid}"))?;
            states.push(BrowserExtensionState {
                uid: u32::try_from(uid).context("persisted browser extension uid out of range")?,
                browser,
                ever_connected: ever_connected != 0,
                install_deadline_at,
                re_enable_deadline_at,
                re_enable_exhausted: re_enable_exhausted != 0,
                last_active_web_block_at,
                inactive_observed: inactive_observed != 0,
                last_heartbeat_at,
                profiles,
            });
        }
        Ok(states)
    }

    /// Upserts persisted browser extension episodes keyed by `(uid, browser)`.
    pub fn save_browser_extension_states(&self, states: &[BrowserExtensionState]) -> Result<()> {
        let mut stmt = self
            .conn
            .prepare(
                "INSERT INTO browser_extension_state (
                     uid, browser, ever_connected, install_deadline_at, re_enable_deadline_at,
                     re_enable_exhausted, last_active_web_block_at, inactive_observed, last_heartbeat_at, profiles
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT(uid, browser) DO UPDATE SET
                     ever_connected = excluded.ever_connected,
                     install_deadline_at = excluded.install_deadline_at,
                     re_enable_deadline_at = excluded.re_enable_deadline_at,
                     re_enable_exhausted = excluded.re_enable_exhausted,
                     last_active_web_block_at = excluded.last_active_web_block_at,
                     inactive_observed = excluded.inactive_observed,
                     last_heartbeat_at = excluded.last_heartbeat_at,
                     profiles = excluded.profiles",
            )
            .context("failed to prepare browser extension state upsert")?;
        for state in states {
            let profiles = serde_json::to_string(&state.profiles).context("failed to serialize browser profiles")?;
            stmt.execute(params![
                i64::from(state.uid),
                state.browser.to_string(),
                i64::from(state.ever_connected),
                state.install_deadline_at,
                state.re_enable_deadline_at,
                i64::from(state.re_enable_exhausted),
                state.last_active_web_block_at,
                i64::from(state.inactive_observed),
                state.last_heartbeat_at,
                profiles,
            ])
            .with_context(|| format!("failed to persist browser extension state for uid {}", state.uid))?;
        }
        Ok(())
    }

    pub fn load_clock_anchor(&self) -> Result<Option<PersistedClockAnchor>> {
        if self.schema_version()? < 2 {
            return Ok(None);
        }
        self.conn
            .query_row(
                "SELECT boot_id, wall_anchor_secs, boottime_anchor_secs, high_water_wall_secs
                 FROM clock_anchor
                 WHERE id = 1",
                [],
                |row| {
                    Ok(PersistedClockAnchor {
                        boot_id: row.get(0)?,
                        wall_anchor_secs: row.get(1)?,
                        boottime_anchor_secs: row.get(2)?,
                        high_water_wall_secs: row.get(3)?,
                    })
                },
            )
            .optional()
            .context("failed to load clock anchor")
    }

    pub fn save_clock_anchor(&self, anchor: &PersistedClockAnchor) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO clock_anchor (
                     id, boot_id, wall_anchor_secs, boottime_anchor_secs, high_water_wall_secs
                 ) VALUES (1, ?1, ?2, ?3, ?4)
                 ON CONFLICT(id) DO UPDATE SET
                     boot_id = excluded.boot_id,
                     wall_anchor_secs = excluded.wall_anchor_secs,
                     boottime_anchor_secs = excluded.boottime_anchor_secs,
                     high_water_wall_secs = excluded.high_water_wall_secs",
                params![
                    anchor.boot_id,
                    anchor.wall_anchor_secs,
                    anchor.boottime_anchor_secs,
                    anchor.high_water_wall_secs,
                ],
            )
            .context("failed to persist clock anchor")?;
        Ok(())
    }

    pub fn load_frozen_session(&self) -> Result<Option<FrozenSession>> {
        if self.schema_version()? < 3 {
            return Ok(None);
        }
        let json = self
            .conn
            .query_row("SELECT data FROM frozen_session WHERE id = 1", [], |row| row.get::<_, String>(0))
            .optional()
            .context("failed to load frozen session")?;
        match json {
            Some(raw) => {
                let session: FrozenSession =
                    serde_json::from_str(&raw).context("failed to deserialise stored frozen session")?;
                session.validate().context("stored frozen session failed validation")?;
                Ok(Some(session))
            }
            None => Ok(None),
        }
    }

    pub fn save_frozen_session(&self, session: &FrozenSession) -> Result<()> {
        let data = serde_json::to_string(session).context("failed to serialise frozen session")?;
        let updated_at = Timestamp::now().as_second();
        self.conn
            .execute(
                "INSERT INTO frozen_session (id, data, updated_at)
                 VALUES (1, ?1, ?2)
                 ON CONFLICT(id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at",
                params![data, updated_at],
            )
            .context("failed to persist frozen session")?;
        Ok(())
    }

    pub fn clear_frozen_session(&self) -> Result<()> {
        self.conn.execute("DELETE FROM frozen_session WHERE id = 1", []).context("failed to clear frozen session")?;
        Ok(())
    }

    pub fn load_all(&self) -> Result<Vec<Block>> {
        let mut stmt =
            self.conn.prepare("SELECT data FROM blocks ORDER BY id").context("failed to prepare block load query")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0)).context("failed to query blocks")?;
        let mut blocks = Vec::new();
        for row in rows {
            let json = row.context("failed to read block row")?;
            let block: Block = serde_json::from_str(&json).context("failed to deserialise stored block")?;
            block.validate().context("stored block failed validation")?;
            blocks.push(block);
        }
        Ok(blocks)
    }

    pub fn upsert(&self, block: &Block) -> Result<()> {
        let id = block.id.to_string();
        let data = serde_json::to_string(block).context("failed to serialise block")?;
        let updated_at = Timestamp::now().as_second();
        self.conn
            .execute(
                "INSERT INTO blocks (id, data, updated_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at",
                params![id, data, updated_at],
            )
            .context("failed to persist block")?;
        Ok(())
    }

    pub fn delete(&self, id: BlockId) -> Result<bool> {
        let changed = self
            .conn
            .execute("DELETE FROM blocks WHERE id = ?1", params![id.to_string()])
            .context("failed to delete block")?;
        Ok(changed > 0)
    }

    /// Atomically applies block upserts, deletions, anchors, sessions, and allowance carryovers in one transaction.
    pub fn apply_block_mutations(&self, batch: &BlockMutationBatch) -> Result<()> {
        let tx = self.conn.unchecked_transaction().context("failed to begin import transaction")?;
        let updated_at = Timestamp::now().as_second();
        for block in &batch.upserts {
            let id = block.id.to_string();
            let data = serde_json::to_string(block).context("failed to serialise imported block")?;
            tx.execute(
                "INSERT INTO blocks (id, data, updated_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at",
                params![id, data, updated_at],
            )
            .context("failed to persist imported block")?;
        }
        for id in &batch.deletes {
            let id_str = id.to_string();
            tx.execute("DELETE FROM blocks WHERE id = ?1", params![id_str]).context("failed to delete block")?;
            tx.execute("DELETE FROM break_anchors WHERE block_id = ?1", params![id_str])
                .context("failed to delete break anchor")?;
            tx.execute("DELETE FROM allowance_sessions WHERE block_id = ?1", params![id_str])
                .context("failed to delete allowance session")?;
            tx.execute("DELETE FROM allowance_usage_events WHERE block_id = ?1", params![id_str])
                .context("failed to delete rolling allowance usage events")?;
        }
        for &(block_id, anchor) in &batch.break_anchor_upserts {
            tx.execute(
                "INSERT INTO break_anchors (block_id, anchor_secs)
                 VALUES (?1, ?2)
                 ON CONFLICT(block_id) DO UPDATE SET anchor_secs = excluded.anchor_secs",
                params![block_id.to_string(), anchor.as_second()],
            )
            .context("failed to persist break anchor")?;
        }
        for id in &batch.break_anchor_deletes {
            tx.execute("DELETE FROM break_anchors WHERE block_id = ?1", params![id.to_string()])
                .context("failed to delete break anchor")?;
        }
        for &(block_id, started_at) in &batch.allowance_session_upserts {
            tx.execute(
                "INSERT INTO allowance_sessions (block_id, session_start_secs)
                 VALUES (?1, ?2)
                 ON CONFLICT(block_id) DO UPDATE SET session_start_secs = excluded.session_start_secs",
                params![block_id.to_string(), started_at.as_second()],
            )
            .context("failed to persist allowance session")?;
        }
        for id in &batch.allowance_session_deletes {
            tx.execute("DELETE FROM allowance_sessions WHERE block_id = ?1", params![id.to_string()])
                .context("failed to delete allowance session")?;
        }
        for (block_id, period_key, secs) in &batch.allowance_usage_adds {
            tx.execute(
                "INSERT INTO allowance_usage (block_id, date, used_secs)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(block_id, date) DO UPDATE SET used_secs = used_secs + excluded.used_secs",
                params![block_id.to_string(), period_key, i64::from(*secs)],
            )
            .context("failed to carry over allowance usage")?;
        }
        for &(block_id, recorded_at, duration_secs) in &batch.rolling_allowance_events {
            let id_str = block_id.to_string();
            let now_secs = recorded_at.as_second();
            let prune_before = now_secs.saturating_sub(i64::from(MAX_WEEKLY_SECS));
            tx.execute(
                "INSERT INTO allowance_usage_events (block_id, recorded_at_secs, duration_secs)
                 VALUES (?1, ?2, ?3)",
                params![id_str, now_secs, i64::from(duration_secs)],
            )
            .context("failed to carry over rolling allowance event")?;
            tx.execute(
                "DELETE FROM allowance_usage_events WHERE block_id = ?1 AND recorded_at_secs <= ?2",
                params![id_str, prune_before],
            )
            .context("failed to prune expired rolling allowance usage events")?;
        }
        tx.commit().context("failed to commit import transaction")?;
        Ok(())
    }

    pub fn add_usage(&self, date: &str, kind: UsageKind, target: &str, secs: u32) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO usage_daily (date, kind, target, total_secs)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(date, kind, target) DO UPDATE SET total_secs = total_secs + excluded.total_secs",
                params![date, kind.to_string(), target, i64::from(secs)],
            )
            .context("failed to persist daily usage")?;
        Ok(())
    }

    pub fn load_daily_report(&self, date: &str) -> Result<DailyReport> {
        if self.schema_version()? < 4 {
            return Ok(empty_daily_report(date));
        }
        let mut stmt = self
            .conn
            .prepare(
                "SELECT kind, target, total_secs
                 FROM usage_daily
                 WHERE date = ?1
                 ORDER BY total_secs DESC, target ASC",
            )
            .context("failed to prepare daily report query")?;
        let rows = stmt
            .query_map(params![date], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, i64>(2)?))
            })
            .context("failed to query daily report")?;

        let mut report = empty_daily_report(date);
        for row in rows {
            let (kind_raw, target, secs_raw) = row.context("failed to read daily usage row")?;
            let kind: UsageKind = kind_raw.parse().context("invalid usage kind stored in SQLite")?;
            let total_secs = secs_raw.max(0).cast_unsigned();
            push_usage_entry(&mut report, UsageEntry { kind, target, total_secs });
        }
        Ok(report)
    }

    pub fn load_usage_range(&self, start_date: &str, end_date: &str) -> Result<Vec<DailyReport>> {
        if start_date > end_date {
            bail!("start_date `{start_date}` must be <= end_date `{end_date}`");
        }
        if self.schema_version()? < 4 {
            return Ok(Vec::new());
        }
        let mut stmt = self
            .conn
            .prepare(
                "SELECT date, kind, target, total_secs
                 FROM usage_daily
                 WHERE date >= ?1 AND date <= ?2
                 ORDER BY date ASC, total_secs DESC, target ASC",
            )
            .context("failed to prepare usage range query")?;
        let rows = stmt
            .query_map(params![start_date, end_date], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            })
            .context("failed to query usage range")?;

        let mut by_date: BTreeMap<String, DailyReport> = BTreeMap::new();
        for row in rows {
            let (date, kind_raw, target, secs_raw) = row.context("failed to read usage range row")?;
            let kind: UsageKind = kind_raw.parse().context("invalid usage kind stored in SQLite")?;
            let total_secs = secs_raw.max(0).cast_unsigned();
            let report = by_date.entry(date.clone()).or_insert_with(|| empty_daily_report(&date));
            push_usage_entry(report, UsageEntry { kind, target, total_secs });
        }
        Ok(by_date.into_values().collect())
    }

    pub fn load_allowance_usage(&self, date: &str) -> Result<HashMap<BlockId, u32>> {
        if self.schema_version()? < 4 {
            return Ok(HashMap::new());
        }
        let mut stmt = self
            .conn
            .prepare("SELECT block_id, used_secs FROM allowance_usage WHERE date = ?1")
            .context("failed to prepare allowance usage query")?;
        let rows = stmt
            .query_map(params![date], |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)))
            .context("failed to query allowance usage")?;

        let mut out = HashMap::new();
        for row in rows {
            let (id_raw, used_raw) = row.context("failed to read allowance usage row")?;
            let block_id: BlockId = id_raw.parse().context("invalid block_id in allowance_usage")?;
            let used_secs = u32::try_from(used_raw.max(0)).unwrap_or(u32::MAX);
            out.insert(block_id, used_secs);
        }
        Ok(out)
    }

    pub fn add_allowance_usage(&self, block_id: BlockId, date: &str, secs: u32) -> Result<u32> {
        let used_raw: i64 = self
            .conn
            .query_row(
                "INSERT INTO allowance_usage (block_id, date, used_secs)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(block_id, date) DO UPDATE SET used_secs = used_secs + excluded.used_secs
                 RETURNING used_secs",
                params![block_id.to_string(), date, i64::from(secs)],
                |row| row.get(0),
            )
            .context("failed to persist allowance usage")?;
        Ok(u32::try_from(used_raw.max(0)).unwrap_or(u32::MAX))
    }

    pub fn load_allowance_usage_for_block(&self, block_id: BlockId, period_key: &str) -> Result<u32> {
        if self.schema_version()? < 4 {
            return Ok(0);
        }
        let used_raw: Option<i64> = self
            .conn
            .query_row(
                "SELECT used_secs FROM allowance_usage WHERE block_id = ?1 AND date = ?2",
                params![block_id.to_string(), period_key],
                |row| row.get(0),
            )
            .optional()
            .context("failed to query allowance usage for block")?;
        Ok(used_raw.map_or(0, |v| u32::try_from(v.max(0)).unwrap_or(u32::MAX)))
    }

    pub fn record_rolling_allowance_usage(
        &self,
        block_id: BlockId,
        recorded_at: Timestamp,
        duration_secs: u32,
        window_secs: u32,
    ) -> Result<u32> {
        let id_str = block_id.to_string();
        let now_secs = recorded_at.as_second();
        let prune_before = now_secs.saturating_sub(i64::from(MAX_WEEKLY_SECS));
        let window_start = now_secs.saturating_sub(i64::from(window_secs));

        self.conn
            .execute(
                "INSERT INTO allowance_usage_events (block_id, recorded_at_secs, duration_secs)
                 VALUES (?1, ?2, ?3)",
                params![id_str, now_secs, i64::from(duration_secs)],
            )
            .context("failed to insert rolling allowance usage event")?;
        self.conn
            .execute(
                "DELETE FROM allowance_usage_events WHERE block_id = ?1 AND recorded_at_secs <= ?2",
                params![id_str, prune_before],
            )
            .context("failed to prune expired rolling allowance usage events")?;
        let sum_raw: i64 = self
            .conn
            .query_row(
                "SELECT COALESCE(SUM(duration_secs), 0)
                 FROM allowance_usage_events
                 WHERE block_id = ?1 AND recorded_at_secs > ?2",
                params![id_str, window_start],
                |row| row.get(0),
            )
            .context("failed to sum rolling allowance usage events")?;
        Ok(u32::try_from(sum_raw.max(0)).unwrap_or(u32::MAX))
    }

    pub fn load_rolling_allowance_usage(&self, block_id: BlockId, now: Timestamp, window_secs: u32) -> Result<u32> {
        if self.schema_version()? < 5 {
            return Ok(0);
        }
        let window_start = now.as_second().saturating_sub(i64::from(window_secs));
        let sum_raw: i64 = self
            .conn
            .query_row(
                "SELECT COALESCE(SUM(duration_secs), 0)
                 FROM allowance_usage_events
                 WHERE block_id = ?1 AND recorded_at_secs > ?2",
                params![block_id.to_string(), window_start],
                |row| row.get(0),
            )
            .context("failed to load rolling allowance usage")?;
        Ok(u32::try_from(sum_raw.max(0)).unwrap_or(u32::MAX))
    }

    pub fn next_rolling_allowance_expiry(
        &self,
        block_id: BlockId,
        now: Timestamp,
        window_secs: u32,
    ) -> Result<Option<Timestamp>> {
        if self.schema_version()? < 5 {
            return Ok(None);
        }
        let now_secs = now.as_second();
        let window_start = now_secs.saturating_sub(i64::from(window_secs));
        let oldest: Option<i64> = self
            .conn
            .query_row(
                "SELECT MIN(recorded_at_secs)
                 FROM allowance_usage_events
                 WHERE block_id = ?1 AND recorded_at_secs > ?2 AND recorded_at_secs <= ?3",
                params![block_id.to_string(), window_start, now_secs],
                |row| row.get(0),
            )
            .optional()
            .context("failed to query oldest rolling allowance event")?
            .flatten();
        match oldest {
            Some(ts) => {
                let expiry_secs = ts.saturating_add(i64::from(window_secs));
                let expiry =
                    Timestamp::from_second(expiry_secs).context("invalid rolling allowance expiry timestamp")?;
                Ok(Some(expiry))
            }
            None => Ok(None),
        }
    }

    pub fn load_allowance_sessions(&self) -> Result<HashMap<BlockId, Timestamp>> {
        if self.schema_version()? < 5 {
            return Ok(HashMap::new());
        }
        let mut stmt = self
            .conn
            .prepare("SELECT block_id, session_start_secs FROM allowance_sessions")
            .context("failed to prepare allowance sessions query")?;
        let rows = stmt
            .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)))
            .context("failed to query allowance sessions")?;

        let mut out = HashMap::new();
        for row in rows {
            let (id_raw, secs_raw) = row.context("failed to read allowance session row")?;
            let block_id: BlockId = id_raw.parse().context("invalid block_id in allowance_sessions")?;
            let started_at =
                Timestamp::from_second(secs_raw).context("invalid session_start_secs in allowance_sessions")?;
            out.insert(block_id, started_at);
        }
        Ok(out)
    }

    pub fn save_allowance_session(&self, block_id: BlockId, started_at: Timestamp) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO allowance_sessions (block_id, session_start_secs)
                 VALUES (?1, ?2)
                 ON CONFLICT(block_id) DO UPDATE SET session_start_secs = excluded.session_start_secs",
                params![block_id.to_string(), started_at.as_second()],
            )
            .context("failed to persist allowance session")?;
        Ok(())
    }

    pub fn delete_allowance_session(&self, block_id: BlockId) -> Result<()> {
        self.conn
            .execute("DELETE FROM allowance_sessions WHERE block_id = ?1", params![block_id.to_string()])
            .context("failed to delete allowance session")?;
        Ok(())
    }

    pub fn delete_rolling_allowance_events(&self, block_id: BlockId) -> Result<()> {
        self.conn
            .execute("DELETE FROM allowance_usage_events WHERE block_id = ?1", params![block_id.to_string()])
            .context("failed to delete rolling allowance usage events")?;
        Ok(())
    }

    pub fn load_break_anchors(&self) -> Result<HashMap<BlockId, Timestamp>> {
        if self.schema_version()? < 4 {
            return Ok(HashMap::new());
        }
        let mut stmt = self
            .conn
            .prepare("SELECT block_id, anchor_secs FROM break_anchors")
            .context("failed to prepare break anchors query")?;
        let rows = stmt
            .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)))
            .context("failed to query break anchors")?;

        let mut out = HashMap::new();
        for row in rows {
            let (id_raw, secs_raw) = row.context("failed to read break anchor row")?;
            let block_id: BlockId = id_raw.parse().context("invalid block_id in break_anchors")?;
            let anchor = Timestamp::from_second(secs_raw).context("invalid anchor_secs in break_anchors")?;
            out.insert(block_id, anchor);
        }
        Ok(out)
    }

    pub fn save_break_anchor(&self, block_id: BlockId, anchor: Timestamp) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO break_anchors (block_id, anchor_secs)
                 VALUES (?1, ?2)
                 ON CONFLICT(block_id) DO UPDATE SET anchor_secs = excluded.anchor_secs",
                params![block_id.to_string(), anchor.as_second()],
            )
            .context("failed to persist break anchor")?;
        Ok(())
    }

    pub fn delete_break_anchor(&self, block_id: BlockId) -> Result<()> {
        self.conn
            .execute("DELETE FROM break_anchors WHERE block_id = ?1", params![block_id.to_string()])
            .context("failed to delete break anchor")?;
        Ok(())
    }
}

fn read_schema_version(conn: &Connection) -> Result<i32> {
    conn.pragma_query_value(None, "user_version", |row| row.get(0)).context("failed to read SQLite schema version")
}

fn empty_daily_report(date: &str) -> DailyReport {
    DailyReport { date: date.to_owned(), total_site_secs: 0, total_app_secs: 0, sites: Vec::new(), apps: Vec::new() }
}

fn push_usage_entry(report: &mut DailyReport, entry: UsageEntry) {
    match entry.kind {
        UsageKind::Site => {
            report.total_site_secs = report.total_site_secs.saturating_add(entry.total_secs);
            report.sites.push(entry);
        }
        UsageKind::App => {
            report.total_app_secs = report.total_app_secs.saturating_add(entry.total_secs);
            report.apps.push(entry);
        }
    }
}

#[cfg(test)]
mod tests {
    use bastion_core::{BlockSettings, FrozenMode};
    use tempfile::TempDir;
    use uuid::Uuid;

    use super::*;

    fn sample_block(id_num: u128, name: &str) -> Block {
        let mut settings = BlockSettings::new(name);
        settings.web_rules = vec!["reddit.com".parse().expect("valid rule")];
        Block::new(Uuid::from_u128(id_num), settings)
    }

    #[test]
    fn sets_and_checks_schema_version() {
        let tmp = TempDir::new().unwrap();
        let db = tmp.path().join("state.db");

        let store = Store::open(&db).unwrap();
        let version: i32 = store.conn.pragma_query_value(None, "user_version", |row| row.get(0)).unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        drop(store);

        // Re-opening at the current schema version succeeds.
        assert!(Store::open(&db).is_ok());

        // An unsupported future schema version fails with a clear error.
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch("PRAGMA user_version = 99;").unwrap();
        drop(conn);
        let err = Store::open(&db).unwrap_err();
        assert!(err.to_string().contains("unsupported SQLite schema version 99"));
    }

    #[test]
    fn browser_extension_state_round_trip_preserves_profiles_and_deadlines() {
        let tmp = TempDir::new().unwrap();
        let store = Store::open(&tmp.path().join("state.db")).unwrap();
        assert_eq!(store.load_browser_extension_states().unwrap(), Vec::new());

        let mut profiles = BTreeMap::new();
        profiles.insert("Default".to_owned(), 1_800_000_010);
        profiles.insert("Profile 1".to_owned(), 1_800_000_005);
        let first = BrowserExtensionState {
            uid: 1000,
            browser: bastion_platform::BrowserKind::Chrome,
            ever_connected: true,
            install_deadline_at: None,
            re_enable_deadline_at: Some(1_800_000_076),
            re_enable_exhausted: false,
            last_active_web_block_at: Some(1_800_000_020),
            inactive_observed: false,
            last_heartbeat_at: Some(1_800_000_010),
            profiles,
        };
        let second = BrowserExtensionState {
            uid: 2000,
            browser: bastion_platform::BrowserKind::Firefox,
            ever_connected: false,
            install_deadline_at: Some(1_800_000_315),
            re_enable_deadline_at: None,
            re_enable_exhausted: true,
            last_active_web_block_at: Some(1_800_000_015),
            inactive_observed: true,
            last_heartbeat_at: None,
            profiles: BTreeMap::new(),
        };
        store.save_browser_extension_states(&[first.clone(), second.clone()]).unwrap();

        // Upserts replace an existing row for the same (uid, browser).
        let mut updated = first.clone();
        updated.re_enable_exhausted = true;
        store.save_browser_extension_states(&[updated.clone()]).unwrap();
        assert_eq!(store.load_browser_extension_states().unwrap(), vec![updated, second]);
    }

    #[test]
    fn migrates_v5_to_v6_adding_browser_extension_state_table() {
        let tmp = TempDir::new().unwrap();
        let db = tmp.path().join("v5.db");
        let block = sample_block(55, "focus");
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch(
            "
            CREATE TABLE blocks (
                id TEXT PRIMARY KEY,
                data TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );
            PRAGMA user_version = 5;
            ",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO blocks (id, data, updated_at) VALUES (?1, ?2, ?3)",
            params![block.id.to_string(), serde_json::to_string(&block).unwrap(), 1_700_000_000i64],
        )
        .unwrap();
        drop(conn);

        let store = Store::open(&db).unwrap();
        let version: i32 = store.conn.pragma_query_value(None, "user_version", |row| row.get(0)).unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        assert_eq!(store.load_all().unwrap(), vec![block]);
        assert_eq!(store.load_browser_extension_states().unwrap(), Vec::new());
    }

    #[test]
    fn migrates_v1_to_v2_preserving_blocks() {
        let tmp = TempDir::new().unwrap();
        let db = tmp.path().join("v1.db");

        let block = sample_block(42, "focus");
        let block_json = serde_json::to_string(&block).unwrap();
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch(
            "
            CREATE TABLE blocks (
                id TEXT PRIMARY KEY,
                data TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );
            PRAGMA user_version = 1;
            ",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO blocks (id, data, updated_at) VALUES (?1, ?2, ?3)",
            params![block.id.to_string(), block_json, 1_700_000_000i64],
        )
        .unwrap();
        drop(conn);

        let store = Store::open(&db).unwrap();
        let version: i32 = store.conn.pragma_query_value(None, "user_version", |row| row.get(0)).unwrap();
        assert_eq!(version, SCHEMA_VERSION);

        let blocks = store.load_all().unwrap();
        assert_eq!(blocks, vec![block]);
        assert_eq!(store.load_clock_anchor().unwrap(), None);
        assert_eq!(store.load_frozen_session().unwrap(), None);
    }

    #[test]
    fn migrates_v2_to_v3_preserving_blocks_and_clock_anchor() {
        let tmp = TempDir::new().unwrap();
        let db = tmp.path().join("v2.db");

        let block = sample_block(99, "deep-work");
        let block_json = serde_json::to_string(&block).unwrap();
        let anchor = PersistedClockAnchor {
            boot_id: "boot-v2".to_owned(),
            wall_anchor_secs: 1_800_000_000,
            boottime_anchor_secs: 42,
            high_water_wall_secs: 1_800_000_123,
        };
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch(
            "
            CREATE TABLE blocks (
                id TEXT PRIMARY KEY,
                data TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE clock_anchor (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                boot_id TEXT NOT NULL,
                wall_anchor_secs INTEGER NOT NULL,
                boottime_anchor_secs INTEGER NOT NULL,
                high_water_wall_secs INTEGER NOT NULL
            );
            PRAGMA user_version = 2;
            ",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO blocks (id, data, updated_at) VALUES (?1, ?2, ?3)",
            params![block.id.to_string(), block_json, 1_700_000_000i64],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO clock_anchor (id, boot_id, wall_anchor_secs, boottime_anchor_secs, high_water_wall_secs)
             VALUES (1, ?1, ?2, ?3, ?4)",
            params![anchor.boot_id, anchor.wall_anchor_secs, anchor.boottime_anchor_secs, anchor.high_water_wall_secs,],
        )
        .unwrap();
        drop(conn);

        let store = Store::open(&db).unwrap();
        let version: i32 = store.conn.pragma_query_value(None, "user_version", |row| row.get(0)).unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        assert_eq!(store.load_all().unwrap(), vec![block]);
        assert_eq!(store.load_clock_anchor().unwrap(), Some(anchor));
        assert_eq!(store.load_frozen_session().unwrap(), None);
    }

    #[test]
    fn frozen_session_save_load_and_clear_round_trip() {
        let tmp = TempDir::new().unwrap();
        let db = tmp.path().join("frozen.db");
        let store = Store::open(&db).unwrap();

        assert_eq!(store.load_frozen_session().unwrap(), None);

        let first = FrozenSession {
            mode: FrozenMode::Lock,
            started_at: Timestamp::from_second(1_800_000_000).unwrap(),
            end: Timestamp::from_second(1_800_003_600).unwrap(),
            allowed_apps: Vec::new(),
        };
        store.save_frozen_session(&first).unwrap();
        assert_eq!(store.load_frozen_session().unwrap(), Some(first));

        let updated = FrozenSession {
            mode: FrozenMode::Allowlist,
            started_at: Timestamp::from_second(1_800_004_000).unwrap(),
            end: Timestamp::from_second(1_800_007_600).unwrap(),
            allowed_apps: vec!["firefox".parse().unwrap(), "alacritty".parse().unwrap()],
        };
        store.save_frozen_session(&updated).unwrap();
        assert_eq!(store.load_frozen_session().unwrap(), Some(updated));

        store.clear_frozen_session().unwrap();
        assert_eq!(store.load_frozen_session().unwrap(), None);
    }

    #[test]
    fn clock_anchor_save_and_load_round_trip() {
        let tmp = TempDir::new().unwrap();
        let db = tmp.path().join("anchor.db");
        let store = Store::open(&db).unwrap();

        assert_eq!(store.load_clock_anchor().unwrap(), None);

        let first = PersistedClockAnchor {
            boot_id: "boot-a".to_owned(),
            wall_anchor_secs: 1_800_000_000,
            boottime_anchor_secs: 120,
            high_water_wall_secs: 1_800_000_500,
        };
        store.save_clock_anchor(&first).unwrap();
        assert_eq!(store.load_clock_anchor().unwrap(), Some(first));

        let updated = PersistedClockAnchor {
            boot_id: "boot-b".to_owned(),
            wall_anchor_secs: 1_800_001_000,
            boottime_anchor_secs: 15,
            high_water_wall_secs: 1_800_002_000,
        };
        store.save_clock_anchor(&updated).unwrap();
        assert_eq!(store.load_clock_anchor().unwrap(), Some(updated));
    }

    #[test]
    fn open_read_only_handles_missing_v1_v2_and_v3_without_mutating() {
        let tmp = TempDir::new().unwrap();
        let missing = tmp.path().join("missing.db");
        assert!(Store::open_read_only(&missing).unwrap().is_none());

        // v0 database must be rejected by open_read_only.
        let v0_db = tmp.path().join("v0.db");
        let conn = Connection::open(&v0_db).unwrap();
        conn.execute_batch("CREATE TABLE dummy (x INTEGER);").unwrap();
        drop(conn);
        assert!(Store::open_read_only(&v0_db).is_err());

        // v1 database is readable and remains at user_version = 1.
        let v1_db = tmp.path().join("v1.db");
        let block = sample_block(7, "v1-block");
        let conn = Connection::open(&v1_db).unwrap();
        conn.execute_batch(
            "
            CREATE TABLE blocks (
                id TEXT PRIMARY KEY,
                data TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );
            PRAGMA user_version = 1;
            ",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO blocks (id, data, updated_at) VALUES (?1, ?2, ?3)",
            params![block.id.to_string(), serde_json::to_string(&block).unwrap(), 1_700_000_000i64],
        )
        .unwrap();
        drop(conn);

        let ro_v1 = Store::open_read_only(&v1_db).unwrap().expect("v1 db exists");
        assert_eq!(ro_v1.load_all().unwrap(), vec![block.clone()]);
        assert_eq!(ro_v1.load_clock_anchor().unwrap(), None);
        assert_eq!(ro_v1.load_frozen_session().unwrap(), None);
        let v1_version: i32 = ro_v1.conn.pragma_query_value(None, "user_version", |row| row.get(0)).unwrap();
        assert_eq!(v1_version, 1);
        drop(ro_v1);

        // v2 database is readable without mutating and returns blocks + anchor.
        let v2_db = tmp.path().join("v2.db");
        let anchor = PersistedClockAnchor {
            boot_id: "boot-ro".to_owned(),
            wall_anchor_secs: 1_800_000_000,
            boottime_anchor_secs: 50,
            high_water_wall_secs: 1_800_000_100,
        };
        let conn = Connection::open(&v2_db).unwrap();
        conn.execute_batch(
            "
            CREATE TABLE blocks (
                id TEXT PRIMARY KEY,
                data TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE clock_anchor (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                boot_id TEXT NOT NULL,
                wall_anchor_secs INTEGER NOT NULL,
                boottime_anchor_secs INTEGER NOT NULL,
                high_water_wall_secs INTEGER NOT NULL
            );
            PRAGMA user_version = 2;
            ",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO blocks (id, data, updated_at) VALUES (?1, ?2, ?3)",
            params![block.id.to_string(), serde_json::to_string(&block).unwrap(), 1_700_000_000i64],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO clock_anchor (id, boot_id, wall_anchor_secs, boottime_anchor_secs, high_water_wall_secs)
             VALUES (1, ?1, ?2, ?3, ?4)",
            params![anchor.boot_id, anchor.wall_anchor_secs, anchor.boottime_anchor_secs, anchor.high_water_wall_secs,],
        )
        .unwrap();
        drop(conn);

        let ro_v2 = Store::open_read_only(&v2_db).unwrap().expect("v2 db exists");
        assert_eq!(ro_v2.load_all().unwrap(), vec![block]);
        assert_eq!(ro_v2.load_clock_anchor().unwrap(), Some(anchor));
        assert_eq!(ro_v2.load_frozen_session().unwrap(), None);
        let v2_version: i32 = ro_v2.conn.pragma_query_value(None, "user_version", |row| row.get(0)).unwrap();
        assert_eq!(v2_version, 2);
    }

    #[test]
    #[expect(clippy::too_many_lines, reason = "tests read-only compatibility across v3, v4, and v5 fixtures")]
    fn open_read_only_handles_v3_and_v4_without_mutating() {
        let tmp = TempDir::new().unwrap();
        let block = sample_block(8, "v3-block");
        let anchor = PersistedClockAnchor {
            boot_id: "boot-ro-34".to_owned(),
            wall_anchor_secs: 1_800_000_000,
            boottime_anchor_secs: 50,
            high_water_wall_secs: 1_800_000_100,
        };
        let frozen = FrozenSession {
            mode: FrozenMode::Logout,
            started_at: Timestamp::from_second(1_800_000_000).unwrap(),
            end: Timestamp::from_second(1_800_001_800).unwrap(),
            allowed_apps: Vec::new(),
        };

        let v3_db = tmp.path().join("v3.db");
        let conn = Connection::open(&v3_db).unwrap();
        conn.execute_batch(
            "
            CREATE TABLE blocks (
                id TEXT PRIMARY KEY,
                data TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE clock_anchor (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                boot_id TEXT NOT NULL,
                wall_anchor_secs INTEGER NOT NULL,
                boottime_anchor_secs INTEGER NOT NULL,
                high_water_wall_secs INTEGER NOT NULL
            );
            CREATE TABLE frozen_session (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                data TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );
            PRAGMA user_version = 3;
            ",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO blocks (id, data, updated_at) VALUES (?1, ?2, ?3)",
            params![block.id.to_string(), serde_json::to_string(&block).unwrap(), 1_700_000_000i64],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO clock_anchor (id, boot_id, wall_anchor_secs, boottime_anchor_secs, high_water_wall_secs)
             VALUES (1, ?1, ?2, ?3, ?4)",
            params![anchor.boot_id, anchor.wall_anchor_secs, anchor.boottime_anchor_secs, anchor.high_water_wall_secs],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO frozen_session (id, data, updated_at) VALUES (1, ?1, ?2)",
            params![serde_json::to_string(&frozen).unwrap(), 1_800_000_000i64],
        )
        .unwrap();
        drop(conn);

        let ro_v3 = Store::open_read_only(&v3_db).unwrap().expect("v3 db exists");
        assert_eq!(ro_v3.load_all().unwrap(), vec![block.clone()]);
        assert_eq!(ro_v3.load_clock_anchor().unwrap(), Some(anchor.clone()));
        assert_eq!(ro_v3.load_frozen_session().unwrap(), Some(frozen.clone()));
        let v3_version: i32 = ro_v3.conn.pragma_query_value(None, "user_version", |row| row.get(0)).unwrap();
        assert_eq!(v3_version, 3);
        drop(ro_v3);

        let v4_db = tmp.path().join("v4.db");
        let conn = Connection::open(&v4_db).unwrap();
        conn.execute_batch(
            "
            CREATE TABLE blocks (
                id TEXT PRIMARY KEY,
                data TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE clock_anchor (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                boot_id TEXT NOT NULL,
                wall_anchor_secs INTEGER NOT NULL,
                boottime_anchor_secs INTEGER NOT NULL,
                high_water_wall_secs INTEGER NOT NULL
            );
            CREATE TABLE frozen_session (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                data TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE usage_daily (
                date TEXT NOT NULL,
                kind TEXT NOT NULL,
                target TEXT NOT NULL,
                total_secs INTEGER NOT NULL,
                PRIMARY KEY (date, kind, target)
            );
            CREATE TABLE allowance_usage (
                block_id TEXT NOT NULL,
                date TEXT NOT NULL,
                used_secs INTEGER NOT NULL,
                PRIMARY KEY (block_id, date)
            );
            CREATE TABLE break_anchors (
                block_id TEXT PRIMARY KEY,
                anchor_secs INTEGER NOT NULL
            );
            PRAGMA user_version = 4;
            ",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO blocks (id, data, updated_at) VALUES (?1, ?2, ?3)",
            params![block.id.to_string(), serde_json::to_string(&block).unwrap(), 1_700_000_000i64],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO clock_anchor (id, boot_id, wall_anchor_secs, boottime_anchor_secs, high_water_wall_secs)
             VALUES (1, ?1, ?2, ?3, ?4)",
            params![anchor.boot_id, anchor.wall_anchor_secs, anchor.boottime_anchor_secs, anchor.high_water_wall_secs],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO frozen_session (id, data, updated_at) VALUES (1, ?1, ?2)",
            params![serde_json::to_string(&frozen).unwrap(), 1_800_000_000i64],
        )
        .unwrap();
        drop(conn);

        let ro_v4 = Store::open_read_only(&v4_db).unwrap().expect("v4 db exists");
        assert_eq!(ro_v4.load_all().unwrap(), vec![block.clone()]);
        assert_eq!(ro_v4.load_clock_anchor().unwrap(), Some(anchor.clone()));
        assert_eq!(ro_v4.load_frozen_session().unwrap(), Some(frozen.clone()));
        assert_eq!(
            ro_v4.load_rolling_allowance_usage(block.id, Timestamp::from_second(1_800_000_000).unwrap(), 3600).unwrap(),
            0
        );
        assert_eq!(
            ro_v4
                .next_rolling_allowance_expiry(block.id, Timestamp::from_second(1_800_000_000).unwrap(), 3600)
                .unwrap(),
            None
        );
        assert!(ro_v4.load_allowance_sessions().unwrap().is_empty());
        let v4_version: i32 = ro_v4.conn.pragma_query_value(None, "user_version", |row| row.get(0)).unwrap();
        assert_eq!(v4_version, 4);
        drop(ro_v4);

        let v5_db = tmp.path().join("v5.db");
        let rw = Store::open(&v5_db).unwrap();
        rw.upsert(&block).unwrap();
        rw.save_clock_anchor(&anchor).unwrap();
        rw.save_frozen_session(&frozen).unwrap();
        drop(rw);

        let ro_v5 = Store::open_read_only(&v5_db).unwrap().expect("v5 db exists");
        assert_eq!(ro_v5.load_all().unwrap(), vec![block]);
        assert_eq!(ro_v5.load_clock_anchor().unwrap(), Some(anchor));
        assert_eq!(ro_v5.load_frozen_session().unwrap(), Some(frozen));
        let current_version: i32 = ro_v5.conn.pragma_query_value(None, "user_version", |row| row.get(0)).unwrap();
        assert_eq!(current_version, SCHEMA_VERSION);
    }

    #[test]
    fn migrates_v3_to_v4_preserving_existing_tables_and_adding_stats_tables() {
        let tmp = TempDir::new().unwrap();
        let db = tmp.path().join("v3_migrate.db");
        let block = sample_block(123, "focus");
        let frozen = FrozenSession {
            mode: FrozenMode::Lock,
            started_at: Timestamp::from_second(1_800_000_000).unwrap(),
            end: Timestamp::from_second(1_800_003_600).unwrap(),
            allowed_apps: Vec::new(),
        };

        let conn = Connection::open(&db).unwrap();
        conn.execute_batch(
            "
            CREATE TABLE blocks (
                id TEXT PRIMARY KEY,
                data TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE clock_anchor (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                boot_id TEXT NOT NULL,
                wall_anchor_secs INTEGER NOT NULL,
                boottime_anchor_secs INTEGER NOT NULL,
                high_water_wall_secs INTEGER NOT NULL
            );
            CREATE TABLE frozen_session (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                data TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );
            PRAGMA user_version = 3;
            ",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO blocks (id, data, updated_at) VALUES (?1, ?2, ?3)",
            params![block.id.to_string(), serde_json::to_string(&block).unwrap(), 1_700_000_000i64],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO frozen_session (id, data, updated_at) VALUES (1, ?1, ?2)",
            params![serde_json::to_string(&frozen).unwrap(), 1_800_000_000i64],
        )
        .unwrap();
        drop(conn);

        let store = Store::open(&db).unwrap();
        let version: i32 = store.conn.pragma_query_value(None, "user_version", |row| row.get(0)).unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        assert_eq!(store.load_all().unwrap(), vec![block]);
        assert_eq!(store.load_frozen_session().unwrap(), Some(frozen));
        assert!(store.load_allowance_usage("2026-12-18").unwrap().is_empty());
        assert!(store.load_break_anchors().unwrap().is_empty());
    }

    #[test]
    fn usage_allowance_and_break_anchor_round_trips() {
        let tmp = TempDir::new().unwrap();
        let db = tmp.path().join("stats.db");
        let store = Store::open(&db).unwrap();

        store.add_usage("2026-12-18", UsageKind::Site, "reddit.com", 30).unwrap();
        store.add_usage("2026-12-18", UsageKind::Site, "reddit.com", 45).unwrap();
        store.add_usage("2026-12-18", UsageKind::Site, "alpha.com", 75).unwrap();
        store.add_usage("2026-12-18", UsageKind::Site, "beta.com", 100).unwrap();
        store.add_usage("2026-12-18", UsageKind::App, "steam", 60).unwrap();
        store.add_usage("2026-12-19", UsageKind::App, "firefox", 120).unwrap();

        let day1 = store.load_daily_report("2026-12-18").unwrap();
        assert_eq!(day1.date, "2026-12-18");
        assert_eq!(day1.total_site_secs, 250);
        assert_eq!(day1.total_app_secs, 60);
        assert_eq!(
            day1.sites,
            vec![
                UsageEntry { kind: UsageKind::Site, target: "beta.com".to_owned(), total_secs: 100 },
                UsageEntry { kind: UsageKind::Site, target: "alpha.com".to_owned(), total_secs: 75 },
                UsageEntry { kind: UsageKind::Site, target: "reddit.com".to_owned(), total_secs: 75 },
            ]
        );
        assert_eq!(day1.apps, vec![UsageEntry { kind: UsageKind::App, target: "steam".to_owned(), total_secs: 60 }]);

        let range = store.load_usage_range("2026-12-18", "2026-12-20").unwrap();
        assert_eq!(range.len(), 2);
        assert_eq!(range[0].date, "2026-12-18");
        assert_eq!(range[1].date, "2026-12-19");
        assert_eq!(range[1].total_app_secs, 120);
        assert!(store.load_usage_range("2026-12-20", "2026-12-18").is_err());

        let block_a = Uuid::from_u128(10);
        let block_b = Uuid::from_u128(20);
        assert_eq!(store.add_allowance_usage(block_a, "2026-12-18", 25).unwrap(), 25);
        assert_eq!(store.add_allowance_usage(block_a, "2026-12-18", 35).unwrap(), 60);
        assert_eq!(store.add_allowance_usage(block_b, "2026-12-18", 15).unwrap(), 15);
        let loaded_allowance = store.load_allowance_usage("2026-12-18").unwrap();
        assert_eq!(loaded_allowance.get(&block_a), Some(&60));
        assert_eq!(loaded_allowance.get(&block_b), Some(&15));
        assert!(store.load_allowance_usage("2026-12-19").unwrap().is_empty());

        let anchor = Timestamp::from_second(1_800_000_000).unwrap();
        store.save_break_anchor(block_a, anchor).unwrap();
        assert_eq!(store.load_break_anchors().unwrap().get(&block_a), Some(&anchor));
        let anchor2 = Timestamp::from_second(1_800_001_000).unwrap();
        store.save_break_anchor(block_a, anchor2).unwrap();
        assert_eq!(store.load_break_anchors().unwrap().get(&block_a), Some(&anchor2));
        store.delete_break_anchor(block_a).unwrap();
        assert!(!store.load_break_anchors().unwrap().contains_key(&block_a));
    }

    #[test]
    fn legacy_block_allowance_without_count_background_defaults_false() {
        let tmp = TempDir::new().unwrap();
        let db = tmp.path().join("legacy_allowance.db");
        let store = Store::open(&db).unwrap();

        let mut block = sample_block(777, "legacy-allowance");
        block.settings.allowance = Some(bastion_core::DailyAllowance {
            daily_limit_secs: 1800,
            count_background: false,
            refill_period: bastion_core::RefillPeriod::Daily,
        });
        let id = block.id;
        let mut val = serde_json::to_value(&block).unwrap();
        val["settings"]["allowance"].as_object_mut().unwrap().remove("count_background");
        val["settings"]["allowance"].as_object_mut().unwrap().remove("refill_period");
        assert!(val["settings"]["allowance"].get("count_background").is_none());
        assert!(val["settings"]["allowance"].get("refill_period").is_none());
        let legacy_json = val.to_string();

        store
            .conn
            .execute(
                "INSERT INTO blocks (id, data, updated_at) VALUES (?1, ?2, ?3)",
                params![id.to_string(), legacy_json, 1_700_000_000i64],
            )
            .unwrap();

        let loaded = store.load_all().unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].id, id);
        let allowance = loaded[0].settings.allowance.expect("allowance present");
        assert_eq!(allowance.daily_limit_secs, 1800);
        assert!(!allowance.count_background);
        assert_eq!(allowance.refill_period, bastion_core::RefillPeriod::Daily);
    }

    #[test]
    fn loads_block_with_legacy_combined_web_rule() {
        let tmp = TempDir::new().unwrap();
        let db = tmp.path().join("legacy_combined_rule.db");
        let store = Store::open(&db).unwrap();

        let block = sample_block(999, "legacy-combined");
        let id = block.id;
        let legacy_combined = "youtube.com/shorts, *.x.com, reddit.com";
        let legacy_json =
            serde_json::to_string(&block).unwrap().replace("\"reddit.com\"", &format!("\"{legacy_combined}\""));
        store
            .conn
            .execute(
                "INSERT INTO blocks (id, data, updated_at) VALUES (?1, ?2, ?3)",
                params![id.to_string(), legacy_json, 1_700_000_000i64],
            )
            .unwrap();

        let loaded = store.load_all().unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].id, id);
        assert_eq!(loaded[0].settings.web_rules.len(), 1);
        assert_eq!(loaded[0].settings.web_rules[0].to_string(), legacy_combined);
    }

    #[test]
    fn block_allowance_count_background_true_round_trips() {
        let tmp = TempDir::new().unwrap();
        let db = tmp.path().join("bg_allowance.db");
        let store = Store::open(&db).unwrap();

        let mut block = sample_block(888, "bg-allowance");
        block.settings.allowance = Some(bastion_core::DailyAllowance {
            daily_limit_secs: 1800,
            count_background: true,
            refill_period: bastion_core::RefillPeriod::Daily,
        });
        store.upsert(&block).unwrap();

        let loaded = store.load_all().unwrap();
        assert_eq!(loaded, vec![block]);
        assert!(loaded[0].settings.allowance.expect("allowance present").count_background);
    }

    #[test]
    fn migrates_v4_to_v6_preserving_legacy_daily_allowance_blocks_and_usage() {
        let tmp = TempDir::new().unwrap();
        let db = tmp.path().join("v4_migrate.db");
        let block = sample_block(456, "legacy-v4-allowance");
        let block_id = block.id;
        let mut val = serde_json::to_value(&block).unwrap();
        val["settings"]["allowance"] = serde_json::json!({ "daily_limit_secs": 1800 });
        let legacy_json = val.to_string();

        let conn = Connection::open(&db).unwrap();
        conn.execute_batch(
            "
            CREATE TABLE blocks (
                id TEXT PRIMARY KEY,
                data TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE clock_anchor (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                boot_id TEXT NOT NULL,
                wall_anchor_secs INTEGER NOT NULL,
                boottime_anchor_secs INTEGER NOT NULL,
                high_water_wall_secs INTEGER NOT NULL
            );
            CREATE TABLE frozen_session (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                data TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE usage_daily (
                date TEXT NOT NULL,
                kind TEXT NOT NULL,
                target TEXT NOT NULL,
                total_secs INTEGER NOT NULL,
                PRIMARY KEY (date, kind, target)
            );
            CREATE TABLE allowance_usage (
                block_id TEXT NOT NULL,
                date TEXT NOT NULL,
                used_secs INTEGER NOT NULL,
                PRIMARY KEY (block_id, date)
            );
            CREATE TABLE break_anchors (
                block_id TEXT PRIMARY KEY,
                anchor_secs INTEGER NOT NULL
            );
            PRAGMA user_version = 4;
            ",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO blocks (id, data, updated_at) VALUES (?1, ?2, ?3)",
            params![block_id.to_string(), legacy_json, 1_700_000_000i64],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO allowance_usage (block_id, date, used_secs) VALUES (?1, ?2, ?3)",
            params![block_id.to_string(), "2026-12-20", 420i64],
        )
        .unwrap();
        drop(conn);

        let store = Store::open(&db).unwrap();
        let version: i32 = store.conn.pragma_query_value(None, "user_version", |row| row.get(0)).unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        let loaded = store.load_all().unwrap();
        assert_eq!(loaded.len(), 1);
        let allowance = loaded[0].settings.allowance.expect("allowance present");
        assert_eq!(allowance.daily_limit_secs, 1800);
        assert_eq!(allowance.refill_period, bastion_core::RefillPeriod::Daily);
        assert_eq!(store.load_allowance_usage("2026-12-20").unwrap().get(&block_id), Some(&420));
        assert_eq!(store.load_allowance_usage_for_block(block_id, "2026-12-20").unwrap(), 420);
        assert!(store.load_allowance_sessions().unwrap().is_empty());
        drop(store);

        // Re-opening is idempotent.
        let store2 = Store::open(&db).unwrap();
        let version2: i32 = store2.conn.pragma_query_value(None, "user_version", |row| row.get(0)).unwrap();
        assert_eq!(version2, SCHEMA_VERSION);
        assert_eq!(store2.load_allowance_usage_for_block(block_id, "2026-12-20").unwrap(), 420);
    }

    #[test]
    fn rolling_allowance_events_and_sessions_round_trip() {
        let tmp = TempDir::new().unwrap();
        let db = tmp.path().join("rolling.db");
        let store = Store::open(&db).unwrap();

        let block_a = Uuid::from_u128(101);
        let block_b = Uuid::from_u128(202);
        let t0 = Timestamp::from_second(1_800_000_000).unwrap();
        let t1 = Timestamp::from_second(1_800_000_050).unwrap();
        let t2 = Timestamp::from_second(1_800_000_120).unwrap();
        let window_secs = 100;

        assert_eq!(store.load_rolling_allowance_usage(block_a, t0, window_secs).unwrap(), 0);
        assert_eq!(store.next_rolling_allowance_expiry(block_a, t0, window_secs).unwrap(), None);

        assert_eq!(store.record_rolling_allowance_usage(block_a, t0, 30, window_secs).unwrap(), 30);
        assert_eq!(store.record_rolling_allowance_usage(block_a, t1, 25, window_secs).unwrap(), 55);
        assert_eq!(
            store.next_rolling_allowance_expiry(block_a, t1, window_secs).unwrap(),
            Some(Timestamp::from_second(t0.as_second() + i64::from(window_secs)).unwrap())
        );

        // At t2 = t0 + 120, t0 (at t2 - 120) is outside the 100s window; t1 (at t2 - 70) remains.
        assert_eq!(store.load_rolling_allowance_usage(block_a, t2, window_secs).unwrap(), 25);
        assert_eq!(
            store.next_rolling_allowance_expiry(block_a, t2, window_secs).unwrap(),
            Some(Timestamp::from_second(t1.as_second() + i64::from(window_secs)).unwrap())
        );

        // Insert an event older than MAX_WEEKLY_SECS in the past and verify pruning occurs on write.
        let t_old = Timestamp::from_second(t2.as_second() - i64::from(MAX_WEEKLY_SECS) - 10).unwrap();
        store
            .conn
            .execute(
                "INSERT INTO allowance_usage_events (block_id, recorded_at_secs, duration_secs)
                 VALUES (?1, ?2, ?3)",
                params![block_a.to_string(), t_old.as_second(), 999i64],
            )
            .unwrap();
        assert_eq!(store.record_rolling_allowance_usage(block_a, t2, 10, window_secs).unwrap(), 35);
        let remaining_rows: i64 = store
            .conn
            .query_row(
                "SELECT COUNT(*) FROM allowance_usage_events WHERE block_id = ?1 AND recorded_at_secs <= ?2",
                params![block_a.to_string(), t2.as_second() - i64::from(MAX_WEEKLY_SECS)],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(remaining_rows, 0);

        store.delete_rolling_allowance_events(block_a).unwrap();
        assert_eq!(store.load_rolling_allowance_usage(block_a, t2, window_secs).unwrap(), 0);

        // Session round-trip.
        assert!(store.load_allowance_sessions().unwrap().is_empty());
        store.save_allowance_session(block_a, t0).unwrap();
        store.save_allowance_session(block_b, t1).unwrap();
        let sessions = store.load_allowance_sessions().unwrap();
        assert_eq!(sessions.get(&block_a), Some(&t0));
        assert_eq!(sessions.get(&block_b), Some(&t1));
        store.save_allowance_session(block_a, t2).unwrap();
        assert_eq!(store.load_allowance_sessions().unwrap().get(&block_a), Some(&t2));
        store.delete_allowance_session(block_a).unwrap();
        assert!(!store.load_allowance_sessions().unwrap().contains_key(&block_a));
    }
}
