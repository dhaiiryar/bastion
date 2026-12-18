//! SQLite persistence for `bastiond`.

use std::path::Path;

use anyhow::{Context as _, Result, bail};
use bastion_core::{Block, BlockId};
use jiff::Timestamp;
use rusqlite::{Connection, OpenFlags, OptionalExtension as _, params};

const SCHEMA_VERSION: i32 = 2;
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
";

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

        let version: i32 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .context("failed to read SQLite schema version")?;
        match version {
            0 | 1 => {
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
        let version: i32 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .context("failed to read SQLite schema version")?;
        match version {
            1 | SCHEMA_VERSION => Ok(Some(Self { conn })),
            other => bail!("unsupported SQLite schema version {other} (supported versions: 1, {SCHEMA_VERSION})"),
        }
    }

    pub fn load_clock_anchor(&self) -> Result<Option<PersistedClockAnchor>> {
        let version: i32 = self
            .conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .context("failed to read SQLite schema version")?;
        if version < 2 {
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
}

#[cfg(test)]
mod tests {
    use bastion_core::BlockSettings;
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
        assert_eq!(version, 2);

        let blocks = store.load_all().unwrap();
        assert_eq!(blocks, vec![block]);
        assert_eq!(store.load_clock_anchor().unwrap(), None);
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
    fn open_read_only_handles_missing_v1_and_v2_without_mutating() {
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
        let v1_version: i32 = ro_v1.conn.pragma_query_value(None, "user_version", |row| row.get(0)).unwrap();
        assert_eq!(v1_version, 1);
        drop(ro_v1);

        // v2 database is readable and returns stored blocks + anchor.
        let v2_db = tmp.path().join("v2.db");
        let rw = Store::open(&v2_db).unwrap();
        rw.upsert(&block).unwrap();
        let anchor = PersistedClockAnchor {
            boot_id: "boot-ro".to_owned(),
            wall_anchor_secs: 1_800_000_000,
            boottime_anchor_secs: 50,
            high_water_wall_secs: 1_800_000_100,
        };
        rw.save_clock_anchor(&anchor).unwrap();
        drop(rw);

        let ro_v2 = Store::open_read_only(&v2_db).unwrap().expect("v2 db exists");
        assert_eq!(ro_v2.load_all().unwrap(), vec![block]);
        assert_eq!(ro_v2.load_clock_anchor().unwrap(), Some(anchor));
    }
}
