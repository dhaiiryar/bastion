//! SQLite persistence for `bastiond`.

use std::path::Path;

use anyhow::{Context as _, Result, bail};
use bastion_core::{Block, BlockId};
use jiff::Timestamp;
use rusqlite::{Connection, params};

const SCHEMA_VERSION: i32 = 1;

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
            0 => {
                conn.execute_batch(&format!(
                    "
                    CREATE TABLE IF NOT EXISTS blocks (
                        id TEXT PRIMARY KEY,
                        data TEXT NOT NULL,
                        updated_at INTEGER NOT NULL
                    );
                    PRAGMA user_version = {SCHEMA_VERSION};
                    "
                ))
                .context("failed to initialise SQLite schema")?;
            }
            SCHEMA_VERSION => {
                conn.execute_batch(
                    "
                    CREATE TABLE IF NOT EXISTS blocks (
                        id TEXT PRIMARY KEY,
                        data TEXT NOT NULL,
                        updated_at INTEGER NOT NULL
                    );
                    ",
                )
                .context("failed to verify SQLite schema")?;
            }
            other => {
                bail!("unsupported SQLite schema version {other} (supported version: {SCHEMA_VERSION})");
            }
        }
        Ok(Self { conn })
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
    use tempfile::TempDir;

    use super::*;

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
}
