//! SQLite persistence for `blockerd`.

use std::path::Path;

use anyhow::{Context as _, Result};
use blocker_core::{Block, BlockId};
use jiff::Timestamp;
use rusqlite::{Connection, params};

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
            CREATE TABLE IF NOT EXISTS blocks (
                id TEXT PRIMARY KEY,
                data TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );
            ",
        )
        .context("failed to initialise SQLite schema")?;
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
