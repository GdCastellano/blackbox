use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags};

use crate::error::{AppError, AppResult};

use super::migrations;

const BUSY_TIMEOUT_MS: u64 = 5_000;
const JOURNAL_SIZE_LIMIT: i64 = 64 * 1024 * 1024;

/// Shared handle to the single writer connection. Cheap to clone; every clone
/// points at the same `Mutex<Connection>`.
#[derive(Clone)]
pub struct Db {
    conn: Arc<Mutex<Connection>>,
    path: Arc<PathBuf>,
}

impl Db {
    /// Opens (creating if needed) the database file with the durability
    /// pragmas required by the flight recorder: WAL + `synchronous = FULL`.
    pub fn open(path: &Path) -> AppResult<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut conn = Connection::open(path)?;
        configure_writer(&mut conn)?;
        migrations::apply(&mut conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            path: Arc::new(path.to_path_buf()),
        })
    }

    /// Locks the writer connection. Poisoning is reported as an internal error
    /// instead of panicking the collector thread.
    pub fn lock(&self) -> AppResult<MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|_| AppError::Internal("el mutex de la base de datos quedó envenenado".into()))
    }

    pub fn path(&self) -> &Path {
        self.path.as_path()
    }

    /// Opens an independent read-only connection (SQLITE_OPEN_READ_ONLY +
    /// `PRAGMA query_only = ON`). Used by the MCP server so it can never write.
    pub fn open_read_only(path: &Path) -> AppResult<Connection> {
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.busy_timeout(Duration::from_millis(BUSY_TIMEOUT_MS))?;
        conn.execute_batch("PRAGMA query_only = ON;")?;
        Ok(conn)
    }
}

/// Applies the connection-level pragmas. `journal_mode` and `auto_vacuum` are
/// persistent in the database header; the rest are per connection.
fn configure_writer(conn: &mut Connection) -> AppResult<()> {
    conn.busy_timeout(Duration::from_millis(BUSY_TIMEOUT_MS))?;

    // auto_vacuum can only be switched on an empty database; afterwards it is
    // persisted in the header (INCREMENTAL = 2).
    let auto_vacuum: i64 = conn.query_row("PRAGMA auto_vacuum", [], |row| row.get(0))?;
    if auto_vacuum == 0 {
        let table_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'",
            [],
            |row| row.get(0),
        )?;
        if table_count == 0 {
            conn.execute_batch("PRAGMA auto_vacuum = INCREMENTAL;")?;
        }
    }

    let journal_mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
    if !journal_mode.eq_ignore_ascii_case("wal") {
        return Err(AppError::Internal(format!(
            "no se pudo activar el modo WAL (journal_mode={journal_mode})"
        )));
    }

    // synchronous = FULL makes every COMMIT fsync the WAL: the last committed
    // second survives a power cut.
    conn.execute_batch(
        "PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON; PRAGMA temp_store = MEMORY;",
    )?;
    conn.pragma_update(None, "journal_size_limit", JOURNAL_SIZE_LIMIT)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_sets_wal_full_and_incremental_vacuum() {
        let dir = std::env::temp_dir().join(format!(
            "blackbox-db-test-{}-{}",
            std::process::id(),
            crate::models::now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("blackbox.db");
        let db = Db::open(&path).expect("open db");
        {
            let conn = db.lock().unwrap();
            let jm: String = conn
                .query_row("PRAGMA journal_mode", [], |r| r.get(0))
                .unwrap();
            assert_eq!(jm.to_ascii_lowercase(), "wal");
            let sync: i64 = conn
                .query_row("PRAGMA synchronous", [], |r| r.get(0))
                .unwrap();
            assert_eq!(sync, 2, "FULL");
            let fk: i64 = conn
                .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
                .unwrap();
            assert_eq!(fk, 1);
            let av: i64 = conn
                .query_row("PRAGMA auto_vacuum", [], |r| r.get(0))
                .unwrap();
            assert_eq!(av, 2, "INCREMENTAL");
            let version: i64 = conn
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .unwrap();
            assert_eq!(version, crate::storage::migrations::SCHEMA_VERSION);
            let alert_tables: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'alert_outbox'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(alert_tables, 1);
        }

        // A read-only connection can read while WAL data exists.
        let ro = Db::open_read_only(&path).expect("read only connection");
        let count: i64 = ro
            .query_row("SELECT COUNT(*) FROM settings", [], |r| r.get(0))
            .unwrap();
        assert!(count >= 19);
        let write_attempt = ro.execute("UPDATE settings SET value = '1' WHERE key = 'mcp.port'", []);
        assert!(write_attempt.is_err(), "read-only connection must refuse writes");
        drop(ro);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
