use rusqlite::Connection;

use crate::error::{AppError, AppResult};

/// Schema version stored in `PRAGMA user_version`.
pub const SCHEMA_VERSION: i64 = 1;

/// v1 DDL, compiled into the binary so runtime migrations never depend on
/// external files.
const SCHEMA_V1: &str = include_str!("../../migrations/001_init.sql");

/// Applies pending migrations inside a transaction. The SQL file itself sets
/// `PRAGMA user_version = 1`.
pub fn apply(conn: &mut Connection) -> AppResult<()> {
    let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version > SCHEMA_VERSION {
        return Err(AppError::Internal(format!(
            "la base de datos usa el esquema v{version}, más nuevo que el soportado (v{SCHEMA_VERSION})"
        )));
    }
    if version < 1 {
        let tx = conn.transaction()?;
        tx.execute_batch(SCHEMA_V1)?;
        tx.commit()?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn test_connection() -> Connection {
    let mut conn = Connection::open_in_memory().expect("in-memory sqlite");
    conn.execute_batch("PRAGMA foreign_keys = ON;")
        .expect("foreign keys pragma");
    apply(&mut conn).expect("apply schema");
    conn
}
