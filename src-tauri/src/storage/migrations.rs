use rusqlite::Connection;

use crate::error::{AppError, AppResult};

/// Schema version stored in `PRAGMA user_version`.
pub const SCHEMA_VERSION: i64 = 2;

/// v1 DDL, compiled into the binary so runtime migrations never depend on
/// external files.
const SCHEMA_V1: &str = include_str!("../../migrations/001_init.sql");
/// v2: Hermes alert outbox + alert settings.
const SCHEMA_V2: &str = include_str!("../../migrations/002_hermes_alerts.sql");

/// Applies pending migrations inside a transaction. The SQL files themselves
/// set `PRAGMA user_version`.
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
    if version < 2 {
        let tx = conn.transaction()?;
        tx.execute_batch(SCHEMA_V2)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_schema_reaches_version_2_with_alert_outbox() {
        let conn = test_connection();
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM alert_outbox", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 0);
        let settings: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM settings WHERE key LIKE 'hermes.alerts.%'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(settings, 6);
    }

    #[test]
    fn v1_database_is_upgraded_in_place() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        conn.execute_batch(SCHEMA_V1).unwrap();
        let before: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(before, 1);
        apply(&mut conn).unwrap();
        let after: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(after, 2);
        let rows: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM settings WHERE key = 'hermes.alerts.url'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(rows, 1);
    }
}
