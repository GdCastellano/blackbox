use rusqlite::Connection;

use crate::error::{AppError, AppResult};

/// Schema version stored in `PRAGMA user_version`.
pub const SCHEMA_VERSION: i64 = 4;

/// v1 DDL, compiled into the binary so runtime migrations never depend on
/// external files.
const SCHEMA_V1: &str = include_str!("../../migrations/001_init.sql");
/// v2: Hermes alert outbox + alert settings.
const SCHEMA_V2: &str = include_str!("../../migrations/002_hermes_alerts.sql");
/// v3: learned alert rules + suppression log.
const SCHEMA_V3: &str = include_str!("../../migrations/003_learning.sql");
/// v4: per-anomaly corroboration tracking for learned rules.
const SCHEMA_V4: &str = include_str!("../../migrations/004_rule_corroborations.sql");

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
    if version < 3 {
        let tx = conn.transaction()?;
        tx.execute_batch(SCHEMA_V3)?;
        tx.commit()?;
    }
    if version < 4 {
        let tx = conn.transaction()?;
        tx.execute_batch(SCHEMA_V4)?;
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
    fn fresh_schema_reaches_current_version_with_alert_and_learning_tables() {
        let conn = test_connection();
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        for table in [
            "alert_outbox",
            "learned_alert_rules",
            "alert_suppressions",
            "learned_rule_corroborations",
        ] {
            let count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                    [table],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(count, 1, "missing table {table}");
        }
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
        assert_eq!(after, SCHEMA_VERSION);
        let rows: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM settings WHERE key = 'hermes.alerts.url'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(rows, 1);
        let rules: i64 = conn
            .query_row("SELECT COUNT(*) FROM learned_alert_rules", [], |row| row.get(0))
            .unwrap();
        assert_eq!(rules, 0);
    }

    #[test]
    fn v2_database_is_upgraded_to_current_version() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        conn.execute_batch(SCHEMA_V1).unwrap();
        conn.execute_batch(SCHEMA_V2).unwrap();
        let before: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(before, 2);
        apply(&mut conn).unwrap();
        let after: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(after, SCHEMA_VERSION);
        let rules: i64 = conn
            .query_row("SELECT COUNT(*) FROM learned_alert_rules", [], |row| row.get(0))
            .unwrap();
        assert_eq!(rules, 0);
        let corroborations: i64 = conn
            .query_row("SELECT COUNT(*) FROM learned_rule_corroborations", [], |row| row.get(0))
            .unwrap();
        assert_eq!(corroborations, 0);
    }

    #[test]
    fn v3_database_upgrades_and_backfills_latest_anomaly_corroboration() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        conn.execute_batch(SCHEMA_V1).unwrap();
        conn.execute_batch(SCHEMA_V2).unwrap();
        conn.execute_batch(SCHEMA_V3).unwrap();
        let before: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(before, 3);
        conn.execute(
            "INSERT INTO learned_alert_rules
                (created_at, updated_at, kind, process_name, verdict, source, corroborations,
                 auto_suppress, enabled, last_anomaly_id, last_seen_at)
             VALUES (1000, 1000, 'ssd_latency', 'python.exe', 'expected', 'hermes', 2, 0, 1, 42, 1000)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO learned_alert_rules
                (created_at, updated_at, kind, process_name, verdict, source, corroborations,
                 auto_suppress, enabled, last_anomaly_id, last_seen_at)
             VALUES (1000, 1000, 'ssd_latency', 'msedgewebview2.exe', 'benign', 'user', 7, 1, 1, 55, 1000)",
            [],
        )
        .unwrap();
        apply(&mut conn).unwrap();
        let after: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(after, 4);
        let rows: Vec<(i64, i64)> = conn
            .prepare("SELECT rule_id, anomaly_id FROM learned_rule_corroborations ORDER BY rule_id")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(rows, vec![(1, 42), (2, 55)]);
        let stored: Vec<(i64, i64, i64)> = conn
            .prepare(
                "SELECT id, corroborations, auto_suppress FROM learned_alert_rules ORDER BY id",
            )
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(
            stored,
            vec![(1, 1, 0), (2, 7, 1)],
            "non-user non-auto rules restart at tracked rows; user rules keep count"
        );
    }
}
