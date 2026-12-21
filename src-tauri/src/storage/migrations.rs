use rusqlite::{Connection, OptionalExtension};

use crate::error::{AppError, AppResult};

/// Schema version stored in `PRAGMA user_version`.
pub const SCHEMA_VERSION: i64 = 13;

/// v1 DDL, compiled into the binary so runtime migrations never depend on
/// external files.
const SCHEMA_V1: &str = include_str!("../../migrations/001_init.sql");
/// v2: Hermes alert outbox + alert settings.
const SCHEMA_V2: &str = include_str!("../../migrations/002_hermes_alerts.sql");
/// v3: learned alert rules + suppression log.
const SCHEMA_V3: &str = include_str!("../../migrations/003_learning.sql");
/// v4: per-anomaly corroboration tracking for learned rules.
const SCHEMA_V4: &str = include_str!("../../migrations/004_rule_corroborations.sql");
/// v5: fan-load anomaly kind (sustained CPU load proxy) + settings.
const SCHEMA_V5: &str = include_str!("../../migrations/005_fan_load.sql");
/// v6: extra LHM sensor samples + hourly rollups.
const SCHEMA_V6: &str = include_str!("../../migrations/006_sensor_audit.sql");
/// v7: cpu_throttle anomaly kind + settings.
const SCHEMA_V7: &str = include_str!("../../migrations/007_cpu_throttle.sql");
/// v8: manual_bookmark incident kind (allows multiple bookmarks per session).
const SCHEMA_V8: &str = include_str!("../../migrations/008_manual_bookmarks.sql");
/// v9: per-anomaly Hermes AI analyses displayed in the UI.
const SCHEMA_V9: &str = include_str!("../../migrations/009_hermes_analyses.sql");
/// v10: active sensor provider (helper / WMI / HTTP / ACPI) for get_current_health.
const SCHEMA_V10: &str = include_str!("../../migrations/010_sensor_runtime.sql");
/// v11: crypto_mining anomaly kind + mining detector settings.
const SCHEMA_V11: &str = include_str!("../../migrations/011_crypto_mining.sql");
/// v12: 1 Hz AC power source (`ac_online`) on samples and incident copies.
const SCHEMA_V12: &str = include_str!("../../migrations/012_power_source.sql");
/// v13: lightweight 1 Hz network samples + on-demand speed test results.
const SCHEMA_V13: &str = include_str!("../../migrations/013_network_monitor.sql");

fn column_exists(conn: &Connection, table: &str, column: &str) -> AppResult<bool> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        if name == column {
            return Ok(true);
        }
    }
    Ok(false)
}

/// True when the `anomalies` table CHECK already accepts the `crypto_mining` kind.
fn anomalies_support_crypto(conn: &Connection) -> AppResult<bool> {
    let sql: Option<String> = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'anomalies'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    Ok(sql.is_some_and(|value| value.contains("'crypto_mining'")))
}

/// Applies pending migrations inside a transaction. The SQL files themselves
/// set `PRAGMA user_version`; the post-v9 steps also detect already-upgraded
/// databases from both lineage histories (v0.2/v0.3 main line and the
/// embedded-helper/network line that shared version numbers 10-12).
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
    if version < 5 {
        let tx = conn.transaction()?;
        tx.execute_batch(SCHEMA_V5)?;
        tx.commit()?;
    }
    if version < 6 {
        let tx = conn.transaction()?;
        tx.execute_batch(SCHEMA_V6)?;
        tx.commit()?;
    }
    if version < 7 {
        let tx = conn.transaction()?;
        tx.execute_batch(SCHEMA_V7)?;
        tx.commit()?;
    }
    if version < 8 {
        conn.execute_batch("PRAGMA foreign_keys = OFF;")?;
        let result = (|| -> AppResult<()> {
            let tx = conn.transaction()?;
            tx.execute_batch(SCHEMA_V8)?;
            tx.commit()?;
            Ok(())
        })();
        let _ = conn.execute_batch("PRAGMA foreign_keys = ON;");
        result?;
    }
    if version < 9 {
        let tx = conn.transaction()?;
        tx.execute_batch(SCHEMA_V9)?;
        tx.commit()?;
    }
    if version < 10 {
        let tx = conn.transaction()?;
        tx.execute_batch(SCHEMA_V10)?;
        tx.commit()?;
    }

    // Ensure the sensor_runtime table exists on every lineage (legacy
    // embedded-helper databases at v12 skipped the main v10 migration).
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS sensor_runtime (\
             id INTEGER PRIMARY KEY CHECK (id = 1), \
             provider TEXT NOT NULL, \
             updated_at INTEGER NOT NULL\
         );",
    )?;

    // v11: crypto_mining anomaly kind. Main-line databases at v11 skipped it
    // in their own lineage, so detect the CHECK constraint instead of relying
    // on the version number.
    if !anomalies_support_crypto(conn)? {
        conn.execute_batch("PRAGMA foreign_keys = OFF;")?;
        let result = (|| -> AppResult<()> {
            let tx = conn.transaction()?;
            tx.execute_batch(SCHEMA_V11)?;
            tx.commit()?;
            Ok(())
        })();
        let _ = conn.execute_batch("PRAGMA foreign_keys = ON;");
        result?;
    }

    // v12: power source columns. Legacy helper/network databases already have
    // them; main-line v11 databases get them here.
    let has_sample_ac = column_exists(conn, "samples", "ac_online")?;
    let has_incident_ac = column_exists(conn, "incident_samples", "ac_online")?;
    if !has_sample_ac && !has_incident_ac {
        let tx = conn.transaction()?;
        tx.execute_batch(SCHEMA_V12)?;
        tx.commit()?;
    } else {
        if !has_sample_ac {
            conn.execute("ALTER TABLE samples ADD COLUMN ac_online INTEGER", [])?;
        }
        if !has_incident_ac {
            conn.execute("ALTER TABLE incident_samples ADD COLUMN ac_online INTEGER", [])?;
        }
    }

    // v13: network samples + speed tests. The SQL is idempotent so legacy
    // helper/network databases at v12 converge without losing data.
    let tx = conn.transaction()?;
    tx.execute_batch(SCHEMA_V13)?;
    tx.commit()?;

    if version < SCHEMA_VERSION {
        conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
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
            "sensor_samples",
            "sensor_hourly",
            "sensor_runtime",
            "network_samples",
            "speed_tests",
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
        assert_eq!(after, SCHEMA_VERSION);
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

    #[test]
    fn v6_database_upgrades_to_v7_extending_anomaly_kinds_and_settings() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        conn.execute_batch(SCHEMA_V1).unwrap();
        conn.execute_batch(SCHEMA_V2).unwrap();
        conn.execute_batch(SCHEMA_V3).unwrap();
        conn.execute_batch(SCHEMA_V4).unwrap();
        conn.execute_batch(SCHEMA_V5).unwrap();
        conn.execute_batch(SCHEMA_V6).unwrap();
        let before: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(before, 6);
        conn.execute(
            "INSERT INTO sessions (id, started_at, last_heartbeat_at, status, app_version, cpu_cores, ram_total_gb)
             VALUES (1, 1000, 1000, 'ACTIVE', '0.1.0', 8, 16.0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO anomalies (id, session_id, kind, severity, started_at, peak_at, value, threshold, unit, score, message, top_process_name, context_json)
             VALUES (9, 1, 'fan_load', 'warning', 1000, 1000, 50.0, 40.0, '%', 1.25, 'carga', 'python.exe', '{}')",
            [],
        )
        .unwrap();
        conn.execute("DELETE FROM anomalies WHERE id = 9", []).unwrap();
        apply(&mut conn).unwrap();
        let after: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(after, SCHEMA_VERSION);
        conn.execute(
            "INSERT INTO anomalies (session_id, kind, severity, started_at, peak_at, value, threshold, unit, score, message, top_process_name, context_json)
             VALUES (1, 'cpu_throttle', 'warning', 2000, 2000, 1200.0, 1600.0, 'MHz', 0.75, 'CPU limitada', 'rustc.exe', '{}')",
            [],
        )
        .unwrap();
        let new_id: i64 = conn
            .query_row("SELECT MAX(id) FROM anomalies", [], |row| row.get(0))
            .unwrap();
        assert!(new_id > 9, "AUTOINCREMENT continues past deleted ids, got {new_id}");
        let settings: Vec<(String, String)> = conn
            .prepare("SELECT key, value FROM settings WHERE key LIKE 'anomaly.cpu_throttle.%' ORDER BY key")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(
            settings,
            vec![
                ("anomaly.cpu_throttle.load_pct".to_string(), "50".to_string()),
                ("anomaly.cpu_throttle.max_mhz".to_string(), "1600".to_string()),
                ("anomaly.cpu_throttle.seconds".to_string(), "5".to_string()),
            ]
        );
        for index in [
            "idx_anomalies_started",
            "idx_anomalies_kind_started",
            "idx_anomalies_top_process",
        ] {
            let count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?1",
                    [index],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(count, 1, "missing index {index}");
        }
    }

    #[test]
    fn v5_database_upgrades_to_v6_adding_sensor_tables() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        conn.execute_batch(SCHEMA_V1).unwrap();
        conn.execute_batch(SCHEMA_V2).unwrap();
        conn.execute_batch(SCHEMA_V3).unwrap();
        conn.execute_batch(SCHEMA_V4).unwrap();
        conn.execute_batch(SCHEMA_V5).unwrap();
        let before: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(before, 5);
        apply(&mut conn).unwrap();
        let after: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(after, SCHEMA_VERSION);
        conn.execute(
            "INSERT INTO sensor_samples (ts, sensor_key, name, sensor_type, unit, value)
             VALUES (1000, 'cpu_package_power_w', 'CPU Package Power', 'Power', 'W', 12.5)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO sensor_hourly (hour_start, sensor_key, name, sensor_type, unit, min, avg, max, count)
             VALUES (0, 'cpu_package_power_w', 'CPU Package Power', 'Power', 'W', 8.0, 11.2, 19.5, 240)",
            [],
        )
        .unwrap();
        let counts: (i64, i64) = conn
            .query_row(
                "SELECT (SELECT COUNT(*) FROM sensor_samples), (SELECT COUNT(*) FROM sensor_hourly)",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(counts, (1, 1));
        let index: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'idx_sensor_samples_ts'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(index, 1);
    }

    #[test]
    fn v5_migration_preserves_anomaly_autoincrement_sequence_for_deleted_ids() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        conn.execute_batch(SCHEMA_V1).unwrap();
        conn.execute_batch(SCHEMA_V2).unwrap();
        conn.execute_batch(SCHEMA_V3).unwrap();
        conn.execute_batch(SCHEMA_V4).unwrap();
        conn.execute(
            "INSERT INTO sessions (id, started_at, last_heartbeat_at, status, app_version, cpu_cores, ram_total_gb)
             VALUES (1, 1000, 1000, 'ACTIVE', '0.1.0', 8, 16.0)",
            [],
        )
        .unwrap();
        for id in [1i64, 2] {
            conn.execute(
                "INSERT INTO anomalies (id, session_id, kind, severity, started_at, peak_at, value, threshold, unit, score, message, context_json)
                 VALUES (?1, 1, 'ssd_latency', 'warning', 1000, 1000, 150.0, 100.0, 'ms', 1.5, 'pico', '{}')",
                [id],
            )
            .unwrap();
        }
        conn.execute("DELETE FROM anomalies", []).unwrap();
        let seq_before: i64 = conn
            .query_row("SELECT seq FROM sqlite_sequence WHERE name = 'anomalies'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(seq_before, 2);
        apply(&mut conn).unwrap();
        conn.execute(
            "INSERT INTO anomalies (session_id, kind, severity, started_at, peak_at, value, threshold, unit, score, message, context_json)
             VALUES (1, 'fan_load', 'warning', 2000, 2000, 50.0, 40.0, '%', 1.25, 'carga', '{}')",
            [],
        )
        .unwrap();
        let new_id: i64 = conn
            .query_row("SELECT MAX(id) FROM anomalies", [], |r| r.get(0))
            .unwrap();
        assert!(
            new_id > 2,
            "AUTOINCREMENT must continue past deleted ids after the v5 rebuild, got id {new_id}"
        );
    }

    #[test]
    fn v4_database_upgrades_to_v5_preserving_anomalies_and_adds_fan_load_kind() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        conn.execute_batch(SCHEMA_V1).unwrap();
        conn.execute_batch(SCHEMA_V2).unwrap();
        conn.execute_batch(SCHEMA_V3).unwrap();
        conn.execute_batch(SCHEMA_V4).unwrap();
        let before: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(before, 4);
        conn.execute(
            "INSERT INTO sessions (id, started_at, last_heartbeat_at, status, app_version, cpu_cores, ram_total_gb)
             VALUES (1, 1000, 1000, 'ACTIVE', '0.1.0', 8, 16.0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO anomalies (id, session_id, kind, severity, started_at, peak_at, value, threshold, unit, score, message, top_process_name, context_json)
             VALUES (7, 1, 'ssd_latency', 'warning', 1000, 1000, 150.0, 100.0, 'ms', 1.5, 'pico', 'python.exe', '{}')",
            [],
        )
        .unwrap();
        apply(&mut conn).unwrap();
        let after: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(after, SCHEMA_VERSION);
        let preserved: (i64, String, f64) = conn
            .query_row(
                "SELECT id, kind, value FROM anomalies WHERE id = 7",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(preserved, (7, "ssd_latency".to_string(), 150.0));
        conn.execute(
            "INSERT INTO anomalies (session_id, kind, severity, started_at, peak_at, value, threshold, unit, score, message, top_process_name, context_json)
             VALUES (1, 'fan_load', 'warning', 2000, 2000, 52.0, 40.0, '%', 1.3, 'carga', 'rustc.exe', '{}')",
            [],
        )
        .unwrap();
        let fan_id: i64 = conn.query_row("SELECT MAX(id) FROM anomalies", [], |row| row.get(0)).unwrap();
        assert!(fan_id > 7, "new fan_load anomaly id continues after preserved rows");
        let settings: Vec<(String, String)> = conn
            .prepare("SELECT key, value FROM settings WHERE key LIKE 'anomaly.fan_load.%' ORDER BY key")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(
            settings,
            vec![
                ("anomaly.fan_load.cpu_pct".to_string(), "40".to_string()),
                ("anomaly.fan_load.window_seconds".to_string(), "60".to_string()),
            ]
        );
        for index in [
            "idx_anomalies_started",
            "idx_anomalies_kind_started",
            "idx_anomalies_top_process",
        ] {
            let count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?1",
                    [index],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(count, 1, "missing index {index}");
        }
    }

    #[test]
    fn v9_database_upgrades_to_v10_preserving_anomalies_and_adds_crypto_mining_kind() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        for schema in [
            SCHEMA_V1, SCHEMA_V2, SCHEMA_V3, SCHEMA_V4, SCHEMA_V5, SCHEMA_V6, SCHEMA_V7,
            SCHEMA_V8, SCHEMA_V9,
        ] {
            conn.execute_batch(schema).unwrap();
        }
        let before: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(before, 9);
        conn.execute(
            "INSERT INTO sessions (id, started_at, last_heartbeat_at, status, app_version, cpu_cores, ram_total_gb)
             VALUES (1, 1000, 1000, 'ACTIVE', '0.1.0', 8, 16.0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO anomalies (id, session_id, kind, severity, started_at, peak_at, value, threshold, unit, score, message, top_process_name, context_json)
             VALUES (12, 1, 'cpu_throttle', 'warning', 1000, 1000, 1100.0, 1600.0, 'MHz', 0.6875, 'cpu limitada', 'rustc.exe', '{}')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO anomalies (id, session_id, kind, severity, started_at, peak_at, value, threshold, unit, score, message, context_json)
             VALUES (13, 1, 'fan_load', 'warning', 2000, 2000, 50.0, 40.0, '%', 1.25, 'carga', '{}')",
            [],
        )
        .unwrap();
        conn.execute("DELETE FROM anomalies WHERE id = 13", []).unwrap();
        apply(&mut conn).unwrap();
        let after: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(after, SCHEMA_VERSION);
        let preserved: (i64, String, f64) = conn
            .query_row(
                "SELECT id, kind, value FROM anomalies WHERE id = 12",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(preserved, (12, "cpu_throttle".to_string(), 1100.0));
        let settings: Vec<(String, String)> = conn
            .prepare("SELECT key, value FROM settings WHERE key LIKE 'anomaly.crypto_mining.%' ORDER BY key")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(
            settings,
            vec![
                ("anomaly.crypto_mining.cpu_pct".to_string(), "1".to_string()),
                ("anomaly.crypto_mining.seconds".to_string(), "3".to_string()),
            ]
        );
        conn.execute(
            "INSERT INTO anomalies (session_id, kind, severity, started_at, peak_at, value, threshold, unit, score, message, top_process_name, context_json)
             VALUES (1, 'crypto_mining', 'warning', 3000, 3000, 42.0, 1.0, '%', 42.0, 'posible minero', 'xmrig.exe', '{}')",
            [],
        )
        .unwrap();
        let mining_id: i64 = conn
            .query_row("SELECT MAX(id) FROM anomalies", [], |row| row.get(0))
            .unwrap();
        assert!(
            mining_id > 13,
            "AUTOINCREMENT must continue past deleted ids after the v10 rebuild, got id {mining_id}"
        );
        let bad = conn.execute(
            "INSERT INTO anomalies (session_id, kind, severity, started_at, peak_at, value, threshold, unit, score, message, context_json)
             VALUES (1, 'unknown_kind', 'warning', 4000, 4000, 1.0, 1.0, '%', 1.0, 'x', '{}')",
            [],
        );
        assert!(bad.is_err(), "unknown anomaly kinds must still be rejected");
        for index in [
            "idx_anomalies_started",
            "idx_anomalies_kind_started",
            "idx_anomalies_top_process",
        ] {
            let count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?1",
                    [index],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(count, 1, "missing index {index}");
        }
    }

    #[test]
    fn v9_database_upgrade_preserves_anomaly_analyses_rows_with_fk_on() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        for schema in [
            SCHEMA_V1, SCHEMA_V2, SCHEMA_V3, SCHEMA_V4, SCHEMA_V5, SCHEMA_V6, SCHEMA_V7,
            SCHEMA_V8, SCHEMA_V9,
        ] {
            conn.execute_batch(schema).unwrap();
        }
        conn.execute(
            "INSERT INTO sessions (id, started_at, last_heartbeat_at, status, app_version, cpu_cores, ram_total_gb)
             VALUES (1, 1000, 1000, 'ACTIVE', '0.1.0', 8, 16.0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO anomalies (id, session_id, kind, severity, started_at, peak_at, value, threshold, unit, score, message, context_json)
             VALUES (12, 1, 'cpu_throttle', 'warning', 1000, 1000, 1100.0, 1600.0, 'MHz', 0.6875, 'cpu limitada', '{}')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO anomaly_analyses (anomaly_id, created_at, updated_at, verdict, summary, recommendation)
             VALUES (12, 3000, 3000, 'benign', 'analisis de hermes', 'nada')",
            [],
        )
        .unwrap();
        apply(&mut conn).unwrap();
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM anomaly_analyses WHERE anomaly_id = 12",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 1, "v10 rebuild must preserve anomaly_analyses rows");
        let summary: String = conn
            .query_row(
                "SELECT summary FROM anomaly_analyses WHERE anomaly_id = 12",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(summary, "analisis de hermes");
        let fk_violations: i64 = conn
            .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(fk_violations, 0);
        let foreign_keys: i64 = conn
            .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
            .unwrap();
        assert_eq!(foreign_keys, 1, "foreign_keys must be restored after v10");
    }

    #[test]
    fn v10_database_upgrades_to_v11_adding_ac_online_columns() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        for schema in [
            SCHEMA_V1, SCHEMA_V2, SCHEMA_V3, SCHEMA_V4, SCHEMA_V5, SCHEMA_V6, SCHEMA_V7,
            SCHEMA_V8, SCHEMA_V9, SCHEMA_V10,
        ] {
            conn.execute_batch(schema).unwrap();
        }
        conn.execute(
            "INSERT INTO sessions (id, started_at, last_heartbeat_at, status, app_version, cpu_cores, ram_total_gb)
             VALUES (1, 1000, 1000, 'ACTIVE', '0.1.0', 8, 16.0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO samples (id, session_id, ts, cpu_pct, ram_used_gb, ram_pct)
             VALUES (7, 1, 5000, 10.0, 8.0, 50.0)",
            [],
        )
        .unwrap();
        apply(&mut conn).unwrap();
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        for table in ["samples", "incident_samples"] {
            let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})")).unwrap();
            let columns: Vec<String> = stmt
                .query_map([], |row| row.get::<_, String>(1))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert!(
                columns.iter().any(|name| name == "ac_online"),
                "{table} must have ac_online after v11"
            );
        }
        let existing: Option<bool> = conn
            .query_row("SELECT ac_online FROM samples WHERE id = 7", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(existing, None, "pre-migration samples keep ac_online NULL");
    }

    #[test]
    fn v11_database_upgrades_to_v12_adding_network_tables_and_preserving_samples() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        for schema in [
            SCHEMA_V1, SCHEMA_V2, SCHEMA_V3, SCHEMA_V4, SCHEMA_V5, SCHEMA_V6, SCHEMA_V7,
            SCHEMA_V8, SCHEMA_V9, SCHEMA_V10, SCHEMA_V11,
        ] {
            conn.execute_batch(schema).unwrap();
        }
        let before: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(before, 11);
        conn.execute(
            "INSERT INTO sessions (id, started_at, last_heartbeat_at, status, app_version, cpu_cores, ram_total_gb)
             VALUES (1, 1000, 1000, 'ACTIVE', '0.1.0', 8, 16.0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO samples (id, session_id, ts, cpu_pct, ram_used_gb, ram_pct)
             VALUES (7, 1, 5000, 10.0, 8.0, 50.0)",
            [],
        )
        .unwrap();

        apply(&mut conn).unwrap();
        let after: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(after, SCHEMA_VERSION);
        let preserved: (i64, f64, Option<bool>) = conn
            .query_row(
                "SELECT id, cpu_pct, ac_online FROM samples WHERE id = 7",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(preserved, (7, 10.0, None));
        for table in ["network_samples", "speed_tests"] {
            let count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                    [table],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(count, 1, "missing table {table}");
        }
        for index in [
            "idx_network_samples_session_ts",
            "idx_network_samples_ts",
            "idx_speed_tests_ts",
        ] {
            let count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?1",
                    [index],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(count, 1, "missing index {index}");
        }
        conn.execute(
            "INSERT INTO network_samples (session_id, ts, rx_mbps, tx_mbps, latency_ms, jitter_ms, loss_pct)
             VALUES (1, 6000, 12.0, 2.0, 25.0, 1.5, 0.0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO speed_tests (ts, down_mbps, up_mbps) VALUES (7000, 90.0, 12.0)",
            [],
        )
        .unwrap();
        let counts: (i64, i64) = conn
            .query_row(
                "SELECT (SELECT COUNT(*) FROM network_samples), (SELECT COUNT(*) FROM speed_tests)",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(counts, (1, 1));
    }

    #[test]
    fn v11_main_lineage_database_upgrades_to_merged_schema() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        for schema in [
            SCHEMA_V1, SCHEMA_V2, SCHEMA_V3, SCHEMA_V4, SCHEMA_V5, SCHEMA_V6, SCHEMA_V7,
            SCHEMA_V8, SCHEMA_V9, SCHEMA_V10,
        ] {
            conn.execute_batch(schema).unwrap();
        }
        conn.pragma_update(None, "user_version", 11).unwrap();
        conn.execute(
            "INSERT INTO sessions (id, started_at, last_heartbeat_at, status, app_version, cpu_cores, ram_total_gb)
             VALUES (1, 1000, 1000, 'ACTIVE', '0.4.1', 8, 16.0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO anomalies (id, session_id, kind, severity, started_at, peak_at, value, threshold, unit, score, message, context_json)
             VALUES (12, 1, 'cpu_throttle', 'warning', 1000, 1000, 1100.0, 1600.0, 'MHz', 0.6875, 'cpu limitada', '{}')",
            [],
        )
        .unwrap();
        apply(&mut conn).unwrap();
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        for table in ["sensor_runtime", "network_samples", "speed_tests"] {
            let count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                    [table],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(count, 1, "missing table {table}");
        }
        for table in ["samples", "incident_samples"] {
            assert!(column_exists(&conn, table, "ac_online").unwrap(), "{table}");
        }
        conn.execute(
            "INSERT INTO anomalies (session_id, kind, severity, started_at, peak_at, value, threshold, unit, score, message, context_json)
             VALUES (1, 'crypto_mining', 'warning', 2000, 2000, 42.0, 1.0, '%', 42.0, 'posible minero', '{}')",
            [],
        )
        .unwrap();
        let kept: String = conn
            .query_row("SELECT kind FROM anomalies WHERE id = 12", [], |row| row.get(0))
            .unwrap();
        assert_eq!(kept, "cpu_throttle");
    }

    #[test]
    fn v12_helper_lineage_database_adds_sensor_runtime_and_converges() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        for schema in [
            SCHEMA_V1, SCHEMA_V2, SCHEMA_V3, SCHEMA_V4, SCHEMA_V5, SCHEMA_V6, SCHEMA_V7,
            SCHEMA_V8, SCHEMA_V9,
        ] {
            conn.execute_batch(schema).unwrap();
        }
        // Legacy embedded-helper schema: crypto + power + network, no sensor_runtime.
        conn.execute_batch(SCHEMA_V11).unwrap();
        conn.execute_batch(SCHEMA_V12).unwrap();
        conn.execute_batch(SCHEMA_V13).unwrap();
        conn.pragma_update(None, "user_version", 12).unwrap();
        conn.execute(
            "INSERT INTO sessions (id, started_at, last_heartbeat_at, status, app_version, cpu_cores, ram_total_gb)
             VALUES (1, 1000, 1000, 'ACTIVE', '0.2.1', 8, 16.0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO samples (id, session_id, ts, cpu_pct, ram_used_gb, ram_pct, ac_online)
             VALUES (7, 1, 5000, 10.0, 8.0, 50.0, 1)",
            [],
        )
        .unwrap();
        apply(&mut conn).unwrap();
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        let runtime_tables: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'sensor_runtime'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(runtime_tables, 1);
        let preserved: (i64, Option<bool>) = conn
            .query_row("SELECT id, ac_online FROM samples WHERE id = 7", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .unwrap();
        assert_eq!(preserved, (7, Some(true)));
        conn.execute(
            "INSERT INTO network_samples (session_id, ts, rx_mbps, tx_mbps) VALUES (1, 6000, 1.0, 1.0)",
            [],
        )
        .unwrap();
    }
}
