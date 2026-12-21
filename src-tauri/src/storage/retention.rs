use rusqlite::{params, Connection};
use serde::Serialize;

use crate::error::AppResult;
use crate::models::Settings;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RetentionReport {
    pub samples_deleted: usize,
    pub anomalies_deleted: usize,
    pub incidents_deleted: usize,
    pub sensor_samples_deleted: usize,
    pub network_samples_deleted: usize,
}

const TELEMETRY_BATCH: i64 = 2_000;

/// Applies the rolling retention policy inside the writer connection.
///
/// * `samples` older than `retention.telemetry_hours` are removed in bounded
///   batches (FK cascade removes their `top_processes`; anomaly references are
///   set to NULL). Frozen `incident_*` copies are never touched.
/// * `sensor_samples` follow telemetry retention but are kept at least 48 h so
///   the hourly rollup recompute (last two complete hours) never reads partial
///   raw data; `sensor_hourly` rollups are kept for one year.
/// * `network_samples` follow telemetry retention in bounded batches like
///   `samples`.
/// * `speed_tests` are manual on-demand snapshots kept indefinitely: volume is
///   bounded by user clicks and the UI shows the last test regardless of the
///   telemetry window.
/// * `anomalies` older than `retention.anomalies_days` are removed (0 = keep).
/// * `incidents` older than `retention.incidents_days` are removed (0 = never).
pub fn run(conn: &mut Connection, settings: &Settings, now_ms: i64) -> AppResult<RetentionReport> {
    let mut report = RetentionReport::default();

    let telemetry_cutoff = now_ms - (settings.retention_telemetry_hours as i64) * 3_600_000;
    loop {
        let deleted = conn.execute(
            "DELETE FROM samples WHERE id IN (SELECT id FROM samples WHERE ts < ?1 LIMIT ?2)",
            params![telemetry_cutoff, TELEMETRY_BATCH],
        )?;
        report.samples_deleted += deleted;
        if deleted == 0 {
            break;
        }
    }
    loop {
        let deleted = conn.execute(
            "DELETE FROM network_samples WHERE id IN
                (SELECT id FROM network_samples WHERE ts < ?1 LIMIT ?2)",
            params![telemetry_cutoff, TELEMETRY_BATCH],
        )?;
        report.network_samples_deleted += deleted;
        if deleted == 0 {
            break;
        }
    }
    let sensor_cutoff = telemetry_cutoff.min(now_ms - 48 * 3_600_000);
    report.sensor_samples_deleted = conn.execute(
        "DELETE FROM sensor_samples WHERE ts < ?1",
        params![sensor_cutoff],
    )?;
    let hourly_cutoff = now_ms - 365 * 86_400_000;
    conn.execute(
        "DELETE FROM sensor_hourly WHERE hour_start < ?1",
        params![hourly_cutoff],
    )?;

    if settings.retention_anomalies_days > 0 {
        let cutoff = now_ms - (settings.retention_anomalies_days as i64) * 86_400_000;
        report.anomalies_deleted = conn.execute(
            "DELETE FROM anomalies WHERE started_at < ?1",
            params![cutoff],
        )?;
    }

    if settings.retention_incidents_days > 0 {
        let cutoff = now_ms - (settings.retention_incidents_days as i64) * 86_400_000;
        report.incidents_deleted = conn.execute(
            "DELETE FROM incidents WHERE detected_at < ?1",
            params![cutoff],
        )?;
    }

    if report.samples_deleted > 0
        || report.anomalies_deleted > 0
        || report.incidents_deleted > 0
        || report.sensor_samples_deleted > 0
        || report.network_samples_deleted > 0
    {
        // Best effort: reclaim free pages incrementally and checkpoint the WAL
        // without ever failing the retention pass.
        let _ = conn.execute_batch("PRAGMA incremental_vacuum(512);");
        let _ = conn.query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |row| {
            row.get::<_, i64>(0)
        });
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Anomaly, Incident};
    use crate::storage::migrations::test_connection;
    use crate::storage::repository as repo;

    #[test]
    fn retention_purges_only_old_live_telemetry_and_keeps_incidents() {
        let mut conn = test_connection();
        let now = 100_000_000i64;
        let session_id =
            repo::create_session(&conn, now - 50 * 3_600_000, "0.1.0", 8, 16.0, Some(1)).unwrap();

        // One old sample (26 h) and one recent sample (1 h).
        let old_ts = now - 26 * 3_600_000;
        let new_ts = now - 3_600_000;
        let s = |ts: i64| crate::models::Sample { ts, ram_used_gb: 8.0, ram_pct: 50.0, ..Default::default() };

        repo::insert_sample_tx(
            &mut conn,
            session_id,
            &s(old_ts),
            &[crate::models::ProcessUsage { pid: 1, name: "old.exe".into(), ..Default::default() }],
        )
        .unwrap();
        repo::insert_sample_tx(
            &mut conn,
            session_id,
            &s(new_ts),
            &[crate::models::ProcessUsage { pid: 2, name: "new.exe".into(), ..Default::default() }],
        )
        .unwrap();

        // Frozen incident over the old window must survive retention.
        let incident_id = repo::insert_incident(
            &conn,
            &Incident {
                session_id,
                detected_at: now - 25 * 3_600_000,
                last_heartbeat_at: old_ts,
                window_start_at: old_ts - 300_000,
                kind: "sudden_shutdown".into(),
                headline: "test".into(),
                summary: serde_json::json!({}),
                created_at: now,
                ..Default::default()
            },
        )
        .unwrap();
        let (frozen, _) =
            repo::freeze_incident_window(&conn, incident_id, session_id, old_ts - 300_000, old_ts)
                .unwrap();
        assert_eq!(frozen, 1);

        // Old anomaly (40 days) and a fresh one.
        let old_anomaly = Anomaly {
            session_id,
            kind: "ram_pressure".into(),
            severity: "warning".into(),
            started_at: now - 40 * 86_400_000,
            peak_at: now - 40 * 86_400_000,
            value: 91.0,
            threshold: 90.0,
            unit: "%".into(),
            score: 1.01,
            message: "old".into(),
            ..Default::default()
        };
        repo::insert_anomaly(&conn, &old_anomaly).unwrap();
        let fresh_anomaly = Anomaly { started_at: new_ts, peak_at: new_ts, ..old_anomaly };
        repo::insert_anomaly(&conn, &fresh_anomaly).unwrap();

        let old_sensor = crate::models::ExtraSensor {
            key: "cpu_package_power_w".into(),
            name: "CPU Package Power".into(),
            sensor_type: "Power".into(),
            unit: "W".into(),
            value: 12.0,
        };
        // Sensor samples keep at least 48 h even with 24 h telemetry retention.
        repo::insert_sensor_samples(&conn, now - 50 * 3_600_000, &[old_sensor.clone()]).unwrap();
        repo::insert_sensor_samples(&conn, new_ts, &[old_sensor]).unwrap();
        repo::sync_sensor_hourly(&conn, now).unwrap();

        let report = run(&mut conn, &Settings::default(), now).unwrap();
        assert_eq!(report.samples_deleted, 1);
        assert_eq!(report.anomalies_deleted, 1);
        assert_eq!(report.incidents_deleted, 0);
        assert_eq!(report.sensor_samples_deleted, 1, "old extra sensor sample purged");
        let sensor_left: i64 = conn
            .query_row("SELECT COUNT(*) FROM sensor_samples", [], |r| r.get(0))
            .unwrap();
        assert_eq!(sensor_left, 1);
        let hourly_left: i64 = conn
            .query_row("SELECT COUNT(*) FROM sensor_hourly", [], |r| r.get(0))
            .unwrap();
        assert!(hourly_left >= 1, "hourly rollups survive raw retention");

        let remaining: i64 = conn
            .query_row("SELECT COUNT(*) FROM samples", [], |r| r.get(0))
            .unwrap();
        assert_eq!(remaining, 1);
        let old_top: i64 = conn
            .query_row("SELECT COUNT(*) FROM top_processes WHERE name = 'old.exe'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(old_top, 0, "FK cascade removes top_processes of deleted samples");
        let frozen_left: i64 = conn
            .query_row("SELECT COUNT(*) FROM incident_samples", [], |r| r.get(0))
            .unwrap();
        assert_eq!(frozen_left, 1, "frozen incident copy survives");
        let anomalies_left: i64 = conn
            .query_row("SELECT COUNT(*) FROM anomalies", [], |r| r.get(0))
            .unwrap();
        assert_eq!(anomalies_left, 1);
    }

    #[test]
    fn retention_prunes_old_network_samples_and_keeps_speed_tests() {
        let mut conn = test_connection();
        let now = 100_000_000i64;
        let session_id =
            repo::create_session(&conn, now - 50 * 3_600_000, "0.1.0", 8, 16.0, Some(1)).unwrap();
        let old_ts = now - 26 * 3_600_000;
        let new_ts = now - 3_600_000;
        let stats = crate::models::NetworkStats {
            rx_mbps: Some(10.0),
            tx_mbps: Some(2.0),
            latency_ms: Some(25.0),
            jitter_ms: Some(1.5),
            loss_pct: Some(0.0),
        };
        repo::insert_network_sample(&conn, session_id, old_ts, &stats).unwrap();
        repo::insert_network_sample(&conn, session_id, new_ts, &stats).unwrap();

        let old_speed = repo::insert_speed_test(
            &conn,
            now - 400 * 86_400_000,
            50.0,
            10.0,
            None,
            None,
            None,
        )
        .unwrap();
        let fresh_speed =
            repo::insert_speed_test(&conn, new_ts, 80.0, 12.0, Some(12.0), None, None).unwrap();

        let report = run(&mut conn, &Settings::default(), now).unwrap();
        assert_eq!(report.samples_deleted, 0);
        assert_eq!(report.network_samples_deleted, 1);
        let left: i64 = conn
            .query_row("SELECT COUNT(*) FROM network_samples", [], |r| r.get(0))
            .unwrap();
        assert_eq!(left, 1, "old network sample pruned, fresh tick kept");
        let remaining: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM network_samples WHERE ts = ?1",
                [old_ts],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(remaining, 0);
        let speed_left: i64 = conn
            .query_row("SELECT COUNT(*) FROM speed_tests", [], |r| r.get(0))
            .unwrap();
        assert_eq!(speed_left, 2, "speed-tests are kept outside telemetry retention");
        assert_eq!(repo::latest_speed_test(&conn).unwrap(), Some(fresh_speed));
        assert!(repo::latest_speed_test(&conn).unwrap().unwrap().id > old_speed.id);
    }
}
