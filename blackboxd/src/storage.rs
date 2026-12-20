//! SQLite persistence, retention, sessions, post-mortem recovery, and read queries.

use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use rusqlite::{params, Connection, OpenFlags};
use serde_json::{json, Value};

use crate::domain::{
    classify_incident_kind, AnomalyAlert, AnomalyRecord, EpisodeEvent, EpisodeTracker,
    EpisodeTrackers, IncidentRecord, LinuxSensors, Sample, TopProcess, ANOMALY_RETENTION_SECONDS,
    POSTMORTEM_WINDOW_MS, RETENTION_SECONDS,
};
use crate::RateLimitedLog;

pub(crate) static DB_ERROR_LOG: RateLimitedLog = RateLimitedLog::new(Duration::from_secs(60));

pub struct SharedState {
    pub db: Mutex<Connection>,
    pub hostname: String,
    pub latest: Mutex<Option<Sample>>,
    pub sensors: Mutex<LinuxSensors>,
    pub top_processes: Mutex<Vec<TopProcess>>,
}

fn add_column_if_missing(
    conn: &Connection,
    table: &str,
    column: &str,
    decl: &str,
) -> rusqlite::Result<()> {
    let sql = format!("ALTER TABLE {table} ADD COLUMN {column} {decl}");
    match conn.execute(&sql, []) {
        Ok(_) => Ok(()),
        Err(err) if err.to_string().to_ascii_lowercase().contains("duplicate column name") => {
            Ok(())
        }
        Err(err) => Err(err),
    }
}

pub fn init_db(path: &Path) -> rusqlite::Result<Connection> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    let conn = Connection::open(path)?;
    conn.execute_batch(
        "PRAGMA auto_vacuum = INCREMENTAL;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;
         PRAGMA busy_timeout = 5000;
         PRAGMA journal_size_limit = 4194304;",
    )?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS samples (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             ts INTEGER NOT NULL,
             cpu_pct REAL NOT NULL,
             ram_pct REAL NOT NULL,
             ram_used_mb REAL NOT NULL,
             ram_total_mb REAL NOT NULL,
             load1 REAL NOT NULL,
             disk_read_mb_s REAL NOT NULL,
             disk_write_mb_s REAL NOT NULL,
             psi_cpu_pct REAL,
             psi_mem_pct REAL,
             psi_io_pct REAL
         );
         CREATE INDEX IF NOT EXISTS idx_samples_ts ON samples (ts);
         CREATE TABLE IF NOT EXISTS anomalies (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             ts INTEGER NOT NULL,
             kind TEXT NOT NULL,
             severity TEXT NOT NULL,
             value REAL NOT NULL,
             threshold REAL NOT NULL,
             message TEXT NOT NULL,
             top_process_pid INTEGER,
             top_process_name TEXT
         );
         CREATE INDEX IF NOT EXISTS idx_anomalies_ts ON anomalies (ts);
         CREATE TABLE IF NOT EXISTS sessions (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             started_ts INTEGER NOT NULL,
             last_heartbeat_ts INTEGER NOT NULL,
             ended_ts INTEGER,
             status TEXT NOT NULL,
             boot_time_s INTEGER
         );
         CREATE TABLE IF NOT EXISTS incidents (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             session_id INTEGER NOT NULL UNIQUE,
             detected_ts INTEGER NOT NULL,
             last_heartbeat_ts INTEGER NOT NULL,
             kind TEXT NOT NULL,
             peak_cpu_pct REAL NOT NULL,
             peak_ram_pct REAL NOT NULL,
             peak_psi_io_pct REAL,
             top_process_name TEXT,
             summary_json TEXT NOT NULL
         );",
    )?;
    add_column_if_missing(&conn, "anomalies", "peak_ts", "INTEGER")?;
    add_column_if_missing(&conn, "anomalies", "ended_ts", "INTEGER")?;
    add_column_if_missing(&conn, "anomalies", "peak_value", "REAL")?;
    add_column_if_missing(&conn, "anomalies", "top_process_pid", "INTEGER")?;
    add_column_if_missing(&conn, "anomalies", "top_process_name", "TEXT")?;
    add_column_if_missing(&conn, "samples", "psi_cpu_pct", "REAL")?;
    add_column_if_missing(&conn, "samples", "psi_mem_pct", "REAL")?;
    add_column_if_missing(&conn, "samples", "psi_io_pct", "REAL")?;
    Ok(conn)
}

pub fn open_readonly_db(path: &Path) -> rusqlite::Result<Connection> {
    let conn = if path == Path::new(":memory:") {
        Connection::open_in_memory()?
    } else {
        Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?
    };
    conn.execute_batch(
        "PRAGMA query_only = ON;
         PRAGMA busy_timeout = 5000;",
    )?;
    Ok(conn)
}

fn observe_and_persist(
    conn: &Connection,
    tracker: &mut EpisodeTracker,
    metric: f64,
    ts: i64,
    message: String,
) -> rusqlite::Result<Option<AnomalyAlert>> {
    match tracker.observe(metric, ts, message) {
        EpisodeEvent::None => Ok(None),
        EpisodeEvent::Open {
            kind,
            ts,
            severity,
            value,
            threshold,
            message,
        } => {
            conn.execute(
                "INSERT INTO anomalies
                     (ts, kind, severity, value, threshold, message, peak_ts, ended_ts, peak_value)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?1, NULL, ?4)",
                params![
                    ts,
                    kind,
                    severity.as_str(),
                    value,
                    threshold,
                    message
                ],
            )?;
            let id = conn.last_insert_rowid();
            tracker.activate(id);
            Ok(Some(AnomalyAlert {
                ts,
                kind,
                severity,
                value,
                message,
            }))
        }
        EpisodeEvent::Update {
            id,
            peak_ts,
            peak_value,
            value,
            severity,
            message,
            alert,
        } => {
            conn.execute(
                "UPDATE anomalies
                 SET peak_ts = ?1, peak_value = ?2, value = ?3, severity = ?4, message = ?5
                 WHERE id = ?6",
                params![
                    peak_ts,
                    peak_value,
                    value,
                    severity.as_str(),
                    message,
                    id
                ],
            )?;
            Ok(alert)
        }
        EpisodeEvent::Close { id, ts } => {
            conn.execute(
                "UPDATE anomalies SET ended_ts = ?1 WHERE id = ?2",
                params![ts, id],
            )?;
            Ok(None)
        }
    }
}

#[cfg(test)]
pub fn evaluate_and_persist(
    conn: &Connection,
    sample: &Sample,
    tick: u64,
    trackers: &mut EpisodeTrackers,
) -> rusqlite::Result<Vec<AnomalyAlert>> {
    evaluate_and_persist_with_temp(conn, sample, tick, trackers, None)
}

pub fn evaluate_and_persist_with_temp(
    conn: &Connection,
    sample: &Sample,
    tick: u64,
    trackers: &mut EpisodeTrackers,
    max_temp_c: Option<f64>,
) -> rusqlite::Result<Vec<AnomalyAlert>> {
    conn.execute(
        "INSERT INTO samples (ts, cpu_pct, ram_pct, ram_used_mb, ram_total_mb, load1, disk_read_mb_s, disk_write_mb_s, psi_cpu_pct, psi_mem_pct, psi_io_pct)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            sample.ts,
            sample.cpu_pct,
            sample.ram_pct,
            sample.ram_used_mb,
            sample.ram_total_mb,
            sample.load1,
            sample.disk_read_mb_s,
            sample.disk_write_mb_s,
            sample.psi_cpu_pct,
            sample.psi_mem_pct,
            sample.psi_io_pct,
        ],
    )?;
    conn.execute(
        "UPDATE sessions SET last_heartbeat_ts = ?1 WHERE status = 'ACTIVE'",
        params![sample.ts],
    )?;

    let mut alerts = Vec::new();
    let ram_message = format!(
        "RAM pressure: {:.1}% ({:.0}/{:.0} MB)",
        sample.ram_pct, sample.ram_used_mb, sample.ram_total_mb
    );
    if let Some(alert) = observe_and_persist(
        conn,
        &mut trackers.ram,
        sample.ram_pct,
        sample.ts,
        ram_message,
    )? {
        alerts.push(alert);
    }
    let cpu_message = format!(
        "CPU spike: {:.1}% (load1 {:.2})",
        sample.cpu_pct, sample.load1
    );
    if let Some(alert) = observe_and_persist(
        conn,
        &mut trackers.cpu,
        sample.cpu_pct,
        sample.ts,
        cpu_message,
    )? {
        alerts.push(alert);
    }
    if let Some(psi_io_pct) = sample.psi_io_pct {
        let io_message = format!("I/O stall: {psi_io_pct:.1}% PSI io");
        if let Some(alert) = observe_and_persist(
            conn,
            &mut trackers.io_stall,
            psi_io_pct,
            sample.ts,
            io_message,
        )? {
            alerts.push(alert);
        }
    }
    if let Some(temp_c) = max_temp_c {
        let thermal_message = format!("Thermal: {temp_c:.1} C");
        if let Some(alert) = observe_and_persist(
            conn,
            &mut trackers.thermal,
            temp_c,
            sample.ts,
            thermal_message,
        )? {
            alerts.push(alert);
        }
    }

    if tick % 300 == 0 {
        let sample_cutoff = sample.ts - RETENTION_SECONDS * 1000;
        let anomaly_cutoff = sample.ts - ANOMALY_RETENTION_SECONDS * 1000;
        conn.execute(
            "DELETE FROM samples WHERE ts < ?1",
            params![sample_cutoff],
        )?;
        conn.execute(
            "DELETE FROM anomalies WHERE ts < ?1",
            params![anomaly_cutoff],
        )?;
    }
    Ok(alerts)
}

pub fn recover_and_start_session(
    conn: &Connection,
    current_btime: Option<i64>,
    now_ms: i64,
) -> rusqlite::Result<()> {
    let mut active_sessions: Vec<(i64, i64, Option<i64>)> = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT id, last_heartbeat_ts, boot_time_s
             FROM sessions WHERE status = 'ACTIVE' ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, Option<i64>>(2)?,
            ))
        })?;
        for row in rows {
            active_sessions.push(row?);
        }
    }

    let mut last_closed_heartbeat: Option<i64> = None;
    for (session_id, last_heartbeat_ts, prev_btime) in active_sessions {
        let kind = classify_incident_kind(prev_btime, current_btime);
        let window_start = last_heartbeat_ts.saturating_sub(POSTMORTEM_WINDOW_MS);
        let (peak_cpu_pct, peak_ram_pct, peak_psi_io_pct): (f64, f64, Option<f64>) = conn
            .query_row(
                "SELECT COALESCE(MAX(cpu_pct), 0.0), COALESCE(MAX(ram_pct), 0.0), MAX(psi_io_pct)
                 FROM samples WHERE ts >= ?1 AND ts <= ?2",
                params![window_start, last_heartbeat_ts],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
        let top_process_name: Option<String> = conn
            .query_row(
                "SELECT top_process_name FROM anomalies
                 WHERE ts >= ?1 AND ts <= ?2 AND top_process_name IS NOT NULL
                 ORDER BY ts DESC, id DESC LIMIT 1",
                params![window_start, last_heartbeat_ts],
                |r| r.get::<_, Option<String>>(0),
            )
            .ok()
            .flatten();
        let summary_json = json!({
            "sessionId": session_id,
            "kind": kind,
            "windowStartTs": window_start,
            "lastHeartbeatTs": last_heartbeat_ts,
            "peakCpuPct": peak_cpu_pct,
            "peakRamPct": peak_ram_pct,
            "peakPsiIoPct": peak_psi_io_pct,
            "topProcessName": top_process_name.clone(),
        })
        .to_string();
        conn.execute(
            "INSERT INTO incidents
                 (session_id, detected_ts, last_heartbeat_ts, kind, peak_cpu_pct, peak_ram_pct,
                  peak_psi_io_pct, top_process_name, summary_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                session_id,
                now_ms,
                last_heartbeat_ts,
                kind,
                peak_cpu_pct,
                peak_ram_pct,
                peak_psi_io_pct,
                top_process_name,
                summary_json,
            ],
        )?;
        conn.execute(
            "UPDATE sessions SET status = 'POSTMORTEM', ended_ts = ?1 WHERE id = ?2",
            params![last_heartbeat_ts, session_id],
        )?;
        last_closed_heartbeat = Some(last_heartbeat_ts);
    }

    if let Some(ended_ts) = last_closed_heartbeat {
        conn.execute(
            "UPDATE anomalies SET ended_ts = ?1 WHERE ended_ts IS NULL",
            params![ended_ts],
        )?;
    }

    conn.execute(
        "INSERT INTO sessions (started_ts, last_heartbeat_ts, ended_ts, status, boot_time_s)
         VALUES (?1, ?1, NULL, 'ACTIVE', ?2)",
        params![now_ms, current_btime],
    )?;
    Ok(())
}

pub fn mark_clean_shutdown(conn: &Connection, now_ms: i64) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE sessions SET status = 'CLEAN_SHUTDOWN', ended_ts = ?1 WHERE status = 'ACTIVE'",
        params![now_ms],
    )?;
    Ok(())
}

pub fn attach_top_process_to_alert(
    conn: &Connection,
    alert: &AnomalyAlert,
    top: &TopProcess,
) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE anomalies
         SET top_process_pid = ?1, top_process_name = ?2
         WHERE id = (SELECT id FROM anomalies WHERE kind = ?3 AND ts = ?4 ORDER BY id DESC LIMIT 1)",
        params![top.pid as i64, top.name, alert.kind, alert.ts],
    )?;
    Ok(())
}

pub fn query_recent_samples(conn: &Connection, limit: i64) -> Vec<Value> {
    let mut rows = Vec::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT ts, cpu_pct, ram_pct, ram_used_mb, ram_total_mb, load1, disk_read_mb_s, disk_write_mb_s, psi_cpu_pct, psi_mem_pct, psi_io_pct
         FROM samples ORDER BY ts DESC LIMIT ?1",
    ) {
        if let Ok(iter) = stmt.query_map(params![limit], |r| {
            Ok(json!({
                "ts": r.get::<_, i64>(0)?,
                "cpuPct": r.get::<_, f64>(1)?,
                "ramPct": r.get::<_, f64>(2)?,
                "ramUsedMb": r.get::<_, f64>(3)?,
                "ramTotalMb": r.get::<_, f64>(4)?,
                "load1": r.get::<_, f64>(5)?,
                "diskReadMbS": r.get::<_, f64>(6)?,
                "diskWriteMbS": r.get::<_, f64>(7)?,
                "psiCpuPct": r.get::<_, Option<f64>>(8)?,
                "psiMemPct": r.get::<_, Option<f64>>(9)?,
                "psiIoPct": r.get::<_, Option<f64>>(10)?,
            }))
        }) {
            for item in iter.flatten() {
                rows.push(item);
            }
        }
    }
    rows.reverse();
    rows
}

pub fn query_recent_anomalies(conn: &Connection, limit: i64) -> Vec<AnomalyRecord> {
    let mut rows = Vec::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT id, ts, kind, severity, value, threshold, message, peak_ts, ended_ts, peak_value, top_process_pid, top_process_name
         FROM anomalies ORDER BY ts DESC LIMIT ?1",
    ) {
        if let Ok(iter) = stmt.query_map(params![limit], |r| {
            Ok(AnomalyRecord {
                id: r.get::<_, i64>(0)?,
                ts: r.get::<_, i64>(1)?,
                kind: r.get::<_, String>(2)?,
                severity: r.get::<_, String>(3)?,
                value: r.get::<_, f64>(4)?,
                threshold: r.get::<_, f64>(5)?,
                message: r.get::<_, String>(6)?,
                peak_ts: r.get::<_, Option<i64>>(7)?,
                ended_ts: r.get::<_, Option<i64>>(8)?,
                peak_value: r.get::<_, Option<f64>>(9)?,
                top_process_pid: r.get::<_, Option<i64>>(10)?,
                top_process_name: r.get::<_, Option<String>>(11)?,
            })
        }) {
            for item in iter.flatten() {
                rows.push(item);
            }
        }
    }
    rows
}

pub fn query_latest_incident(conn: &Connection) -> Option<IncidentRecord> {
    conn.query_row(
        "SELECT id, session_id, detected_ts, last_heartbeat_ts, kind, peak_cpu_pct, peak_ram_pct, peak_psi_io_pct, top_process_name, summary_json
         FROM incidents ORDER BY id DESC LIMIT 1",
        [],
        |r| {
            let summary_raw: String = r.get(9)?;
            let summary_json: Value =
                serde_json::from_str(&summary_raw).unwrap_or(Value::String(summary_raw));
            Ok(IncidentRecord {
                id: r.get::<_, i64>(0)?,
                session_id: r.get::<_, i64>(1)?,
                detected_ts: r.get::<_, i64>(2)?,
                last_heartbeat_ts: r.get::<_, i64>(3)?,
                kind: r.get::<_, String>(4)?,
                peak_cpu_pct: r.get::<_, f64>(5)?,
                peak_ram_pct: r.get::<_, f64>(6)?,
                peak_psi_io_pct: r.get::<_, Option<f64>>(7)?,
                top_process_name: r.get::<_, Option<String>>(8)?,
                summary_json,
            })
        },
    )
    .ok()
}

#[cfg(target_os = "linux")]
pub fn record_crypto_mining_anomaly(
    conn: &Connection,
    now_ms: i64,
    proc_info: &crate::domain::MiningProcess,
) -> rusqlite::Result<Value> {
    let message = format!(
        "Crypto mining detected: {} (pid {}) — {}",
        proc_info.name, proc_info.pid, proc_info.reason
    );
    conn.execute(
        "INSERT INTO anomalies (ts, kind, severity, value, threshold, message, peak_ts, ended_ts, peak_value, top_process_pid, top_process_name)
         VALUES (?1, 'crypto_mining', 'critical', 1.0, 1.0, ?2, ?1, ?1, 1.0, ?3, ?4)",
        params![now_ms, message, proc_info.pid as i64, proc_info.name],
    )?;
    Ok(serde_json::json!({
        "ts": now_ms,
        "kind": "crypto_mining",
        "severity": "critical",
        "value": 1.0,
        "message": message,
    }))
}

#[cfg(target_os = "linux")]
pub fn record_simple_anomaly(
    conn: &Connection,
    now_ms: i64,
    kind: &str,
    severity: &str,
    value: f64,
    threshold: f64,
    message: &str,
) -> rusqlite::Result<Value> {
    conn.execute(
        "INSERT INTO anomalies (ts, kind, severity, value, threshold, message, peak_ts, ended_ts, peak_value)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?1, ?1, ?4)",
        params![now_ms, kind, severity, value, threshold, message],
    )?;
    Ok(serde_json::json!({
        "ts": now_ms,
        "kind": kind,
        "severity": severity,
        "value": value,
        "message": message,
    }))
}
