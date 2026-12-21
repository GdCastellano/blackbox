//! Typed SQL layer. Every function takes a plain `rusqlite::Connection` so the
//! same code runs against the writer connection and against in-memory test
//! databases.

use rusqlite::types::Value as SqlValue;
use rusqlite::{params, params_from_iter, Connection, OptionalExtension, Row};
use serde_json::Value as JsonValue;

use crate::error::AppResult;
use crate::models::*;

const SAMPLE_COLUMNS: &str = "id, session_id, ts, cpu_pct, cpu_freq_mhz, ram_used_gb, ram_pct, commit_used_gb, commit_pct, disk_latency_ms, disk_read_latency_ms, disk_write_latency_ms, disk_queue_length, disk_read_mb_s, disk_write_mb_s, disk_busy_pct, cpu_temp_c, ssd_temp_c, fan_rpm, ac_online";

const SAMPLE_FIELDS: &str = "session_id, ts, cpu_pct, cpu_freq_mhz, ram_used_gb, ram_pct, commit_used_gb, commit_pct, disk_latency_ms, disk_read_latency_ms, disk_write_latency_ms, disk_queue_length, disk_read_mb_s, disk_write_mb_s, disk_busy_pct, cpu_temp_c, ssd_temp_c, fan_rpm, ac_online";

const SAMPLE_PLACEHOLDERS: &str =
    "?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19";

const ANOMALY_COLUMNS: &str = "id, session_id, kind, severity, started_at, peak_at, ended_at, value, threshold, unit, score, message, top_process_name, top_process_pid, sample_id, context_json";

const ANOMALY_INSERT_COLUMNS: &str = "session_id, kind, severity, started_at, peak_at, ended_at, value, threshold, unit, score, message, top_process_name, top_process_pid, sample_id, context_json";

const ANOMALY_INSERT_PLACEHOLDERS: &str =
    "?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15";

const INCIDENT_COLUMNS: &str = "id, session_id, detected_at, last_heartbeat_at, window_start_at, kind, headline, summary_json, created_at";

const SESSION_COLUMNS: &str = "id, started_at, ended_at, last_heartbeat_at, status, app_version, cpu_cores, ram_total_gb, os_boot_time";

const NETWORK_COLUMNS: &str = "rx_mbps, tx_mbps, latency_ms, jitter_ms, loss_pct";

const SPEED_TEST_COLUMNS: &str = "id, ts, down_mbps, up_mbps, latency_ms, jitter_ms, loss_pct";

// ---------------------------------------------------------------------------
// Row mappers
// ---------------------------------------------------------------------------

fn sample_from_row(row: &Row<'_>) -> rusqlite::Result<Sample> {
    Ok(Sample {
        id: row.get(0)?,
        session_id: row.get(1)?,
        ts: row.get(2)?,
        cpu_pct: row.get(3)?,
        cpu_freq_mhz: row.get(4)?,
        ram_used_gb: row.get(5)?,
        ram_pct: row.get(6)?,
        commit_used_gb: row.get(7)?,
        commit_pct: row.get(8)?,
        disk_latency_ms: row.get(9)?,
        disk_read_latency_ms: row.get(10)?,
        disk_write_latency_ms: row.get(11)?,
        disk_queue_length: row.get(12)?,
        disk_read_mb_s: row.get(13)?,
        disk_write_mb_s: row.get(14)?,
        disk_busy_pct: row.get(15)?,
        cpu_temp_c: row.get(16)?,
        ssd_temp_c: row.get(17)?,
        fan_rpm: row.get(18)?,
        ac_online: row.get(19)?,
    })
}

fn process_usage_from_row(row: &Row<'_>) -> rusqlite::Result<ProcessUsage> {
    Ok(ProcessUsage {
        pid: row.get(0)?,
        name: row.get(1)?,
        cpu_pct: row.get(2)?,
        ram_mb: row.get(3)?,
        disk_read_mb_s: row.get(4)?,
        disk_write_mb_s: row.get(5)?,
        rank_cpu: row.get(6)?,
        rank_io: row.get(7)?,
    })
}

fn session_from_row(row: &Row<'_>) -> rusqlite::Result<Session> {
    Ok(Session {
        id: row.get(0)?,
        started_at: row.get(1)?,
        ended_at: row.get(2)?,
        last_heartbeat_at: row.get(3)?,
        status: row.get(4)?,
        app_version: row.get(5)?,
        cpu_cores: row.get(6)?,
        ram_total_gb: row.get(7)?,
        os_boot_time: row.get(8)?,
    })
}

fn parse_json_column(raw: String) -> JsonValue {
    serde_json::from_str(&raw).unwrap_or(JsonValue::Null)
}

fn anomaly_from_row(row: &Row<'_>) -> rusqlite::Result<Anomaly> {
    Ok(Anomaly {
        id: row.get(0)?,
        session_id: row.get(1)?,
        kind: row.get(2)?,
        severity: row.get(3)?,
        started_at: row.get(4)?,
        peak_at: row.get(5)?,
        ended_at: row.get(6)?,
        value: row.get(7)?,
        threshold: row.get(8)?,
        unit: row.get(9)?,
        score: row.get(10)?,
        message: row.get(11)?,
        top_process_name: row.get(12)?,
        top_process_pid: row.get(13)?,
        sample_id: row.get(14)?,
        context: parse_json_column(row.get::<_, String>(15)?),
    })
}

fn incident_from_row(row: &Row<'_>) -> rusqlite::Result<Incident> {
    Ok(Incident {
        id: row.get(0)?,
        session_id: row.get(1)?,
        detected_at: row.get(2)?,
        last_heartbeat_at: row.get(3)?,
        window_start_at: row.get(4)?,
        kind: row.get(5)?,
        headline: row.get(6)?,
        summary: parse_json_column(row.get::<_, String>(7)?),
        created_at: row.get(8)?,
    })
}

fn network_stats_from_row(row: &Row<'_>) -> rusqlite::Result<NetworkStats> {
    Ok(NetworkStats {
        rx_mbps: row.get(0)?,
        tx_mbps: row.get(1)?,
        latency_ms: row.get(2)?,
        jitter_ms: row.get(3)?,
        loss_pct: row.get(4)?,
    })
}

fn speed_test_from_row(row: &Row<'_>) -> rusqlite::Result<SpeedTestResult> {
    Ok(SpeedTestResult {
        id: row.get(0)?,
        ts: row.get(1)?,
        down_mbps: row.get(2)?,
        up_mbps: row.get(3)?,
        latency_ms: row.get(4)?,
        jitter_ms: row.get(5)?,
        loss_pct: row.get(6)?,
    })
}

fn incident_event_from_row(row: &Row<'_>) -> rusqlite::Result<IncidentEvent> {
    Ok(IncidentEvent {
        id: row.get(0)?,
        incident_id: row.get(1)?,
        ts: row.get(2)?,
        log_name: row.get(3)?,
        provider: row.get(4)?,
        event_id: row.get(5)?,
        level: row.get(6)?,
        record_id: row.get(7)?,
        scope: row.get(8)?,
        message: row.get(9)?,
    })
}

fn incident_process_from_row(row: &Row<'_>) -> rusqlite::Result<IncidentProcess> {
    Ok(IncidentProcess {
        ts: row.get(0)?,
        pid: row.get(1)?,
        name: row.get(2)?,
        cpu_pct: row.get(3)?,
        ram_mb: row.get(4)?,
        disk_read_mb_s: row.get(5)?,
        disk_write_mb_s: row.get(6)?,
        rank_cpu: row.get(7)?,
        rank_io: row.get(8)?,
    })
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

pub fn load_settings(conn: &Connection) -> AppResult<Settings> {
    let mut stmt = conn.prepare("SELECT key, value FROM settings")?;
    let rows = stmt
        .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Settings::from_pairs(&rows))
}

pub fn save_settings(conn: &mut Connection, settings: &Settings) -> AppResult<()> {
    let now = now_ms();
    let tx = conn.transaction()?;
    {
        let mut stmt = tx.prepare(
            "INSERT INTO settings (key, value, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        )?;
        for (key, value) in settings.to_pairs() {
            stmt.execute(params![key, value, now])?;
        }
    }
    tx.commit()?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

pub fn latest_session(conn: &Connection) -> AppResult<Option<Session>> {
    let sql = format!("SELECT {SESSION_COLUMNS} FROM sessions ORDER BY id DESC LIMIT 1");
    Ok(conn.query_row(&sql, [], session_from_row).optional()?)
}

pub fn get_session(conn: &Connection, session_id: i64) -> AppResult<Option<Session>> {
    let sql = format!("SELECT {SESSION_COLUMNS} FROM sessions WHERE id = ?1");
    Ok(conn
        .query_row(&sql, params![session_id], session_from_row)
        .optional()?)
}

/// Most recent session that was never closed cleanly. Called at startup
/// before a new session exists.
pub fn find_unclean_session(conn: &Connection) -> AppResult<Option<Session>> {
    let sql = format!(
        "SELECT {SESSION_COLUMNS} FROM sessions WHERE status = 'ACTIVE' ORDER BY id DESC LIMIT 1"
    );
    Ok(conn.query_row(&sql, [], session_from_row).optional()?)
}

pub fn create_session(
    conn: &Connection,
    started_at: i64,
    app_version: &str,
    cpu_cores: u32,
    ram_total_gb: f64,
    os_boot_time: Option<i64>,
) -> AppResult<i64> {
    conn.execute(
        "INSERT INTO sessions (started_at, last_heartbeat_at, status, app_version, cpu_cores, ram_total_gb, os_boot_time)
         VALUES (?1, ?1, 'ACTIVE', ?2, ?3, ?4, ?5)",
        params![started_at, app_version, cpu_cores, ram_total_gb, os_boot_time],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn mark_session_clean(conn: &Connection, session_id: i64, ended_at: i64) -> AppResult<usize> {
    let changed = conn.execute(
        "UPDATE sessions SET status = 'CLEAN_SHUTDOWN', ended_at = ?2 WHERE id = ?1 AND status = 'ACTIVE'",
        params![session_id, ended_at],
    )?;
    Ok(changed)
}

/// Reverts the `CLEAN_SHUTDOWN` marker written while Windows was preparing a
/// shutdown that was later canceled (another app or the user aborted it).
pub fn restore_session_active(conn: &Connection, session_id: i64) -> AppResult<usize> {
    let changed = conn.execute(
        "UPDATE sessions SET status = 'ACTIVE', ended_at = NULL WHERE id = ?1 AND status = 'CLEAN_SHUTDOWN'",
        params![session_id],
    )?;
    Ok(changed)
}

pub fn mark_session_postmortem(
    conn: &Connection,
    session_id: i64,
    last_heartbeat_at: i64,
) -> AppResult<usize> {
    let changed = conn.execute(
        "UPDATE sessions SET status = 'POSTMORTEM', ended_at = ?2 WHERE id = ?1 AND status = 'ACTIVE'",
        params![session_id, last_heartbeat_at],
    )?;
    Ok(changed)
}

// ---------------------------------------------------------------------------
// Samples + top processes
// ---------------------------------------------------------------------------

/// One 1 Hz tick in a single transaction: sample row + top processes +
/// `sessions.last_heartbeat_at`. With WAL + `synchronous = FULL` this is the
/// fsync boundary that makes the last captured second durable.
pub fn insert_sample_tx(
    conn: &mut Connection,
    session_id: i64,
    sample: &Sample,
    processes: &[ProcessUsage],
) -> AppResult<i64> {
    let tx = conn.transaction()?;
    tx.execute(
        &format!("INSERT INTO samples ({SAMPLE_FIELDS}) VALUES ({SAMPLE_PLACEHOLDERS})"),
        params![
            session_id,
            sample.ts,
            sample.cpu_pct,
            sample.cpu_freq_mhz,
            sample.ram_used_gb,
            sample.ram_pct,
            sample.commit_used_gb,
            sample.commit_pct,
            sample.disk_latency_ms,
            sample.disk_read_latency_ms,
            sample.disk_write_latency_ms,
            sample.disk_queue_length,
            sample.disk_read_mb_s,
            sample.disk_write_mb_s,
            sample.disk_busy_pct,
            sample.cpu_temp_c,
            sample.ssd_temp_c,
            sample.fan_rpm,
            sample.ac_online,
        ],
    )?;
    let sample_id = tx.last_insert_rowid();

    {
        let mut stmt = tx.prepare(
            "INSERT INTO top_processes (sample_id, ts, pid, name, cpu_pct, ram_mb, disk_read_mb_s, disk_write_mb_s, rank_cpu, rank_io)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        )?;
        for p in processes {
            stmt.execute(params![
                sample_id,
                sample.ts,
                p.pid,
                p.name,
                p.cpu_pct,
                p.ram_mb,
                p.disk_read_mb_s,
                p.disk_write_mb_s,
                p.rank_cpu,
                p.rank_io,
            ])?;
        }
    }

    tx.execute(
        "UPDATE sessions SET last_heartbeat_at = ?2 WHERE id = ?1",
        params![session_id, sample.ts],
    )?;
    tx.commit()?;
    Ok(sample_id)
}

pub fn fetch_samples_range(
    conn: &Connection,
    session_id: i64,
    from_ts: i64,
    to_ts: i64,
) -> AppResult<Vec<Sample>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {SAMPLE_COLUMNS} FROM samples WHERE session_id = ?1 AND ts >= ?2 AND ts <= ?3 ORDER BY ts ASC, id ASC"
    ))?;
    let rows = stmt
        .query_map(params![session_id, from_ts, to_ts], sample_from_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn fetch_last_samples(
    conn: &Connection,
    session_id: i64,
    limit: u32,
) -> AppResult<Vec<Sample>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {SAMPLE_COLUMNS} FROM samples WHERE session_id = ?1 ORDER BY ts DESC, id DESC LIMIT ?2"
    ))?;
    let mut rows = stmt
        .query_map(params![session_id, limit as i64], sample_from_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    rows.reverse();
    Ok(rows)
}

pub fn fetch_latest_sample(conn: &Connection) -> AppResult<Option<Sample>> {
    let sql = format!(
        "SELECT {SAMPLE_COLUMNS} FROM samples ORDER BY ts DESC, id DESC LIMIT 1"
    );
    Ok(conn.query_row(&sql, [], sample_from_row).optional()?)
}

pub fn fetch_top_processes(conn: &Connection, sample_id: i64) -> AppResult<Vec<ProcessUsage>> {
    let mut stmt = conn.prepare(
        "SELECT pid, name, cpu_pct, ram_mb, disk_read_mb_s, disk_write_mb_s, rank_cpu, rank_io
         FROM top_processes WHERE sample_id = ?1
         ORDER BY CASE WHEN rank_cpu IS NULL THEN 1 ELSE 0 END, rank_cpu ASC,
                  CASE WHEN rank_io IS NULL THEN 1 ELSE 0 END, rank_io ASC, pid ASC",
    )?;
    let rows = stmt
        .query_map(params![sample_id], process_usage_from_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// Fetches samples across any session in `[from_ms, to_ms]`, downsampling
/// uniformly to at most `max_points` (while always keeping the first and last
/// points) so 24 h DVR views stay snappy.
pub fn fetch_samples_window(
    conn: &Connection,
    from_ms: i64,
    to_ms: i64,
    max_points: usize,
) -> AppResult<(usize, Vec<Sample>)> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {SAMPLE_COLUMNS} FROM samples WHERE ts >= ?1 AND ts <= ?2 ORDER BY ts ASC, id ASC"
    ))?;
    let all = stmt
        .query_map(params![from_ms, to_ms], sample_from_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let total = all.len();
    let cap = max_points.max(60);
    if total <= cap {
        return Ok((total, all));
    }
    let step = (total - 1) as f64 / (cap - 1) as f64;
    let mut sampled = Vec::with_capacity(cap);
    for i in 0..cap {
        let idx = ((i as f64) * step).round() as usize;
        let clamped = idx.min(total - 1);
        sampled.push(all[clamped].clone());
    }
    Ok((total, sampled))
}

// ---------------------------------------------------------------------------
// Anomalies
// ---------------------------------------------------------------------------

pub fn insert_anomaly(conn: &Connection, anomaly: &Anomaly) -> AppResult<i64> {
    let context_json = serde_json::to_string(&anomaly.context)?;
    conn.execute(
        &format!(
            "INSERT INTO anomalies ({ANOMALY_INSERT_COLUMNS}) VALUES ({ANOMALY_INSERT_PLACEHOLDERS})"
        ),
        params![
            anomaly.session_id,
            anomaly.kind,
            anomaly.severity,
            anomaly.started_at,
            anomaly.peak_at,
            anomaly.ended_at,
            anomaly.value,
            anomaly.threshold,
            anomaly.unit,
            anomaly.score,
            anomaly.message,
            anomaly.top_process_name,
            anomaly.top_process_pid,
            anomaly.sample_id,
            context_json,
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

/// Updates the peak snapshot of an open episode (worse second seen so far).
pub fn update_anomaly_peak(conn: &Connection, anomaly: &Anomaly) -> AppResult<()> {
    let context_json = serde_json::to_string(&anomaly.context)?;
    conn.execute(
        "UPDATE anomalies SET severity = ?2, peak_at = ?3, value = ?4, threshold = ?5, unit = ?6, score = ?7,
                message = ?8, top_process_name = ?9, top_process_pid = ?10, sample_id = ?11, context_json = ?12
         WHERE id = ?1",
        params![
            anomaly.id,
            anomaly.severity,
            anomaly.peak_at,
            anomaly.value,
            anomaly.threshold,
            anomaly.unit,
            anomaly.score,
            anomaly.message,
            anomaly.top_process_name,
            anomaly.top_process_pid,
            anomaly.sample_id,
            context_json,
        ],
    )?;
    Ok(())
}

pub fn close_anomaly(conn: &Connection, anomaly_id: i64, ended_at: i64) -> AppResult<()> {
    conn.execute(
        "UPDATE anomalies SET ended_at = ?2 WHERE id = ?1",
        params![anomaly_id, ended_at],
    )?;
    Ok(())
}

pub fn close_open_anomalies(
    conn: &Connection,
    session_id: i64,
    ended_at: i64,
) -> AppResult<usize> {
    let changed = conn.execute(
        "UPDATE anomalies SET ended_at = ?2 WHERE session_id = ?1 AND ended_at IS NULL",
        params![session_id, ended_at],
    )?;
    Ok(changed)
}

/// Closes anomalies left open by previous sessions (for example when Windows
/// terminated the process before the session-end cleanup finished). `ended_at`
/// is the owning session's end (or last heartbeat), never the next boot time.
pub fn close_stale_open_anomalies(conn: &Connection, keep_session_id: i64) -> AppResult<usize> {
    let changed = conn.execute(
        "UPDATE anomalies
         SET ended_at = COALESCE(
             (SELECT s.ended_at FROM sessions s WHERE s.id = anomalies.session_id),
             (SELECT s.last_heartbeat_at FROM sessions s WHERE s.id = anomalies.session_id),
             peak_at
         )
         WHERE ended_at IS NULL AND session_id <> ?1",
        params![keep_session_id],
    )?;
    Ok(changed)
}

pub fn list_anomalies(conn: &Connection, filter: &AnomalyFilter) -> AppResult<Vec<Anomaly>> {
    let mut sql = format!("SELECT {ANOMALY_COLUMNS} FROM anomalies WHERE 1 = 1");
    let mut args: Vec<SqlValue> = Vec::new();

    if let Some(kind) = filter.kind.as_deref().filter(|k| !k.is_empty()) {
        sql.push_str(" AND kind = ?");
        args.push(SqlValue::Text(kind.to_string()));
    }
    if let Some(severity) = filter.severity.as_deref().filter(|s| !s.is_empty()) {
        sql.push_str(" AND severity = ?");
        args.push(SqlValue::Text(severity.to_string()));
    }
    if let Some(since) = filter.since_ms {
        sql.push_str(" AND started_at >= ?");
        args.push(SqlValue::Integer(since));
    }
    if let Some(until) = filter.until_ms {
        sql.push_str(" AND started_at <= ?");
        args.push(SqlValue::Integer(until));
    }
    sql.push_str(" ORDER BY started_at DESC, id DESC LIMIT ?");
    let limit = filter.limit.unwrap_or(200).clamp(1, 5_000);
    args.push(SqlValue::Integer(limit as i64));

    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(params_from_iter(args), anomaly_from_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

// ---------------------------------------------------------------------------
// Incidents (frozen post-mortem copies)
// ---------------------------------------------------------------------------

pub fn insert_incident(conn: &Connection, incident: &Incident) -> AppResult<i64> {
    let summary_json = serde_json::to_string(&incident.summary)?;
    conn.execute(
        "INSERT INTO incidents (session_id, detected_at, last_heartbeat_at, window_start_at, kind, headline, summary_json, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            incident.session_id,
            incident.detected_at,
            incident.last_heartbeat_at,
            incident.window_start_at,
            incident.kind,
            incident.headline,
            summary_json,
            incident.created_at,
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

/// Copies the given telemetry window into the immutable `incident_*` tables.
/// Returns `(samples_copied, processes_copied)`.
pub fn freeze_incident_window(
    conn: &Connection,
    incident_id: i64,
    session_id: i64,
    from_ts: i64,
    to_ts: i64,
) -> AppResult<(usize, usize)> {
    let samples = conn.execute(
        "INSERT INTO incident_samples (incident_id, ts, cpu_pct, cpu_freq_mhz, ram_used_gb, ram_pct, commit_used_gb, commit_pct,
            disk_latency_ms, disk_read_latency_ms, disk_write_latency_ms, disk_queue_length, disk_read_mb_s, disk_write_mb_s,
            disk_busy_pct, cpu_temp_c, ssd_temp_c, fan_rpm, ac_online)
         SELECT ?1, ts, cpu_pct, cpu_freq_mhz, ram_used_gb, ram_pct, commit_used_gb, commit_pct,
            disk_latency_ms, disk_read_latency_ms, disk_write_latency_ms, disk_queue_length, disk_read_mb_s, disk_write_mb_s,
            disk_busy_pct, cpu_temp_c, ssd_temp_c, fan_rpm, ac_online
         FROM samples
         WHERE session_id = ?2 AND ts >= ?3 AND ts <= ?4
         ORDER BY ts ASC",
        params![incident_id, session_id, from_ts, to_ts],
    )?;
    let processes = conn.execute(
        "INSERT INTO incident_top_processes (incident_id, ts, pid, name, cpu_pct, ram_mb, disk_read_mb_s, disk_write_mb_s, rank_cpu, rank_io)
         SELECT ?1, tp.ts, tp.pid, tp.name, tp.cpu_pct, tp.ram_mb, tp.disk_read_mb_s, tp.disk_write_mb_s, tp.rank_cpu, tp.rank_io
         FROM top_processes tp
         JOIN samples s ON s.id = tp.sample_id
         WHERE s.session_id = ?2 AND s.ts >= ?3 AND s.ts <= ?4
         ORDER BY tp.ts ASC, tp.pid ASC",
        params![incident_id, session_id, from_ts, to_ts],
    )?;
    Ok((samples, processes))
}

pub fn list_incidents(conn: &Connection) -> AppResult<Vec<Incident>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {INCIDENT_COLUMNS} FROM incidents ORDER BY detected_at DESC, id DESC"
    ))?;
    let rows = stmt
        .query_map([], incident_from_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn get_incident(conn: &Connection, incident_id: i64) -> AppResult<Option<Incident>> {
    let sql = format!("SELECT {INCIDENT_COLUMNS} FROM incidents WHERE id = ?1");
    Ok(conn
        .query_row(&sql, params![incident_id], incident_from_row)
        .optional()?)
}

pub fn latest_incident(conn: &Connection) -> AppResult<Option<Incident>> {
    let sql = format!(
        "SELECT {INCIDENT_COLUMNS} FROM incidents ORDER BY detected_at DESC, id DESC LIMIT 1"
    );
    Ok(conn.query_row(&sql, [], incident_from_row).optional()?)
}

/// Frozen samples of an incident. The returned samples carry `session_id = 0`
/// because they belong to the incident copy, not to the live stream.
pub fn get_incident_samples(conn: &Connection, incident_id: i64) -> AppResult<Vec<Sample>> {
    let sql = format!(
        "SELECT id, 0 AS session_id, ts, cpu_pct, cpu_freq_mhz, ram_used_gb, ram_pct, commit_used_gb, commit_pct, disk_latency_ms, disk_read_latency_ms, disk_write_latency_ms, disk_queue_length, disk_read_mb_s, disk_write_mb_s, disk_busy_pct, cpu_temp_c, ssd_temp_c, fan_rpm, ac_online
         FROM incident_samples WHERE incident_id = ?1 ORDER BY ts ASC, id ASC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(params![incident_id], sample_from_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn get_incident_top_processes(
    conn: &Connection,
    incident_id: i64,
) -> AppResult<Vec<IncidentProcess>> {
    let mut stmt = conn.prepare(
        "SELECT ts, pid, name, cpu_pct, ram_mb, disk_read_mb_s, disk_write_mb_s, rank_cpu, rank_io
         FROM incident_top_processes WHERE incident_id = ?1
         ORDER BY ts ASC, CASE WHEN rank_cpu IS NULL THEN 1 ELSE 0 END, rank_cpu ASC, pid ASC",
    )?;
    let rows = stmt
        .query_map(params![incident_id], incident_process_from_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn insert_incident_events(
    conn: &mut Connection,
    incident_id: i64,
    events: &[EventLogEntry],
) -> AppResult<usize> {
    let tx = conn.transaction()?;
    {
        let mut stmt = tx.prepare(
            "INSERT INTO incident_events (incident_id, ts, log_name, provider, event_id, level, record_id, scope, message)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )?;
        for event in events {
            stmt.execute(params![
                incident_id,
                event.ts,
                event.log_name,
                event.provider,
                event.event_id,
                event.level,
                event.record_id,
                event.scope,
                event.message,
            ])?;
        }
    }
    tx.commit()?;
    Ok(events.len())
}

pub fn get_incident_events(conn: &Connection, incident_id: i64) -> AppResult<Vec<IncidentEvent>> {
    let mut stmt = conn.prepare(
        "SELECT id, incident_id, ts, log_name, provider, event_id, level, record_id, scope, message
         FROM incident_events WHERE incident_id = ?1 ORDER BY ts ASC, id ASC",
    )?;
    let rows = stmt
        .query_map(params![incident_id], incident_event_from_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn get_incident_detail(conn: &Connection, incident_id: i64) -> AppResult<Option<IncidentDetail>> {
    let Some(incident) = get_incident(conn, incident_id)? else {
        return Ok(None);
    };
    let samples = get_incident_samples(conn, incident_id)?;
    let top_processes = get_incident_top_processes(conn, incident_id)?;
    let events = get_incident_events(conn, incident_id)?;
    Ok(Some(IncidentDetail {
        incident,
        samples,
        top_processes,
        events,
    }))
}

// ---------------------------------------------------------------------------
// Extra sensors (Phase 8)
// ---------------------------------------------------------------------------

/// Inserts one batch of curated LHM sensor values sampled at `ts`.
pub fn insert_sensor_samples(
    conn: &Connection,
    ts: i64,
    extras: &[ExtraSensor],
) -> AppResult<usize> {
    let mut stmt = conn.prepare_cached(
        "INSERT OR REPLACE INTO sensor_samples (ts, sensor_key, name, sensor_type, unit, value)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )?;
    let mut inserted = 0usize;
    for sensor in extras {
        stmt.execute(params![
            ts,
            sensor.key,
            sensor.name,
            sensor.sensor_type,
            sensor.unit,
            sensor.value
        ])?;
        inserted += 1;
    }
    Ok(inserted)
}

/// Latest persisted batch of extra sensors (ts + values ordered by key).
pub fn latest_sensor_samples(conn: &Connection) -> AppResult<(Option<i64>, Vec<ExtraSensor>)> {
    let ts: Option<i64> = conn.query_row("SELECT MAX(ts) FROM sensor_samples", [], |row| row.get(0))?;
    let Some(ts) = ts else {
        return Ok((None, Vec::new()));
    };
    let mut stmt = conn.prepare(
        "SELECT sensor_key, name, sensor_type, unit, value
         FROM sensor_samples WHERE ts = ?1 ORDER BY sensor_key",
    )?;
    let rows = stmt
        .query_map(params![ts], |row| {
            Ok(ExtraSensor {
                key: row.get(0)?,
                name: row.get(1)?,
                sensor_type: row.get(2)?,
                unit: row.get(3)?,
                value: row.get(4)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok((Some(ts), rows))
}

/// Persists the active sensor provider (single row) for `get_current_health`.
pub fn upsert_sensor_provider(
    conn: &Connection,
    provider: &str,
    updated_at: i64,
) -> AppResult<()> {
    conn.execute(
        "INSERT INTO sensor_runtime (id, provider, updated_at) VALUES (1, ?1, ?2)
         ON CONFLICT(id) DO UPDATE SET provider = excluded.provider, updated_at = excluded.updated_at",
        params![provider, updated_at],
    )?;
    Ok(())
}

/// Latest reported sensor provider (`wmi`, `http`, `acpi` or `none`) and when
/// it was observed.
pub fn latest_sensor_provider(conn: &Connection) -> AppResult<Option<(String, i64)>> {
    conn.query_row(
        "SELECT provider, updated_at FROM sensor_runtime WHERE id = 1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .optional()
    .map_err(Into::into)
}

/// Default and bounds for the Sensors view history window.
pub const SENSOR_HISTORY_DEFAULT_WINDOW_SECS: i64 = 900;
pub const SENSOR_HISTORY_MIN_WINDOW_SECS: i64 = 60;
pub const SENSOR_HISTORY_MAX_WINDOW_SECS: i64 = 48 * 3_600;
const SENSOR_HISTORY_MAX_POINTS: i64 = 150;
const SENSOR_HISTORY_MIN_BUCKET_MS: i64 = 2_000;

fn round_sensor_value(value: f64) -> f64 {
    (value * 1000.0).round() / 1000.0
}

/// Bucketed history plus summary stats for every persisted sensor in
/// `[now_ms - window_secs, now_ms]`. Also synthesizes `cpu_temp_c` from the
/// 1 Hz telemetry `samples.cpu_temp_c` column so the temperature hero matches
/// the live sample and has a smooth trend.
pub fn sensor_history(
    conn: &Connection,
    now_ms: i64,
    window_secs: i64,
) -> AppResult<SensorHistory> {
    let window_secs =
        window_secs.clamp(SENSOR_HISTORY_MIN_WINDOW_SECS, SENSOR_HISTORY_MAX_WINDOW_SECS);
    let from_ts = now_ms - window_secs * 1000;
    let window_ms = window_secs * 1000;
    let bucket_ms = ((window_ms + SENSOR_HISTORY_MAX_POINTS - 2)
        / (SENSOR_HISTORY_MAX_POINTS - 1))
        .max(SENSOR_HISTORY_MIN_BUCKET_MS);
    let mut series: std::collections::BTreeMap<String, SensorSeries> =
        std::collections::BTreeMap::new();

    {
        let mut stmt = conn.prepare(
            "SELECT sensor_key, MAX(name), MAX(sensor_type), MAX(unit),
                    MIN(value), AVG(value), MAX(value)
             FROM sensor_samples
             WHERE ts >= ?1 AND ts <= ?2
             GROUP BY sensor_key
             ORDER BY sensor_key",
        )?;
        let rows = stmt.query_map(params![from_ts, now_ms], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, f64>(4)?,
                row.get::<_, f64>(5)?,
                row.get::<_, f64>(6)?,
            ))
        })?;
        for row in rows {
            let (key, name, sensor_type, unit, min, avg, max) = row?;
            series.insert(
                key.clone(),
                SensorSeries {
                    key,
                    name,
                    sensor_type,
                    unit,
                    current: round_sensor_value(max),
                    min: round_sensor_value(min),
                    avg: round_sensor_value(avg),
                    max: round_sensor_value(max),
                    change: 0.0,
                    points: Vec::new(),
                },
            );
        }
    }

    let mut latest_by_key: std::collections::HashMap<String, f64> =
        std::collections::HashMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT s.sensor_key, s.value
             FROM sensor_samples s
             JOIN (
                 SELECT sensor_key, MAX(ts) AS max_ts
                 FROM sensor_samples
                 WHERE ts >= ?1 AND ts <= ?2
                 GROUP BY sensor_key
             ) m ON m.sensor_key = s.sensor_key AND m.max_ts = s.ts",
        )?;
        let rows = stmt.query_map(params![from_ts, now_ms], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, f64>(1)?))
        })?;
        for row in rows {
            let (key, value) = row?;
            latest_by_key.insert(key, value);
        }
    }

    {
        let mut stmt = conn.prepare(
            "SELECT sensor_key, CAST(AVG(ts) AS INTEGER) AS point_ts, AVG(value)
             FROM sensor_samples
             WHERE ts >= ?1 AND ts <= ?2
             GROUP BY sensor_key, (ts / ?3) * ?3
             ORDER BY sensor_key, point_ts",
        )?;
        let rows = stmt.query_map(params![from_ts, now_ms, bucket_ms], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, f64>(2)?,
            ))
        })?;
        for row in rows {
            let (key, ts, value) = row?;
            if let Some(item) = series.get_mut(&key) {
                item.points.push(SensorPoint {
                    ts,
                    value: round_sensor_value(value),
                });
            }
        }
    }

    for (key, item) in series.iter_mut() {
        if let Some(value) = latest_by_key.get(key) {
            item.current = round_sensor_value(*value);
        }
        if let Some(first) = item.points.first() {
            item.change = round_sensor_value(item.current - first.value);
        }
    }
    series.retain(|_, item| !item.points.is_empty());

    // Synthetic 1 Hz CPU temperature series from the telemetry samples.
    let temp_stats = conn
        .query_row(
            "SELECT MIN(cpu_temp_c), AVG(cpu_temp_c), MAX(cpu_temp_c)
             FROM samples
             WHERE ts >= ?1 AND ts <= ?2 AND cpu_temp_c IS NOT NULL AND cpu_temp_c > 0",
            params![from_ts, now_ms],
            |row| {
                Ok((
                    row.get::<_, Option<f64>>(0)?,
                    row.get::<_, Option<f64>>(1)?,
                    row.get::<_, Option<f64>>(2)?,
                ))
            },
        )
        .optional()?
        .and_then(|(min, avg, max)| match (min, avg, max) {
            (Some(min), Some(avg), Some(max)) => Some((min, avg, max)),
            _ => None,
        });
    if let Some((min, avg, max)) = temp_stats {
        let current: Option<f64> = conn
            .query_row(
                "SELECT cpu_temp_c FROM samples
                 WHERE ts >= ?1 AND ts <= ?2 AND cpu_temp_c IS NOT NULL AND cpu_temp_c > 0
                 ORDER BY ts DESC LIMIT 1",
                params![from_ts, now_ms],
                |row| row.get::<_, Option<f64>>(0),
            )
            .optional()?
            .flatten();
        if let Some(current) = current {
            let mut stmt = conn.prepare(
                "SELECT CAST(AVG(ts) AS INTEGER) AS point_ts, AVG(cpu_temp_c)
                 FROM samples
                 WHERE ts >= ?1 AND ts <= ?2 AND cpu_temp_c IS NOT NULL AND cpu_temp_c > 0
                 GROUP BY (ts / ?3) * ?3
                 ORDER BY point_ts",
            )?;
            let points = stmt
                .query_map(params![from_ts, now_ms, bucket_ms], |row| {
                    Ok(SensorPoint {
                        ts: row.get(0)?,
                        value: round_sensor_value(row.get(1)?),
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            if let Some(first) = points.first() {
                series.insert(
                    "cpu_temp_c".to_string(),
                    SensorSeries {
                        key: "cpu_temp_c".to_string(),
                        name: "CPU Temp".to_string(),
                        sensor_type: "Temperature".to_string(),
                        unit: "°C".to_string(),
                        current: round_sensor_value(current),
                        min: round_sensor_value(min),
                        avg: round_sensor_value(avg),
                        max: round_sensor_value(max),
                        change: round_sensor_value(current - first.value),
                        points,
                    },
                );
            }
        }
    }

    Ok(SensorHistory {
        window_secs,
        from_ts,
        to_ts: now_ms,
        sensors: series.into_values().collect(),
    })
}

/// Recomputes the hourly rollups for the last two completed hours (plus the
/// current partial hour is excluded until it ends). Idempotent; called from
/// the collector maintenance pass.
pub fn sync_sensor_hourly(conn: &Connection, now_ms: i64) -> AppResult<usize> {
    let current_hour = now_ms.div_euclid(3_600_000) * 3_600_000;
    let since = current_hour - 2 * 3_600_000;
    let changed = conn.execute(
        "INSERT OR REPLACE INTO sensor_hourly
            (hour_start, sensor_key, name, sensor_type, unit, min, avg, max, count)
         SELECT (ts / 3600000) * 3600000 AS hour_start, sensor_key,
                MAX(name), MAX(sensor_type), MAX(unit),
                MIN(value), AVG(value), MAX(value), COUNT(*)
         FROM sensor_samples
         WHERE ts >= ?1 AND ts < ?2
         GROUP BY hour_start, sensor_key",
        params![since, current_hour],
    )?;
    Ok(changed)
}

// ---------------------------------------------------------------------------
// Network monitor (v12)
// ---------------------------------------------------------------------------

/// Persists the network metrics of one 1 Hz tick. Individual columns stay
/// NULL when the corresponding probe/throughput counter was unavailable.
pub fn insert_network_sample(
    conn: &Connection,
    session_id: i64,
    ts: i64,
    stats: &NetworkStats,
) -> AppResult<i64> {
    conn.execute(
        "INSERT INTO network_samples (session_id, ts, rx_mbps, tx_mbps, latency_ms, jitter_ms, loss_pct)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            session_id,
            ts,
            stats.rx_mbps,
            stats.tx_mbps,
            stats.latency_ms,
            stats.jitter_ms,
            stats.loss_pct,
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

/// Network metrics persisted for one tick of a session, if any.
pub fn fetch_network_sample(
    conn: &Connection,
    session_id: i64,
    ts: i64,
) -> AppResult<Option<NetworkStats>> {
    Ok(conn
        .query_row(
            &format!(
                "SELECT {NETWORK_COLUMNS} FROM network_samples
                 WHERE session_id = ?1 AND ts = ?2 ORDER BY id DESC LIMIT 1"
            ),
            params![session_id, ts],
            network_stats_from_row,
        )
        .optional()?)
}

/// Persists one on-demand speed test result and returns the stored row.
pub fn insert_speed_test(
    conn: &Connection,
    ts: i64,
    down_mbps: f64,
    up_mbps: f64,
    latency_ms: Option<f64>,
    jitter_ms: Option<f64>,
    loss_pct: Option<f64>,
) -> AppResult<SpeedTestResult> {
    conn.execute(
        "INSERT INTO speed_tests (ts, down_mbps, up_mbps, latency_ms, jitter_ms, loss_pct)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![ts, down_mbps, up_mbps, latency_ms, jitter_ms, loss_pct],
    )?;
    Ok(SpeedTestResult {
        id: conn.last_insert_rowid(),
        ts,
        down_mbps,
        up_mbps,
        latency_ms,
        jitter_ms,
        loss_pct,
    })
}

/// Most recent persisted speed test (latest timestamp wins; ties use newest id).
pub fn latest_speed_test(conn: &Connection) -> AppResult<Option<SpeedTestResult>> {
    Ok(conn
        .query_row(
            &format!(
                "SELECT {SPEED_TEST_COLUMNS} FROM speed_tests ORDER BY ts DESC, id DESC LIMIT 1"
            ),
            [],
            speed_test_from_row,
        )
        .optional()?)
}

// ---------------------------------------------------------------------------
// Hermes alert outbox
// ---------------------------------------------------------------------------

const ALERT_OUTBOX_COLUMNS: &str = "id, created_at, kind, ref_id, dedupe_key, payload_json, status, attempts, next_attempt_at, sent_at, last_error";

fn alert_outbox_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AlertOutboxRow> {
    Ok(AlertOutboxRow {
        id: row.get(0)?,
        created_at: row.get(1)?,
        kind: row.get(2)?,
        ref_id: row.get(3)?,
        dedupe_key: row.get(4)?,
        payload_json: row.get(5)?,
        status: row.get(6)?,
        attempts: row.get(7)?,
        next_attempt_at: row.get(8)?,
        sent_at: row.get(9)?,
        last_error: row.get(10)?,
    })
}

pub fn alert_exists_for_ref(conn: &Connection, kind: &str, ref_id: i64) -> AppResult<bool> {
    let exists: i64 = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM alert_outbox WHERE kind = ?1 AND ref_id = ?2)",
        params![kind, ref_id],
        |row| row.get(0),
    )?;
    Ok(exists != 0)
}

pub fn alert_created_since(conn: &Connection, dedupe_key: &str, since_ms: i64) -> AppResult<bool> {
    let exists: i64 = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM alert_outbox WHERE dedupe_key = ?1 AND created_at >= ?2)",
        params![dedupe_key, since_ms],
        |row| row.get(0),
    )?;
    Ok(exists != 0)
}

pub fn count_alerts_since(conn: &Connection, since_ms: i64) -> AppResult<i64> {
    Ok(conn.query_row(
        "SELECT COUNT(*) FROM alert_outbox WHERE created_at >= ?1",
        params![since_ms],
        |row| row.get(0),
    )?)
}

pub fn insert_alert_outbox(
    conn: &Connection,
    created_at: i64,
    kind: &str,
    ref_id: i64,
    dedupe_key: &str,
    payload_json: &str,
    next_attempt_at: i64,
) -> AppResult<i64> {
    conn.execute(
        "INSERT INTO alert_outbox
            (created_at, kind, ref_id, dedupe_key, payload_json, status, attempts, next_attempt_at)
         VALUES (?1, ?2, ?3, ?4, ?5, 'pending', 0, ?6)",
        params![created_at, kind, ref_id, dedupe_key, payload_json, next_attempt_at],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn fetch_due_alerts(conn: &Connection, now: i64, limit: i64) -> AppResult<Vec<AlertOutboxRow>> {
    let sql = format!(
        "SELECT {ALERT_OUTBOX_COLUMNS} FROM alert_outbox
         WHERE status = 'pending' AND next_attempt_at <= ?1
         ORDER BY id ASC LIMIT ?2"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(params![now, limit], alert_outbox_from_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn mark_alert_sent(conn: &Connection, id: i64, sent_at: i64) -> AppResult<usize> {
    let changed = conn.execute(
        "UPDATE alert_outbox
         SET status = 'sent', attempts = attempts + 1, sent_at = ?2, last_error = NULL
         WHERE id = ?1 AND status = 'pending'",
        params![id, sent_at],
    )?;
    Ok(changed)
}

pub fn mark_alert_retry(
    conn: &Connection,
    id: i64,
    next_attempt_at: i64,
    error: &str,
) -> AppResult<usize> {
    let changed = conn.execute(
        "UPDATE alert_outbox
         SET attempts = attempts + 1, next_attempt_at = ?2, last_error = ?3
         WHERE id = ?1 AND status = 'pending'",
        params![id, next_attempt_at, error],
    )?;
    Ok(changed)
}

pub fn mark_alert_failed(conn: &Connection, id: i64, error: &str) -> AppResult<usize> {
    let changed = conn.execute(
        "UPDATE alert_outbox
         SET status = 'failed', attempts = attempts + 1, last_error = ?2
         WHERE id = ?1 AND status = 'pending'",
        params![id, error],
    )?;
    Ok(changed)
}

pub fn alert_status_summary(
    conn: &Connection,
) -> AppResult<(i64, i64, Option<i64>, Option<String>)> {
    let pending: i64 = conn.query_row(
        "SELECT COUNT(*) FROM alert_outbox WHERE status = 'pending'",
        [],
        |row| row.get(0),
    )?;
    let failed: i64 = conn.query_row(
        "SELECT COUNT(*) FROM alert_outbox WHERE status = 'failed'",
        [],
        |row| row.get(0),
    )?;
    let last_sent: Option<i64> = conn.query_row(
        "SELECT MAX(sent_at) FROM alert_outbox WHERE status = 'sent'",
        [],
        |row| row.get(0),
    )?;
    let last_error: Option<String> = conn
        .query_row(
            "SELECT last_error FROM alert_outbox WHERE last_error IS NOT NULL ORDER BY id DESC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .optional()?;
    Ok((pending, failed, last_sent, last_error))
}

// ---------------------------------------------------------------------------
// Per-anomaly Hermes analyses (Phase 10b)
// ---------------------------------------------------------------------------

pub fn get_anomaly_by_id(conn: &Connection, id: i64) -> AppResult<Option<Anomaly>> {
    let sql = format!("SELECT {ANOMALY_COLUMNS} FROM anomalies WHERE id = ?1");
    Ok(conn.query_row(&sql, params![id], anomaly_from_row).optional()?)
}

pub fn upsert_anomaly_analysis(
    conn: &Connection,
    anomaly_id: i64,
    source: &str,
    verdict: &str,
    summary: &str,
    root_cause: Option<&str>,
    recommendation: Option<&str>,
    confidence: Option<f64>,
    now: i64,
) -> AppResult<AnomalyAnalysis> {
    conn.execute(
        "INSERT INTO anomaly_analyses
            (anomaly_id, created_at, updated_at, source, verdict, summary, root_cause, recommendation, confidence)
         VALUES (?1, ?2, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(anomaly_id) DO UPDATE SET
            updated_at = excluded.updated_at,
            source = excluded.source,
            verdict = excluded.verdict,
            summary = excluded.summary,
            root_cause = COALESCE(excluded.root_cause, anomaly_analyses.root_cause),
            recommendation = COALESCE(excluded.recommendation, anomaly_analyses.recommendation),
            confidence = COALESCE(excluded.confidence, anomaly_analyses.confidence)",
        params![
            anomaly_id,
            now,
            source,
            verdict,
            summary,
            root_cause,
            recommendation,
            confidence,
        ],
    )?;
    let row = conn.query_row(
        "SELECT id, anomaly_id, created_at, updated_at, source, verdict, summary, root_cause, recommendation, confidence
         FROM anomaly_analyses WHERE anomaly_id = ?1",
        params![anomaly_id],
        |row| {
            Ok(AnomalyAnalysis {
                id: row.get(0)?,
                anomaly_id: row.get(1)?,
                created_at: row.get(2)?,
                updated_at: row.get(3)?,
                source: row.get(4)?,
                verdict: row.get(5)?,
                summary: row.get(6)?,
                root_cause: row.get(7)?,
                recommendation: row.get(8)?,
                confidence: row.get(9)?,
            })
        },
    )?;
    Ok(row)
}

pub fn list_anomaly_analyses(conn: &Connection, limit: i64) -> AppResult<Vec<AnomalyAnalysis>> {
    let limit = limit.clamp(1, 1000);
    let mut stmt = conn.prepare(
        "SELECT id, anomaly_id, created_at, updated_at, source, verdict, summary, root_cause, recommendation, confidence
         FROM anomaly_analyses
         ORDER BY updated_at DESC, id DESC
         LIMIT ?1",
    )?;
    let rows = stmt
        .query_map(params![limit], |row| {
            Ok(AnomalyAnalysis {
                id: row.get(0)?,
                anomaly_id: row.get(1)?,
                created_at: row.get(2)?,
                updated_at: row.get(3)?,
                source: row.get(4)?,
                verdict: row.get(5)?,
                summary: row.get(6)?,
                root_cause: row.get(7)?,
                recommendation: row.get(8)?,
                confidence: row.get(9)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::migrations::test_connection;

    fn sample(ts: i64, cpu: f64) -> Sample {
        Sample {
            ts,
            cpu_pct: cpu,
            ram_used_gb: 8.0,
            ram_pct: 50.0,
            disk_latency_ms: Some(1.5),
            disk_read_mb_s: Some(4.0),
            disk_write_mb_s: Some(2.0),
            ..Sample::default()
        }
    }

    #[test]
    fn insert_sample_tx_persists_sample_processes_and_heartbeat() {
        let mut conn = test_connection();
        let session_id = create_session(&conn, 1_000, "0.1.0", 8, 16.0, Some(500)).unwrap();
        let procs = vec![ProcessUsage {
            pid: 42,
            name: "worker.exe".into(),
            cpu_pct: 12.5,
            ram_mb: 100.0,
            disk_read_mb_s: 1.0,
            disk_write_mb_s: 0.5,
            rank_cpu: Some(1),
            rank_io: Some(1),
        }];
        let id = insert_sample_tx(&mut conn, session_id, &sample(2_000, 10.0), &procs).unwrap();
        assert!(id > 0);

        let sess = get_session(&conn, session_id).unwrap().unwrap();
        assert_eq!(sess.last_heartbeat_at, 2_000);
        assert_eq!(sess.status, "ACTIVE");

        let top = fetch_top_processes(&conn, id).unwrap();
        assert_eq!(top.len(), 1);
        assert_eq!(top[0].name, "worker.exe");

        let latest = fetch_latest_sample(&conn).unwrap().unwrap();
        assert_eq!(latest.ts, 2_000);
        assert_eq!(latest.cpu_pct, 10.0);
    }

    #[test]
    fn sample_power_source_roundtrips_and_freezes_into_incidents() {
        let mut conn = test_connection();
        let session_id = create_session(&conn, 1_000, "0.1.0", 8, 16.0, Some(500)).unwrap();
        for (ts, ac_online) in [(10_000, Some(false)), (11_000, Some(true)), (12_000, None)] {
            let mut s = sample(ts, 10.0);
            s.ac_online = ac_online;
            insert_sample_tx(&mut conn, session_id, &s, &[]).unwrap();
        }
        let samples = fetch_samples_range(&conn, session_id, 10_000, 12_000).unwrap();
        let values: Vec<Option<bool>> = samples.iter().map(|s| s.ac_online).collect();
        assert_eq!(values, vec![Some(false), Some(true), None]);

        let incident = Incident {
            session_id,
            detected_at: 30_000,
            last_heartbeat_at: 12_000,
            window_start_at: 10_000,
            kind: "sudden_shutdown".into(),
            headline: "test".into(),
            summary: serde_json::json!({}),
            created_at: 30_000,
            ..Incident::default()
        };
        let incident_id = insert_incident(&conn, &incident).unwrap();
        freeze_incident_window(&conn, incident_id, session_id, 10_000, 12_000).unwrap();
        let frozen = get_incident_samples(&conn, incident_id).unwrap();
        let frozen_values: Vec<Option<bool>> = frozen.iter().map(|s| s.ac_online).collect();
        assert_eq!(frozen_values, vec![Some(false), Some(true), None]);
    }

    #[test]
    fn duplicate_pid_in_one_sample_is_rejected() {
        let mut conn = test_connection();
        let session_id = create_session(&conn, 1_000, "0.1.0", 8, 16.0, Some(500)).unwrap();
        let p = ProcessUsage { pid: 7, name: "a.exe".into(), ..ProcessUsage::default() };
        let result = insert_sample_tx(&mut conn, session_id, &sample(2_000, 1.0), &[p.clone(), p]);
        assert!(result.is_err());
        // The transaction rolled back: no sample and no heartbeat update.
        let sess = get_session(&conn, session_id).unwrap().unwrap();
        assert_eq!(sess.last_heartbeat_at, 1_000);
        assert!(fetch_latest_sample(&conn).unwrap().is_none());
    }

    #[test]
    fn settings_roundtrip_persists_to_db() {
        let mut conn = test_connection();
        let loaded = load_settings(&conn).unwrap();
        assert_eq!(loaded, Settings::default());
        let mut changed = loaded.clone();
        changed.cpu_sustained_seconds = 20;
        changed.mcp_enabled = false;
        save_settings(&mut conn, &changed).unwrap();
        assert_eq!(load_settings(&conn).unwrap(), changed);
    }

    #[test]
    fn settings_ui_preferences_sanitize_and_persist() {
        let mut conn = test_connection();
        let candidate = Settings {
            hud_items: vec![
                "cpu".into(),
                "bogus".into(),
                "cpu".into(),
                "temp".into(),
                "battery".into(),
            ],
            live_monitor_items: vec!["internet".into(), "bogus".into(), "cpu".into()],
            live_monitor_extras: vec![
                "gpu_load_pct".into(),
                "nope".into(),
                "gpu_load_pct".into(),
            ],
            ..Settings::default()
        }
        .sanitized();
        assert_eq!(candidate.hud_items, vec!["cpu", "temp", "battery"]);
        assert_eq!(candidate.live_monitor_items, vec!["internet", "cpu"]);
        assert_eq!(candidate.live_monitor_extras, vec!["gpu_load_pct"]);
        save_settings(&mut conn, &candidate).unwrap();
        assert_eq!(load_settings(&conn).unwrap(), candidate);

        // Malformed stored JSON keeps defaults; valid JSON is sanitized on load.
        let conn2 = test_connection();
        conn2
            .execute(
                "INSERT INTO settings (key, value, updated_at) VALUES ('ui.hud_items', 'not-json', 1)",
                [],
            )
            .unwrap();
        conn2
            .execute(
                "INSERT INTO settings (key, value, updated_at) VALUES ('ui.live_monitor_extras', '[\"gpu_load_pct\",\"bad\"]', 1)",
                [],
            )
            .unwrap();
        let loaded = load_settings(&conn2).unwrap();
        assert_eq!(loaded.hud_items, Settings::default().hud_items);
        assert_eq!(loaded.live_monitor_extras, vec!["gpu_load_pct"]);
    }

    #[test]
    fn anomaly_episode_insert_update_and_list() {
        let conn = test_connection();
        let session_id = create_session(&conn, 1_000, "0.1.0", 8, 16.0, Some(500)).unwrap();
        let mut a = Anomaly {
            session_id,
            kind: "ram_pressure".into(),
            severity: "warning".into(),
            started_at: 5_000,
            peak_at: 5_000,
            ended_at: None,
            value: 91.0,
            threshold: 90.0,
            unit: "%".into(),
            score: 91.0 / 90.0,
            message: "presión de memoria".into(),
            context: serde_json::json!({"ramPct": 91.0}),
            ..Anomaly::default()
        };
        a.id = insert_anomaly(&conn, &a).unwrap();
        a.value = 94.0;
        a.score = 94.0 / 90.0;
        a.context = serde_json::json!({"ramPct": 94.0});
        update_anomaly_peak(&conn, &a).unwrap();
        close_anomaly(&conn, a.id, 6_000).unwrap();

        let all = list_anomalies(&conn, &AnomalyFilter::default()).unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].value, 94.0);
        assert_eq!(all[0].ended_at, Some(6_000));
        assert_eq!(all[0].context["ramPct"], 94.0);

        let filtered = list_anomalies(
            &conn,
            &AnomalyFilter { kind: Some("ssd_latency".into()), ..AnomalyFilter::default() },
        )
        .unwrap();
        assert!(filtered.is_empty());
    }

    #[test]
    fn incident_freeze_copies_window_and_survives_sample_deletion() {
        let mut conn = test_connection();
        let session_id = create_session(&conn, 1_000, "0.1.0", 8, 16.0, Some(500)).unwrap();
        for i in 0..10i64 {
            let ts = 10_000 + i * 1_000;
            let procs = vec![ProcessUsage {
                pid: 100 + i as u32,
                name: "app.exe".into(),
                cpu_pct: 5.0,
                ..ProcessUsage::default()
            }];
            insert_sample_tx(&mut conn, session_id, &sample(ts, 10.0 + i as f64), &procs).unwrap();
        }
        let incident = Incident {
            session_id,
            detected_at: 30_000,
            last_heartbeat_at: 19_000,
            window_start_at: 14_000,
            kind: "sudden_shutdown".into(),
            headline: "Congelamiento o apagado súbito detectado".into(),
            summary: serde_json::json!({"sampleCount": 6}),
            created_at: 30_000,
            ..Incident::default()
        };
        let incident_id = insert_incident(&conn, &incident).unwrap();
        let (samples, processes) =
            freeze_incident_window(&conn, incident_id, session_id, 14_000, 19_000).unwrap();
        assert_eq!(samples, 6);
        assert_eq!(processes, 6);

        // Rolling retention deletes live samples; the frozen copy must remain.
        conn.execute("DELETE FROM samples WHERE session_id = ?1", params![session_id])
            .unwrap();
        let detail = get_incident_detail(&conn, incident_id).unwrap().unwrap();
        assert_eq!(detail.samples.len(), 6);
        assert_eq!(detail.samples.first().unwrap().ts, 14_000);
        assert_eq!(detail.samples.last().unwrap().ts, 19_000);
        assert_eq!(detail.top_processes.len(), 6);
        assert_eq!(detail.samples[0].session_id, 0);
    }

    #[test]
    fn restore_session_active_reverts_only_clean_shutdown() {
        let conn = test_connection();
        let session_id = create_session(&conn, 1_000, "0.1.0", 8, 16.0, Some(500)).unwrap();
        assert_eq!(mark_session_clean(&conn, session_id, 2_000).unwrap(), 1);
        let clean = get_session(&conn, session_id).unwrap().unwrap();
        assert_eq!(clean.status, "CLEAN_SHUTDOWN");
        assert_eq!(clean.ended_at, Some(2_000));

        assert_eq!(restore_session_active(&conn, session_id).unwrap(), 1);
        let active = get_session(&conn, session_id).unwrap().unwrap();
        assert_eq!(active.status, "ACTIVE");
        assert_eq!(active.ended_at, None);
        // A second cancel is a no-op: the session is not CLEAN_SHUTDOWN anymore.
        assert_eq!(restore_session_active(&conn, session_id).unwrap(), 0);
    }

    #[test]
    fn close_stale_open_anomalies_uses_session_end_and_keeps_current_session() {
        let conn = test_connection();
        let old_session = create_session(&conn, 1_000, "0.1.0", 8, 16.0, Some(500)).unwrap();
        let current_session =
            create_session(&conn, 10_000, "0.1.0", 8, 16.0, Some(500)).unwrap();
        mark_session_clean(&conn, old_session, 5_000).unwrap();

        let old_anomaly = Anomaly {
            session_id: old_session,
            kind: "ssd_latency".into(),
            severity: "warning".into(),
            started_at: 3_000,
            peak_at: 4_000,
            ended_at: None,
            value: 150.0,
            threshold: 100.0,
            unit: "ms".into(),
            score: 1.5,
            message: "pico de latencia".into(),
            ..Anomaly::default()
        };
        let old_id = insert_anomaly(&conn, &old_anomaly).unwrap();
        let current_anomaly = Anomaly {
            session_id: current_session,
            kind: "cpu_sustained".into(),
            severity: "warning".into(),
            started_at: 11_000,
            peak_at: 11_000,
            ended_at: None,
            value: 91.0,
            threshold: 90.0,
            unit: "%".into(),
            score: 1.01,
            message: "cpu".into(),
            ..Anomaly::default()
        };
        let current_id = insert_anomaly(&conn, &current_anomaly).unwrap();

        assert_eq!(close_stale_open_anomalies(&conn, current_session).unwrap(), 1);
        let all = list_anomalies(&conn, &AnomalyFilter::default()).unwrap();
        let old = all.iter().find(|a| a.id == old_id).unwrap();
        assert_eq!(old.ended_at, Some(5_000), "closed at the session's ended_at");
        let current = all.iter().find(|a| a.id == current_id).unwrap();
        assert_eq!(current.ended_at, None, "the running session is untouched");
    }

    #[test]
    fn restore_session_active_keeps_heartbeat_and_ignores_active_sessions() {
        let conn = test_connection();
        let session_id = create_session(&conn, 1_000, "0.1.0", 8, 16.0, Some(500)).unwrap();
        // Cancel with no pending clean mark is a no-op.
        assert_eq!(restore_session_active(&conn, session_id).unwrap(), 0);
        assert_eq!(mark_session_clean(&conn, session_id, 2_000).unwrap(), 1);
        assert_eq!(restore_session_active(&conn, session_id).unwrap(), 1);
        let s = get_session(&conn, session_id).unwrap().unwrap();
        assert_eq!(s.status, "ACTIVE");
        assert_eq!(s.ended_at, None);
        assert_eq!(s.last_heartbeat_at, 1_000, "cancel must not rewrite the heartbeat");
    }

    #[test]
    fn close_stale_open_anomalies_falls_back_to_last_heartbeat_and_is_idempotent() {
        let mut conn = test_connection();
        let stale = create_session(&conn, 1_000, "0.1.0", 8, 16.0, Some(500)).unwrap();
        // Stale ACTIVE session (ended_at NULL) with durable heartbeat 7_000.
        insert_sample_tx(&mut conn, stale, &sample(7_000, 10.0), &[]).unwrap();
        let current = create_session(&conn, 10_000, "0.1.0", 8, 16.0, Some(500)).unwrap();
        let anomaly = Anomaly {
            session_id: stale,
            kind: "ram_pressure".into(),
            severity: "warning".into(),
            started_at: 6_000,
            peak_at: 6_500,
            ended_at: None,
            value: 91.0,
            threshold: 90.0,
            unit: "%".into(),
            score: 1.01,
            message: "presión de RAM".into(),
            ..Anomaly::default()
        };
        let id = insert_anomaly(&conn, &anomaly).unwrap();
        let current_id = insert_anomaly(
            &conn,
            &Anomaly {
                session_id: current,
                ..anomaly.clone()
            },
        )
        .unwrap();

        assert_eq!(close_stale_open_anomalies(&conn, current).unwrap(), 1);
        let all = list_anomalies(&conn, &AnomalyFilter::default()).unwrap();
        assert_eq!(
            all.iter().find(|a| a.id == id).unwrap().ended_at,
            Some(7_000)
        );
        assert_eq!(
            all.iter().find(|a| a.id == current_id).unwrap().ended_at,
            None
        );
        assert_eq!(close_stale_open_anomalies(&conn, current).unwrap(), 0, "idempotent");
    }

    #[test]
    fn network_samples_roundtrip_nullable_metrics_per_tick() {
        let conn = test_connection();
        let session_a = create_session(&conn, 1_000, "0.1.0", 8, 16.0, Some(500)).unwrap();
        let session_b = create_session(&conn, 1_000, "0.1.0", 8, 16.0, Some(500)).unwrap();
        let full = NetworkStats {
            rx_mbps: Some(12.5),
            tx_mbps: Some(3.25),
            latency_ms: Some(42.1),
            jitter_ms: Some(1.75),
            loss_pct: Some(5.0),
        };
        let offline = NetworkStats::default();

        let first_id = insert_network_sample(&conn, session_a, 2_000, &full).unwrap();
        let second_id = insert_network_sample(&conn, session_a, 3_000, &offline).unwrap();
        insert_network_sample(&conn, session_b, 2_000, &offline).unwrap();
        assert!(first_id > 0 && second_id > first_id);

        assert_eq!(
            fetch_network_sample(&conn, session_a, 2_000).unwrap(),
            Some(full)
        );
        assert_eq!(
            fetch_network_sample(&conn, session_a, 3_000).unwrap(),
            Some(NetworkStats::default()),
            "NULL metrics roundtrip as None"
        );
        assert_eq!(
            fetch_network_sample(&conn, session_a, 9_999).unwrap(),
            None,
            "unknown tick has no row"
        );
        assert_eq!(
            fetch_network_sample(&conn, 9_999, 2_000).unwrap(),
            None,
            "other session is isolated"
        );

        // Deleting the session cascades to its network rows; other sessions stay.
        conn.execute("DELETE FROM sessions WHERE id = ?1", params![session_a])
            .unwrap();
        assert_eq!(
            fetch_network_sample(&conn, session_a, 2_000).unwrap(),
            None
        );
        let left: i64 = conn
            .query_row("SELECT COUNT(*) FROM network_samples", [], |r| r.get(0))
            .unwrap();
        assert_eq!(left, 1);
    }

    #[test]
    fn speed_tests_insert_returns_row_and_latest_orders_by_timestamp() {
        let conn = test_connection();
        assert_eq!(latest_speed_test(&conn).unwrap(), None);

        let first = insert_speed_test(
            &conn,
            10_000,
            95.25,
            12.5,
            Some(18.0),
            Some(2.5),
            Some(0.0),
        )
        .unwrap();
        assert!(first.id > 0);
        assert_eq!(first.ts, 10_000);
        assert_eq!(first.down_mbps, 95.25);
        assert_eq!(first.up_mbps, 12.5);
        assert_eq!(first.latency_ms, Some(18.0));
        assert_eq!(first.jitter_ms, Some(2.5));
        assert_eq!(first.loss_pct, Some(0.0));

        let second = insert_speed_test(&conn, 20_000, 40.0, 8.0, None, None, None).unwrap();
        assert!(second.id > first.id);
        assert_eq!(latest_speed_test(&conn).unwrap(), Some(second.clone()));

        // An older timestamp inserted late must not become the "last" test.
        insert_speed_test(&conn, 15_000, 1.0, 1.0, None, None, None).unwrap();
        assert_eq!(latest_speed_test(&conn).unwrap(), Some(second));

        let newest = insert_speed_test(&conn, 20_000, 41.0, 9.0, None, None, None).unwrap();
        assert_eq!(
            latest_speed_test(&conn).unwrap(),
            Some(newest),
            "same timestamp breaks ties by newest id"
        );
    }

    #[test]
    fn sensor_history_buckets_window_and_summarizes_stats() {
        let conn = test_connection();
        let now = 1_000_000;
        let temp = |value: f64| ExtraSensor {
            key: "cpu_package_temp_c".into(),
            name: "CPU Package Temp".into(),
            sensor_type: "Temperature".into(),
            unit: "°C".into(),
            value,
        };
        // Out-of-window row must be ignored.
        insert_sensor_samples(&conn, 600_000, &[temp(99.0)]).unwrap();
        insert_sensor_samples(&conn, 710_000, &[temp(50.0)]).unwrap();
        insert_sensor_samples(&conn, 715_000, &[temp(60.0)]).unwrap();
        insert_sensor_samples(&conn, 900_000, &[temp(80.0)]).unwrap();

        let history = sensor_history(&conn, now, 300).unwrap();
        assert_eq!(history.window_secs, 300);
        assert_eq!(history.from_ts, 700_000);
        assert_eq!(history.to_ts, now);
        let t = history
            .sensors
            .iter()
            .find(|s| s.key == "cpu_package_temp_c")
            .expect("temp series");
        assert_eq!(t.name, "CPU Package Temp");
        assert_eq!(t.sensor_type, "Temperature");
        assert_eq!(t.unit, "°C");
        assert_eq!(t.current, 80.0);
        assert_eq!(t.min, 50.0);
        assert_eq!(t.max, 80.0);
        assert!((t.avg - 63.333).abs() < 0.01, "avg {}", t.avg);
        assert_eq!(t.change, 30.0);
        let values: Vec<f64> = t.points.iter().map(|p| p.value).collect();
        assert_eq!(values, vec![50.0, 60.0, 80.0]);
        assert!(t.points.windows(2).all(|w| w[0].ts <= w[1].ts));
    }

    #[test]
    fn sensor_history_clamps_window_and_bounds_points() {
        let conn = test_connection();
        let now = 10_000_000;
        let mut ts = now - 3_600_000;
        while ts <= now {
            insert_sensor_samples(
                &conn,
                ts,
                &[ExtraSensor {
                    key: "cpu_package_power_w".into(),
                    name: "CPU Package Power".into(),
                    sensor_type: "Power".into(),
                    unit: "W".into(),
                    value: (ts % 1000) as f64,
                }],
            )
            .unwrap();
            ts += 15_000;
        }
        let history = sensor_history(&conn, now, 3_600).unwrap();
        let series = history
            .sensors
            .iter()
            .find(|s| s.key == "cpu_package_power_w")
            .expect("power series");
        assert!(
            series.points.len() > 1 && series.points.len() <= SENSOR_HISTORY_MAX_POINTS as usize,
            "points {}",
            series.points.len()
        );
        let low = sensor_history(&conn, now, 1).unwrap();
        assert_eq!(low.window_secs, SENSOR_HISTORY_MIN_WINDOW_SECS);
        let high = sensor_history(&conn, now, 9_999_999).unwrap();
        assert_eq!(high.window_secs, SENSOR_HISTORY_MAX_WINDOW_SECS);
    }

    #[test]
    fn sensor_history_synthesizes_cpu_temperature_from_samples() {
        let mut conn = test_connection();
        let session_id = create_session(&conn, 1_000, "0.2.1", 8, 16.0, Some(500)).unwrap();
        let now = 100_000;
        let mut first = sample(now - 60_000, 10.0);
        first.cpu_temp_c = Some(55.0);
        let mut zero = sample(now - 50_000, 20.0);
        zero.cpu_temp_c = Some(0.0);
        let mut second = sample(now - 30_000, 20.0);
        second.cpu_temp_c = Some(65.0);
        let mut last = sample(now - 1_000, 30.0);
        last.cpu_temp_c = Some(70.0);
        for entry in [&first, &zero, &second, &last] {
            insert_sample_tx(&mut conn, session_id, entry, &[]).unwrap();
        }

        let history = sensor_history(&conn, now, 300).unwrap();
        let t = history
            .sensors
            .iter()
            .find(|s| s.key == "cpu_temp_c")
            .expect("cpu temp series");
        assert_eq!(t.name, "CPU Temp");
        assert_eq!(t.sensor_type, "Temperature");
        assert_eq!(t.unit, "°C");
        assert_eq!(t.current, 70.0);
        assert_eq!(t.min, 55.0);
        assert_eq!(t.max, 70.0);
        assert_eq!(t.change, 15.0);
        assert!(t.points.len() >= 2);
        assert!(t.points.iter().all(|p| p.value > 0.0));
    }

    #[test]
    fn sensor_history_empty_db_returns_empty_series() {
        let conn = test_connection();
        let history = sensor_history(&conn, 50_000, 900).unwrap();
        assert_eq!(history.window_secs, 900);
        assert_eq!(history.from_ts, 50_000 - 900_000);
        assert_eq!(history.to_ts, 50_000);
        assert!(history.sensors.is_empty());
    }
}
