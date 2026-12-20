//! MCP tools.
//!
//! The seven read-only tools each open their own SQLite connection through
//! `Db::open_read_only` (SQLITE_OPEN_READ_ONLY + `PRAGMA query_only = ON`) and
//! only run SELECTs. The single write-capable tool, `record_alert_feedback`,
//! is handled by `learning::record_feedback_tool` and only ever touches the
//! local learning tables (`learned_alert_rules`). Results are plain
//! `serde_json::Value` objects; the server serializes them compactly (one
//! line, no whitespace) to save tokens.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use chrono::{Local, TimeZone};
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Map, Value};

use crate::error::AppResult;
use crate::models::now_ms;
use crate::storage::{repository, Db};

use super::protocol::{
    TOOL_ANOMALY_DETAIL, TOOL_BATTERY_THERMAL, TOOL_HEALTH, TOOL_INSPECT_PROCESS, TOOL_OFFENDERS,
    TOOL_POSTMORTEM, TOOL_PROCESS_ACTIVITY, TOOL_RECORD_ANALYSIS, TOOL_RECORD_FEEDBACK,
    TOOL_SENSORS, TOOL_TODAY,
};

const VALUES_MS_DIGITS: i32 = 0;

fn round(value: f64, digits: i32) -> f64 {
    let factor = 10_f64.powi(digits);
    (value * factor).round() / factor
}

fn local_clock(ms: i64) -> String {
    Local
        .timestamp_millis_opt(ms)
        .single()
        .map(|dt| dt.format("%H:%M:%S").to_string())
        .unwrap_or_default()
}

fn local_datetime(ms: i64) -> String {
    Local
        .timestamp_millis_opt(ms)
        .single()
        .map(|dt| dt.format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_default()
}

/// Local calendar day start (epoch ms) and `YYYY-MM-DD` label for `now_ms`.
fn local_day_start(now_ms: i64) -> (i64, String) {
    let Some(now) = Local.timestamp_millis_opt(now_ms).single() else {
        return (now_ms - 86_400_000, String::new());
    };
    let date = now.date_naive();
    let start = date
        .and_hms_opt(0, 0, 0)
        .and_then(|naive| Local.from_local_datetime(&naive).earliest())
        .map(|dt| dt.timestamp_millis())
        .unwrap_or(now_ms - 86_400_000);
    (start, date.format("%Y-%m-%d").to_string())
}

fn put_opt(map: &mut Map<String, Value>, key: &str, value: Option<Value>) {
    if let Some(value) = value {
        map.insert(key.to_string(), value);
    }
}

fn put_rounded(map: &mut Map<String, Value>, key: &str, value: Option<f64>, digits: i32) {
    if let Some(value) = value.filter(|v| v.is_finite()) {
        map.insert(key.to_string(), json!(round(value, digits)));
    }
}

fn incident_kind_label(kind: &str) -> &'static str {
    match kind {
        "sudden_shutdown" => "Apagado súbito / congelamiento",
        "app_terminated" => "Cierre anormal de la app (Windows siguió encendido)",
        _ => "Cierre inesperado",
    }
}

fn truncate_chars(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        return value.to_string();
    }
    let mut out: String = value.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// Names of the processes stored in an anomaly `context_json` (top process
/// first), deduplicated and capped to 4.
fn push_process_name(names: &mut Vec<String>, name: &str) {
    let trimmed = name.trim();
    if !trimmed.is_empty()
        && names.len() < 4
        && !names.iter().any(|existing| existing == trimmed)
    {
        names.push(trimmed.to_string());
    }
}

fn context_process_names(context_json: &str) -> Vec<String> {
    let Ok(context) = serde_json::from_str::<Value>(context_json) else {
        return Vec::new();
    };
    let mut names: Vec<String> = Vec::new();
    if let Some(list) = context.get("topProcesses").and_then(Value::as_array) {
        for item in list {
            if let Some(name) = item.get("name").and_then(Value::as_str) {
                push_process_name(&mut names, name);
            }
        }
    }
    if names.is_empty() {
        if let Some(name) = context
            .get("topProcess")
            .and_then(|top| top.get("name"))
            .and_then(Value::as_str)
        {
            push_process_name(&mut names, name);
        }
    }
    names
}

#[derive(Default)]
struct OffenderAccum {
    count: i64,
    critical: i64,
    by_kind: BTreeMap<String, i64>,
    worst_score: f64,
    last_ts: i64,
}

#[derive(Clone)]
struct TimelinePointSample {
    ts: i64,
    cpu: f64,
    ram: f64,
    disk_latency_ms: Option<f64>,
    queue: Option<f64>,
    read_mb_s: Option<f64>,
    write_mb_s: Option<f64>,
}

/// Dispatches a `tools/call` by raw tool name. Unknown names are rejected by
/// the server before reaching here; this function is the gateway to SQLite
/// (read-only for telemetry tools, learning-table writes for feedback).
pub fn call(db: &Db, name: &str, arguments: Option<&Map<String, Value>>) -> AppResult<Value> {
    let empty = Map::new();
    let args = arguments.unwrap_or(&empty);
    match name {
        TOOL_TODAY => get_today_anomalies(db, args),
        TOOL_POSTMORTEM => get_latest_postmortem(db),
        TOOL_HEALTH => get_current_health(db),
        TOOL_OFFENDERS => get_top_offenders(db, args),
        TOOL_ANOMALY_DETAIL => super::forensics::anomaly_detail(db.path(), args),
        TOOL_INSPECT_PROCESS => super::forensics::inspect_process(db.path(), args),
        TOOL_PROCESS_ACTIVITY => super::forensics::process_activity(db.path(), args),
        TOOL_RECORD_FEEDBACK => crate::learning::record_feedback_tool(db, args),
        TOOL_SENSORS => get_sensor_history(db, args),
        TOOL_BATTERY_THERMAL => battery_thermal_report_tool(db, args),
        TOOL_RECORD_ANALYSIS => record_anomaly_analysis_tool(db, args),
        other => Err(crate::error::AppError::InvalidInput(format!(
            "herramienta desconocida: {other}"
        ))),
    }
}

// ---------------------------------------------------------------------------
// get_today_anomalies
// ---------------------------------------------------------------------------

fn get_today_anomalies(db: &Db, args: &Map<String, Value>) -> AppResult<Value> {
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(20)
        .clamp(1, 100) as i64;
    let conn = Db::open_read_only(db.path())?;
    let now = now_ms();
    let (day_start, day) = local_day_start(now);

    let mut by_kind = Map::new();
    for kind in [
        "ssd_latency",
        "cpu_sustained",
        "ram_pressure",
        "thermal",
        "fan_load",
        "cpu_throttle",
    ] {
        by_kind.insert(kind.to_string(), json!(0));
    }
    let mut total: i64 = 0;
    {
        let mut stmt = conn.prepare(
            "SELECT kind, COUNT(*) FROM anomalies WHERE started_at >= ?1 GROUP BY kind",
        )?;
        let rows = stmt.query_map(params![day_start], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })?;
        for row in rows {
            let (kind, count) = row?;
            by_kind.insert(kind, json!(count));
            total += count;
        }
    }

    let mut by_severity = Map::new();
    for severity in ["warning", "critical"] {
        by_severity.insert(severity.to_string(), json!(0));
    }
    {
        let mut stmt = conn.prepare(
            "SELECT severity, COUNT(*) FROM anomalies WHERE started_at >= ?1 GROUP BY severity",
        )?;
        let rows = stmt.query_map(params![day_start], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })?;
        for row in rows {
            let (severity, count) = row?;
            by_severity.insert(severity, json!(count));
        }
    }

    // Most severe anomaly of the day: critical first, then ratio value/threshold.
    let most_severe = conn
        .query_row(
            "SELECT kind, severity, peak_at, value, threshold, unit, score, message, top_process_name, context_json
             FROM anomalies WHERE started_at >= ?1
             ORDER BY CASE severity WHEN 'critical' THEN 0 ELSE 1 END, score DESC, peak_at DESC
             LIMIT 1",
            params![day_start],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, f64>(3)?,
                    row.get::<_, f64>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, f64>(6)?,
                    row.get::<_, String>(7)?,
                    row.get::<_, Option<String>>(8)?,
                    row.get::<_, String>(9)?,
                ))
            },
        )
        .optional()?;

    let mut out = Map::new();
    out.insert("date".into(), json!(day));
    out.insert("total".into(), json!(total));
    out.insert("byKind".into(), Value::Object(by_kind));
    out.insert("bySeverity".into(), Value::Object(by_severity));

    if let Some((kind, severity, peak_at, value, threshold, unit, score, message, top_name, context_json)) =
        most_severe
    {
        let digits = if unit == "ms" { VALUES_MS_DIGITS } else { 1 };
        let mut map = Map::new();
        map.insert("kind".into(), json!(kind));
        map.insert("severity".into(), json!(severity));
        map.insert("ts".into(), json!(peak_at));
        map.insert("time".into(), json!(local_clock(peak_at)));
        map.insert("value".into(), json!(round(value, digits)));
        map.insert("threshold".into(), json!(round(threshold, digits)));
        map.insert("unit".into(), json!(unit));
        map.insert("score".into(), json!(round(score, 2)));
        map.insert("message".into(), json!(message));
        put_opt(&mut map, "topProcess", top_name.map(Value::String));
        let mut processes = context_process_names(&context_json);
        if processes.is_empty() {
            if let Some(top) = map.get("topProcess").and_then(Value::as_str) {
                processes.push(top.to_string());
            }
        }
        if !processes.is_empty() {
            map.insert("processes".into(), json!(processes));
        }
        out.insert("mostSevere".into(), Value::Object(map));
    }

    let mut involved: Vec<Value> = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT top_process_name, COUNT(*) c FROM anomalies
             WHERE started_at >= ?1 AND top_process_name IS NOT NULL AND top_process_name <> ''
             GROUP BY top_process_name ORDER BY c DESC, top_process_name ASC LIMIT 8",
        )?;
        let rows = stmt.query_map(params![day_start], |row| {
            Ok(json!({
                "name": row.get::<_, String>(0)?,
                "count": row.get::<_, i64>(1)?
            }))
        })?;
        for row in rows {
            involved.push(row?);
        }
    }
    out.insert("involvedProcesses".into(), json!(involved));

    let mut anomalies: Vec<Value> = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT id, kind, severity, started_at, ended_at, value, threshold, unit, score, message, top_process_name
             FROM anomalies WHERE started_at >= ?1
             ORDER BY started_at DESC, id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![day_start, limit], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, Option<i64>>(4)?,
                row.get::<_, f64>(5)?,
                row.get::<_, f64>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, f64>(8)?,
                row.get::<_, String>(9)?,
                row.get::<_, Option<String>>(10)?,
            ))
        })?;
        for row in rows {
            let (id, kind, severity, started_at, ended_at, value, threshold, unit, score, message, top_name) = row?;
            let digits = if unit == "ms" { VALUES_MS_DIGITS } else { 1 };
            let mut map = Map::new();
            map.insert("id".into(), json!(id));
            map.insert("ts".into(), json!(started_at));
            map.insert("time".into(), json!(local_clock(started_at)));
            map.insert("kind".into(), json!(kind));
            map.insert("severity".into(), json!(severity));
            map.insert("value".into(), json!(round(value, digits)));
            map.insert("threshold".into(), json!(round(threshold, digits)));
            map.insert("unit".into(), json!(unit));
            map.insert("score".into(), json!(round(score, 2)));
            map.insert("message".into(), json!(message));
            put_opt(&mut map, "topProcess", top_name.map(Value::String));
            map.insert("ongoing".into(), json!(ended_at.is_none()));
            anomalies.push(Value::Object(map));
        }
    }
    out.insert("anomalies".into(), json!(anomalies));

    Ok(Value::Object(out))
}

// ---------------------------------------------------------------------------
// get_current_health
// ---------------------------------------------------------------------------

fn get_current_health(db: &Db) -> AppResult<Value> {
    let conn = Db::open_read_only(db.path())?;
    let now = now_ms();

    let Some(sample) = repository::fetch_latest_sample(&conn)? else {
        return Ok(json!({
            "available": false,
            "message": "Todavía no hay muestras de telemetría."
        }));
    };

    let session = repository::get_session(&conn, sample.session_id)?;
    let processes = repository::fetch_top_processes(&conn, sample.id)?;
    let settings = repository::load_settings(&conn)?;

    let age_ms = (now - sample.ts).max(0);
    let stale = age_ms > 5_000;

    let mut out = Map::new();
    out.insert("available".into(), json!(true));
    out.insert("ts".into(), json!(sample.ts));
    out.insert("time".into(), json!(local_clock(sample.ts)));
    out.insert("ageSeconds".into(), json!(round(age_ms as f64 / 1000.0, 1)));
    out.insert("stale".into(), json!(stale));
    if stale {
        out.insert(
            "staleNote".into(),
            json!("El colector no está escribiendo muestras nuevas (BlackBox puede estar cerrado o bloqueado)."),
        );
    }

    out.insert("cpuPct".into(), json!(round(sample.cpu_pct, 1)));
    put_rounded(&mut out, "cpuFreqMhz", sample.cpu_freq_mhz, 0);
    out.insert("ramPct".into(), json!(round(sample.ram_pct, 1)));
    out.insert("ramUsedGb".into(), json!(round(sample.ram_used_gb, 2)));
    if let Some(session) = &session {
        out.insert("ramTotalGb".into(), json!(round(session.ram_total_gb, 1)));
        out.insert("sessionStatus".into(), json!(session.status));
        out.insert("sessionStartedAt".into(), json!(local_datetime(session.started_at)));
        out.insert(
            "sessionAgeSeconds".into(),
            json!((now - session.started_at).max(0) / 1000),
        );
        if let Some(boot_time) = session.os_boot_time {
            out.insert("bootTime".into(), json!(local_datetime(boot_time)));
            out.insert("bootTimeMs".into(), json!(boot_time));
            out.insert(
                "uptimeSeconds".into(),
                json!((now - boot_time).max(0) / 1000),
            );
        }
    }
    put_rounded(&mut out, "commitPct", sample.commit_pct, 1);
    put_rounded(&mut out, "commitUsedGb", sample.commit_used_gb, 2);
    put_rounded(&mut out, "diskLatencyMs", sample.disk_latency_ms, 2);
    put_rounded(&mut out, "diskReadLatencyMs", sample.disk_read_latency_ms, 2);
    put_rounded(&mut out, "diskWriteLatencyMs", sample.disk_write_latency_ms, 2);
    put_rounded(&mut out, "diskQueueLength", sample.disk_queue_length, 2);
    put_rounded(&mut out, "diskReadMbS", sample.disk_read_mb_s, 2);
    put_rounded(&mut out, "diskWriteMbS", sample.disk_write_mb_s, 2);
    put_rounded(&mut out, "diskBusyPct", sample.disk_busy_pct, 1);

    let (extras_ts, all_extras) = repository::latest_sensor_samples(&conn)?;
    // Persisted extras only count while LHM keeps feeding fresh batches.
    let extras_fresh = extras_ts
        .map(|ts| (sample.ts - ts).abs() <= 30_000)
        .unwrap_or(false);
    let latest_extras = if extras_fresh { all_extras } else { Vec::new() };
    let sensors_provider = repository::latest_sensor_provider(&conn)?
        .filter(|(_, ts)| (sample.ts - ts).abs() <= 30_000)
        .map(|(provider, _)| provider)
        .filter(|provider| matches!(provider.as_str(), "wmi" | "http" | "acpi" | "none"))
        .unwrap_or_else(|| "none".to_string());
    out.insert("sensorsProvider".into(), json!(sensors_provider));
    let has_sensors = sample.cpu_temp_c.is_some()
        || sample.ssd_temp_c.is_some()
        || sample.fan_rpm.is_some()
        || !latest_extras.is_empty();
    if has_sensors {
        let mut sensors = Map::new();
        put_rounded(&mut sensors, "cpuTempC", sample.cpu_temp_c, 1);
        put_rounded(&mut sensors, "ssdTempC", sample.ssd_temp_c, 1);
        put_rounded(&mut sensors, "fanRpm", sample.fan_rpm, 0);
        if !latest_extras.is_empty() {
            let mut extra = Map::new();
            for sensor in &latest_extras {
                extra.insert(
                    sensor.key.clone(),
                    json!(round_unit(&sensor.unit, sensor.value)),
                );
            }
            sensors.insert("extra".into(), Value::Object(extra));
        }
        out.insert("sensors".into(), Value::Object(sensors));
    } else {
        out.insert("sensorsUnavailable".into(), json!(true));
    }

    let top: Vec<Value> = processes
        .iter()
        .take(3)
        .map(|process| {
            let mut map = Map::new();
            map.insert("name".into(), json!(process.name));
            map.insert("pid".into(), json!(process.pid));
            map.insert("cpuPct".into(), json!(round(process.cpu_pct, 1)));
            map.insert("ramMb".into(), json!(round(process.ram_mb, 1)));
            map.insert("readMbS".into(), json!(round(process.disk_read_mb_s, 2)));
            map.insert("writeMbS".into(), json!(round(process.disk_write_mb_s, 2)));
            if let Some(rank) = process.rank_cpu {
                map.insert("cpuRank".into(), json!(rank));
            }
            if let Some(rank) = process.rank_io {
                map.insert("ioRank".into(), json!(rank));
            }
            Value::Object(map)
        })
        .collect();
    out.insert("topProcesses".into(), json!(top));

    out.insert(
        "thresholds".into(),
        json!({
            "cpuSustainedPct": settings.cpu_sustained_pct,
            "cpuSustainedSeconds": settings.cpu_sustained_seconds,
            "cpuCriticalPct": settings.cpu_critical_pct,
            "ramPressurePct": settings.ram_pressure_pct,
            "ramCriticalPct": settings.ram_critical_pct,
            "ssdLatencyMs": settings.ssd_latency_ms,
            "ssdThroughputCeilingMbS": settings.ssd_throughput_ceiling_mb_s,
            "ssdLatencyCriticalMs": settings.ssd_latency_critical_ms,
            "thermalLimitC": settings.thermal_limit_c,
            "thermalCriticalC": settings.thermal_critical_c,
            "fanLoadCpuPct": settings.fan_load_cpu_pct,
            "fanLoadWindowSeconds": settings.fan_load_window_seconds,
            "cpuThrottleLoadPct": settings.cpu_throttle_load_pct,
            "cpuThrottleMaxMhz": settings.cpu_throttle_max_mhz,
            "cpuThrottleSeconds": settings.cpu_throttle_seconds
        }),
    );

    // Aviso de arranque tras un cierre inesperado: el detector post-mortem
    // inserta el incidente al iniciar la sesión actual (mismo `started_at`).
    if let Some(session) = &session {
        let boot_incident = repository::list_incidents(&conn)?
            .into_iter()
            .find(|incident| incident.kind != "manual_bookmark");
        if let Some(incident) = boot_incident {
            let delta_ms = (incident.detected_at - session.started_at).abs();
            if delta_ms <= 120_000 {
                out.insert(
                    "unexpectedShutdown".into(),
                    json!({
                        "incidentId": incident.id,
                        "kind": incident.kind,
                        "headline": incident.headline,
                        "detectedAt": local_datetime(incident.detected_at),
                        "detectedAtMs": incident.detected_at,
                    }),
                );
            }
        }
    }

    Ok(Value::Object(out))
}

fn battery_thermal_report_tool(db: &Db, args: &Map<String, Value>) -> AppResult<Value> {
    let hours = match args.get("hours") {
        None | Some(Value::Null) => 24.0,
        Some(Value::Number(number)) => number
            .as_f64()
            .filter(|value| value.is_finite())
            .ok_or_else(|| crate::error::AppError::InvalidInput("hours inválido".into()))?,
        Some(_) => {
            return Err(crate::error::AppError::InvalidInput(
                "hours debe ser un número".into(),
            ))
        }
    };
    crate::reports::battery_thermal_report(db, hours)
}

fn record_anomaly_analysis_tool(db: &Db, args: &Map<String, Value>) -> AppResult<Value> {
    let anomaly_id = args
        .get("anomalyId")
        .and_then(Value::as_i64)
        .filter(|id| *id > 0)
        .ok_or_else(|| crate::error::AppError::InvalidInput("anomalyId requerido".into()))?;
    let verdict = args
        .get("verdict")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|v| matches!(*v, "benign" | "expected" | "suspicious" | "malicious" | "info" | "unknown"))
        .ok_or_else(|| crate::error::AppError::InvalidInput("verdict inválido".into()))?;
    let summary = args
        .get("summary")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| crate::error::AppError::InvalidInput("summary requerido".into()))?;
    let summary = truncate_chars(summary, 1200);
    let root_cause = args
        .get("rootCause")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| truncate_chars(s, 600));
    let recommendation = args
        .get("recommendation")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| truncate_chars(s, 600));
    let confidence = args
        .get("confidence")
        .and_then(Value::as_f64)
        .filter(|c| c.is_finite())
        .map(|c| c.clamp(0.0, 1.0));

    let conn = db.lock()?;
    if repository::get_anomaly_by_id(&conn, anomaly_id)?.is_none() {
        return Err(crate::error::AppError::NotFound(format!(
            "anomalía {anomaly_id}"
        )));
    }
    let saved = repository::upsert_anomaly_analysis(
        &conn,
        anomaly_id,
        "hermes",
        verdict,
        &summary,
        root_cause.as_deref(),
        recommendation.as_deref(),
        confidence,
        now_ms(),
    )?;
    Ok(json!({
        "saved": true,
        "analysis": saved,
    }))
}

fn round_unit(unit: &str, value: f64) -> f64 {
    match unit {
        "W" | "V" => round(value, 3),
        "mWh" | "MHz" => round(value, 0),
        _ => round(value, 2),
    }
}

// ---------------------------------------------------------------------------
// get_sensor_history (Phase 8)
// ---------------------------------------------------------------------------

fn get_sensor_history(db: &Db, args: &Map<String, Value>) -> AppResult<Value> {
    let hours = args
        .get("hours")
        .and_then(Value::as_f64)
        .filter(|value| value.is_finite())
        .unwrap_or(24.0)
        .clamp(1.0, 720.0);
    let include_hourly = args
        .get("hourly")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if let Some(raw) = args.get("keys") {
        if !raw.is_null() {
            let valid = raw
                .as_array()
                .map(|items| items.iter().all(|item| item.is_string()))
                .unwrap_or(false);
            if !valid {
                return Err(crate::error::AppError::InvalidInput(
                    "keys debe ser un arreglo de textos".into(),
                ));
            }
        }
    }
    if let Some(raw) = args.get("hourly") {
        if !raw.is_null() && !raw.is_boolean() {
            return Err(crate::error::AppError::InvalidInput(
                "hourly debe ser booleano".into(),
            ));
        }
    }
    let keys: Option<Vec<String>> = args.get("keys").and_then(Value::as_array).map(|items| {
        items
            .iter()
            .filter_map(Value::as_str)
            .map(|key| key.trim().to_string())
            .filter(|key| !key.is_empty())
            .collect()
    });
    let key_allowed = |key: &str| match &keys {
        Some(list) if !list.is_empty() => list.iter().any(|wanted| wanted == key),
        _ => true,
    };

    let conn = Db::open_read_only(db.path())?;
    let now = now_ms();
    let since = now - (hours * 3_600_000.0).round() as i64;
    // Per-key latest value and timestamp (the key set may vary between batches).
    let latest_by_key: BTreeMap<String, (f64, i64)> = {
        let mut stmt = conn.prepare(
            "SELECT s.sensor_key, s.value, s.ts
             FROM sensor_samples s
             JOIN (SELECT sensor_key, MAX(ts) AS max_ts FROM sensor_samples GROUP BY sensor_key) m
               ON m.sensor_key = s.sensor_key AND m.max_ts = s.ts",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, f64>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?;
        let mut map = BTreeMap::new();
        for row in rows {
            let (key, value, ts) = row?;
            if key_allowed(&key) {
                map.insert(key, (value, ts));
            }
        }
        map
    };

    struct Summary {
        name: String,
        sensor_type: String,
        unit: String,
        min: f64,
        avg: f64,
        max: f64,
        count: i64,
    }
    let mut summaries: BTreeMap<String, Summary> = BTreeMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT sensor_key, MIN(value), AVG(value), MAX(value), COUNT(*),
                    MAX(name), MAX(sensor_type), MAX(unit)
             FROM sensor_samples WHERE ts >= ?1 GROUP BY sensor_key ORDER BY sensor_key",
        )?;
        let rows = stmt.query_map(params![since], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, f64>(1)?,
                row.get::<_, f64>(2)?,
                row.get::<_, f64>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
            ))
        })?;
        for row in rows {
            let (key, min, avg, max, count, name, sensor_type, unit) = row?;
            if !key_allowed(&key) {
                continue;
            }
            summaries.insert(
                key,
                Summary {
                    name,
                    sensor_type,
                    unit,
                    min,
                    avg,
                    max,
                    count,
                },
            );
        }
    }

    let mut hourly_by_key: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    if include_hourly {
        let hour_since = since.div_euclid(3_600_000) * 3_600_000;
        let mut stmt = conn.prepare(
            "SELECT hour_start, sensor_key, unit, min, avg, max, count
             FROM sensor_hourly WHERE hour_start >= ?1
             ORDER BY hour_start ASC, sensor_key ASC",
        )?;
        let rows = stmt.query_map(params![hour_since], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, f64>(3)?,
                row.get::<_, f64>(4)?,
                row.get::<_, f64>(5)?,
                row.get::<_, i64>(6)?,
            ))
        })?;
        for row in rows {
            let (hour_start, key, unit, min, avg, max, count) = row?;
            if !key_allowed(&key) {
                continue;
            }
            hourly_by_key.entry(key).or_default().push(json!({
                "hour": local_datetime(hour_start),
                "hourStart": hour_start,
                "min": round_unit(&unit, min),
                "avg": round_unit(&unit, avg),
                "max": round_unit(&unit, max),
                "n": count,
            }));
        }
    }

    let mut sensors: Vec<Value> = Vec::new();
    for (key, summary) in &summaries {
        let mut item = Map::new();
        item.insert("key".into(), json!(key));
        item.insert("name".into(), json!(summary.name));
        item.insert("sensorType".into(), json!(summary.sensor_type));
        item.insert("unit".into(), json!(summary.unit));
        item.insert("min".into(), json!(round_unit(&summary.unit, summary.min)));
        item.insert("avg".into(), json!(round_unit(&summary.unit, summary.avg)));
        item.insert("max".into(), json!(round_unit(&summary.unit, summary.max)));
        item.insert("count".into(), json!(summary.count));
        if let Some((value, ts)) = latest_by_key.get(key) {
            item.insert("latest".into(), json!(round_unit(&summary.unit, *value)));
            item.insert("latestTime".into(), json!(local_datetime(*ts)));
        }
        if include_hourly {
            item.insert(
                "hourly".into(),
                json!(hourly_by_key.get(key).cloned().unwrap_or_default()),
            );
        }
        sensors.push(Value::Object(item));
    }

    let mut out = Map::new();
    out.insert("windowHours".into(), json!(round(hours, 2)));
    out.insert("sinceLocal".into(), json!(local_datetime(since)));
    out.insert("sensors".into(), json!(sensors));
    if include_hourly {
        out.insert("hourlyIncluded".into(), json!(true));
    } else {
        out.insert(
            "hourlyNote".into(),
            json!("Enviá hourly:true para incluir los buckets horarios (min/avg/max) por sensor."),
        );
    }
    if sensors.is_empty() {
        out.insert(
            "note".into(),
            json!("Sin muestras de sensores extra en la ventana (requiere LibreHardwareMonitor WMI activo)."),
        );
    }
    Ok(Value::Object(out))
}

// ---------------------------------------------------------------------------
// get_top_offenders
// ---------------------------------------------------------------------------

fn get_top_offenders(db: &Db, args: &Map<String, Value>) -> AppResult<Value> {
    let hours = args
        .get("hours")
        .and_then(Value::as_f64)
        .filter(|value| value.is_finite())
        .unwrap_or(24.0)
        .clamp(1.0, 720.0);
    let now = now_ms();
    let window_ms = (hours * 3_600_000.0).round() as i64;
    let since = now - window_ms;

    let conn = Db::open_read_only(db.path())?;
    let total_anomalies: i64 = conn.query_row(
        "SELECT COUNT(*) FROM anomalies WHERE started_at >= ?1",
        params![since],
        |row| row.get(0),
    )?;

    let mut by_process: BTreeMap<String, OffenderAccum> = BTreeMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT top_process_name, kind, COUNT(*) n,
                    SUM(CASE WHEN severity = 'critical' THEN 1 ELSE 0 END) crit,
                    MAX(score) mx, MAX(started_at) last_ts
             FROM anomalies
             WHERE started_at >= ?1 AND top_process_name IS NOT NULL AND top_process_name <> ''
             GROUP BY top_process_name, kind",
        )?;
        let rows = stmt.query_map(params![since], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, f64>(4)?,
                row.get::<_, i64>(5)?,
            ))
        })?;
        for row in rows {
            let (name, kind, count, critical, max_score, last_ts) = row?;
            let entry = by_process.entry(name).or_default();
            entry.count += count;
            entry.critical += critical;
            *entry.by_kind.entry(kind).or_insert(0) += count;
            if max_score.is_finite() && max_score > entry.worst_score {
                entry.worst_score = max_score;
            }
            if last_ts > entry.last_ts {
                entry.last_ts = last_ts;
            }
        }
    }

    let attributed: i64 = by_process.values().map(|entry| entry.count).sum();
    let mut ranked: Vec<(&String, &OffenderAccum)> = by_process.iter().collect();
    ranked.sort_by(|a, b| {
        b.1.count
            .cmp(&a.1.count)
            .then(b.1.critical.cmp(&a.1.critical))
            .then(
                b.1.worst_score
                    .partial_cmp(&a.1.worst_score)
                    .unwrap_or(Ordering::Equal),
            )
            .then(a.0.cmp(b.0))
    });

    let offenders: Vec<Value> = ranked
        .into_iter()
        .take(10)
        .map(|(name, acc)| {
            let mut map = Map::new();
            map.insert("name".into(), json!(name));
            map.insert("count".into(), json!(acc.count));
            if acc.critical > 0 {
                map.insert("critical".into(), json!(acc.critical));
            }
            let kinds: Map<String, Value> = acc
                .by_kind
                .iter()
                .map(|(kind, count)| (kind.clone(), json!(count)))
                .collect();
            map.insert("byKind".into(), Value::Object(kinds));
            map.insert("worstScore".into(), json!(round(acc.worst_score, 2)));
            map.insert("lastTs".into(), json!(acc.last_ts));
            map.insert("lastSeen".into(), json!(local_clock(acc.last_ts)));
            Value::Object(map)
        })
        .collect();

    let mut out = Map::new();
    out.insert("windowHours".into(), json!(round(hours, 1)));
    out.insert("sinceTs".into(), json!(since));
    out.insert("sinceLocal".into(), json!(local_datetime(since)));
    out.insert("totalAnomalies".into(), json!(total_anomalies));
    out.insert("attributedAnomalies".into(), json!(attributed));
    out.insert("offenders".into(), json!(offenders));
    Ok(Value::Object(out))
}

// ---------------------------------------------------------------------------
// get_latest_postmortem
// ---------------------------------------------------------------------------

fn get_latest_postmortem(db: &Db) -> AppResult<Value> {
    let conn = Db::open_read_only(db.path())?;
    let now = now_ms();

    let incident = conn
        .query_row(
            "SELECT id, session_id, detected_at, last_heartbeat_at, window_start_at, kind, headline, summary_json
             FROM incidents ORDER BY detected_at DESC, id DESC LIMIT 1",
            [],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                ))
            },
        )
        .optional()?;

    let Some((incident_id, session_id, detected_at, last_heartbeat_at, window_start_at, kind, headline, summary_json)) =
        incident
    else {
        return Ok(json!({
            "hasIncident": false,
            "message": "No hay incidentes post-mortem registrados."
        }));
    };

    let summary: Value = serde_json::from_str(&summary_json).unwrap_or(Value::Null);
    let frozen_samples: i64 = conn.query_row(
        "SELECT COUNT(*) FROM incident_samples WHERE incident_id = ?1",
        params![incident_id],
        |row| row.get(0),
    )?;
    let age_hours = round(((now - detected_at).max(0) as f64) / 3_600_000.0, 1);

    let mut incident_map = Map::new();
    incident_map.insert("id".into(), json!(incident_id));
    incident_map.insert("sessionId".into(), json!(session_id));
    incident_map.insert("kind".into(), json!(kind));
    incident_map.insert("kindLabel".into(), json!(incident_kind_label(&kind)));
    incident_map.insert("headline".into(), json!(headline));
    incident_map.insert("detectedAt".into(), json!(detected_at));
    incident_map.insert("detectedLocal".into(), json!(local_datetime(detected_at)));
    incident_map.insert("lastHeartbeatAt".into(), json!(last_heartbeat_at));
    incident_map.insert("lastHeartbeatLocal".into(), json!(local_datetime(last_heartbeat_at)));
    incident_map.insert("windowStartAt".into(), json!(window_start_at));
    incident_map.insert("windowSeconds".into(), json!((last_heartbeat_at - window_start_at) / 1000));
    incident_map.insert("frozenSamples".into(), json!(frozen_samples));
    incident_map.insert("downtimeSec".into(), json!((detected_at - last_heartbeat_at).max(0) / 1000));
    incident_map.insert("ageHours".into(), json!(age_hours));

    // Peaks of the frozen window (from the stored summary).
    let mut peaks = Map::new();
    if let Some(peak_obj) = summary.get("peaks") {
        for key in [
            "cpuPct",
            "ramPct",
            "diskLatencyMs",
            "diskQueueLength",
            "temperatureC",
        ] {
            if let Some(value) = peak_obj.get(key).and_then(Value::as_f64) {
                if value.is_finite() {
                    peaks.insert(key.to_string(), json!(round(value, 2)));
                }
            }
        }
    }

    // Top processes at the heartbeat (summary first, SQL fallback).
    let mut top_processes: Vec<Value> = Vec::new();
    if let Some(list) = summary.get("topProcessesAtHeartbeat").and_then(Value::as_array) {
        for process in list.iter().take(3) {
            let mut map = Map::new();
            if let Some(name) = process.get("name").and_then(Value::as_str) {
                map.insert("name".into(), json!(name));
            }
            if let Some(pid) = process.get("pid").and_then(Value::as_u64) {
                map.insert("pid".into(), json!(pid));
            }
            if let Some(value) = process.get("cpuPct").and_then(Value::as_f64) {
                map.insert("cpuPct".into(), json!(round(value, 1)));
            }
            if let Some(value) = process.get("ramMb").and_then(Value::as_f64) {
                map.insert("ramMb".into(), json!(round(value, 1)));
            }
            if !map.is_empty() {
                top_processes.push(Value::Object(map));
            }
        }
    }
    if top_processes.is_empty() {
        let fallback = conn
            .query_row(
                "SELECT name, pid, cpu_pct, ram_mb, disk_read_mb_s, disk_write_mb_s
                 FROM incident_top_processes
                 WHERE incident_id = ?1 AND ts = ?2
                 ORDER BY CASE WHEN rank_cpu IS NULL THEN 1 ELSE 0 END, rank_cpu ASC,
                          CASE WHEN rank_io IS NULL THEN 1 ELSE 0 END, rank_io ASC
                 LIMIT 1",
                params![incident_id, last_heartbeat_at],
                |row| {
                    Ok(json!({
                        "name": row.get::<_, String>(0)?,
                        "pid": row.get::<_, u32>(1)?,
                        "cpuPct": round(row.get::<_, f64>(2)?, 1),
                        "ramMb": round(row.get::<_, f64>(3)?, 1),
                        "readMbS": round(row.get::<_, f64>(4)?, 2),
                        "writeMbS": round(row.get::<_, f64>(5)?, 2)
                    }))
                },
            )
            .optional()?;
        if let Some(process) = fallback {
            top_processes.push(process);
        }
    }

    // Timeline: summarized 60 seconds before the heartbeat.
    let timeline_from = last_heartbeat_at - 60_000;
    let mut raw: Vec<TimelinePointSample> = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT ts, cpu_pct, ram_pct, disk_latency_ms, disk_queue_length, disk_read_mb_s, disk_write_mb_s
             FROM incident_samples
             WHERE incident_id = ?1 AND ts >= ?2 AND ts <= ?3
             ORDER BY ts ASC",
        )?;
        let rows = stmt.query_map(params![incident_id, timeline_from, last_heartbeat_at], |row| {
            Ok(TimelinePointSample {
                ts: row.get(0)?,
                cpu: row.get(1)?,
                ram: row.get(2)?,
                disk_latency_ms: row.get(3)?,
                queue: row.get(4)?,
                read_mb_s: row.get(5)?,
                write_mb_s: row.get(6)?,
            })
        })?;
        for row in rows {
            raw.push(row?);
        }
    }

    let mut procs_by_ts: BTreeMap<i64, (Option<String>, Option<String>)> = BTreeMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT ts, name, rank_cpu, rank_io FROM incident_top_processes
             WHERE incident_id = ?1 AND ts >= ?2 AND ts <= ?3",
        )?;
        let rows = stmt.query_map(params![incident_id, timeline_from, last_heartbeat_at], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<u32>>(2)?,
                row.get::<_, Option<u32>>(3)?,
            ))
        })?;
        for row in rows {
            let (ts, name, rank_cpu, rank_io) = row?;
            let entry = procs_by_ts.entry(ts).or_default();
            if rank_cpu == Some(1) {
                entry.0 = Some(name.clone());
            }
            if rank_io == Some(1) {
                entry.1 = Some(name);
            }
        }
    }

    // Summarize: one point every 5 s, plus the first/last, the worst disk
    // latency second and the peak CPU second inside the 60 s window.
    let mut selected: BTreeMap<i64, usize> = BTreeMap::new();
    if !raw.is_empty() {
        for step in 0..=12i64 {
            let target = last_heartbeat_at - step * 5_000;
            if let Some((index, sample)) = raw
                .iter()
                .enumerate()
                .min_by_key(|(_, sample)| (sample.ts - target).abs())
            {
                selected.insert(sample.ts, index);
            }
        }
        if let Some((index, sample)) = raw
            .iter()
            .enumerate()
            .filter(|(_, sample)| sample.disk_latency_ms.is_some())
            .max_by(|a, b| {
                a.1.disk_latency_ms
                    .unwrap_or(0.0)
                    .partial_cmp(&b.1.disk_latency_ms.unwrap_or(0.0))
                    .unwrap_or(Ordering::Equal)
            })
        {
            selected.insert(sample.ts, index);
        }
        if let Some((index, sample)) = raw.iter().enumerate().max_by(|a, b| {
            a.1.cpu
                .partial_cmp(&b.1.cpu)
                .unwrap_or(Ordering::Equal)
        }) {
            selected.insert(sample.ts, index);
        }
        selected.insert(raw[0].ts, 0);
        selected.insert(raw[raw.len() - 1].ts, raw.len() - 1);
    }

    let mut timeline: Vec<Value> = Vec::new();
    for (ts, index) in &selected {
        let sample = &raw[*index];
        let mut map = Map::new();
        map.insert("t".into(), json!(local_clock(*ts)));
        map.insert("sec".into(), json!((*ts - last_heartbeat_at) / 1000));
        map.insert("cpu".into(), json!(round(sample.cpu, 1)));
        map.insert("ram".into(), json!(round(sample.ram, 1)));
        put_rounded(&mut map, "dlatMs", sample.disk_latency_ms, 1);
        put_rounded(&mut map, "q", sample.queue, 2);
        put_rounded(&mut map, "rMbs", sample.read_mb_s, 2);
        put_rounded(&mut map, "wMbs", sample.write_mb_s, 2);
        if let Some((top_cpu, top_io)) = procs_by_ts.get(ts) {
            put_opt(&mut map, "topCpu", top_cpu.clone().map(Value::String));
            put_opt(&mut map, "topIo", top_io.clone().map(Value::String));
        }
        timeline.push(Value::Object(map));
    }

    // Correlated Windows Event Log records.
    let mut events: Vec<Value> = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT ts, scope, provider, event_id, level, message FROM incident_events
             WHERE incident_id = ?1 ORDER BY ts ASC, id ASC LIMIT 20",
        )?;
        let rows = stmt.query_map(params![incident_id], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, String>(5)?,
            ))
        })?;
        for row in rows {
            let (ts, scope, provider, event_id, level, message) = row?;
            let mut map = Map::new();
            map.insert("ts".into(), json!(ts));
            map.insert("time".into(), json!(local_clock(ts)));
            map.insert("scope".into(), json!(scope));
            map.insert("provider".into(), json!(provider));
            map.insert("eventId".into(), json!(event_id));
            map.insert("level".into(), json!(level));
            map.insert("message".into(), json!(truncate_chars(&message, 240)));
            events.push(Value::Object(map));
        }
    }

    let mut out = Map::new();
    out.insert("hasIncident".into(), json!(true));
    out.insert("recent".into(), json!(age_hours <= 24.0));
    out.insert("incident".into(), Value::Object(incident_map));
    out.insert("peaks".into(), Value::Object(peaks));
    if let Some(top) = top_processes.first() {
        out.insert("topProcessAtHeartbeat".into(), top.clone());
    }
    out.insert("topProcessesAtHeartbeat".into(), json!(top_processes));
    out.insert("timelineWindowSeconds".into(), json!(60));
    out.insert("timeline".into(), json!(timeline));
    out.insert("eventLogErrors".into(), json!(events));
    if events.is_empty() {
        out.insert(
            "eventLogNote".into(),
            json!("Sin eventos críticos correlacionados en la ventana del incidente."),
        );
    }
    Ok(Value::Object(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Anomaly, EventLogEntry, ExtraSensor, Incident, Sample};
    #[allow(unused_imports)]
    use crate::mcp::protocol::TOOL_BATTERY_THERMAL;
    use crate::storage::repository as repo;
    use serde_json::json as j;

    fn round2(v: f64) -> f64 {
        (v * 100.0).round() / 100.0
    }

    static TEST_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    fn temp_db() -> (Db, std::path::PathBuf) {
        let sequence = TEST_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "blackbox-mcp-test-{}-{}-{}",
            std::process::id(),
            now_ms(),
            sequence
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let db = Db::open(&dir.join("blackbox.db")).expect("open db");
        (db, dir)
    }

    fn sample_at(ts: i64, cpu: f64, ram: f64, latency: Option<f64>, queue: Option<f64>) -> Sample {
        Sample {
            ts,
            cpu_pct: cpu,
            cpu_freq_mhz: Some(2400.0),
            ram_used_gb: 10.0,
            ram_pct: ram,
            commit_used_gb: Some(12.0),
            commit_pct: Some(70.0),
            disk_latency_ms: latency,
            disk_read_latency_ms: Some(1.0),
            disk_write_latency_ms: Some(2.0),
            disk_queue_length: queue,
            disk_read_mb_s: Some(0.5),
            disk_write_mb_s: Some(0.25),
            disk_busy_pct: Some(12.0),
            cpu_temp_c: None,
            ssd_temp_c: None,
            fan_rpm: None,
            ..Sample::default()
        }
    }

    fn args(value: Value) -> Map<String, Value> {
        value.as_object().cloned().unwrap_or_default()
    }

    fn seed_db(db: &Db) -> i64 {
        let now = now_ms();
        let mut conn = db.lock().expect("lock");
        let session_id = repo::create_session(&conn, now - 240_000, "0.1.0", 8, 16.0, Some(now - 3_600_000)).expect("session");

        // Last three minutes of 1 Hz samples (180 samples) written in a single
        // transaction, so seeding stays fast even on a slow-fsync disk. The
        // newest sample sits one second before "now"; there is a latency spike
        // 30 s ago.
        let spike_ts = now - 30_000;
        {
            let tx = conn.transaction().expect("seed tx");
            for i in (1..=180i64).rev() {
                let ts = now - i * 1_000;
                let bad = ts == spike_ts;
                let sample = if bad {
                    let mut s = sample_at(ts, 35.0, 71.0, Some(773.0), Some(14.0));
                    s.disk_read_mb_s = Some(1.2);
                    s.disk_write_mb_s = Some(0.8);
                    s
                } else {
                    sample_at(ts, 10.0 + (ts % 7) as f64, 70.0, Some(1.5), Some(0.1))
                };
                tx.execute(
                    "INSERT INTO samples (session_id, ts, cpu_pct, cpu_freq_mhz, ram_used_gb, ram_pct, commit_used_gb, commit_pct, disk_latency_ms, disk_read_latency_ms, disk_write_latency_ms, disk_queue_length, disk_read_mb_s, disk_write_mb_s, disk_busy_pct, cpu_temp_c, ssd_temp_c, fan_rpm) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)",
                    params![session_id, sample.ts, sample.cpu_pct, sample.cpu_freq_mhz, sample.ram_used_gb, sample.ram_pct, sample.commit_used_gb, sample.commit_pct, sample.disk_latency_ms, sample.disk_read_latency_ms, sample.disk_write_latency_ms, sample.disk_queue_length, sample.disk_read_mb_s, sample.disk_write_mb_s, sample.disk_busy_pct, sample.cpu_temp_c, sample.ssd_temp_c, sample.fan_rpm],
                )
                .expect("seed sample");
                let sample_id = tx.last_insert_rowid();
                let processes: [(u32, &str, f64, f64, f64, f64, Option<u32>, Option<u32>); 4] = [
                    (100, "SearchIndexer.exe", if bad { 22.0 } else { 1.5 }, 210.0, if bad { 1.2 } else { 0.1 }, if bad { 0.8 } else { 0.05 }, Some(1), Some(1)),
                    (200, "BlackBox.exe", 1.0, 40.0, 0.0, 0.02, Some(2), None),
                    (300, "chrome.exe", if bad { 4.0 } else { 0.8 }, 80.0, 0.02, 0.01, Some(3), None),
                    (400, "dwm.exe", 0.4, 50.0, 0.0, 0.0, None, None),
                ];
                for (pid, name, cpu, ram, read_mb_s, write_mb_s, rank_cpu, rank_io) in processes {
                    tx.execute(
                        "INSERT INTO top_processes (sample_id, ts, pid, name, cpu_pct, ram_mb, disk_read_mb_s, disk_write_mb_s, rank_cpu, rank_io) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                        params![sample_id, ts, pid, name, cpu, ram, read_mb_s, write_mb_s, rank_cpu, rank_io],
                    )
                    .expect("seed process");
                }
            }
            tx.execute(
                "UPDATE sessions SET last_heartbeat_at = ?1 WHERE id = ?2",
                params![now - 1_000, session_id],
            )
            .expect("seed heartbeat");
            tx.commit().expect("commit seed");
        }

        // Anomalies: one SSD (critical), one RAM (warning), one CPU (today).
        let make = |kind: &str, severity: &str, value: f64, threshold: f64, unit: &str, started: i64, top: &str, ctx: Value| {
            Anomaly {
                id: 0,
                session_id,
                kind: kind.into(),
                severity: severity.into(),
                started_at: started,
                peak_at: started,
                ended_at: Some(started),
                value,
                threshold,
                unit: unit.into(),
                score: round2(value / threshold),
                message: format!("{kind} en {top}"),
                top_process_name: Some(top.into()),
                top_process_pid: Some(100),
                sample_id: None,
                context: ctx,
            }
        };
        let now_anomalies = vec![
            make(
                "ssd_latency", "critical", 773.0, 100.0, "ms", spike_ts, "SearchIndexer.exe",
                j!({"topProcess": {"name": "SearchIndexer.exe", "pid": 100}, "topProcesses": [{"name": "SearchIndexer.exe"}, {"name": "BlackBox.exe"}]}),
            ),
            make("ram_pressure", "warning", 92.0, 90.0, "%", now - 20_000, "chrome.exe", j!({"topProcess": {"name": "chrome.exe"}})),
            make("cpu_sustained", "warning", 94.0, 90.0, "%", now - 10_000, "SearchIndexer.exe", j!({"topProcess": {"name": "SearchIndexer.exe"}})),
        ];
        for anomaly in &now_anomalies {
            repo::insert_anomaly(&conn, anomaly).expect("anomaly");
        }
        // An old anomaly from 3 days ago (outside 24 h, outside today).
        let old = make("thermal", "warning", 91.0, 90.0, "°C", now - 3 * 86_400_000, "old.exe", j!({}));
        repo::insert_anomaly(&conn, &old).expect("old anomaly");
        session_id
    }

    #[test]
    fn today_anomalies_summary_and_peak() {
        let (db, dir) = temp_db();
        let _ = seed_db(&db);
        let result = call(&db, TOOL_TODAY, Some(&args(j!({"limit": 2})))).expect("today tool");
        assert_eq!(result["total"], 3, "only today's anomalies (local day)");
        assert_eq!(result["byKind"]["ssd_latency"], 1);
        assert_eq!(result["byKind"]["ram_pressure"], 1);
        assert_eq!(result["byKind"]["cpu_sustained"], 1);
        assert_eq!(result["byKind"]["thermal"], 0);
        assert_eq!(result["bySeverity"]["critical"], 1);
        assert_eq!(result["bySeverity"]["warning"], 2);
        let most = &result["mostSevere"];
        assert_eq!(most["kind"], "ssd_latency");
        assert_eq!(most["value"], 773.0);
        assert_eq!(most["topProcess"], "SearchIndexer.exe");
        let processes = most["processes"].as_array().expect("processes");
        assert_eq!(processes[0], "SearchIndexer.exe");
        assert!(processes.len() <= 4);
        let involved = result["involvedProcesses"].as_array().expect("involved");
        assert_eq!(involved[0]["name"], "SearchIndexer.exe");
        assert_eq!(involved[0]["count"], 2);
        let recent = result["anomalies"].as_array().expect("list");
        assert_eq!(recent.len(), 2, "limit honoured");
        assert_eq!(recent[0]["kind"], "cpu_sustained");
        assert_eq!(recent[0]["ongoing"], false);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn today_anomalies_without_anomalies_is_empty() {
        let (db, dir) = temp_db();
        let result = call(&db, TOOL_TODAY, None).expect("today tool");
        assert_eq!(result["total"], 0);
        assert!(result.get("mostSevere").is_none());
        assert_eq!(result["anomalies"].as_array().unwrap().len(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn current_health_returns_latest_sample_top3_and_thresholds() {
        let (db, dir) = temp_db();
        let _ = seed_db(&db);
        let result = call(&db, TOOL_HEALTH, None).expect("health tool");
        assert_eq!(result["available"], true);
        assert_eq!(result["stale"], false);
        assert!(result["ageSeconds"].as_f64().unwrap() < 5.0);
        assert_eq!(result["ramPct"], 70.0);
        assert!(result["diskLatencyMs"].is_number());
        assert_eq!(result["sensorsUnavailable"], true);
        assert_eq!(result["sensorsProvider"], "none");
        let top = result["topProcesses"].as_array().expect("top");
        assert_eq!(top.len(), 3, "top 3 processes (the fourth is left out)");
        assert_eq!(top[0]["name"], "SearchIndexer.exe");
        assert_eq!(top[0]["cpuRank"], 1);
        assert_eq!(top[2]["name"], "chrome.exe");
        assert_eq!(result["thresholds"]["cpuSustainedPct"], 90.0);
        assert_eq!(result["thresholds"]["ssdLatencyMs"], 100.0);
        assert_eq!(result["ramTotalGb"], 16.0);
        assert!(result["uptimeSeconds"].as_i64().unwrap() >= 3_590);
        assert!(result["bootTime"].as_str().unwrap().contains(' '));
        assert!(result["bootTimeMs"].as_i64().unwrap() > 0);
        assert!(result["sessionAgeSeconds"].as_i64().unwrap() >= 239);
        assert!(result["sessionStartedAt"].as_str().unwrap().contains(' '));
        assert!(result.get("unexpectedShutdown").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn current_health_flags_unexpected_shutdown_on_boot_incident() {
        let (db, dir) = temp_db();
        let session_id = seed_db(&db);
        let now = now_ms();
        {
            let conn = db.lock().expect("lock");
            // The post-mortem detector writes the incident when the current
            // session starts (detected_at ~= session.started_at).
            let boot_incident = Incident {
                id: 0,
                session_id,
                detected_at: now - 239_000,
                last_heartbeat_at: now - 240_000,
                window_start_at: now - 300_000,
                kind: "sudden_shutdown".into(),
                headline: "Congelamiento o apagado súbito detectado".into(),
                summary: j!({}),
                created_at: now - 239_000,
                ..Incident::default()
            };
            repo::insert_incident(&conn, &boot_incident).expect("incident");
            // A newer manual bookmark must not hide the boot incident.
            let bookmark = Incident {
                id: 0,
                session_id,
                detected_at: now - 1_000,
                last_heartbeat_at: now - 1_000,
                window_start_at: now - 121_000,
                kind: "manual_bookmark".into(),
                headline: "Marcador manual de Caja Negra".into(),
                summary: j!({}),
                created_at: now - 1_000,
                ..Incident::default()
            };
            repo::insert_incident(&conn, &bookmark).expect("bookmark");
        }
        let result = call(&db, TOOL_HEALTH, None).expect("health tool");
        let unexpected = &result["unexpectedShutdown"];
        assert_eq!(unexpected["kind"], "sudden_shutdown");
        assert_eq!(
            unexpected["headline"],
            "Congelamiento o apagado súbito detectado"
        );
        assert!(unexpected["incidentId"].as_i64().unwrap() > 0);
        assert!(unexpected["detectedAt"].as_str().unwrap().contains(' '));
        assert!(unexpected["detectedAtMs"].as_i64().unwrap() > 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn current_health_ignores_old_incidents_from_previous_boots() {
        let (db, dir) = temp_db();
        let session_id = seed_db(&db);
        let now = now_ms();
        {
            let conn = db.lock().expect("lock");
            let old_incident = Incident {
                id: 0,
                session_id,
                detected_at: now - 86_400_000,
                last_heartbeat_at: now - 86_500_000,
                window_start_at: now - 86_800_000,
                kind: "sudden_shutdown".into(),
                headline: "Congelamiento o apagado súbito detectado".into(),
                summary: j!({}),
                created_at: now - 86_400_000,
                ..Incident::default()
            };
            repo::insert_incident(&conn, &old_incident).expect("incident");
        }
        let result = call(&db, TOOL_HEALTH, None).expect("health tool");
        assert!(result.get("unexpectedShutdown").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn current_health_without_samples_says_unavailable() {
        let (db, dir) = temp_db();
        let result = call(&db, TOOL_HEALTH, None).expect("health tool");
        assert_eq!(result["available"], false);
        assert!(result["message"].is_string());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn top_offenders_ranks_by_occurrences_within_window() {
        let (db, dir) = temp_db();
        let _ = seed_db(&db);
        let result = call(&db, TOOL_OFFENDERS, None).expect("offenders tool");
        assert_eq!(result["windowHours"], 24.0);
        assert_eq!(result["totalAnomalies"], 3, "old anomaly excluded by the 24 h window");
        let offenders = result["offenders"].as_array().expect("offenders");
        assert_eq!(offenders.len(), 2);
        assert_eq!(offenders[0]["name"], "SearchIndexer.exe");
        assert_eq!(offenders[0]["count"], 2);
        assert_eq!(offenders[0]["critical"], 1);
        assert_eq!(offenders[0]["byKind"]["ssd_latency"], 1);
        assert_eq!(offenders[0]["byKind"]["cpu_sustained"], 1);
        assert!(offenders[0]["worstScore"].as_f64().unwrap() > 7.7);
        assert_eq!(offenders[1]["name"], "chrome.exe");

        // A 100 h window includes the old thermal anomaly too.
        let wide = call(&db, TOOL_OFFENDERS, Some(&args(j!({"hours": 100})))).expect("offenders wide");
        assert_eq!(wide["totalAnomalies"], 4);
        let names: Vec<&str> = wide["offenders"].as_array().unwrap().iter().filter_map(|o| o["name"].as_str()).collect();
        assert!(names.contains(&"old.exe"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn latest_postmortem_returns_timeline_processes_and_events() {
        let (db, dir) = temp_db();
        let _ = seed_db(&db);

        // Hand-build a post-mortem incident from the last 2 minutes of the session.
        let now = now_ms();
        let last_hb = now - 1_000;
        let window_start = last_hb - 120_000;
        {
            let mut conn = db.lock().expect("lock");
            let session = repo::latest_session(&conn).expect("session").expect("some session");
            let incident = Incident {
                session_id: session.id,
                detected_at: now,
                last_heartbeat_at: last_hb,
                window_start_at: window_start,
                kind: "sudden_shutdown".into(),
                headline: "Congelamiento o apagado súbito detectado".into(),
                summary: j!({
                    "sampleCount": 121,
                    "peaks": {"cpuPct": 35.0, "ramPct": 71.0, "diskLatencyMs": 773.0, "diskQueueLength": 14.0, "temperatureC": null},
                    "topProcessesAtHeartbeat": [
                        {"pid": 100, "name": "SearchIndexer.exe", "cpuPct": 22.0, "ramMb": 210.0},
                        {"pid": 200, "name": "BlackBox.exe", "cpuPct": 1.0, "ramMb": 40.0}
                    ]
                }),
                created_at: now,
                ..Incident::default()
            };
            let incident_id = repo::insert_incident(&conn, &incident).expect("incident");
            let (samples, processes) = repo::freeze_incident_window(&conn, incident_id, session.id, window_start, last_hb).expect("freeze");
            assert!(samples > 100 && processes > 100);
            let events = vec![
                EventLogEntry {
                    ts: last_hb + 500,
                    log_name: "System".into(),
                    provider: "Microsoft-Windows-Kernel-Power".into(),
                    event_id: 41,
                    level: 1,
                    record_id: Some(9001),
                    scope: "boot".into(),
                    message: "The system has rebooted without cleanly shutting down first.".into(),
                },
                EventLogEntry {
                    ts: last_hb - 1_500,
                    log_name: "System".into(),
                    provider: "stornvme".into(),
                    event_id: 129,
                    level: 2,
                    record_id: Some(9000),
                    scope: "around_heartbeat".into(),
                    message: "Reset to device, \\Device\\RaidPort0, was issued.".into(),
                },
            ];
            repo::insert_incident_events(&mut conn, incident_id, &events).expect("events");
        }

        let result = call(&db, TOOL_POSTMORTEM, None).expect("postmortem tool");
        assert_eq!(result["hasIncident"], true);
        assert_eq!(result["recent"], true);
        assert_eq!(result["incident"]["kind"], "sudden_shutdown");
        assert_eq!(result["incident"]["lastHeartbeatAt"], last_hb);
        assert_eq!(result["peaks"]["diskLatencyMs"], 773.0);
        assert_eq!(result["topProcessAtHeartbeat"]["name"], "SearchIndexer.exe");
        assert_eq!(result["topProcessesAtHeartbeat"].as_array().unwrap().len(), 2);

        let timeline = result["timeline"].as_array().expect("timeline");
        assert!(timeline.len() >= 5 && timeline.len() <= 20, "summarized timeline, got {}", timeline.len());
        let first = &timeline[0];
        let last = timeline.last().unwrap();
        assert!(first["sec"].as_i64().unwrap() >= -60);
        assert_eq!(last["sec"], 0, "last point is the heartbeat second");
        assert_eq!(last["topCpu"], "SearchIndexer.exe");
        let spike = timeline
            .iter()
            .find(|point| point["dlatMs"].as_f64() == Some(773.0))
            .expect("latency spike included in the summary");
        assert_eq!(spike["topIo"], "SearchIndexer.exe");
        // The timeline is ordered by second.
        let secs: Vec<i64> = timeline.iter().map(|p| p["sec"].as_i64().unwrap()).collect();
        let mut sorted = secs.clone();
        sorted.sort();
        assert_eq!(secs, sorted);

        let events = result["eventLogErrors"].as_array().expect("events");
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["provider"], "stornvme");
        assert_eq!(events[1]["eventId"], 41);
        assert_eq!(events[1]["scope"], "boot");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn latest_postmortem_without_incidents() {
        let (db, dir) = temp_db();
        let result = call(&db, TOOL_POSTMORTEM, None).expect("postmortem tool");
        assert_eq!(result["hasIncident"], false);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sensor_history_summarizes_window_hourly_rollups_and_filters_keys() {
        let (db, dir) = temp_db();
        let now = now_ms();
        let hour_start = (now / 3_600_000) * 3_600_000 - 3_600_000;
        {
            let conn = db.lock().expect("lock");
            let sample = |key: &str, name: &str, unit: &str, value: f64| ExtraSensor {
                key: key.into(),
                name: name.into(),
                sensor_type: "Power".into(),
                unit: unit.into(),
                value,
            };
            repo::insert_sensor_samples(
                &conn,
                hour_start + 10_000,
                &[
                    sample("cpu_package_power_w", "CPU Package Power", "W", 10.0),
                    sample("battery_voltage_v", "Battery Voltage", "V", 11.9),
                ],
            )
            .unwrap();
            repo::insert_sensor_samples(
                &conn,
                hour_start + 25_000,
                &[
                    sample("cpu_package_power_w", "CPU Package Power", "W", 20.0),
                    sample("battery_voltage_v", "Battery Voltage", "V", 12.1),
                ],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO sensor_hourly (hour_start, sensor_key, name, sensor_type, unit, min, avg, max, count)
                 VALUES (?1, 'cpu_package_power_w', 'CPU Package Power', 'Power', 'W', 10.0, 15.0, 20.0, 2)",
                params![hour_start],
            )
            .unwrap();
        }
        let all = call(&db, TOOL_SENSORS, None).expect("sensor history");
        assert_eq!(all["windowHours"], 24.0);
        let sensors = all["sensors"].as_array().expect("sensors");
        assert_eq!(sensors.len(), 2);
        let cpu = sensors.iter().find(|s| s["key"] == "cpu_package_power_w").expect("cpu sensor");
        assert_eq!(cpu["name"], "CPU Package Power");
        assert_eq!(cpu["latest"], 20.0);
        assert_eq!(cpu["min"], 10.0);
        assert_eq!(cpu["avg"], 15.0);
        assert_eq!(cpu["max"], 20.0);
        assert_eq!(cpu["count"], 2);
        assert!(cpu.get("hourly").is_none(), "hourly omitted unless requested");
        assert!(all["hourlyNote"].is_string());

        let hourly = call(
            &db,
            TOOL_SENSORS,
            Some(&args(json!({"hours": 48, "hourly": true, "keys": ["cpu_package_power_w"]}))),
        )
        .expect("sensor history hourly");
        let sensors = hourly["sensors"].as_array().expect("sensors");
        assert_eq!(sensors.len(), 1, "keys filter");
        let buckets = sensors[0]["hourly"].as_array().expect("hourly buckets");
        assert_eq!(buckets.len(), 1);
        assert_eq!(buckets[0]["avg"], 15.0);
        assert_eq!(buckets[0]["n"], 2);
        assert!(call(&db, TOOL_SENSORS, Some(&args(json!({"keys": "cpu_package_power_w"})))).is_err());
        assert!(call(&db, TOOL_SENSORS, Some(&args(json!({"hourly": "yes"})))).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sensor_history_latest_and_latest_time_are_per_key() {
        let (db, dir) = temp_db();
        let now = now_ms();
        let base = now - 120_000;
        {
            let conn = db.lock().expect("lock");
            repo::insert_sensor_samples(
                &conn,
                base,
                &[
                    ExtraSensor {
                        key: "cpu_package_power_w".into(),
                        name: "CPU Package Power".into(),
                        sensor_type: "Power".into(),
                        unit: "W".into(),
                        value: 10.0,
                    },
                    ExtraSensor {
                        key: "battery_voltage_v".into(),
                        name: "Battery Voltage".into(),
                        sensor_type: "Voltage".into(),
                        unit: "V".into(),
                        value: 11.9,
                    },
                ],
            )
            .unwrap();
            repo::insert_sensor_samples(
                &conn,
                base + 5_000,
                &[ExtraSensor {
                    key: "cpu_package_power_w".into(),
                    name: "CPU Package Power".into(),
                    sensor_type: "Power".into(),
                    unit: "W".into(),
                    value: 20.0,
                }],
            )
            .unwrap();
        }
        let out = call(&db, TOOL_SENSORS, Some(&args(json!({"hours": 1})))).expect("sensor history");
        let sensors = out["sensors"].as_array().expect("sensors");
        let battery = sensors
            .iter()
            .find(|s| s["key"] == "battery_voltage_v")
            .expect("battery");
        assert_eq!(battery["latest"], 11.9);
        assert_eq!(battery["latestTime"], local_datetime(base));
        let cpu = sensors
            .iter()
            .find(|s| s["key"] == "cpu_package_power_w")
            .expect("cpu");
        assert_eq!(cpu["latest"], 20.0);
        assert_eq!(cpu["latestTime"], local_datetime(base + 5_000));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn battery_thermal_report_tool_validates_hours_and_returns_report() {
        let (db, dir) = temp_db();
        let report = call(&db, TOOL_BATTERY_THERMAL, None).expect("report tool");
        assert_eq!(report["windowHours"], 24.0);
        assert!(report["battery"].is_object());
        assert!(report["thermal"].is_object());
        assert!(report["throttle"].is_object());
        assert!(report["fanLoad"].is_object());
        assert!(call(&db, TOOL_BATTERY_THERMAL, Some(&args(json!({"hours": "bad"})))).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn current_health_reports_sensors_unavailable_without_current_provider() {
        let (db, dir) = temp_db();
        let _ = seed_db(&db);
        {
            let conn = db.lock().expect("lock");
            repo::insert_sensor_samples(
                &conn,
                now_ms() - 600_000,
                &[ExtraSensor {
                    key: "cpu_package_power_w".into(),
                    name: "CPU Package Power".into(),
                    sensor_type: "Power".into(),
                    unit: "W".into(),
                    value: 12.0,
                }],
            )
            .unwrap();
        }
        let result = call(&db, TOOL_HEALTH, None).expect("health tool");
        assert_eq!(result["sensorsUnavailable"], true);
        assert!(result.get("sensors").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn current_health_reports_fresh_sensor_provider_and_none_when_stale() {
        let (db, dir) = temp_db();
        let _ = seed_db(&db);
        {
            let conn = db.lock().expect("lock");
            repo::upsert_sensor_provider(&conn, "http", now_ms()).unwrap();
        }
        let result = call(&db, TOOL_HEALTH, None).expect("health tool");
        assert_eq!(result["sensorsProvider"], "http");
        {
            let conn = db.lock().expect("lock");
            repo::upsert_sensor_provider(&conn, "wmi", now_ms() - 120_000).unwrap();
        }
        let stale = call(&db, TOOL_HEALTH, None).expect("health tool");
        assert_eq!(stale["sensorsProvider"], "none");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn current_health_includes_latest_extra_sensors_when_present() {
        let (db, dir) = temp_db();
        let _ = seed_db(&db);
        {
            let conn = db.lock().expect("lock");
            let now = now_ms();
            repo::insert_sensor_samples(
                &conn,
                now,
                &[ExtraSensor {
                    key: "battery_degradation_pct".into(),
                    name: "Battery Degradation".into(),
                    sensor_type: "Level".into(),
                    unit: "%".into(),
                    value: 36.6409,
                }],
            )
            .unwrap();
        }
        let result = call(&db, TOOL_HEALTH, None).expect("health tool");
        assert_eq!(result["sensors"]["extra"]["battery_degradation_pct"], 36.64);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unknown_tool_is_rejected() {
        let (db, dir) = temp_db();
        assert!(call(&db, "drop_tables", None).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
