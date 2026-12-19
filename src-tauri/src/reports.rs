//! Battery and thermal audit report (Phase 9).
//!
//! Aggregates the persisted LHM extra sensors (`sensor_samples`,
//! `sensor_hourly`), 1 Hz CPU temperatures (`samples`) and the record-only
//! `cpu_throttle` / `fan_load` anomaly episodes into one compact report used
//! by the MCP tool, the Tauri command and the UI "Salud" view.

use std::collections::BTreeMap;

use chrono::{Local, TimeZone};
use rusqlite::params;
use serde_json::{json, Map, Value};

use crate::error::AppResult;
use crate::models::now_ms;
use crate::storage::{repository, Db};

fn local_datetime(ms: i64) -> String {
    Local
        .timestamp_millis_opt(ms)
        .single()
        .map(|dt| dt.format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_default()
}

fn round(value: f64, digits: i32) -> f64 {
    let factor = 10_f64.powi(digits);
    (value * factor).round() / factor
}

fn round_unit(unit: &str, value: f64) -> f64 {
    match unit {
        "W" | "V" => round(value, 3),
        "mWh" | "MHz" => round(value, 1),
        _ => round(value, 2),
    }
}

fn put_opt_rounded(map: &mut Map<String, Value>, key: &str, value: Option<f64>, digits: i32) {
    if let Some(value) = value.filter(|v| v.is_finite()) {
        map.insert(key.to_string(), json!(round(value, digits)));
    }
}

pub fn battery_thermal_report(db: &Db, hours: f64) -> AppResult<Value> {
    let hours = if hours.is_finite() {
        hours.clamp(1.0, 720.0)
    } else {
        24.0
    };
    let conn = Db::open_read_only(db.path())?;
    let now = now_ms();
    let since = now - (hours * 3_600_000.0).round() as i64;
    let settings = repository::load_settings(&conn)?;

    // Latest value per sensor key (meta + value + ts).
    struct Latest {
        unit: String,
        value: f64,
        ts: i64,
    }
    let mut latest: BTreeMap<String, Latest> = BTreeMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT s.sensor_key, s.unit, s.value, s.ts
             FROM sensor_samples s
             JOIN (SELECT sensor_key, MAX(ts) AS max_ts FROM sensor_samples GROUP BY sensor_key) m
               ON m.sensor_key = s.sensor_key AND m.max_ts = s.ts",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, f64>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })?;
        for row in rows {
            let (key, unit, value, ts) = row?;
            latest.insert(key, Latest { unit, value, ts });
        }
    }
    let latest_value = |key: &str| latest.get(key).map(|item| item.value);
    let latest_unit = |key: &str, fallback: &str| {
        latest
            .get(key)
            .map(|item| item.unit.clone())
            .unwrap_or_else(|| fallback.to_string())
    };

    // --- Battery ----------------------------------------------------------
    let charge = latest_value("battery_charge_pct");
    let degradation = latest_value("battery_degradation_pct");
    let fully_charged = latest_value("battery_fully_charged_mwh");
    let designed = latest_value("battery_designed_mwh");
    let health_pct = match (fully_charged, designed) {
        (Some(full), Some(design)) if design > 0.0 => Some((full / design) * 100.0),
        _ => degradation.map(|value| 100.0 - value),
    };

    let mut battery = Map::new();
    put_opt_rounded(&mut battery, "chargePct", charge, 1);
    put_opt_rounded(&mut battery, "degradationPct", degradation, 2);
    put_opt_rounded(&mut battery, "healthPct", health_pct, 1);
    for (key, field, unit) in [
        ("battery_remaining_mwh", "remainingMwh", "mWh"),
        ("battery_fully_charged_mwh", "fullyChargedMwh", "mWh"),
        ("battery_designed_mwh", "designedMwh", "mWh"),
        ("battery_power_w", "powerW", "W"),
        ("battery_voltage_v", "voltageV", "V"),
    ] {
        if let Some(value) = latest_value(key) {
            battery.insert(
                field.into(),
                json!(round_unit(&latest_unit(key, unit), value)),
            );
        }
    }
    if let Some(item) = latest.get("battery_degradation_pct") {
        battery.insert("degradationUpdatedLocal".into(), json!(local_datetime(item.ts)));
    }

    // Aggregate sensor rows in the window.
    struct Agg {
        unit: String,
        min: f64,
        avg: f64,
        max: f64,
        count: i64,
    }
    let mut aggregates: BTreeMap<String, Agg> = BTreeMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT sensor_key, MIN(value), AVG(value), MAX(value), COUNT(*), MAX(unit)
             FROM sensor_samples WHERE ts >= ?1 GROUP BY sensor_key",
        )?;
        let rows = stmt.query_map(params![since], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, f64>(1)?,
                row.get::<_, f64>(2)?,
                row.get::<_, f64>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, String>(5)?,
            ))
        })?;
        for row in rows {
            let (key, min, avg, max, count, unit) = row?;
            aggregates.insert(
                key,
                Agg {
                    unit,
                    min,
                    avg,
                    max,
                    count,
                },
            );
        }
    }

    let mut battery_window = Map::new();
    for (key, field_min, field_max) in [
        ("battery_charge_pct", "chargeMinPct", "chargeMaxPct"),
        (
            "battery_degradation_pct",
            "degradationMinPct",
            "degradationMaxPct",
        ),
    ] {
        if let Some(agg) = aggregates.get(key) {
            put_opt_rounded(&mut battery_window, field_min, Some(agg.min), 2);
            put_opt_rounded(&mut battery_window, field_max, Some(agg.max), 2);
        }
    }
    if !battery_window.is_empty() {
        battery.insert("window".into(), Value::Object(battery_window));
    }

    // --- Thermal ----------------------------------------------------------
    let mut thermal = Map::new();
    for (key, field) in [
        ("cpu_package_temp_c", "cpuPackageTempC"),
        ("cpu_package_power_w", "cpuPackagePowerW"),
        ("cpu_platform_power_w", "cpuPlatformPowerW"),
        ("cpu_core_clock_mhz", "cpuCoreClockMhz"),
        ("gpu_load_pct", "gpuLoadPct"),
        ("gpu_power_w", "gpuPowerW"),
    ] {
        if let Some(agg) = aggregates.get(key) {
            let mut item = Map::new();
            item.insert("min".into(), json!(round_unit(&agg.unit, agg.min)));
            item.insert("avg".into(), json!(round_unit(&agg.unit, agg.avg)));
            item.insert("max".into(), json!(round_unit(&agg.unit, agg.max)));
            item.insert("count".into(), json!(agg.count));
            if let Some(latest) = latest.get(key) {
                item.insert("latest".into(), json!(round_unit(&agg.unit, latest.value)));
            }
            thermal.insert(field.into(), Value::Object(item));
        } else if let Some(item) = latest.get(key) {
            let mut obj = Map::new();
            obj.insert("latest".into(), json!(round_unit(&item.unit, item.value)));
            thermal.insert(field.into(), Value::Object(obj));
        }
    }
    // 1 Hz CPU temperature from samples (finer than the 15 s extra sensor).
    let (temp_count, temp_min, temp_avg, temp_max): (i64, Option<f64>, Option<f64>, Option<f64>) =
        conn.query_row(
            "SELECT COUNT(cpu_temp_c), MIN(cpu_temp_c), AVG(cpu_temp_c), MAX(cpu_temp_c)
             FROM samples WHERE ts >= ?1",
            params![since],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )?;
    if temp_count > 0 {
        let mut item = Map::new();
        item.insert("count".into(), json!(temp_count));
        put_opt_rounded(&mut item, "min", temp_min, 1);
        put_opt_rounded(&mut item, "avg", temp_avg, 1);
        put_opt_rounded(&mut item, "max", temp_max, 1);
        thermal.insert("cpuTempSamplesC".into(), Value::Object(item));
    }
    let hot_samples: i64 = conn.query_row(
        "SELECT COUNT(*) FROM samples WHERE ts >= ?1 AND cpu_temp_c IS NOT NULL AND cpu_temp_c >= ?2",
        params![since, settings.thermal_limit_c],
        |row| row.get(0),
    )?;
    thermal.insert("hotSamples".into(), json!(hot_samples));
    thermal.insert("thermalLimitC".into(), json!(settings.thermal_limit_c));

    // --- Record-only episodes --------------------------------------------
    let mut throttle = Map::new();
    let (throttle_count, throttle_seconds): (i64, i64) = conn.query_row(
        "SELECT COUNT(*), COALESCE(SUM((COALESCE(ended_at, ?2) - started_at) / 1000), 0)
         FROM anomalies WHERE kind = 'cpu_throttle' AND started_at >= ?1",
        params![since, now],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    throttle.insert("count".into(), json!(throttle_count));
    throttle.insert("totalSeconds".into(), json!(throttle_seconds));
    let mut throttle_episodes: Vec<Value> = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT id, started_at, peak_at, ended_at, value, threshold, top_process_name, message
             FROM anomalies WHERE kind = 'cpu_throttle' AND started_at >= ?1
             ORDER BY started_at DESC LIMIT 30",
        )?;
        let rows = stmt.query_map(params![since], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, Option<i64>>(3)?,
                row.get::<_, f64>(4)?,
                row.get::<_, f64>(5)?,
                row.get::<_, Option<String>>(6)?,
                row.get::<_, String>(7)?,
            ))
        })?;
        for row in rows {
            let (id, started_at, peak_at, ended_at, value, threshold, process, message) = row?;
            let end = ended_at.unwrap_or(now);
            throttle_episodes.push(json!({
                "id": id,
                "startedAt": started_at,
                "startedLocal": local_datetime(started_at),
                "peakAt": peak_at,
                "endedAt": ended_at,
                "endedLocal": ended_at.map(local_datetime),
                "durationSeconds": ((end - started_at).max(0)) / 1000,
                "minClockMhz": round(value, 1),
                "thresholdMhz": round(threshold, 1),
                "topProcess": process,
                "message": message,
            }));
        }
    }
    throttle.insert("episodes".into(), json!(throttle_episodes));

    let mut fan_load = Map::new();
    let (fan_count, fan_seconds): (i64, i64) = conn.query_row(
        "SELECT COUNT(*), COALESCE(SUM((COALESCE(ended_at, ?2) - started_at) / 1000), 0)
         FROM anomalies WHERE kind = 'fan_load' AND started_at >= ?1",
        params![since, now],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    fan_load.insert("count".into(), json!(fan_count));
    fan_load.insert("totalSeconds".into(), json!(fan_seconds));
    let mut fan_episodes: Vec<Value> = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT id, started_at, ended_at, value, threshold, top_process_name
             FROM anomalies WHERE kind = 'fan_load' AND started_at >= ?1
             ORDER BY started_at DESC LIMIT 10",
        )?;
        let rows = stmt.query_map(params![since], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Option<i64>>(2)?,
                row.get::<_, f64>(3)?,
                row.get::<_, f64>(4)?,
                row.get::<_, Option<String>>(5)?,
            ))
        })?;
        for row in rows {
            let (id, started_at, ended_at, value, threshold, process) = row?;
            let end = ended_at.unwrap_or(now);
            fan_episodes.push(json!({
                "id": id,
                "startedAt": started_at,
                "startedLocal": local_datetime(started_at),
                "endedAt": ended_at,
                "durationSeconds": ((end - started_at).max(0)) / 1000,
                "avgCpuPct": round(value, 1),
                "thresholdPct": round(threshold, 1),
                "topProcess": process,
            }));
        }
    }
    fan_load.insert("recent".into(), json!(fan_episodes));

    // --- Hourly trend (last 72 buckets per series) ------------------------
    let trend_keys = [
        "battery_degradation_pct",
        "battery_charge_pct",
        "cpu_package_temp_c",
        "cpu_package_power_w",
    ];
    let mut trend_map: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    {
        let hour_since = (since / 3_600_000) * 3_600_000;
        let mut stmt = conn.prepare(
            "SELECT hour_start, sensor_key, unit, min, avg, max, count
             FROM sensor_hourly
             WHERE hour_start >= ?1 AND sensor_key IN (?2, ?3, ?4, ?5)
             ORDER BY hour_start ASC",
        )?;
        let rows = stmt.query_map(
            params![
                hour_since,
                trend_keys[0],
                trend_keys[1],
                trend_keys[2],
                trend_keys[3],
            ],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, f64>(3)?,
                    row.get::<_, f64>(4)?,
                    row.get::<_, f64>(5)?,
                    row.get::<_, i64>(6)?,
                ))
            },
        )?;
        for row in rows {
            let (hour_start, key, unit, min, avg, max, count) = row?;
            trend_map.entry(key).or_default().push(json!({
                "hour": local_datetime(hour_start),
                "hourStart": hour_start,
                "min": round_unit(&unit, min),
                "avg": round_unit(&unit, avg),
                "max": round_unit(&unit, max),
                "n": count,
            }));
        }
    }
    let mut trend = Map::new();
    for (key, mut points) in trend_map {
        if points.len() > 72 {
            let skip = points.len() - 72;
            points.drain(0..skip);
        }
        trend.insert(key, Value::Array(points));
    }

    // --- Top offenders in the window (by anomalies) -----------------------
    let mut top_offenders: Vec<Value> = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT top_process_name,
                    COUNT(*) AS total,
                    SUM(CASE WHEN severity = 'critical' THEN 1 ELSE 0 END) AS critical_count,
                    MAX(score) AS max_score,
                    MAX(started_at) AS last_at,
                    (SELECT a2.kind FROM anomalies a2
                     WHERE a2.top_process_name = a.top_process_name AND a2.started_at >= ?1
                     GROUP BY a2.kind ORDER BY COUNT(*) DESC LIMIT 1) AS top_kind
             FROM anomalies a
             WHERE a.started_at >= ?1 AND a.top_process_name IS NOT NULL AND TRIM(a.top_process_name) != ''
             GROUP BY a.top_process_name
             ORDER BY critical_count DESC, total DESC, max_score DESC
             LIMIT 8",
        )?;
        let rows = stmt.query_map(params![since], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, f64>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, Option<String>>(5)?,
            ))
        })?;
        for row in rows {
            let (name, count, critical_count, max_score, last_at, top_kind) = row?;
            top_offenders.push(json!({
                "processName": name,
                "count": count,
                "criticalCount": critical_count,
                "maxScore": round(max_score, 2),
                "lastAt": last_at,
                "lastLocal": local_datetime(last_at),
                "topKind": top_kind.unwrap_or_else(|| "cpu_sustained".into()),
            }));
        }
    }

    // --- Sleep / Modern Standby battery drain sessions --------------------
    // Detects gaps >= 10 minutes between consecutive battery_charge_pct readings.
    let mut sleep_sessions: Vec<Value> = Vec::new();
    let mut total_sleep_min = 0.0_f64;
    let mut total_drop_pct = 0.0_f64;
    {
        let mut stmt = conn.prepare(
            "SELECT ts, value FROM sensor_samples
             WHERE sensor_key = 'battery_charge_pct' AND ts >= ?1
             ORDER BY ts ASC",
        )?;
        let rows = stmt.query_map(params![since], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, f64>(1)?))
        })?;
        let mut prev: Option<(i64, f64)> = None;
        for row in rows {
            let (ts, val) = row?;
            if let Some((prev_ts, prev_val)) = prev {
                let gap_ms = ts - prev_ts;
                if gap_ms >= 600_000 {
                    let duration_min = gap_ms as f64 / 60_000.0;
                    let drop_pct = prev_val - val;
                    if drop_pct >= 0.0 {
                        let hours_asleep = duration_min / 60.0;
                        let rate = if hours_asleep > 0.0 {
                            drop_pct / hours_asleep
                        } else {
                            0.0
                        };
                        total_sleep_min += duration_min;
                        total_drop_pct += drop_pct;
                        sleep_sessions.push(json!({
                            "sleepStartLocal": local_datetime(prev_ts),
                            "wakeLocal": local_datetime(ts),
                            "durationMinutes": round(duration_min, 0),
                            "startPct": round(prev_val, 1),
                            "endPct": round(val, 1),
                            "dropPct": round(drop_pct, 1),
                            "drainPctPerHour": round(rate, 2),
                        }));
                    }
                }
            }
            prev = Some((ts, val));
        }
    }
    sleep_sessions.reverse();
    sleep_sessions.truncate(8);
    let avg_drain_per_hour = if total_sleep_min > 0.0 {
        Some(round(total_drop_pct / (total_sleep_min / 60.0), 2))
    } else {
        None
    };

    let mut out = Map::new();
    out.insert("windowHours".into(), json!(round(hours, 2)));
    out.insert("sinceLocal".into(), json!(local_datetime(since)));
    out.insert("generatedAt".into(), json!(now));
    out.insert("generatedLocal".into(), json!(local_datetime(now)));
    out.insert("battery".into(), Value::Object(battery));
    out.insert("thermal".into(), Value::Object(thermal));
    out.insert("throttle".into(), Value::Object(throttle));
    out.insert("fanLoad".into(), Value::Object(fan_load));
    out.insert("trend".into(), Value::Object(trend));
    out.insert("topOffenders".into(), Value::Array(top_offenders));
    out.insert(
        "sleepDrain".into(),
        json!({
            "sessions": sleep_sessions,
            "totalSleepMinutes": round(total_sleep_min, 0),
            "totalDropPct": round(total_drop_pct, 1),
            "avgDrainPctPerHour": avg_drain_per_hour,
        }),
    );
    out.insert(
        "trendNote".into(),
        json!("Los resúmenes horarios aparecen al cerrarse cada hora completa (máximo 72 puntos por serie)."),
    );
    Ok(Value::Object(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Anomaly, ExtraSensor};

    #[test]
    fn report_summarizes_battery_thermal_throttle_and_trends() {
        let dir = std::env::temp_dir().join(format!(
            "blackbox-report-test-{}-{}",
            std::process::id(),
            now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Db::open(&dir.join("blackbox.db")).unwrap();
        let now = now_ms();
        let session_id;
        {
            let mut conn = db.lock().unwrap();
            session_id =
                repository::create_session(&conn, now - 3_600_000, "0.1.0", 8, 16.0, Some(1)).unwrap();
            let sensor = |key: &str, name: &str, unit: &str, value: f64| ExtraSensor {
                key: key.into(),
                name: name.into(),
                sensor_type: "test".into(),
                unit: unit.into(),
                value,
            };
            repository::insert_sensor_samples(
                &conn,
                now - 120_000,
                &[
                    sensor("battery_degradation_pct", "Battery Degradation", "%", 36.0),
                    sensor("battery_charge_pct", "Battery Charge", "%", 100.0),
                    sensor("battery_designed_mwh", "Battery Design Capacity", "mWh", 40466.0),
                    sensor("battery_fully_charged_mwh", "Battery Full Capacity", "mWh", 25639.0),
                    sensor("battery_remaining_mwh", "Battery Remaining", "mWh", 25639.0),
                    sensor("cpu_package_temp_c", "CPU Package Temp", "°C", 65.0),
                    sensor("cpu_package_power_w", "CPU Package Power", "W", 12.5),
                ],
            )
            .unwrap();
            repository::insert_sensor_samples(
                &conn,
                now - 60_000,
                &[
                    sensor("battery_degradation_pct", "Battery Degradation", "%", 36.64),
                    sensor("battery_charge_pct", "Battery Charge", "%", 98.0),
                    sensor("battery_designed_mwh", "Battery Design Capacity", "mWh", 40466.0),
                    sensor("battery_fully_charged_mwh", "Battery Full Capacity", "mWh", 25639.0),
                    sensor("battery_remaining_mwh", "Battery Remaining", "mWh", 25000.0),
                    sensor("cpu_package_temp_c", "CPU Package Temp", "°C", 80.0),
                    sensor("cpu_package_power_w", "CPU Package Power", "W", 25.0),
                ],
            )
            .unwrap();
            let hour = (now / 3_600_000 - 1) * 3_600_000;
            conn.execute(
                "INSERT INTO sensor_hourly (hour_start, sensor_key, name, sensor_type, unit, min, avg, max, count)
                 VALUES (?1, 'cpu_package_temp_c', 'CPU Package Temp', 'Temperature', '°C', 60.0, 70.0, 80.0, 240)",
                params![hour],
            )
            .unwrap();
            let sample_id = repository::insert_sample_tx(
                &mut conn,
                session_id,
                &crate::models::Sample {
                    ts: now - 30_000,
                    cpu_pct: 80.0,
                    cpu_temp_c: Some(91.0),
                    ..Default::default()
                },
                &[],
            );
            let _ = sample_id;
            let throttle = Anomaly {
                session_id,
                kind: "cpu_throttle".into(),
                severity: "warning".into(),
                started_at: now - 180_000,
                peak_at: now - 175_000,
                ended_at: Some(now - 150_000),
                value: 1100.0,
                threshold: 1600.0,
                unit: "MHz".into(),
                score: 0.6875,
                message: "CPU limitada: 1100 MHz con carga 80% durante 30 s".into(),
                top_process_name: Some("rustc.exe".into()),
                context: json!({}),
                ..Anomaly::default()
            };
            repository::insert_anomaly(&conn, &throttle).unwrap();
            let fan = Anomaly {
                kind: "fan_load".into(),
                value: 50.0,
                threshold: 40.0,
                unit: "%".into(),
                message: "Carga sostenida".into(),
                ..throttle
            };
            repository::insert_anomaly(&conn, &fan).unwrap();
        }
        let report = battery_thermal_report(&db, 24.0).unwrap();
        assert_eq!(report["windowHours"], 24.0);
        assert_eq!(report["battery"]["degradationPct"], 36.64);
        assert_eq!(report["battery"]["healthPct"], 63.4);
        assert_eq!(report["battery"]["designedMwh"], 40466.0);
        assert_eq!(report["battery"]["window"]["chargeMinPct"], 98.0);
        assert_eq!(report["thermal"]["cpuPackageTempC"]["max"], 80.0);
        assert_eq!(report["thermal"]["cpuPackagePowerW"]["avg"], 18.75);
        assert_eq!(report["thermal"]["cpuTempSamplesC"]["max"], 91.0);
        assert_eq!(report["thermal"]["hotSamples"], 1);
        assert_eq!(report["throttle"]["count"], 1);
        assert_eq!(report["throttle"]["totalSeconds"], 30);
        assert_eq!(report["throttle"]["episodes"][0]["topProcess"], "rustc.exe");
        assert_eq!(report["fanLoad"]["count"], 1);
        assert_eq!(report["fanLoad"]["recent"][0]["avgCpuPct"], 50.0);
        let trend = report["trend"]["cpu_package_temp_c"].as_array().unwrap();
        assert_eq!(trend.len(), 1);
        assert_eq!(trend[0]["avg"], 70.0);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
