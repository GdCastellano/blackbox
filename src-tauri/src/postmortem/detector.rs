//! Post-mortem detection (S6).
//!
//! At startup, before the new `ACTIVE` session is created, the latest session
//! still in `ACTIVE` state is treated as an unclean end (hard freeze, power
//! loss, reset or killed process). The detector:
//!
//!   1. copies the last `postmortem.window_seconds` (default 300 s) of
//!      telemetry and top processes into the immutable `incident_*` tables;
//!   2. closes anomalies that the dead session left open;
//!   3. marks the session `POSTMORTEM` with `ended_at = last_heartbeat_at`;
//!   4. classifies the incident from the Windows boot time:
//!        * boot changed by more than `SAME_BOOT_TOLERANCE_MS` -> `sudden_shutdown`
//!        * same boot -> `app_terminated` (process died, Windows stayed up)
//!        * boot time unknown -> `unknown`
//!
//! Everything happens in one SQLite transaction.

use rusqlite::Connection;
use serde_json::{json, Value as JsonValue};

use crate::error::AppResult;
use crate::models::*;
use crate::storage::repository;

pub const KIND_SUDDEN_SHUTDOWN: &str = "sudden_shutdown";
pub const KIND_APP_TERMINATED: &str = "app_terminated";
pub const KIND_UNKNOWN: &str = "unknown";
pub const KIND_MANUAL_BOOKMARK: &str = "manual_bookmark";

/// `os_boot_time` is estimated as `now - uptime`; two estimates of the same
/// boot agree well within this tolerance, while a real reboot shifts the boot
/// time by at least the old uptime plus the boot duration.
pub const SAME_BOOT_TOLERANCE_MS: i64 = 15_000;

fn round2(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

/// Classifies the incident by comparing the dying session's Windows boot time
/// with the current one.
pub fn classify_kind(previous_boot_time: Option<i64>, current_boot_time: Option<i64>) -> &'static str {
    match (previous_boot_time, current_boot_time) {
        (Some(previous), Some(current)) if (current - previous).abs() > SAME_BOOT_TOLERANCE_MS => {
            KIND_SUDDEN_SHUTDOWN
        }
        (Some(_), Some(_)) => KIND_APP_TERMINATED,
        _ => KIND_UNKNOWN,
    }
}

pub fn headline_for(kind: &str) -> &'static str {
    match kind {
        KIND_SUDDEN_SHUTDOWN => "Congelamiento o apagado súbito detectado",
        KIND_APP_TERMINATED => "La aplicación terminó de forma anormal (Windows siguió encendido)",
        _ => "Cierre inesperado detectado",
    }
}

fn process_json(process: &ProcessUsage) -> JsonValue {
    json!({
        "pid": process.pid,
        "name": process.name,
        "cpuPct": process.cpu_pct,
        "ramMb": process.ram_mb,
        "diskReadMbS": process.disk_read_mb_s,
        "diskWriteMbS": process.disk_write_mb_s,
    })
}

fn max_opt<T: Copy + PartialOrd>(values: impl Iterator<Item = T>) -> Option<T> {
    values.fold(None, |acc: Option<T>, value| match acc {
        Some(current) if current >= value => Some(current),
        _ => Some(value),
    })
}

fn power_source_name(ac_online: Option<bool>) -> Option<&'static str> {
    match ac_online {
        Some(true) => Some("ac"),
        Some(false) => Some("battery"),
        None => None,
    }
}

/// Power source at the last heartbeat and the most recent AC/battery change
/// inside the frozen window. `beforeLastHeartbeatMs` lets consumers flag
/// freezes that line up with plugging or unplugging the charger.
fn power_source_summary(samples: &[Sample], last_heartbeat_at: i64) -> JsonValue {
    let mut previous: Option<&'static str> = None;
    let mut last_change: Option<JsonValue> = None;
    for sample in samples {
        let Some(current) = power_source_name(sample.ac_online) else {
            continue;
        };
        if let Some(from) = previous {
            if from != current {
                last_change = Some(json!({
                    "from": from,
                    "to": current,
                    "at": sample.ts,
                    "beforeLastHeartbeatMs": (last_heartbeat_at - sample.ts).max(0),
                }));
            }
        }
        previous = Some(current);
    }
    json!({
        "atHeartbeat": samples
            .last()
            .and_then(|sample| power_source_name(sample.ac_online)),
        "lastChange": last_change,
    })
}

/// Summary stored in `incidents.summary_json`: last sample, top processes at
/// the heartbeat and the peaks of the frozen window.
pub fn build_summary(
    samples: &[Sample],
    top_at_heartbeat: &[ProcessUsage],
    window_start_at: i64,
    last_heartbeat_at: i64,
    detected_at: i64,
) -> JsonValue {
    let last_sample = samples.last();

    let peak_cpu = max_opt(
        samples
            .iter()
            .map(|s| s.cpu_pct)
            .filter(|v| v.is_finite()),
    );
    let peak_ram = max_opt(
        samples
            .iter()
            .map(|s| s.ram_pct)
            .filter(|v| v.is_finite()),
    );
    let peak_latency = max_opt(
        samples
            .iter()
            .filter_map(|s| s.disk_latency_ms)
            .filter(|v| v.is_finite()),
    );
    let peak_queue = max_opt(
        samples
            .iter()
            .filter_map(|s| s.disk_queue_length)
            .filter(|v| v.is_finite()),
    );
    let peak_temp = max_opt(
        samples
            .iter()
            .filter_map(|s| s.max_temperature().map(|(t, _)| t))
            .filter(|v| v.is_finite()),
    );

    let mut sorted_top: Vec<&ProcessUsage> = top_at_heartbeat.iter().collect();
    sorted_top.sort_by(|a, b| {
        b.cpu_pct
            .partial_cmp(&a.cpu_pct)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.pid.cmp(&b.pid))
    });
    sorted_top.truncate(3);

    json!({
        "sampleCount": samples.len(),
        "windowSeconds": ((last_heartbeat_at - window_start_at) as f64 / 1000.0).round(),
        "downtimeMs": (detected_at - last_heartbeat_at).max(0),
        "lastSample": last_sample.and_then(|s| serde_json::to_value(s).ok()),
        "topProcessesAtHeartbeat": sorted_top.into_iter().map(process_json).collect::<Vec<_>>(),
        "powerSource": power_source_summary(samples, last_heartbeat_at),
        "peaks": {
            "cpuPct": peak_cpu.map(round2),
            "ramPct": peak_ram.map(round2),
            "diskLatencyMs": peak_latency.map(round2),
            "diskQueueLength": peak_queue.map(round2),
            "temperatureC": peak_temp.map(round2),
        }
    })
}

/// Detects an unclean previous session and freezes it as an incident.
/// Must run before the new session is created.
pub fn detect_on_startup(
    conn: &mut Connection,
    settings: &Settings,
    now: i64,
    current_boot_time: Option<i64>,
) -> AppResult<Option<Incident>> {
    let Some(previous) = repository::find_unclean_session(conn)? else {
        return Ok(None);
    };

    let window_ms = (settings.postmortem_window_seconds as i64) * 1000;
    let last_heartbeat_at = previous.last_heartbeat_at;
    let window_start_at = (last_heartbeat_at - window_ms).max(previous.started_at);

    let samples =
        repository::fetch_samples_range(conn, previous.id, window_start_at, last_heartbeat_at)?;
    let top_at_heartbeat = match samples.last() {
        Some(sample) => repository::fetch_top_processes(conn, sample.id)?,
        None => Vec::new(),
    };
    let summary = build_summary(
        &samples,
        &top_at_heartbeat,
        window_start_at,
        last_heartbeat_at,
        now,
    );
    let kind = classify_kind(previous.os_boot_time, current_boot_time);
    let headline = headline_for(kind);

    let incident = Incident {
        id: 0,
        session_id: previous.id,
        detected_at: now,
        last_heartbeat_at,
        window_start_at,
        kind: kind.to_string(),
        headline: headline.to_string(),
        summary,
        created_at: now,
    };

    let tx = conn.transaction()?;
    let incident_id = repository::insert_incident(&tx, &incident)?;
    let (copied_samples, copied_processes) = repository::freeze_incident_window(
        &tx,
        incident_id,
        previous.id,
        window_start_at,
        last_heartbeat_at,
    )?;
    repository::mark_session_postmortem(&tx, previous.id, last_heartbeat_at)?;
    let closed_anomalies =
        repository::close_open_anomalies(&tx, previous.id, last_heartbeat_at)?;
    tx.commit()?;

    log::warn!(
        "incidente post-mortem #{incident_id} detectado para la sesión {} ({kind}): {} muestras y {} procesos congelados, {} anomalías cerradas",
        previous.id,
        copied_samples,
        copied_processes,
        closed_anomalies
    );

    let mut incident = incident;
    incident.id = incident_id;
    Ok(Some(incident))
}

/// Freezes the last `window_secs` (clamped 30..600) of the current session as a
/// manual BlackBox bookmark (`kind = 'manual_bookmark'`) without ending the session.
pub fn create_manual_bookmark(
    conn: &mut Connection,
    session_id: i64,
    note: Option<&str>,
    window_secs: u32,
    now: i64,
) -> AppResult<Incident> {
    let window_secs = window_secs.clamp(30, 600);
    let window_ms = (window_secs as i64) * 1000;
    let end_ts = now;
    let start_ts = end_ts - window_ms;

    let samples = repository::fetch_samples_range(conn, session_id, start_ts, end_ts)?;
    let last_ts = samples.last().map(|s| s.ts).unwrap_or(end_ts);
    let first_ts = samples.first().map(|s| s.ts).unwrap_or(start_ts);
    let top_at_end = match samples.last() {
        Some(sample) => repository::fetch_top_processes(conn, sample.id)?,
        None => Vec::new(),
    };
    let summary = build_summary(&samples, &top_at_end, first_ts, last_ts, now);
    let headline = note
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(|text| format!("Marcador: {text}"))
        .unwrap_or_else(|| "Marcador manual de Caja Negra".to_string());

    let incident = Incident {
        id: 0,
        session_id,
        detected_at: now,
        last_heartbeat_at: last_ts,
        window_start_at: first_ts,
        kind: KIND_MANUAL_BOOKMARK.to_string(),
        headline,
        summary,
        created_at: now,
    };

    let tx = conn.transaction()?;
    let incident_id = repository::insert_incident(&tx, &incident)?;
    let (copied_samples, copied_processes) = repository::freeze_incident_window(
        &tx,
        incident_id,
        session_id,
        first_ts,
        last_ts,
    )?;
    tx.commit()?;

    log::info!(
        "marcador manual #{incident_id} creado (sesión {session_id}): {copied_samples} muestras y {copied_processes} procesos congelados"
    );

    let mut incident = incident;
    incident.id = incident_id;
    Ok(incident)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::migrations::test_connection;

    fn sample(ts: i64, cpu: f64, ram: f64, latency: Option<f64>) -> Sample {
        Sample {
            ts,
            cpu_pct: cpu,
            ram_used_gb: 8.0,
            ram_pct: ram,
            disk_latency_ms: latency,
            disk_read_mb_s: Some(1.0),
            disk_write_mb_s: Some(0.5),
            ..Sample::default()
        }
    }

    fn session_with_samples(conn: &mut Connection, count: i64, boot_time: Option<i64>) -> (i64, i64) {
        let start = 10_000i64;
        let session_id =
            repository::create_session(conn, start, "0.1.0", 12, 16.0, boot_time).unwrap();
        for i in 0..count {
            let ts = start + i * 1_000;
            let cpu = 10.0 + (i % 20) as f64;
            let ram = 50.0 + (i % 10) as f64;
            let latency = if i == count - 2 { Some(773.0) } else { Some(1.5) };
            let procs = vec![ProcessUsage {
                pid: 1000 + i as u32,
                name: "BlackBox.exe".into(),
                cpu_pct: 2.0,
                ram_mb: 30.0,
                disk_read_mb_s: 0.1,
                disk_write_mb_s: 0.2,
                rank_cpu: Some(1),
                rank_io: None,
            }];
            let s = sample(ts, cpu, ram, latency);
            repository::insert_sample_tx(conn, session_id, &s, &procs).unwrap();
        }
        let last_ts = start + (count - 1) * 1_000;
        (session_id, last_ts)
    }

    #[test]
    fn clean_session_produces_no_incident() {
        let mut conn = test_connection();
        let (session_id, _) = session_with_samples(&mut conn, 5, Some(1_000));
        repository::mark_session_clean(&conn, session_id, 14_000).unwrap();
        let result =
            detect_on_startup(&mut conn, &Settings::default(), 20_000, Some(1_500)).unwrap();
        assert!(result.is_none());
        assert!(repository::list_incidents(&conn).unwrap().is_empty());
    }

    #[test]
    fn no_sessions_produces_no_incident() {
        let mut conn = test_connection();
        let result =
            detect_on_startup(&mut conn, &Settings::default(), 20_000, Some(1_500)).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn unclean_session_freezes_last_five_minutes_and_closes_anomalies() {
        let mut conn = test_connection();
        let boot = 1_000_000i64;
        let (session_id, last_ts) = session_with_samples(&mut conn, 400, Some(boot));
        // An episode the dead session left open.
        let open_anomaly = Anomaly {
            session_id,
            kind: "ssd_latency".into(),
            severity: "critical".into(),
            started_at: last_ts - 5_000,
            peak_at: last_ts - 2_000,
            ended_at: None,
            value: 773.0,
            threshold: 100.0,
            unit: "ms".into(),
            score: 7.73,
            message: "Pico de latencia SSD: 773 ms con solo 1.5 MB/s".into(),
            top_process_name: Some("BlackBox.exe".into()),
            ..Default::default()
        };
        repository::insert_anomaly(&conn, &open_anomaly).unwrap();

        let now = last_ts + 600_000;
        let current_boot = 5_000_000; // rebooted -> sudden shutdown
        let incident = detect_on_startup(&mut conn, &Settings::default(), now, Some(current_boot))
            .unwrap()
            .expect("incident");

        assert_eq!(incident.session_id, session_id);
        assert_eq!(incident.kind, KIND_SUDDEN_SHUTDOWN);
        assert_eq!(incident.last_heartbeat_at, last_ts);
        // window = 300 s ending at the heartbeat (clamped to session start)
        assert_eq!(incident.window_start_at, last_ts - 300_000);
        assert_eq!(incident.detected_at, now);
        assert_eq!(incident.summary["sampleCount"], 301);
        assert_eq!(incident.summary["peaks"]["diskLatencyMs"], 773.0);
        assert_eq!(incident.summary["topProcessesAtHeartbeat"][0]["name"], "BlackBox.exe");
        assert!(incident.summary["lastSample"].is_object());

        // Session marked POSTMORTEM, ended at the last heartbeat.
        let prev = repository::get_session(&conn, session_id).unwrap().unwrap();
        assert_eq!(prev.status, "POSTMORTEM");
        assert_eq!(prev.ended_at, Some(last_ts));

        // Frozen copy is complete and independent.
        let detail = repository::get_incident_detail(&conn, incident.id).unwrap().unwrap();
        assert_eq!(detail.samples.len(), 301);
        assert_eq!(detail.samples.first().unwrap().ts, last_ts - 300_000);
        assert_eq!(detail.samples.last().unwrap().ts, last_ts);
        assert_eq!(detail.top_processes.len(), 301);
        assert_eq!(detail.events.len(), 0);

        // Open anomaly was closed at the last heartbeat.
        let anomalies = repository::list_anomalies(&conn, &AnomalyFilter::default()).unwrap();
        assert_eq!(anomalies[0].ended_at, Some(last_ts));

        // Live samples can be purged; the incident copy stays.
        conn.execute("DELETE FROM samples WHERE session_id = ?1", [session_id]).unwrap();
        let detail = repository::get_incident_detail(&conn, incident.id).unwrap().unwrap();
        assert_eq!(detail.samples.len(), 301);
    }

    #[test]
    fn same_windows_boot_is_classified_as_app_terminated() {
        let mut conn = test_connection();
        let boot = 2_000_000i64;
        let (_session, last_ts) = session_with_samples(&mut conn, 5, Some(boot));
        // 500 ms drift: still the same boot.
        let incident = detect_on_startup(
            &mut conn,
            &Settings::default(),
            last_ts + 5_000,
            Some(boot + 500),
        )
        .unwrap()
        .unwrap();
        assert_eq!(incident.kind, KIND_APP_TERMINATED);
        assert!(incident.headline.contains("Windows siguió encendido"));
    }

    #[test]
    fn missing_boot_time_is_classified_as_unknown() {
        let mut conn = test_connection();
        let (_session, last_ts) = session_with_samples(&mut conn, 3, None);
        let incident =
            detect_on_startup(&mut conn, &Settings::default(), last_ts + 5_000, Some(42))
                .unwrap()
                .unwrap();
        assert_eq!(incident.kind, KIND_UNKNOWN);
    }

    #[test]
    fn short_session_window_is_clamped_to_session_start() {
        let mut conn = test_connection();
        let (session_id, last_ts) = session_with_samples(&mut conn, 11, Some(1_000)); // 10 s
        let incident = detect_on_startup(&mut conn, &Settings::default(), last_ts + 100, Some(9_999_999))
            .unwrap()
            .unwrap();
        assert_eq!(incident.window_start_at, 10_000, "clamped to sessions.started_at");
        assert_eq!(incident.summary["sampleCount"], 11);
        let sessions = repository::get_session(&conn, session_id).unwrap().unwrap();
        assert_eq!(sessions.status, "POSTMORTEM");
        let detail = repository::get_incident_detail(&conn, incident.id).unwrap().unwrap();
        assert_eq!(detail.samples.len(), 11);
    }

    #[test]
    fn second_startup_finds_nothing_because_session_is_no_longer_active() {
        let mut conn = test_connection();
        let (_session, last_ts) = session_with_samples(&mut conn, 5, Some(1_000));
        assert!(detect_on_startup(&mut conn, &Settings::default(), last_ts + 1_000, Some(9_000_000))
            .unwrap()
            .is_some());
        assert!(detect_on_startup(&mut conn, &Settings::default(), last_ts + 2_000, Some(9_000_000))
            .unwrap()
            .is_none());
    }

    #[test]
    fn summary_marks_power_source_and_last_change_before_heartbeat() {
        let powered = |ts: i64, ac: Option<bool>| {
            let mut value = sample(ts, 10.0, 50.0, Some(1.0));
            value.ac_online = ac;
            value
        };

        // Charger plugged in during the last sampled second.
        let samples = vec![
            powered(10_000, Some(false)),
            powered(11_000, Some(false)),
            powered(12_000, Some(true)),
        ];
        let summary = build_summary(&samples, &[], 10_000, 12_000, 20_000);
        assert_eq!(summary["powerSource"]["atHeartbeat"], "ac");
        assert_eq!(summary["powerSource"]["lastChange"]["from"], "battery");
        assert_eq!(summary["powerSource"]["lastChange"]["to"], "ac");
        assert_eq!(summary["powerSource"]["lastChange"]["at"], 12_000);
        assert_eq!(
            summary["powerSource"]["lastChange"]["beforeLastHeartbeatMs"], 0
        );

        // One second before the heartbeat, and only the latest transition counts.
        let samples = vec![
            powered(8_000, Some(true)),
            powered(9_000, Some(false)),
            powered(10_000, Some(true)),
            powered(11_000, Some(false)),
        ];
        let summary = build_summary(&samples, &[], 8_000, 11_000, 20_000);
        assert_eq!(summary["powerSource"]["atHeartbeat"], "battery");
        assert_eq!(summary["powerSource"]["lastChange"]["from"], "ac");
        assert_eq!(summary["powerSource"]["lastChange"]["to"], "battery");
        assert_eq!(summary["powerSource"]["lastChange"]["at"], 11_000);
        assert_eq!(
            summary["powerSource"]["lastChange"]["beforeLastHeartbeatMs"], 0
        );

        let one_second_before = vec![
            powered(9_000, Some(true)),
            powered(10_000, Some(false)),
            powered(11_000, Some(false)),
        ];
        let summary = build_summary(&one_second_before, &[], 9_000, 11_000, 20_000);
        assert_eq!(
            summary["powerSource"]["lastChange"]["beforeLastHeartbeatMs"], 1_000
        );

        // Unknown readings do not fabricate transitions.
        let unknown = vec![
            powered(10_000, Some(true)),
            powered(11_000, None),
            powered(12_000, None),
        ];
        let summary = build_summary(&unknown, &[], 10_000, 12_000, 20_000);
        assert!(summary["powerSource"]["atHeartbeat"].is_null());
        assert!(summary["powerSource"]["lastChange"].is_null());

        let steady = vec![powered(10_000, Some(false)), powered(11_000, Some(false))];
        let summary = build_summary(&steady, &[], 10_000, 11_000, 20_000);
        assert_eq!(summary["powerSource"]["atHeartbeat"], "battery");
        assert!(summary["powerSource"]["lastChange"].is_null());
    }

    #[test]
    fn classify_kind_boundaries() {
        assert_eq!(classify_kind(None, Some(1)), KIND_UNKNOWN);
        assert_eq!(classify_kind(Some(1), None), KIND_UNKNOWN);
        assert_eq!(classify_kind(Some(10_000), Some(25_000)), KIND_APP_TERMINATED);
        assert_eq!(classify_kind(Some(10_000), Some(25_001)), KIND_SUDDEN_SHUTDOWN);
        assert_eq!(classify_kind(Some(10_000), Some(9_000)), KIND_APP_TERMINATED);
        assert_eq!(classify_kind(Some(10_000), Some(-10_000)), KIND_SUDDEN_SHUTDOWN);
    }
}
