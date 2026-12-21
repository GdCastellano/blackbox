//! Independent verifier probes for the power-source feature.
use std::collections::HashMap;

use blackbox_lib::alerts::build_incident_payload;
use blackbox_lib::anomalies::evaluator::AnomalyEvaluator;
use blackbox_lib::export::{build_incident_html, build_incident_json, build_incident_markdown};
use blackbox_lib::mcp::tools::call;
use blackbox_lib::models::*;
use blackbox_lib::postmortem::detector::build_summary;
use blackbox_lib::storage::{repository as repo, Db};
use blackbox_lib::telemetry::helper::parse_sensors_body;
use blackbox_lib::telemetry::sensors::parse_lhm_rows;
use rusqlite::Connection;
use serde_json::{json, Value};
use wmi::Variant;

static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn scratch_dir(tag: &str) -> std::path::PathBuf {
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "bb-verify-{tag}-{}-{}-{n}",
        std::process::id(),
        now_ms()
    ));
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

fn sample(ts: i64, ac: Option<bool>) -> Sample {
    Sample {
        ts,
        cpu_pct: 10.0,
        cpu_freq_mhz: Some(2400.0),
        ram_used_gb: 8.0,
        ram_pct: 50.0,
        disk_latency_ms: Some(1.0),
        disk_queue_length: Some(0.1),
        ac_online: ac,
        ..Sample::default()
    }
}

fn lhm_row(name: &str, sensor_type: &str, id: &str, value: Variant) -> HashMap<String, Variant> {
    let mut map = HashMap::new();
    map.insert("Name".into(), Variant::String(name.into()));
    map.insert("SensorType".into(), Variant::String(sensor_type.into()));
    map.insert("Identifier".into(), Variant::String(id.into()));
    map.insert("Value".into(), value);
    map
}

// S2: real file-based v10 -> v11 migration through Db::open + rusqlite mapping
#[test]
fn file_db_v10_to_v11_via_db_open_roundtrips_and_freezes() {
    let dir = scratch_dir("mig");
    let path = dir.join("blackbox.db");
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "PRAGMA auto_vacuum = INCREMENTAL;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;",
        )
        .unwrap();
        let mig_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
        for n in 1..=10 {
            let prefix = format!("{n:03}");
            let entry = std::fs::read_dir(&mig_dir)
                .unwrap()
                .filter_map(|e| e.ok())
                .find(|e| e.file_name().to_string_lossy().starts_with(&prefix))
                .unwrap();
            let sql = std::fs::read_to_string(entry.path()).unwrap();
            conn.execute_batch(&sql).unwrap();
        }
        assert_eq!(
            conn.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            10
        );
        conn.execute_batch(
            "INSERT INTO sessions (id, started_at, ended_at, last_heartbeat_at, status, app_version, cpu_cores, ram_total_gb, os_boot_time)
             VALUES (1, 1000, 9000, 8000, 'POSTMORTEM', '0.2.0', 8, 16.0, 500);
             INSERT INTO samples (session_id, ts, cpu_pct, ram_used_gb, ram_pct) VALUES (1, 7000, 10.0, 8.0, 50.0);
             INSERT INTO samples (session_id, ts, cpu_pct, ram_used_gb, ram_pct) VALUES (1, 8000, 11.0, 8.0, 50.0);
             INSERT INTO incidents (id, session_id, detected_at, last_heartbeat_at, window_start_at, kind, headline, summary_json, created_at)
             VALUES (1, 1, 12000, 8000, 7000, 'sudden_shutdown', 'old', '{\"sampleCount\":2}', 12000);
             INSERT INTO incident_samples (incident_id, ts, cpu_pct, ram_used_gb, ram_pct) VALUES (1, 7000, 10.0, 8.0, 50.0);
             INSERT INTO incident_samples (incident_id, ts, cpu_pct, ram_used_gb, ram_pct) VALUES (1, 8000, 11.0, 8.0, 50.0);",
        )
        .unwrap();
    }

    let db = Db::open(&path).expect("Db::open migrates v10 to the current schema");
    {
        let conn = db.lock().unwrap();
        let ver: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ver, blackbox_lib::storage::migrations::SCHEMA_VERSION);
        for table in ["samples", "incident_samples"] {
            let mut stmt = conn
                .prepare(&format!("PRAGMA table_info({table})"))
                .unwrap();
            let cols: Vec<(String, String, i64, Option<String>)> = stmt
                .query_map([], |r| Ok((r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            let ac = cols.iter().find(|c| c.0 == "ac_online").expect("ac_online");
            assert_eq!(ac.1, "INTEGER", "{table}");
            assert_eq!(ac.2, 0, "{table} nullable");
            assert_eq!(ac.3, None, "{table} default NULL");
            let nulls: i64 = conn
                .query_row(
                    &format!("SELECT COUNT(*) FROM {table} WHERE ac_online IS NULL"),
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let total: i64 = conn
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
                .unwrap();
            assert_eq!(nulls, total, "{table}: pre-v11 rows stay NULL");
        }
        assert_eq!(
            conn.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))
                .unwrap(),
            "ok"
        );
        assert!(conn
            .query_row("PRAGMA foreign_key_check", [], |_| Ok(()))
            .is_err()
            || conn
                .prepare("PRAGMA foreign_key_check")
                .unwrap()
                .query_map([], |_| Ok(()))
                .unwrap()
                .count()
                == 0);

        let old_samples = repo::fetch_samples_range(&conn, 1, 7000, 8000).unwrap();
        assert_eq!(old_samples.len(), 2);
        assert!(old_samples.iter().all(|s| s.ac_online.is_none()));
        let old_frozen = repo::get_incident_samples(&conn, 1).unwrap();
        assert_eq!(old_frozen.len(), 2);
        assert!(old_frozen.iter().all(|s| s.ac_online.is_none()));
    }

    let mut conn = db.lock().unwrap();
    let sid = repo::create_session(&conn, 10_000, "0.2.0", 8, 16.0, Some(500)).unwrap();
    for (ts, ac) in [
        (10_000, Some(false)),
        (11_000, Some(true)),
        (12_000, None),
    ] {
        repo::insert_sample_tx(&mut conn, sid, &sample(ts, ac), &[]).unwrap();
    }
    let got: Vec<Option<bool>> = repo::fetch_samples_range(&conn, sid, 10_000, 12_000)
        .unwrap()
        .iter()
        .map(|s| s.ac_online)
        .collect();
    assert_eq!(got, vec![Some(false), Some(true), None]);
    let latest = repo::fetch_latest_sample(&conn).unwrap().unwrap();
    assert_eq!(latest.ac_online, None, "latest is the unknown sample");

    let incident = Incident {
        session_id: sid,
        detected_at: 30_000,
        last_heartbeat_at: 12_000,
        window_start_at: 10_000,
        kind: "sudden_shutdown".into(),
        headline: "t".into(),
        summary: json!({}),
        created_at: 30_000,
        ..Incident::default()
    };
    let iid = repo::insert_incident(&conn, &incident).unwrap();
    repo::freeze_incident_window(&conn, iid, sid, 10_000, 12_000).unwrap();
    let frozen: Vec<Option<bool>> = repo::get_incident_samples(&conn, iid)
        .unwrap()
        .iter()
        .map(|s| s.ac_online)
        .collect();
    assert_eq!(frozen, vec![Some(false), Some(true), None]);
    drop(conn);
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

// S2: power transition math probes
#[test]
fn build_summary_power_transition_probes() {
    let s = |ts: i64, ac: Option<bool>| sample(ts, ac);

    let summary = build_summary(&[], &[], 10_000, 12_000, 20_000);
    assert!(summary["powerSource"]["atHeartbeat"].is_null());
    assert!(summary["powerSource"]["lastChange"].is_null());

    let summary = build_summary(&[s(12_000, Some(true))], &[], 10_000, 12_000, 20_000);
    assert_eq!(summary["powerSource"]["atHeartbeat"], "ac");
    assert!(summary["powerSource"]["lastChange"].is_null());

    let summary = build_summary(
        &[s(10_000, Some(true)), s(11_000, Some(true)), s(12_000, Some(false))],
        &[], 10_000, 12_000, 20_000,
    );
    assert_eq!(summary["powerSource"]["atHeartbeat"], "battery");
    assert_eq!(summary["powerSource"]["lastChange"]["from"], "ac");
    assert_eq!(summary["powerSource"]["lastChange"]["to"], "battery");
    assert_eq!(summary["powerSource"]["lastChange"]["at"], 12_000);
    assert_eq!(summary["powerSource"]["lastChange"]["beforeLastHeartbeatMs"], 0);

    let summary = build_summary(
        &[s(9_000, Some(true)), s(10_000, Some(false)), s(11_000, Some(false)), s(11_500, Some(false))],
        &[], 9_000, 11_500, 20_000,
    );
    assert_eq!(summary["powerSource"]["atHeartbeat"], "battery");
    assert_eq!(summary["powerSource"]["lastChange"]["beforeLastHeartbeatMs"], 1_500);

    let summary = build_summary(
        &[s(8_000, Some(true)), s(9_000, Some(false)), s(10_000, Some(true)), s(11_000, None), s(12_000, None)],
        &[], 8_000, 12_000, 20_000,
    );
    assert!(summary["powerSource"]["atHeartbeat"].is_null());
    assert_eq!(summary["powerSource"]["lastChange"]["from"], "battery");
    assert_eq!(summary["powerSource"]["lastChange"]["to"], "ac");
    assert_eq!(summary["powerSource"]["lastChange"]["at"], 10_000);
    assert_eq!(summary["powerSource"]["lastChange"]["beforeLastHeartbeatMs"], 2_000);

    let summary = build_summary(
        &[s(10_000, Some(true)), s(11_000, None), s(12_000, Some(true))],
        &[], 10_000, 12_000, 20_000,
    );
    assert_eq!(summary["powerSource"]["atHeartbeat"], "ac");
    assert!(summary["powerSource"]["lastChange"].is_null());

    let summary = build_summary(
        &[s(10_000, Some(true)), s(11_000, None), s(12_000, Some(false))],
        &[], 10_000, 12_000, 20_000,
    );
    assert_eq!(summary["powerSource"]["atHeartbeat"], "battery");
    assert_eq!(summary["powerSource"]["lastChange"]["from"], "ac");
    assert_eq!(summary["powerSource"]["lastChange"]["to"], "battery");
    assert_eq!(summary["powerSource"]["lastChange"]["at"], 12_000);
}

// S3: sensor validation probes (LHM rows + helper JSON path)
#[test]
fn sensor_filtering_probes_lhm_and_helper() {
    let rows = vec![
        lhm_row("CPU Package", "Temperature", "/intelcpu/0/temperature/6", Variant::R8(0.0)),
        lhm_row("CPU Package", "Temperature", "/intelcpu/0/temperature/7", Variant::R4(-0.0)),
        lhm_row("CPU Package", "Temperature", "/intelcpu/0/temperature/8", Variant::R4(-1.0)),
        lhm_row("CPU Package", "Temperature", "/intelcpu/0/temperature/9", Variant::R4(150.1)),
        lhm_row("CPU Package", "Temperature", "/intelcpu/0/temperature/10", Variant::R8(f64::NAN)),
        lhm_row("CPU Fan", "Fan", "/intelcpu/0/fan/0", Variant::R4(0.0)),
        lhm_row("CPU Fan", "Fan", "/intelcpu/0/fan/1", Variant::R4(-5.0)),
        lhm_row("CPU Fan", "Fan", "/intelcpu/0/fan/2", Variant::R4(20_000.0)),
        lhm_row("CPU Core #1", "Clock", "/intelcpu/0/clock/1", Variant::R4(0.0)),
        lhm_row("CPU Core #1", "Clock", "/intelcpu/0/clock/2", Variant::R4(10_000.1)),
        lhm_row("CPU Core", "Voltage", "/intelcpu/0/voltage/0", Variant::R4(0.0)),
        lhm_row("CPU Core", "Voltage", "/intelcpu/0/voltage/1", Variant::R4(30.1)),
        lhm_row("CPU Core", "Voltage", "/intelcpu/0/voltage/2", Variant::R4(-1.2)),
    ];
    let reading = parse_lhm_rows(&rows);
    assert_eq!(reading.cpu_temp_c, None);
    assert_eq!(reading.fan_rpm, None);
    assert!(reading.extras.is_empty(), "no curated invalid extras: {:?}", reading.extras);
    assert!(!reading.is_available());

    let rows = vec![
        lhm_row("CPU Package", "Temperature", "/intelcpu/0/temperature/1", Variant::R4(150.0)),
        lhm_row("CPU Fan", "Fan", "/intelcpu/0/fan/1", Variant::R4(19_999.0)),
        lhm_row("CPU Core #1", "Clock", "/intelcpu/0/clock/1", Variant::R4(10_000.0)),
        lhm_row("CPU Core", "Voltage", "/intelcpu/0/voltage/0", Variant::R4(30.0)),
        lhm_row("CPU Package", "Power", "/intelcpu/0/power/0", Variant::R4(0.0)),
        lhm_row("CPU Total", "Load", "/intelcpu/0/load/0", Variant::R4(0.0)),
        lhm_row("CPU Total", "Load", "/intelcpu/0/load/1", Variant::R4(100.1)),
    ];
    let reading = parse_lhm_rows(&rows);
    assert_eq!(reading.cpu_temp_c, Some(150.0));
    assert_eq!(reading.fan_rpm, Some(19_999.0));
    let keys: Vec<&str> = reading.extras.iter().map(|e| e.key.as_str()).collect();
    assert!(keys.contains(&"cpu_package_temp_c"));
    assert!(keys.contains(&"cpu_core_clock_mhz"));
    assert!(keys.contains(&"cpu_core_voltage_v"));
    assert!(keys.contains(&"cpu_package_power_w"));

    let body = r#"[
        {"identifier":"/intelcpu/0/temperature/6","name":"CPU Package","sensorType":"Temperature","value":0.0},
        {"identifier":"/intelcpu/0/clock/1","name":"CPU Core #1","sensorType":"Clock","value":0.0},
        {"identifier":"/intelcpu/0/voltage/0","name":"CPU Core","sensorType":"Voltage","value":0.0},
        {"identifier":"/battery/0/voltage/0","name":"Voltage","sensorType":"Voltage","value":0.0},
        {"identifier":"/intelcpu/0/fan/0","name":"CPU Fan","sensorType":"Fan","value":0.0}
    ]"#;
    let helper = parse_sensors_body(body).expect("valid helper body");
    assert_eq!(helper, SensorReading::default(), "helper zeros are rejected");
    let body = r#"[
        {"identifier":"/intelcpu/0/temperature/6","name":"CPU Package","sensorType":"Temperature","value":150.0},
        {"identifier":"/battery/0/level/0","name":"Charge Level","sensorType":"Level","value":0.0}
    ]"#;
    let helper = parse_sensors_body(body).expect("valid helper body");
    assert_eq!(helper.cpu_temp_c, Some(150.0));
    let keys: Vec<&str> = helper.extras.iter().map(|e| e.key.as_str()).collect();
    assert!(keys.contains(&"cpu_package_temp_c"));
    assert!(keys.contains(&"battery_charge_pct"), "0% charge is valid");
}

// S2: MCP probes: backward compatibility with pre-v11 incidents + new data
#[test]
fn mcp_old_incident_without_power_data_stays_readable() {
    let dir = scratch_dir("mcp-old");
    let db = Db::open(&dir.join("blackbox.db")).expect("db");
    let now = now_ms();
    let last_hb = now - 1_000;
    {
        let mut conn = db.lock().unwrap();
        let sid = repo::create_session(&conn, last_hb - 10_000, "0.2.0", 8, 16.0, Some(1)).unwrap();
        for ts in [last_hb - 2_000, last_hb] {
            repo::insert_sample_tx(&mut conn, sid, &sample(ts, None), &[]).unwrap();
        }
        let incident = Incident {
            session_id: sid,
            detected_at: now,
            last_heartbeat_at: last_hb,
            window_start_at: last_hb - 5_000,
            kind: "sudden_shutdown".into(),
            headline: "old incident".into(),
            summary: json!({
                "sampleCount": 2,
                "peaks": {"cpuPct": 10.0, "ramPct": 50.0},
                "topProcessesAtHeartbeat": [],
            }),
            created_at: now,
            ..Incident::default()
        };
        let iid = repo::insert_incident(&conn, &incident).unwrap();
        repo::freeze_incident_window(&conn, iid, sid, last_hb - 5_000, last_hb).unwrap();
    }
    let result = call(&db, "get_latest_postmortem", None).expect("postmortem call");
    assert_eq!(result["hasIncident"], true);
    assert!(result["powerSource"].is_null(), "old incident has no powerSource");
    let timeline = result["timeline"].as_array().expect("timeline");
    assert!(!timeline.is_empty());
    for point in timeline {
        assert!(point.get("acOnline").is_some(), "acOnline present on every point");
        assert!(point["acOnline"].is_null(), "pre-v11 rows are NULL -> null");
    }
    let health = call(&db, "get_current_health", None).expect("health call");
    assert!(health.get("acOnline").is_some(), "acOnline present in health");
    assert!(health["acOnline"].is_null(), "unknown stored value maps to null");
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn mcp_new_incident_reports_power_source_and_timeline_ac_state() {
    let dir = scratch_dir("mcp-new");
    let db = Db::open(&dir.join("blackbox.db")).expect("db");
    let now = now_ms();
    let last_hb = now - 1_000;
    let window_start = last_hb - 4_000;
    {
        let mut conn = db.lock().unwrap();
        let sid = repo::create_session(&conn, window_start - 5_000, "0.2.0", 8, 16.0, Some(1)).unwrap();
        let points = [
            (last_hb - 4_000, Some(false)),
            (last_hb - 3_000, Some(false)),
            (last_hb - 1_000, Some(true)),
            (last_hb, Some(true)),
        ];
        for (ts, ac) in points {
            repo::insert_sample_tx(&mut conn, sid, &sample(ts, ac), &[]).unwrap();
        }
        let samples = repo::fetch_samples_range(&conn, sid, window_start, last_hb).unwrap();
        let summary = build_summary(&samples, &[], window_start, last_hb, now);
        let incident = Incident {
            session_id: sid,
            detected_at: now,
            last_heartbeat_at: last_hb,
            window_start_at: window_start,
            kind: "sudden_shutdown".into(),
            headline: "t".into(),
            summary,
            created_at: now,
            ..Incident::default()
        };
        let iid = repo::insert_incident(&conn, &incident).unwrap();
        repo::freeze_incident_window(&conn, iid, sid, window_start, last_hb).unwrap();
    }
    let result = call(&db, "get_latest_postmortem", None).expect("postmortem call");
    assert_eq!(result["powerSource"]["atHeartbeat"], "ac");
    assert_eq!(result["powerSource"]["lastChange"]["from"], "battery");
    assert_eq!(result["powerSource"]["lastChange"]["to"], "ac");
    assert_eq!(result["powerSource"]["lastChange"]["beforeLastHeartbeatMs"], 1_000);
    let timeline = result["timeline"].as_array().expect("timeline");
    let first = timeline.first().unwrap();
    let last = timeline.last().unwrap();
    assert_eq!(first["acOnline"], false);
    assert_eq!(last["acOnline"], true);
    assert_eq!(last["sec"], 0);
    let health = call(&db, "get_current_health", None).expect("health call");
    assert_eq!(health["acOnline"], true);
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

// S2: anomaly evaluator context carries acOnline
#[test]
fn anomaly_context_includes_ac_online() {
    let dir = scratch_dir("eval");
    let db = Db::open(&dir.join("blackbox.db")).expect("db");
    {
        let mut conn = db.lock().unwrap();
        let sid = repo::create_session(&conn, 1_000, "0.2.0", 8, 16.0, Some(1)).unwrap();
        let mut eval = AnomalyEvaluator::new();
        let mut changes = Vec::new();
        // SSD latency is sustained-gated (default 3 s): feed 1 Hz ticks until the episode opens.
        for tick in 0..6 {
            let mut s = sample(2_000 + tick * 1_000, Some(true));
            s.disk_latency_ms = Some(1_000.0);
            let id = repo::insert_sample_tx(&mut conn, sid, &s, &[]).unwrap();
            s.id = id;
            s.session_id = sid;
            changes = eval
                .evaluate(&conn, &s, &[], &Settings::default())
                .expect("evaluate");
            if !changes.is_empty() {
                break;
            }
        }
        assert!(!changes.is_empty(), "sustained high disk latency must open an anomaly");
        let ctx: String = conn
            .query_row(
                "SELECT context_json FROM anomalies ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let v: Value = serde_json::from_str(&ctx).unwrap();
        assert_eq!(v["acOnline"], true, "context: {ctx}");
    }
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

// S2: exports + alert payload probes (non-ASCII via \u escapes)
const ARROW: &str = "\u{2192}";
const DASH: &str = "\u{2014}";
const ENERGIA: &str = "energ\u{00ed}a";
const BATERIA: &str = "Bater\u{00ed}a";

fn fixture_incident(summary: Value, last_hb: i64) -> Incident {
    Incident {
        id: 3,
        session_id: 2,
        detected_at: last_hb + 120_000,
        last_heartbeat_at: last_hb,
        window_start_at: last_hb - 5_000,
        kind: "sudden_shutdown".into(),
        headline: "Congelamiento".into(),
        summary,
        created_at: last_hb + 120_000,
    }
}

fn fixture_detail(incident: Incident, ac_values: &[Option<bool>]) -> IncidentDetail {
    let samples = ac_values
        .iter()
        .enumerate()
        .map(|(i, ac)| Sample {
            id: i as i64 + 1,
            session_id: 0,
            ts: incident.last_heartbeat_at - 5_000 + i as i64 * 5_000,
            cpu_pct: 20.0,
            ram_pct: 60.0,
            ram_used_gb: 8.0,
            ac_online: *ac,
            ..Sample::default()
        })
        .collect();
    IncidentDetail { incident, samples, top_processes: vec![], events: vec![] }
}

#[test]
fn exports_and_alert_payload_include_power_evidence() {
    let last_hb = 1_797_612_080_000i64;
    let summary = json!({
        "peaks": {"cpuPct": 22.5, "ramPct": 61.9},
        "topProcessesAtHeartbeat": [],
        "powerSource": {
            "atHeartbeat": "ac",
            "lastChange": {"from": "battery", "to": "ac", "at": last_hb, "beforeLastHeartbeatMs": 0}
        }
    });
    let incident = fixture_incident(summary, last_hb);
    let detail = fixture_detail(incident.clone(), &[Some(false), Some(true), None]);
    let expected_line = format!(
        "Fuente de {ENERGIA} al \u{00fa}ltimo latido: AC; \u{00fa}ltimo cambio: {BATERIA} {ARROW} AC (en el \u{00fa}ltimo segundo)"
    );

    let parsed: Value = serde_json::from_str(&build_incident_json(&detail, 1_797_612_200_000).unwrap()).unwrap();
    assert_eq!(parsed["incident"]["summary"]["powerSource"]["atHeartbeat"], "ac");
    assert_eq!(parsed["samples"][0]["acOnline"], false);
    assert_eq!(parsed["samples"][1]["acOnline"], true);
    assert_eq!(parsed["samples"][2]["acOnline"], Value::Null);

    let md = build_incident_markdown(&detail, 1_797_612_200_000);
    assert!(md.contains(&expected_line), "md missing power line:\n{md}");
    assert!(md.contains(&format!("| {BATERIA} |")) && md.contains("| AC |"));
    let header_prefix = "| Hora | CPU % | RAM % | Fuente |";
    let header = md.lines().find(|l| l.starts_with(header_prefix)).expect("timeline header");
    let cols = header.matches('|').count();
    let timeline_rows: Vec<&str> = md
        .lines()
        .skip_while(|l| !l.starts_with(header_prefix))
        .skip(2)
        .take_while(|l| l.starts_with('|'))
        .collect();
    assert_eq!(timeline_rows.len(), 3, "3 sample rows");
    for row in &timeline_rows {
        assert_eq!(row.matches('|').count(), cols, "row cell count matches header: {row}");
    }
    assert!(timeline_rows[2].contains(&format!("| {DASH} |")), "unknown power renders as dash: {}", timeline_rows[2]);

    let html = build_incident_html(&detail, 1_797_612_200_000);
    assert!(html.contains(&expected_line));

    let payload = build_incident_payload(&incident, 1_797_612_200_000);
    assert_eq!(payload["incident"]["power_source"]["atHeartbeat"], "ac");
    assert_eq!(payload["incident"]["power_source"]["lastChange"]["from"], "battery");
    assert_eq!(payload["incident"]["power_source"]["lastChange"]["to"], "ac");
}

#[test]
fn exports_handle_old_and_unknown_power_summary() {
    let last_hb = 1_797_612_080_000i64;
    let fuel = format!("Fuente de {ENERGIA}");

    let old = fixture_incident(
        json!({"peaks": {"cpuPct": 1.0, "ramPct": 2.0}, "topProcessesAtHeartbeat": []}),
        last_hb,
    );
    let old_detail = fixture_detail(old.clone(), &[None, None]);
    let md = build_incident_markdown(&old_detail, 1_797_612_200_000);
    assert!(!md.contains(&fuel), "old incident has no power line");
    let header_prefix = "| Hora | CPU % | RAM % | Fuente |";
    let rows: Vec<&str> = md
        .lines()
        .skip_while(|l| !l.starts_with(header_prefix))
        .skip(2)
        .take_while(|l| l.starts_with('|'))
        .collect();
    assert_eq!(rows.len(), 2);
    assert!(rows[0].contains(&format!("| {DASH} |")), "NULL ac_online renders as dash");
    let html = build_incident_html(&old_detail, 1_797_612_200_000);
    assert!(!html.contains(&fuel));
    let payload = build_incident_payload(&old, 1_797_612_200_000);
    assert!(payload["incident"]["power_source"].is_null());

    let unknown = fixture_incident(
        json!({
            "peaks": {"cpuPct": 1.0, "ramPct": 2.0},
            "topProcessesAtHeartbeat": [],
            "powerSource": {
                "atHeartbeat": null,
                "lastChange": {"from": "ac", "to": "battery", "at": last_hb - 1_500, "beforeLastHeartbeatMs": 1_500}
            }
        }),
        last_hb,
    );
    let unknown_detail = fixture_detail(unknown, &[Some(true), None]);
    let md = build_incident_markdown(&unknown_detail, 1_797_612_200_000);
    let expect_unknown = format!(
        "Fuente de {ENERGIA} al \u{00fa}ltimo latido: {DASH}; \u{00fa}ltimo cambio: AC {ARROW} {BATERIA} (2 s antes del latido)"
    );
    assert!(md.contains(&expect_unknown), "{md}");
    let html = build_incident_html(&unknown_detail, 1_797_612_300_000);
    assert!(html.contains(&expect_unknown));

    for (ms, expected) in [
        (0, "en el \u{00fa}ltimo segundo"),
        (1000, "en el \u{00fa}ltimo segundo"),
        (1001, "1 s antes del latido"),
        (5000, "5 s antes del latido"),
    ] {
        let inc = fixture_incident(
            json!({
                "peaks": {},
                "topProcessesAtHeartbeat": [],
                "powerSource": {"atHeartbeat": "ac", "lastChange": {"from": "ac", "to": "battery", "at": 0, "beforeLastHeartbeatMs": ms}}
            }),
            last_hb,
        );
        let detail = fixture_detail(inc, &[]);
        let md = build_incident_markdown(&detail, 1_797_612_200_000);
        assert!(
            md.contains(&format!("({expected})")),
            "beforeLastHeartbeatMs={ms} expected ({expected}) in:\n{md}"
        );
    }
}

// S2: real Win32 GetSystemPowerStatus call (read-only)
#[test]
fn read_ac_online_returns_optional_bool_without_panic() {
    let value: Option<bool> = blackbox_lib::telemetry::read_ac_online();
    println!("read_ac_online() = {value:?}");
    assert!(value.is_none() || value == Some(true) || value == Some(false));
}
