//! Tauri commands exposed to the React frontend (Phase 3 consumes them).
//! All are thin wrappers over the storage / export layer; the collector writes
//! telemetry on its own thread and emits `blackbox://tick` / `blackbox://anomaly`.

use tauri::{AppHandle, Manager, State};
use tauri_plugin_autostart::ManagerExt;

use crate::alerts;
use crate::error::{AppError, AppResult};
use crate::export::{self, ExportFormat};
use crate::learning;
use crate::models::*;
use crate::state::AppState;
use crate::storage::repository;

#[tauri::command]
pub fn get_runtime_info(state: State<'_, AppState>) -> RuntimeInfo {
    RuntimeInfo {
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        db_path: state.db.path().display().to_string(),
        session_id: state.session_id,
        started_at: state.started_at,
        sensor_unavailable_message: SENSOR_UNAVAILABLE_MESSAGE.to_string(),
    }
}

/// Snapshot for the Live Monitor: current session, the latest sample with its
/// top processes and the last `window_secs` samples (default 120) for the
/// sparklines. Works even if the window was hidden while ticks were emitted.
#[tauri::command]
pub fn get_live_snapshot(
    state: State<'_, AppState>,
    window_secs: Option<u32>,
) -> AppResult<LiveSnapshot> {
    let window = window_secs.unwrap_or(120).clamp(10, 3_600);
    let conn = state.db.lock()?;
    let session = repository::get_session(&conn, state.session_id)?
        .ok_or_else(|| AppError::NotFound("sesión actual".into()))?;
    let history = repository::fetch_last_samples(&conn, state.session_id, window)?;
    let latest = match history.last() {
        Some(sample) => Some(latest_payload(&conn, sample)?),
        None => None,
    };
    Ok(LiveSnapshot {
        session,
        latest,
        history,
    })
}

/// Persists a speed test measured in the webview. Latency, jitter and loss
/// are optional and mirrored from the live network sample when available.
#[tauri::command]
pub fn record_speed_test(
    state: State<'_, AppState>,
    down_mbps: f64,
    up_mbps: f64,
    latency_ms: Option<f64>,
    jitter_ms: Option<f64>,
    loss_pct: Option<f64>,
) -> AppResult<SpeedTestResult> {
    let conn = state.db.lock()?;
    persist_speed_test(
        &conn,
        now_ms(),
        down_mbps,
        up_mbps,
        latency_ms,
        jitter_ms,
        loss_pct,
    )
}

/// Most recent persisted speed test, if the user has run one.
#[tauri::command]
pub fn get_last_speed_test(state: State<'_, AppState>) -> AppResult<Option<SpeedTestResult>> {
    let conn = state.db.lock()?;
    repository::latest_speed_test(&conn)
}

#[tauri::command]
pub fn list_anomalies(
    state: State<'_, AppState>,
    filter: Option<AnomalyFilter>,
) -> AppResult<Vec<Anomaly>> {
    let filter = filter.unwrap_or_default();
    let conn = state.db.lock()?;
    repository::list_anomalies(&conn, &filter)
}

#[tauri::command]
pub fn list_incidents(state: State<'_, AppState>) -> AppResult<Vec<Incident>> {
    let conn = state.db.lock()?;
    repository::list_incidents(&conn)
}

#[tauri::command]
pub fn get_incident_detail(state: State<'_, AppState>, id: i64) -> AppResult<IncidentDetail> {
    let conn = state.db.lock()?;
    repository::get_incident_detail(&conn, id)?
        .ok_or_else(|| AppError::NotFound(format!("incidente {id}")))
}

#[tauri::command]
pub fn get_settings(state: State<'_, AppState>) -> Settings {
    state.settings.get()
}

/// Validates and persists the settings, then restarts the MCP server with the
/// new `mcp.enabled` / `mcp.port` values.
#[tauri::command]
pub async fn update_settings(state: State<'_, AppState>, settings: Settings) -> AppResult<Settings> {
    let saved = state.settings.update(settings)?;
    let db = state.db.clone();
    let mcp = state.mcp.clone();
    let status = mcp.apply(db, saved.mcp_enabled, saved.mcp_port).await;
    log::info!(
        "servidor MCP tras guardar ajustes: running={} address={:?} last_error={:?}",
        status.running,
        status.address,
        status.last_error
    );
    state.alerts.notify();
    Ok(saved)
}

/// Re-labels the native tray menu in the selected UI language (`es` | `en`).
#[tauri::command]
pub fn set_tray_language(
    app: AppHandle,
    state: State<'_, crate::tray::TrayMenu>,
    lang: String,
) -> AppResult<()> {
    let texts = crate::tray::tray_texts(&lang);
    state.open.set_text(texts.open)?;
    state.bookmark.set_text(texts.bookmark)?;
    state.quit.set_text(texts.quit)?;
    if let Some(tray) = app.tray_by_id(crate::TRAY_ID) {
        let _ = tray.set_tooltip(Some(texts.tooltip));
    }
    Ok(())
}

/// Current status of the local read-only MCP server (used by the Settings view).
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SensorHelperStatus {
    pub available: bool,
    pub installed: bool,
    pub running: bool,
    pub driver_ready: bool,
    pub version: Option<String>,
    pub pawnio_version: Option<String>,
}

fn helper_resource_dir(app: &AppHandle) -> Option<std::path::PathBuf> {
    let mut candidates: Vec<std::path::PathBuf> = Vec::new();
    if let Ok(dir) = app.path().resource_dir() {
        candidates.push(dir.join("sensor-helper"));
        candidates.push(dir.join("resources").join("sensor-helper"));
        candidates.push(dir.join("resources").join("resources").join("sensor-helper"));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("sensor-helper"));
            candidates.push(dir.join("resources").join("sensor-helper"));
        }
    }
    candidates.push(
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("resources")
            .join("sensor-helper"),
    );
    candidates.into_iter().find(|dir| {
        dir.join(crate::telemetry::helper::HELPER_EXE).is_file()
            && dir.join("PawnIO_setup.exe").is_file()
            && dir.join("LibreHardwareMonitorLib.dll").is_file()
    })
}

fn helper_installed_exe() -> Option<std::path::PathBuf> {
    let program_files = std::env::var_os("ProgramFiles")?;
    let path = std::path::PathBuf::from(program_files)
        .join(crate::telemetry::helper::HELPER_DIR)
        .join(crate::telemetry::helper::HELPER_EXE);
    path.is_file().then_some(path)
}

fn sensor_helper_status(app: &AppHandle) -> SensorHelperStatus {
    let health = crate::telemetry::helper::health(crate::telemetry::helper::HELPER_PORT);
    SensorHelperStatus {
        available: helper_resource_dir(app).is_some(),
        installed: helper_installed_exe().is_some(),
        running: health.as_ref().is_some_and(|value| value.ok),
        driver_ready: health.as_ref().is_some_and(|value| value.ok && value.pawnio),
        version: health.as_ref().map(|value| value.version.clone()),
        pawnio_version: health.and_then(|value| value.pawnio_version),
    }
}

/// Status of the embedded sensor helper (resources present, installed in
/// Program Files, running on loopback, PawnIO driver ready).
#[tauri::command]
pub fn get_sensor_helper_status(app: AppHandle) -> SensorHelperStatus {
    sensor_helper_status(&app)
}

/// Runs the bundled helper with `--install` elevated (UAC, one prompt):
/// copies it to Program Files, installs PawnIO if missing, registers the logon
/// task and starts the loopback server.
#[tauri::command]
pub async fn install_sensor_helper(app: AppHandle) -> AppResult<SensorHelperStatus> {
    let dir = helper_resource_dir(&app).ok_or_else(|| {
        AppError::NotFound(
            "no se encontró el helper de sensores en los recursos de BlackBox".into(),
        )
    })?;
    let canonical_dir = std::fs::canonicalize(&dir)
        .map_err(|err| AppError::Internal(format!("no se pudo resolver el helper: {err}")))?;
    if !cfg!(debug_assertions) {
        // Release installs are perMachine (Program Files, admin-only). Never
        // elevate a helper binary from a user-writable resource folder.
        let program_files = std::env::var_os("ProgramW6432")
            .or_else(|| std::env::var_os("ProgramFiles"))
            .and_then(|path| std::fs::canonicalize(path).ok());
        let trusted = program_files
            .as_ref()
            .is_some_and(|root| canonical_dir.starts_with(root));
        if !trusted {
            return Err(AppError::InvalidInput(
                "el helper de sensores solo puede instalarse desde Program Files".into(),
            ));
        }
    }
    let exe = canonical_dir.join(crate::telemetry::helper::HELPER_EXE);
    let exe_text = exe.to_string_lossy().replace('\'', "''");
    let script = format!(
        "$ErrorActionPreference='Stop'; $p = Start-Process -FilePath '{exe_text}' -ArgumentList '--install' -Verb RunAs -PassThru -Wait; exit $p.ExitCode"
    );
    let status = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            &script,
        ])
        .status()
        .map_err(|err| AppError::Internal(format!("no se pudo lanzar la instalación: {err}")))?;
    if !status.success() {
        return Err(AppError::Internal(format!(
            "la instalación del helper de sensores falló o se canceló (código {})",
            status.code().unwrap_or(-1)
        )));
    }
    // The installer already waits for /health; give the task a short grace
    // period before reporting the final state.
    for _ in 0..20 {
        let current = sensor_helper_status(&app);
        if current.running && current.driver_ready {
            return Ok(current);
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    Ok(sensor_helper_status(&app))
}

#[tauri::command]
pub fn get_mcp_status(state: State<'_, AppState>) -> McpStatus {
    state.mcp.status()
}

/// Delivery state of the Hermes alert outbox (Settings view).
#[tauri::command]
pub fn get_alert_status(state: State<'_, AppState>) -> AppResult<AlertStatus> {
    alerts::collect_status(&state.db, &state.settings.get())
}

/// Sends a signed `blackbox.test` event using the settings form values
/// (blocking HTTP work runs off the async runtime so the UI stays responsive).
#[tauri::command]
pub async fn send_test_alert(settings: Settings) -> AlertTestResult {
    match tokio::task::spawn_blocking(move || alerts::send_test_alert(&settings)).await {
        Ok(result) => result,
        Err(err) => AlertTestResult {
            ok: false,
            status_code: None,
            error: Some(format!("no se pudo ejecutar la prueba: {err}")),
        },
    }
}

/// Records direct user feedback ("es normal" / "sospechosa") for an anomaly
/// (Phase 6). A benign verdict from the user suppresses repeats immediately.
#[tauri::command]
pub fn record_feedback(
    state: State<'_, AppState>,
    anomaly_id: i64,
    verdict: String,
    reason: Option<String>,
) -> AppResult<LearnedRule> {
    let conn = state.db.lock()?;
    let rule = learning::record_feedback_user(
        &conn,
        anomaly_id,
        verdict.trim(),
        reason.as_deref(),
        now_ms(),
    )?;
    log::info!(
        "feedback de usuario registrado: anomalía #{} -> {} (regla #{} auto_suppress={})",
        anomaly_id,
        rule.verdict,
        rule.id,
        rule.auto_suppress
    );
    Ok(rule)
}

#[tauri::command]
pub fn list_learned_rules(state: State<'_, AppState>) -> AppResult<Vec<LearnedRule>> {
    let conn = state.db.lock()?;
    learning::list_rules(&conn)
}

#[tauri::command]
pub fn set_learned_rule_enabled(
    state: State<'_, AppState>,
    id: i64,
    enabled: bool,
) -> AppResult<bool> {
    let conn = state.db.lock()?;
    learning::set_rule_enabled(&conn, id, enabled)
}

#[tauri::command]
pub fn delete_learned_rule(state: State<'_, AppState>, id: i64) -> AppResult<bool> {
    let conn = state.db.lock()?;
    learning::delete_rule(&conn, id)
}

/// Latest persisted extra sensors from LibreHardwareMonitor (Live Monitor).
/// Battery + thermal audit report for the UI "Salud" view (Phase 9).
#[tauri::command]
pub fn get_battery_thermal_report(
    state: State<'_, AppState>,
    hours: Option<f64>,
) -> AppResult<serde_json::Value> {
    crate::reports::battery_thermal_report(&state.db, hours.unwrap_or(24.0))
}

#[tauri::command]
pub fn get_sensor_snapshot(state: State<'_, AppState>) -> AppResult<SensorSnapshot> {
    let (ts, values) = {
        let conn = state.db.lock()?;
        repository::latest_sensor_samples(&conn)?
    };
    // Hide persisted readings when LHM stopped feeding fresh batches.
    let fresh = ts
        .map(|value| (now_ms() - value).abs() <= 45_000)
        .unwrap_or(false);
    if fresh {
        Ok(SensorSnapshot { ts, values })
    } else {
        Ok(SensorSnapshot {
            ts: None,
            values: Vec::new(),
        })
    }
}

fn effective_sensor_window(window_secs: Option<i64>) -> i64 {
    window_secs.unwrap_or(repository::SENSOR_HISTORY_DEFAULT_WINDOW_SECS)
}

/// Bucketed history and summary stats for every persisted sensor plus the
/// 1 Hz CPU temperature series (Sensors view).
#[tauri::command]
pub fn get_sensor_history(
    state: State<'_, AppState>,
    window_secs: Option<i64>,
) -> AppResult<SensorHistory> {
    let conn = state.db.lock()?;
    repository::sensor_history(&conn, now_ms(), effective_sensor_window(window_secs))
}

#[tauri::command]
pub fn list_suppressions(
    state: State<'_, AppState>,
    limit: Option<i64>,
) -> AppResult<Vec<AlertSuppression>> {
    let limit = limit.unwrap_or(200).clamp(1, 1000);
    let conn = state.db.lock()?;
    learning::list_suppressions(&conn, limit)
}

#[tauri::command]
pub fn get_autostart(app: AppHandle) -> AppResult<bool> {
    let result = app
        .autolaunch()
        .is_enabled()
        .map_err(|err| AppError::Internal(format!("autostart: {err}")));
    log::info!("get_autostart -> {result:?}");
    result
}

#[tauri::command]
pub fn set_autostart(app: AppHandle, enabled: bool) -> AppResult<bool> {
    let manager = app.autolaunch();
    let result = if enabled {
        manager.enable()
    } else {
        manager.disable()
    };
    log::info!("set_autostart({enabled}) -> {result:?}");
    result.map_err(|err| AppError::Internal(format!("autostart: {err}")))?;
    manager
        .is_enabled()
        .map_err(|err| AppError::Internal(format!("autostart: {err}")))
}

/// Writes a JSON or Markdown post-mortem report to
/// `Documents\BlackBox\blackbox-incident-<id>-<timestamp>.<ext>` and returns
/// the absolute path. Falls back to the app data directory if Documents is
/// unavailable.
#[tauri::command]
pub fn export_incident(
    app: AppHandle,
    state: State<'_, AppState>,
    id: i64,
    format: String,
) -> AppResult<String> {
    let export_format = ExportFormat::parse(&format)?;
    let detail = {
        let conn = state.db.lock()?;
        repository::get_incident_detail(&conn, id)?
            .ok_or_else(|| AppError::NotFound(format!("incidente {id}")))?
    };
    let dir = app
        .path()
        .document_dir()
        .map(|path| path.join("BlackBox"))
        .or_else(|_| app.path().app_local_data_dir().map(|path| path.join("exports")))
        .unwrap_or_else(|_| std::env::temp_dir().join("BlackBox"));
    let path = export::write_incident_export(&detail, &dir, export_format, now_ms())?;
    Ok(path.display().to_string())
}

/// Runs the local process forensics engine (Authenticode, SHA-256, parent
/// chain, TCP/UDP endpoints, prevalence) off the async runtime.
#[tauri::command]
pub async fn inspect_process(
    state: State<'_, AppState>,
    pid: Option<u32>,
    name: Option<String>,
) -> AppResult<serde_json::Value> {
    let db_path = state.db.path().to_path_buf();
    let mut args = serde_json::Map::new();
    if let Some(pid) = pid {
        args.insert("pid".into(), serde_json::json!(pid));
    }
    if let Some(name) = name {
        args.insert("name".into(), serde_json::json!(name));
    }
    tokio::task::spawn_blocking(move || crate::mcp::forensics::inspect_process(&db_path, &args))
        .await
        .map_err(|err| AppError::Internal(format!("inspect_process: {err}")))?
}

/// Returns historical 1 Hz samples (uniformly downsampled to `max_points` when
/// the window is large) for the DVR time-travel scrubber.
#[tauri::command]
pub fn get_telemetry_range(
    state: State<'_, AppState>,
    from_ms: i64,
    to_ms: i64,
    max_points: Option<usize>,
) -> AppResult<TelemetryRange> {
    if to_ms < from_ms {
        return Err(AppError::InvalidInput("rango de tiempo inválido".into()));
    }
    let cap = max_points.unwrap_or(900).clamp(60, 1800);
    let conn = state.db.lock()?;
    let (total_samples, samples) = repository::fetch_samples_window(&conn, from_ms, to_ms, cap)?;
    Ok(TelemetryRange {
        from_ms,
        to_ms,
        total_samples,
        samples,
    })
}

/// Returns the recorded top processes for one historical sample ID (DVR scrubber).
#[tauri::command]
pub fn get_sample_processes(
    state: State<'_, AppState>,
    sample_id: i64,
) -> AppResult<Vec<ProcessUsage>> {
    let conn = state.db.lock()?;
    repository::fetch_top_processes(&conn, sample_id)
}

/// Freezes the last `window_secs` (default 120 s) of the active session as a
/// manual BlackBox bookmark (`kind = 'manual_bookmark'`).
#[tauri::command]
pub fn create_bookmark(
    state: State<'_, AppState>,
    note: Option<String>,
    window_secs: Option<u32>,
) -> AppResult<Incident> {
    let mut conn = state.db.lock()?;
    crate::postmortem::create_manual_bookmark(
        &mut conn,
        state.session_id,
        note.as_deref(),
        window_secs.unwrap_or(120),
        now_ms(),
    )
}

/// Lists stored Hermes AI analyses for anomalies (AnomaliesView).
#[tauri::command]
pub fn list_anomaly_analyses(
    state: State<'_, AppState>,
    limit: Option<i64>,
) -> AppResult<Vec<AnomalyAnalysis>> {
    let conn = state.db.lock()?;
    repository::list_anomaly_analyses(&conn, limit.unwrap_or(500))
}

/// Triggers an on-demand signed webhook to Hermes asking it to analyze a
/// specific anomaly and save its diagnosis via `record_anomaly_analysis`.
#[tauri::command]
pub async fn request_hermes_analysis(
    state: State<'_, AppState>,
    anomaly_id: i64,
) -> AppResult<AlertTestResult> {
    let settings = state.settings.get();
    let anomaly = {
        let conn = state.db.lock()?;
        repository::get_anomaly_by_id(&conn, anomaly_id)?
            .ok_or_else(|| AppError::NotFound(format!("anomalía {anomaly_id}")))?
    };
    tokio::task::spawn_blocking(move || alerts::send_anomaly_analysis_request(&settings, &anomaly))
        .await
        .map_err(|err| AppError::Internal(format!("request_hermes_analysis: {err}")))
}

/// Auto-detects the machine's CPU, RAM sticks, disks, and battery via Windows CIM.
/// Cached in memory after the first call so tray background footprint stays zero.
#[tauri::command]
pub async fn get_hardware_profile() -> AppResult<crate::telemetry::hardware::HardwareProfile> {
    tokio::task::spawn_blocking(crate::telemetry::hardware::get_hardware_profile)
        .await
        .map_err(|err| AppError::Internal(format!("get_hardware_profile: {err}")))
}

#[tauri::command]
pub fn toggle_widget(app: AppHandle) -> bool {
    crate::toggle_widget_window(&app)
}

#[tauri::command]
pub fn set_widget_click_through(app: AppHandle, enabled: bool) -> bool {
    if let Some(win) = app.get_webview_window(crate::WIDGET_WINDOW) {
        let _ = win.set_ignore_cursor_events(enabled);
        return enabled;
    }
    false
}

#[tauri::command]
pub fn open_main_window(app: AppHandle) {
    crate::show_main_window(&app);
}

/// Builds the latest-tick payload for `get_live_snapshot` from persisted rows,
/// including the network metrics stored for that tick.
fn latest_payload(conn: &rusqlite::Connection, sample: &Sample) -> AppResult<TickPayload> {
    let top_processes = repository::fetch_top_processes(conn, sample.id)?;
    let network = repository::fetch_network_sample(conn, sample.session_id, sample.ts)?;
    Ok(TickPayload {
        sample: sample.clone(),
        top_processes,
        disk_used_pct: crate::telemetry::read_root_disk_used_pct(),
        network,
    })
}

/// Rejects non-finite or negative throughput and invalid optional metrics so
/// the SQLite NOT NULL / range invariants on `speed_tests` never fail late.
fn validate_speed_test(
    down_mbps: f64,
    up_mbps: f64,
    latency_ms: Option<f64>,
    jitter_ms: Option<f64>,
    loss_pct: Option<f64>,
) -> AppResult<()> {
    if !down_mbps.is_finite() || down_mbps < 0.0 {
        return Err(AppError::InvalidInput(
            "la velocidad de descarga debe ser un número finito y no negativo".into(),
        ));
    }
    if !up_mbps.is_finite() || up_mbps < 0.0 {
        return Err(AppError::InvalidInput(
            "la velocidad de subida debe ser un número finito y no negativo".into(),
        ));
    }
    if latency_ms.is_some_and(|value| !value.is_finite() || value < 0.0) {
        return Err(AppError::InvalidInput(
            "la latencia debe ser un número finito y no negativo".into(),
        ));
    }
    if jitter_ms.is_some_and(|value| !value.is_finite() || value < 0.0) {
        return Err(AppError::InvalidInput(
            "el jitter debe ser un número finito y no negativo".into(),
        ));
    }
    if loss_pct.is_some_and(|value| !value.is_finite() || !(0.0..=100.0).contains(&value)) {
        return Err(AppError::InvalidInput(
            "la pérdida debe estar entre 0 y 100 %".into(),
        ));
    }
    Ok(())
}

fn persist_speed_test(
    conn: &rusqlite::Connection,
    ts: i64,
    down_mbps: f64,
    up_mbps: f64,
    latency_ms: Option<f64>,
    jitter_ms: Option<f64>,
    loss_pct: Option<f64>,
) -> AppResult<SpeedTestResult> {
    validate_speed_test(down_mbps, up_mbps, latency_ms, jitter_ms, loss_pct)?;
    repository::insert_speed_test(
        conn,
        ts,
        down_mbps,
        up_mbps,
        latency_ms,
        jitter_ms,
        loss_pct,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::migrations::test_connection;

    #[test]
    fn latest_payload_exposes_persisted_network_stats_and_keeps_existing_fields() {
        let mut conn = test_connection();
        let session_id =
            repository::create_session(&conn, 1_000, "0.1.0", 8, 16.0, Some(500)).unwrap();
        let process = ProcessUsage {
            pid: 42,
            name: "worker.exe".into(),
            cpu_pct: 12.0,
            ram_mb: 64.0,
            ..ProcessUsage::default()
        };
        let sample = Sample {
            session_id,
            ts: 2_000,
            cpu_pct: 25.0,
            ram_used_gb: 8.0,
            ram_pct: 50.0,
            ..Sample::default()
        };
        let sample_id = repository::insert_sample_tx(&mut conn, session_id, &sample, &[process])
            .unwrap();
        let stats = NetworkStats {
            rx_mbps: Some(20.5),
            tx_mbps: Some(4.25),
            latency_ms: Some(31.0),
            jitter_ms: Some(2.0),
            loss_pct: Some(0.0),
        };
        repository::insert_network_sample(&conn, session_id, 2_000, &stats).unwrap();

        let stored = repository::fetch_latest_sample(&conn).unwrap().unwrap();
        let payload = latest_payload(&conn, &stored).unwrap();
        assert_eq!(payload.sample.id, sample_id);
        assert_eq!(payload.sample.session_id, session_id);
        assert_eq!(payload.sample.cpu_pct, 25.0);
        assert_eq!(payload.top_processes.len(), 1);
        assert_eq!(payload.top_processes[0].name, "worker.exe");
        assert_eq!(payload.network, Some(stats));

        // A persisted tick without a network row must still be readable.
        let newer = Sample {
            session_id,
            ts: 3_000,
            ..Sample::default()
        };
        repository::insert_sample_tx(&mut conn, session_id, &newer, &[]).unwrap();
        let stored = repository::fetch_latest_sample(&conn).unwrap().unwrap();
        let payload = latest_payload(&conn, &stored).unwrap();
        assert_eq!(payload.sample.ts, 3_000);
        assert_eq!(payload.network, None);
    }

    #[test]
    fn speed_test_validation_rejects_invalid_measurements() {
        assert!(validate_speed_test(50.0, 10.0, Some(20.0), Some(1.0), Some(0.0)).is_ok());
        assert!(validate_speed_test(0.0, 0.0, None, None, None).is_ok());
        assert!(
            validate_speed_test(1.0, 1.0, None, None, Some(100.0)).is_ok(),
            "100% loss is a valid measurement"
        );
        for (down, up) in [
            (-1.0, 1.0),
            (1.0, -1.0),
            (f64::NAN, 1.0),
            (1.0, f64::INFINITY),
        ] {
            let err = validate_speed_test(down, up, None, None, None).unwrap_err();
            assert!(matches!(err, AppError::InvalidInput(_)));
        }
        for (latency, jitter, loss) in [
            (Some(f64::NAN), None, None),
            (None, Some(-0.5), None),
            (None, None, Some(100.1)),
            (None, None, Some(-0.1)),
            (None, None, Some(f64::NAN)),
        ] {
            let err = validate_speed_test(1.0, 1.0, latency, jitter, loss).unwrap_err();
            assert!(matches!(err, AppError::InvalidInput(_)));
        }
    }

    #[test]
    fn persist_speed_test_records_row_and_rejects_invalid_without_writing() {
        let conn = test_connection();
        assert_eq!(repository::latest_speed_test(&conn).unwrap(), None);

        let saved =
            persist_speed_test(&conn, 9_000, 88.5, 14.25, Some(22.0), Some(1.5), Some(0.0))
                .unwrap();
        assert!(saved.id > 0);
        assert_eq!(saved.ts, 9_000);
        assert_eq!(saved.down_mbps, 88.5);
        assert_eq!(saved.up_mbps, 14.25);
        assert_eq!(saved.latency_ms, Some(22.0));
        assert_eq!(saved.jitter_ms, Some(1.5));
        assert_eq!(saved.loss_pct, Some(0.0));
        assert_eq!(repository::latest_speed_test(&conn).unwrap(), Some(saved));

        let no_metrics = persist_speed_test(&conn, 10_000, 30.0, 5.0, None, None, None).unwrap();
        assert_eq!(no_metrics.latency_ms, None);
        assert_eq!(no_metrics.jitter_ms, None);
        assert_eq!(no_metrics.loss_pct, None);

        assert!(persist_speed_test(&conn, 11_000, -1.0, 5.0, None, None, None).is_err());
        assert_eq!(
            repository::latest_speed_test(&conn).unwrap(),
            Some(no_metrics),
            "rejected input leaves stored rows unchanged"
        );
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM speed_tests", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 2);
    }

    #[test]
    fn sensor_history_window_defaults_and_preserves_explicit_values() {
        assert_eq!(
            effective_sensor_window(None),
            repository::SENSOR_HISTORY_DEFAULT_WINDOW_SECS
        );
        assert_eq!(effective_sensor_window(Some(3_600)), 3_600);
        assert_eq!(effective_sensor_window(Some(86_400)), 86_400);
    }
}
