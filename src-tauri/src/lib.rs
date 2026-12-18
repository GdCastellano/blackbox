pub mod anomalies;
pub mod commands;
pub mod error;
pub mod eventlog;
pub mod export;
pub mod mcp;
pub mod models;
pub mod postmortem;
pub mod state;
pub mod storage;
pub mod telemetry;

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Manager, RunEvent, WindowEvent};

use crate::models::now_ms;
use crate::state::{AppState, SettingsStore};
use crate::storage::{repository, Db};
use crate::telemetry::collector;
use crate::telemetry::sensors::SensorHandle;

pub const MAIN_WINDOW: &str = "main";
pub const TRAY_ID: &str = "blackbox-tray";
const FLAG_MINIMIZED: &str = "--minimized";

fn show_main_window(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window(MAIN_WINDOW) {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

/// Clamps the main window (design size 1240x800 logical) to the current
/// monitor's work area. Without this, a 1536x864 display at 125 % scaling
/// would open the window partly off-screen.
fn fit_main_window(app: &tauri::AppHandle) {
    let Some(window) = app.get_webview_window(MAIN_WINDOW) else {
        return;
    };
    let monitor = window
        .current_monitor()
        .ok()
        .flatten()
        .or_else(|| window.primary_monitor().ok().flatten());
    let Some(monitor) = monitor else {
        return;
    };
    let scale = monitor.scale_factor();
    let work = monitor.work_area();
    let avail_width = work.size.width as f64 / scale;
    let avail_height = work.size.height as f64 / scale;
    let target_width = 1240.0_f64.min((avail_width - 24.0).max(320.0));
    let target_height = 800.0_f64.min((avail_height - 56.0).max(300.0));
    let _ = window.set_size(tauri::Size::Logical(tauri::LogicalSize::new(
        target_width,
        target_height,
    )));
    let _ = window.center();
}

/// Tray icon: left click opens the window, right click shows Open / Quit.
fn build_tray(app: &tauri::App) -> tauri::Result<()> {
    let open_item = MenuItem::with_id(app, "open", "Abrir BlackBox", true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, "quit", "Salir", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open_item, &quit_item])?;

    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .menu(&menu)
        .tooltip("BlackBox — monitor de telemetría")
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id.as_ref() {
            "open" => show_main_window(app),
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        });

    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.build(app)?;
    Ok(())
}

/// Runs on `RunEvent::Exit`: stops (and joins) the collector, closes open
/// anomalies and marks the session `CLEAN_SHUTDOWN` so the next start does not
/// report this run as a post-mortem incident.
fn finalize_shutdown(app_handle: &tauri::AppHandle) {
    let Some(state) = app_handle.try_state::<AppState>() else {
        return;
    };
    state.stop_collector();
    state.mcp.signal_shutdown();

    let now = now_ms();
    match state.db.lock() {
        Ok(conn) => {
            if let Err(err) = repository::mark_session_clean(&conn, state.session_id, now) {
                log::error!("no se pudo marcar la sesión como CLEAN_SHUTDOWN: {err}");
            }
            if let Err(err) = repository::close_open_anomalies(&conn, state.session_id, now) {
                log::warn!("no se pudieron cerrar las anomalías abiertas: {err}");
            }
            log::info!("sesión {} cerrada limpiamente", state.session_id);
        }
        Err(err) => log::error!("base de datos no disponible al cerrar: {err}"),
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let builder = tauri::Builder::default()
        // Must be registered first: a second launch only focuses the running app.
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            show_main_window(app);
        }))
        .plugin(
            tauri_plugin_log::Builder::new()
                .level(log::LevelFilter::Info)
                .max_file_size(2_000_000)
                .build(),
        )
        // Autostart entry launches the app with `--minimized`.
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            Some(vec![FLAG_MINIMIZED]),
        ))
        .setup(|app| {
            let handle = app.handle().clone();
            let started_at = now_ms();
            let boot_time = telemetry::os_boot_time_ms(started_at);

            // 1. Database in %LOCALAPPDATA%\com.blackbox.desktop\blackbox.db
            let data_dir = handle.path().app_local_data_dir()?;
            std::fs::create_dir_all(&data_dir)?;
            let db_path = data_dir.join("blackbox.db");
            let db = Db::open(&db_path)?;
            log::info!("base de datos: {}", db_path.display());

            let autostart_start_minimized: bool;
            // 2. Settings + post-mortem detection BEFORE creating the new session.
            let (settings, incident_created) = {
                let mut conn = db.lock()?;
                let settings = repository::load_settings(&conn)?;
                autostart_start_minimized = settings.autostart_start_minimized;

                let incident = postmortem::detect_on_startup(
                    &mut conn,
                    &settings,
                    started_at,
                    boot_time,
                )?;
                if let Some(incident) = &incident {
                    let events = eventlog::collect_incident_events(
                        incident,
                        settings.postmortem_event_window_seconds,
                        boot_time,
                    );
                    if !events.is_empty() {
                        if let Err(err) = repository::insert_incident_events(
                            &mut conn,
                            incident.id,
                            &events,
                        ) {
                            log::warn!("no se pudieron guardar los eventos del incidente: {err}");
                        }
                    }
                    log::warn!(
                        "incidente post-mortem #{}: {} ({}) — {} eventos críticos",
                        incident.id,
                        incident.headline,
                        incident.kind,
                        events.len()
                    );
                }
                (settings, incident.is_some())
            };
            log::info!("incidente post-mortem creado al arrancar: {incident_created}");

            // 3. New ACTIVE session.
            let (cpu_cores, ram_total_gb) = telemetry::processes::machine_totals()?;
            let app_version = handle.package_info().version.to_string();
            let session_id = {
                let conn = db.lock()?;
                repository::create_session(
                    &conn,
                    started_at,
                    &app_version,
                    cpu_cores,
                    ram_total_gb,
                    boot_time,
                )?
            };
            log::info!(
                "sesión #{session_id} iniciada (ACTIVE) — {} núcleos, {:.1} GB RAM",
                cpu_cores,
                ram_total_gb
            );

            // 4. Settings store, sensor worker, collector threads and MCP manager.
            let mcp_enabled = settings.mcp_enabled;
            let mcp_port = settings.mcp_port;
            let settings_store = SettingsStore::new(db.clone(), settings);
            let sensors = SensorHandle::spawn(std::time::Duration::from_secs(5));
            let stop = Arc::new(AtomicBool::new(false));
            let collector_handle = collector::spawn_collector(
                handle.clone(),
                db.clone(),
                session_id,
                sensors,
                settings_store.clone(),
                Arc::clone(&stop),
            )?;
            let mcp = Arc::new(mcp::McpManager::new());
            let mcp_db = db.clone();

            app.manage(AppState {
                db,
                settings: settings_store,
                session_id,
                started_at,
                collector_stop: stop,
                collector_handle: Mutex::new(collector_handle),
                mcp: mcp.clone(),
            });

            // 5. Local read-only MCP server on 127.0.0.1:<port> (async, binds
            //    after setup; bind errors are surfaced through get_mcp_status).
            let mcp_start = mcp;
            tauri::async_runtime::spawn(async move {
                mcp_start.apply(mcp_db, mcp_enabled, mcp_port).await;
            });

            // 6. Tray icon and initial window visibility.
            build_tray(app)?;
            fit_main_window(&handle);

            // `--minimized` is only honored when the user keeps the
            // "arrancar minimizada en la bandeja" setting enabled.
            let start_minimized =
                std::env::args().any(|arg| arg == FLAG_MINIMIZED) && autostart_start_minimized;
            if !start_minimized {
                show_main_window(&handle);
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_runtime_info,
            commands::get_live_snapshot,
            commands::list_anomalies,
            commands::list_incidents,
            commands::get_incident_detail,
            commands::get_settings,
            commands::update_settings,
            commands::get_autostart,
            commands::set_autostart,
            commands::export_incident,
            commands::get_mcp_status,
        ]);

    let app = builder
        .build(tauri::generate_context!())
        .expect("error al construir BlackBox");

    app.run(|app_handle, event| match event {
        RunEvent::Exit => finalize_shutdown(app_handle),
        RunEvent::WindowEvent {
            label,
            event: WindowEvent::CloseRequested { api, .. },
            ..
        } if label == MAIN_WINDOW => {
            // Closing the window (X) minimizes to tray; the collector keeps
            // recording in the background. Quit lives in the tray menu.
            api.prevent_close();
            if let Some(window) = app_handle.get_webview_window(MAIN_WINDOW) {
                let _ = window.hide();
            }
        }
        _ => {}
    });
}
