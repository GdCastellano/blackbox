pub mod alerts;
pub mod anomalies;
pub mod commands;
pub mod error;
pub mod eventlog;
pub mod export;
pub mod learning;
pub mod mcp;
pub mod models;
pub mod postmortem;
pub mod reports;
pub mod shutdown;
pub mod state;
pub mod storage;
pub mod telemetry;
pub mod tray;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Manager, RunEvent, WindowEvent};

use crate::models::now_ms;
use crate::state::{AppState, SettingsStore};
use crate::storage::{repository, Db};
use crate::telemetry::collector;
use crate::telemetry::sensors::SensorHandle;
use crate::tray::{system_language, tray_texts, TrayMenu};

pub const MAIN_WINDOW: &str = "main";
pub const WIDGET_WINDOW: &str = "widget";
pub const TRAY_ID: &str = "blackbox-tray";
const FLAG_MINIMIZED: &str = "--minimized";

/// Set by the tray "Salir" action so `ExitRequested` lets the process exit.
static QUIT_REQUESTED: AtomicBool = AtomicBool::new(false);
/// Serializes window (re)creation triggered from the tray or a second launch.
static WINDOW_CREATE_LOCK: Mutex<()> = Mutex::new(());

/// Builds the main window on demand. The window lives only while the UI is
/// open: closing it (X) destroys it, which tears down its WebView2 processes,
/// so the background (tray) footprint is just the Rust process, the tray icon,
/// the collector threads and the local MCP server (S1).
fn create_main_window(app: &tauri::AppHandle) -> tauri::Result<tauri::WebviewWindow> {
    tauri::WebviewWindowBuilder::new(
        app,
        MAIN_WINDOW,
        tauri::WebviewUrl::App("index.html".into()),
    )
    .title("BlackBox")
    .inner_size(1240.0, 800.0)
    .min_inner_size(980.0, 560.0)
    .center()
    .resizable(true)
    .visible(false)
    .background_color(tauri::window::Color(9, 9, 11, 255))
    .build()
}

/// Opens or closes the discrete always-on-top streaming HUD widget.
pub fn toggle_widget_window(app: &tauri::AppHandle) -> bool {
    if let Some(win) = app.get_webview_window(WIDGET_WINDOW) {
        let _ = win.close();
        return false;
    }
    let app_clone = app.clone();
    let _ = std::thread::Builder::new()
        .name("blackbox-widget".into())
        .spawn(move || {
            let builder = tauri::WebviewWindowBuilder::new(
                &app_clone,
                WIDGET_WINDOW,
                tauri::WebviewUrl::App("index.html?mode=widget".into()),
            )
            .title("BlackBox HUD")
            .inner_size(396.0, 42.0)
            .resizable(false)
            .decorations(false)
            .transparent(true)
            .always_on_top(true)
            .skip_taskbar(true)
            .visible(true);
            if let Err(err) = builder.build() {
                log::error!("no se pudo abrir el widget HUD: {err}");
            }
        });
    true
}

/// Opens the main window (creating it if the user closed it earlier) or
/// brings an existing one to the front. Runs on a worker thread because
/// creating a WebView2 window from a synchronous event handler deadlocks.
pub fn show_main_window(app: &tauri::AppHandle) {
    let app = app.clone();
    let spawned = std::thread::Builder::new()
        .name("blackbox-window".into())
        .spawn(move || {
            let _guard = WINDOW_CREATE_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(window) = app.get_webview_window(MAIN_WINDOW) {
                let _ = window.unminimize();
                let _ = window.show();
                let _ = window.set_focus();
                return;
            }
            match create_main_window(&app) {
                Ok(window) => {
                    fit_main_window(&window);
                    let _ = window.show();
                    let _ = window.unminimize();
                    let _ = window.set_focus();
                }
                Err(err) => log::error!("no se pudo abrir la ventana principal: {err}"),
            }
        });
    if let Err(err) = spawned {
        log::error!("no se pudo lanzar el hilo de la ventana principal: {err}");
    }
}

fn quit_app(app: &tauri::AppHandle) {
    QUIT_REQUESTED.store(true, Ordering::SeqCst);
    app.exit(0);
}

/// Returns the process' resident pages to the OS (`SIZE_T(-1)` asks Windows to
/// trim as much as possible). Soft faults bring pages back on demand, so the
/// 1 Hz sampler keeps working; this only keeps the idle tray footprint low.
fn trim_working_set() {
    unsafe {
        use windows::Win32::System::Threading::{GetCurrentProcess, SetProcessWorkingSetSize};
        if let Err(err) = SetProcessWorkingSetSize(GetCurrentProcess(), usize::MAX, usize::MAX) {
            log::debug!("no se pudo recortar el working set: {err}");
        }
    }
}

fn schedule_working_set_trim(delay: std::time::Duration) {
    let spawned = std::thread::Builder::new()
        .name("blackbox-trim".into())
        .spawn(move || {
            std::thread::sleep(delay);
            trim_working_set();
        });
    if let Err(err) = spawned {
        log::warn!("no se pudo programar el recorte de memoria: {err}");
    }
}

/// Clamps the main window (design size 1240x800 logical) to the current
/// monitor's work area. Without this, a 1536x864 display at 125 % scaling
/// would open the window partly off-screen.
fn fit_main_window(window: &tauri::WebviewWindow) {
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
    let texts = tray_texts(system_language());
    let open_item = MenuItem::with_id(app, "open", texts.open, true, None::<&str>)?;
    let widget_item = MenuItem::with_id(app, "widget", "Widget HUD", true, None::<&str>)?;
    let bookmark_item = MenuItem::with_id(app, "bookmark", texts.bookmark, true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, "quit", texts.quit, true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open_item, &widget_item, &bookmark_item, &quit_item])?;
    app.manage(TrayMenu {
        open: open_item.clone(),
        bookmark: bookmark_item.clone(),
        quit: quit_item.clone(),
    });

    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .menu(&menu)
        .tooltip(texts.tooltip)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id.as_ref() {
            "open" => show_main_window(app),
            "widget" => {
                toggle_widget_window(app);
            }
            "bookmark" => {
                if let Some(state) = app.try_state::<AppState>() {
                    if let Ok(mut conn) = state.db.lock() {
                        match postmortem::create_manual_bookmark(
                            &mut conn,
                            state.session_id,
                            Some("Marcado desde la bandeja"),
                            120,
                            now_ms(),
                        ) {
                            Ok(incident) => log::info!("marcador desde tray #{}", incident.id),
                            Err(err) => log::warn!("no se pudo crear marcador desde tray: {err}"),
                        }
                    }
                }
            }
            "quit" => quit_app(app),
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
                if let Some(incident) = &incident {
                    match alerts::enqueue_incident_alert(&conn, &settings, incident, now_ms()) {
                        Ok(true) => log::info!(
                            "alerta Hermes encolada para el incidente #{}",
                            incident.id
                        ),
                        Ok(false) => {}
                        Err(err) => log::warn!(
                            "no se pudo encolar la alerta del incidente #{}: {err}",
                            incident.id
                        ),
                    }
                }
                (settings, incident.is_some())
            };
            log::info!("incidente post-mortem creado al arrancar: {incident_created}");

            // 3. New ACTIVE session.
            let (cpu_cores, ram_total_gb) = telemetry::processes::machine_totals()?;
            let app_version = handle.package_info().version.to_string();
            let session_id = {
                let conn = db.lock()?;
                let session_id = repository::create_session(
                    &conn,
                    started_at,
                    &app_version,
                    cpu_cores,
                    ram_total_gb,
                    boot_time,
                )?;
                match repository::close_stale_open_anomalies(&conn, session_id) {
                    Ok(closed) if closed > 0 => {
                        log::info!(
                            "{closed} anomalías abiertas de sesiones anteriores cerradas"
                        );
                    }
                    Ok(_) => {}
                    Err(err) => log::warn!(
                        "no se pudieron cerrar anomalías abiertas de sesiones anteriores: {err}"
                    ),
                }
                session_id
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
            let alert_dispatcher = alerts::AlertDispatcher::spawn(db.clone(), settings_store.clone());
            let sensors = SensorHandle::spawn(std::time::Duration::from_secs(5));
            let stop = Arc::new(AtomicBool::new(false));
            let collector_handle = collector::spawn_collector(
                handle.clone(),
                db.clone(),
                session_id,
                sensors,
                settings_store.clone(),
                Arc::clone(&stop),
                alert_dispatcher.clone(),
            )?;
            let mcp = Arc::new(mcp::McpManager::new());
            let mcp_db = db.clone();
            let shutdown_db = db.clone();

            app.manage(AppState {
                db,
                settings: settings_store,
                session_id,
                started_at,
                collector_stop: stop,
                collector_handle: Mutex::new(collector_handle),
                mcp: mcp.clone(),
                alerts: alert_dispatcher,
            });

            // Windows shutdown/logoff notifications (WM_QUERYENDSESSION) mark
            // this session CLEAN_SHUTDOWN before tao can exit the process.
            shutdown::spawn_listener(shutdown_db, session_id);

            // 5. Local read-only MCP server on 127.0.0.1:<port> (async, binds
            //    after setup; bind errors are surfaced through get_mcp_status).
            let mcp_start = mcp;
            tauri::async_runtime::spawn(async move {
                mcp_start.apply(mcp_db, mcp_enabled, mcp_port).await;
            });

            // 6. Tray icon and initial window visibility. The main window is
            //    created lazily so a minimized start never spins up WebView2.
            build_tray(app)?;

            // `--minimized` is only honored when the user keeps the
            // "arrancar minimizada en la bandeja" setting enabled.
            let start_minimized =
                std::env::args().any(|arg| arg == FLAG_MINIMIZED) && autostart_start_minimized;
            if start_minimized {
                // Let startup writes settle, then release resident pages.
                schedule_working_set_trim(std::time::Duration::from_secs(2));
            } else {
                show_main_window(&handle);
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_runtime_info,
            commands::get_live_snapshot,
            commands::record_speed_test,
            commands::get_last_speed_test,
            commands::list_anomalies,
            commands::list_incidents,
            commands::get_incident_detail,
            commands::get_settings,
            commands::update_settings,
            commands::get_autostart,
            commands::set_autostart,
            commands::export_incident,
            commands::get_mcp_status,
            commands::get_alert_status,
            commands::send_test_alert,
            commands::record_feedback,
            commands::list_learned_rules,
            commands::set_learned_rule_enabled,
            commands::delete_learned_rule,
            commands::list_suppressions,
            commands::get_sensor_snapshot,
            commands::get_sensor_history,
            commands::get_battery_thermal_report,
            commands::inspect_process,
            commands::get_telemetry_range,
            commands::get_sample_processes,
            commands::create_bookmark,
            commands::list_anomaly_analyses,
            commands::request_hermes_analysis,
            commands::get_hardware_profile,
            commands::set_tray_language,
            commands::get_sensor_helper_status,
            commands::install_sensor_helper,
            commands::toggle_widget,
            commands::set_widget_click_through,
            commands::open_main_window,
        ]);

    let app = builder
        .build(tauri::generate_context!())
        .expect("error al construir BlackBox");

    app.run(|app_handle, event| match event {
        RunEvent::Exit => finalize_shutdown(app_handle),
        RunEvent::ExitRequested { api, code, .. } => {
            // Closing the window (X) destroys it and closes the WebView2
            // processes; the tray icon, collector and MCP server stay alive
            // until the tray "Salir" action requests the exit.
            if code.is_none() && !QUIT_REQUESTED.load(Ordering::SeqCst) {
                api.prevent_exit();
            }
        }
        RunEvent::WindowEvent {
            label,
            event: WindowEvent::Destroyed,
            ..
        } if label == MAIN_WINDOW => {
            // The UI went back to the tray: WebView2 exits with the window,
            // and the parent releases its resident pages after the teardown.
            schedule_working_set_trim(std::time::Duration::from_millis(1500));
        }
        _ => {}
    });
}
